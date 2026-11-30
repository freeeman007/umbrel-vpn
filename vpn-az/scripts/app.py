#!/usr/bin/env python3
# app.py — VPN для Umbrel, v3: библиотека профилей (.ovpn/.wg), connect/disconnect,
# автооткат при потере связи, статус, PWA. Только stdlib.
import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import threading
import time
import zipfile
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import urllib.request
from urllib.parse import urlparse, parse_qs

VERSION = "3.14.2"
DATA = os.environ.get("DATA", "/data")
PORT = int(os.environ.get("APP_PORT", "8666"))
NET_SH = os.path.join(DATA, "net.sh")
PROFILES = os.path.join(DATA, "profiles")
STATE = os.path.join(DATA, "state")
# резолвер по умолчанию: используется, если сервер не прислал dhcp-option DNS
DNS_UPSTREAM = os.environ.get("AZ_DNS_UPSTREAM", "1.1.1.1")
DNS_PORT = os.environ.get("DNS_PORT", "5399")
PASSWORD = (os.environ.get("APP_PASSWORD") or "").strip()
MAX_BODY = 8 * 1024 * 1024

EGRESS = {"direct": None, "tunnel": None, "at": 0, "src_direct": "", "src_tunnel": "",
          "err_direct": "", "err_tunnel": ""}
EGRESS_WAKE = threading.Event()
CONN_LOCK = threading.Lock()
TOKEN = ""
COOKIE = "vpnaz"


# ----------------------------------------------------------------- утилиты
def run(cmd, timeout=12):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           shell=isinstance(cmd, str))
        return (r.stdout or "").strip()
    except Exception:
        return ""


def sh(script, timeout=120):
    try:
        r = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=timeout)
        return ((r.stdout or "") + (r.stderr or "")).strip()
    except Exception as e:  # noqa: BLE001
        return "err: %s" % e


def net(*args, timeout=180):
    return sh("sh %s %s >> %s/net.log 2>&1" % (NET_SH, " ".join(args), DATA), timeout=timeout)


def read(p, default=""):
    try:
        with open(p, errors="ignore") as f:
            return f.read().strip()
    except OSError:
        return default


def write(p, s):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(s)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


def host_resolvers():
    """Резолверы, прописанные на хосте Umbrel: к ним приложения возвращаются,
    когда VPN выключен или сервер не прислал свой DNS."""
    rc = "/host-resolv.conf" if os.path.exists("/host-resolv.conf") else "/etc/resolv.conf"
    out = []
    try:
        with open(rc, errors="ignore") as f:
            for line in f:
                p = line.split()
                if len(p) >= 2 and p[0] == "nameserver" and p[1][:1].isdigit() \
                        and p[1] != "127.0.0.0":
                    out.append(p[1])
    except OSError:
        pass
    return out or [DNS_UPSTREAM]


def api_token():
    global TOKEN
    if TOKEN:
        return TOKEN
    p = os.path.join(DATA, "api_token")
    TOKEN = read(p)
    if not TOKEN:
        TOKEN = secrets.token_hex(24)
        write(p, TOKEN)
    return TOKEN


def session_value():
    return hmac.new(api_token().encode(), b"vpnaz-session-v1", hashlib.sha256).hexdigest()


def state(name, default=""):
    return read(os.path.join(STATE, name), default)


def phase():
    return state("phase") or "off"


# ----------------------------------------------------------------- профили
def slugify(name):
    s = re.sub(r"[^a-zA-Z0-9._-]+", "-", (name or "").lower()).strip("-.")
    s = re.sub(r"-+", "-", s)[:40]
    return s or "profile"


def new_id(name):
    base = slugify(name)
    pid = base
    i = 2
    while os.path.isdir(os.path.join(PROFILES, pid)):
        pid = "%s-%d" % (base, i)
        i += 1
    return pid


def profile_dir(pid):
    return os.path.join(PROFILES, pid)


def find_conf(pid):
    d = profile_dir(pid)
    if not os.path.isdir(d):
        return ""
    names = sorted(os.listdir(d))
    for ext in (".ovpn", ".conf"):
        for n in names:
            if n.lower().endswith(ext):
                return os.path.join(d, n)
    return ""


def conf_type(path):
    return "openvpn" if path.lower().endswith(".ovpn") else ("wireguard" if path.endswith(".conf") else "none")


AWG_KEYS = re.compile(r"^[ \t]*(Jc|Jmin|Jmax|S[1-4]|H[1-4]|I[1-5])[ \t]*=", re.I | re.M)


def conf_meta(path):
    meta = {"remotes": [], "full_tunnel": False, "auth_user_pass": False,
            "external_files": [], "awg": False}
    if not path or not os.path.exists(path):
        return meta
    txt = read(path)
    for line in txt.splitlines():
        s = line.strip()
        m = re.match(r"remote\s+(\S+)\s+(\d+)", s)
        if m:
            meta["remotes"].append("%s:%s" % (m.group(1), m.group(2)))
        if re.search(r"redirect-gateway|^route\s+0\.0\.0\.0\s+0\.0\.0\.0", s):
            meta["full_tunnel"] = True
        if s.startswith("auth-user-pass"):
            meta["auth_user_pass"] = True
        m = re.match(r"(ca|cert|key|tls-auth|tls-crypt|pkcs12|auth-user-pass)\s+(\S+)$", s)
        if m and not m.group(2).startswith("<") and "/" not in m.group(2) and not m.group(2).startswith("["):
            meta["external_files"].append(m.group(2))
    if path.endswith(".conf"):
        meta["awg"] = bool(AWG_KEYS.search(txt))
        if re.search(r"AllowedIPs\s*=.*0\.0\.0\.0/0", txt):
            meta["full_tunnel"] = True
        m = re.search(r"Endpoint\s*=\s*(\S+)", txt)
        if m:
            meta["remotes"].append(m.group(1))
    return meta


def full_learned(pid):
    """1 — профиль на деле забирает default, 0 — сплит, None — ещё не проверяли.

    Часть серверов присылает redirect-gateway push'ем, и в клиентском конфиге
    этого не видно. Режим запоминаем при подключении (app.py пишет state/full_<id>).
    """
    f = os.path.join(STATE, "full_" + pid)
    t = read(f, "").strip()
    if t in ("0", "1"):
        return t == "1"
    return None


def profile(pid):
    d = profile_dir(pid)
    if not os.path.isdir(d):
        return None
    pj = {}
    try:
        pj = json.loads(read(os.path.join(d, "profile.json"), "{}") or "{}")
    except Exception:  # noqa: BLE001
        pj = {}
    conf = find_conf(pid)
    meta = conf_meta(conf)
    files = sorted(os.listdir(d))
    return {
        "id": pid,
        "name": pj.get("name") or pid,
        "type": "openvpn" if pj.get("type") == "openvpn" or conf.endswith(".ovpn") else
                ("wireguard" if conf else "none"),
        "created": pj.get("created") or int(os.path.getmtime(d)),
        "config": os.path.basename(conf) if conf else "",
        "remotes": meta["remotes"],
        "full_tunnel": bool(meta["full_tunnel"]) or (full_learned(pid) is True),
        "mode": "full" if meta["full_tunnel"] else
                ("full-server" if full_learned(pid) is True else
                 ("split" if full_learned(pid) is False else "unknown")),
        "has_creds": os.path.exists(os.path.join(d, "cred.txt")),
        "has_pass": os.path.exists(os.path.join(d, "pass.txt")),
        # галочка «не брать маршруты от сервера» = файл-маркер в профиле
        "noroute": os.path.exists(os.path.join(d, "noroute")),
        # галочка «брать DNS сервера» для доп. туннеля
        "dnsx": os.path.exists(os.path.join(d, "dnsx")),
        "awg": bool(meta.get("awg")),
        "files": [f for f in files if f != "profile.json"],
        "missing": [f for f in meta["external_files"] if not os.path.exists(os.path.join(d, f))],
    }


def profiles():
    if not os.path.isdir(PROFILES):
        return []
    out = [profile(p) for p in sorted(os.listdir(PROFILES)) if os.path.isdir(os.path.join(PROFILES, p))]
    return [p for p in out if p and p["config"]]


def save_profile(pid, name, ptype):
    write(os.path.join(profile_dir(pid), "profile.json"),
          json.dumps({"name": name, "type": ptype, "created": int(time.time())}, ensure_ascii=False))


def swap_inline_certkey(text):
    """В части сборок .ovpn сертификат и ключ лежат наоборот: в <cert> — приватный
    ключ, в <key> — сертификат. OpenVPN в этом случае падает с «Cannot load inline
    certificate file». Меняем блоки местами и сообщаем вызывающему."""
    mc = re.search(r"(<cert>)(.*?)(</cert>)", text, re.S)
    mk = re.search(r"(<key>)(.*?)(</key>)", text, re.S)
    if not (mc and mk):
        return text, False
    cb, kb = mc.group(2), mk.group(2)
    if "PRIVATE KEY" in cb and "CERTIFICATE" in kb and "PRIVATE KEY" not in kb:
        out = text.replace(mc.group(0), mc.group(1) + kb + mc.group(3), 1)
        out = out.replace(mk.group(0), mk.group(1) + cb + mk.group(3), 1)
        return out, True
    return text, False


def import_files(files, name="", user="", password="***", expect=None, keypass=""):
    """files: список (filename, bytes). Возвращает (id, warnings)."""
    cfg = None
    extras = []
    warnings = []
    for fn, blob in files:
        low = fn.lower()
        if low.endswith(".ovpn") or low.endswith(".conf"):
            if cfg is None or low.endswith(".ovpn"):
                cfg = (fn, blob)
        elif low.endswith(".zip"):
            warnings.extend(("zip внутри загрузки пропущен: %s" % fn,))
        else:
            extras.append((fn, blob))
    if cfg is None:
        raise ValueError("в загрузке нет файла .ovpn или .conf")
    fname, blob = cfg
    try:
        text = blob.decode("utf-8")
    except UnicodeDecodeError:
        text = blob.decode("latin-1")
    if not text.strip():
        raise ValueError("пустой конфиг")
    if fname.lower().endswith(".ovpn"):
        text, _swapped = swap_inline_certkey(text)
        if _swapped:
            warnings.append("в .ovpn блоки <cert> и <key> были перепутаны местами — "
                            "поправил, иначе OpenVPN не смог бы загрузить сертификат")
    is_ovpn = fname.lower().endswith(".ovpn")
    if is_ovpn and "remote " not in text and "remote " not in text.replace("\r", ""):
        raise ValueError("в .ovpn нет строки remote — это не профиль подключения")
    if not is_ovpn and ("[Interface]" not in text or "PrivateKey" not in text):
        raise ValueError("в .conf нет [Interface]/PrivateKey — это не WireGuard-конфиг")
    kind = "openvpn" if is_ovpn else "wireguard"
    if expect and expect != kind:
        raise ValueError("это конфиг %s, а профиль добавляется в раздел %s — открой его через свою кнопку"
                         % ("OpenVPN" if kind == "openvpn" else "WireGuard",
                            "OpenVPN" if expect == "openvpn" else "WireGuard"))

    base_name = name or re.sub(r"\.(ovpn|conf)$", "", os.path.basename(fname))
    pid = new_id(base_name)
    d = profile_dir(pid)
    os.makedirs(d, exist_ok=True)

    with open(os.path.join(d, os.path.basename(fname)), "w") as f:
        f.write(text if text.endswith("\n") else text + "\n")
    for fn, blob in extras:
        target = os.path.join(d, os.path.splitext(os.path.basename(fn))[0] + os.path.splitext(fn)[1])
        with open(target, "wb") as f:
            f.write(blob)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass

    if is_ovpn and keypass:
        pf = os.path.join(d, "pass.txt")
        with open(pf, "w") as f:
            f.write(keypass.strip() + "\n")
        try:
            os.chmod(pf, 0o600)
        except OSError:
            pass
        warnings.append("пароль ключа сохранён в данных профиля")
    pj = {"name": base_name, "type": "openvpn" if is_ovpn else "wireguard", "created": int(time.time())}
    write(os.path.join(d, "profile.json"), json.dumps(pj, ensure_ascii=False))

    meta = profile(pid) or {}
    if is_ovpn and user:
        write(os.path.join(d, "cred.txt"), "%s\n%s\n" % (user, password))
        meta = profile(pid) or {}
        warnings.append("логин/пароль сохранены в cred.txt")
    if meta.get("missing"):
        warnings.append("в профиле упомянуты файлы, которых нет: " + ", ".join(meta["missing"]))
    if not is_ovpn and AWG_KEYS.search(text):
        warnings.append("в конфиге есть параметры AmneziaWG (Jc/S1/H1…): приложение работает "
                        "на обычном WireGuard и эти строки при подключении отбросит — "
                        "сервер должен принимать обычный WireGuard")
    return pid, warnings


def import_any(body, ctype, query, expect=None, keypass=""):
    """Разбирает multipart / zip / сырой текст. Возвращает (id, warnings)."""
    name = (query.get("name") or [""])[0]
    user = (query.get("user") or [""])[0]
    pwd = (query.get("pass") or [""])[0]

    if body[:2] == b"PK":
        zf = zipfile.ZipFile(io.BytesIO(body))
        files = []
        for info in zf.infolist():
            if info.is_dir():
                continue
            inner = os.path.basename(info.filename)
            if not inner or inner.startswith("."):
                continue
            files.append((inner, zf.read(info)))
        return import_files(files, name, user, pwd, expect=expect, keypass=keypass)

    if "multipart/form-data" in (ctype or ""):
        m = re.search(r"boundary=([^;]+)", ctype)
        if not m:
            raise ValueError("нет boundary в multipart")
        boundary = ("--" + m.group(1).strip('"')).encode()
        files, fields = [], {}
        for part in body.split(boundary):
            part = part.strip(b"\r\n")
            if not part or part in (b"--", b"--\r\n"):
                continue
            if b"\r\n\r\n" not in part:
                continue
            head, data = part.split(b"\r\n\r\n", 1)
            head_s = head.decode("utf-8", "replace")
            fm = re.search(r'name="([^"]*)"(?:;\s*filename="([^"]*)")?', head_s)
            if not fm:
                continue
            fname = fm.group(2)
            data = data.rstrip(b"\r\n")
            if fname:
                files.append((fname, data))
            else:
                fields[fm.group(1)] = data.decode("utf-8", "replace")
        name = name or fields.get("name", "")
        user = user or fields.get("user", "")
        pwd = pwd or fields.get("pass", "")
        expect = expect or fields.get("expect") or None
        keypass = keypass or fields.get("keypass") or ""
        return import_files(files, name, user, pwd, expect=expect, keypass=keypass)

    text = body.decode("utf-8", "replace")
    if text.startswith("conf="):
        text = parse_qs(text).get("conf", [""])[0]
    if not text.strip():
        raise ValueError("пустой профиль")
    ext = ".conf" if "[Interface]" in text and "PrivateKey" in text else ".ovpn"
    return import_files([("profile" + ext, text.encode())], name, user, pwd, expect=expect,
                        keypass=keypass)


# ----------------------------------------------------------------- сеть/статус
def iface_exists(n):
    return os.path.exists("/sys/class/net/%s" % n)


def tun_dev():
    if iface_exists("azvpn"):
        return "azvpn"
    if iface_exists("wg0"):
        return "wg0"
    return ""


def tun_ip():
    out = run(["ip", "-4", "-o", "addr", "show", "dev", tun_dev() or "azvpn"])
    m = re.search(r"inet ([0-9.]+)/", out)
    return m.group(1) if m else ""


def wg_peers():
    peers = []
    for line in run(["wg", "show", "wg0", "dump"]).splitlines()[1:]:
        f = line.split("\t")
        if len(f) >= 8:
            hs = int(f[4] or 0)
            peers.append({"endpoint": f[2], "allowed": f[3],
                          "handshake_age": (int(time.time()) - hs) if hs else None,
                          "rx": int(f[5] or 0), "tx": int(f[6] or 0)})
    return peers


def routes_count():
    dev = tun_dev()
    return len(run(["ip", "-4", "route", "show", "dev", dev]).splitlines()) if dev else 0


def default_via_tunnel():
    dev = tun_dev()
    if not dev:
        return False
    return bool(re.search(r"^(0\.0\.0\.0/1|128\.0\.0\.0/1|default)", run(["ip", "-4", "route", "show", "dev", dev]), re.M))


def dns_listening():
    out = run("ss -lnuH 2>/dev/null | grep -c ':%s '" % DNS_PORT)
    try:
        return int((out or "0").strip() or 0) > 0
    except ValueError:
        return False


# --- внешний IP -------------------------------------------------------------
# Несколько независимых сервисов: раньше был один ifconfig.me, и любой сбой
# (нет CA-бандла, 429, DNS в момент подключения туннеля) оставлял «—» навсегда
# до следующего цикла. Вторая попытка с -k: если в контейнере нет доверия к CA,
# HTTPS-проверка молча падает, а HTTP-эндпоинт ниже работает всегда.
IP_SERVICES = (
    ("ifconfig.me", "https://ifconfig.me/ip"),
    ("api.ipify.org", "https://api.ipify.org"),
    ("icanhazip.com", "https://icanhazip.com"),
    ("ipinfo.io", "https://ipinfo.io/ip"),
    ("ip-api.com", "http://ip-api.com/line/?fields=query"),
)
IPV4_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")


def probe_egress(dev="", limit=5, budget=22):
    """Внешний IP: dev="" — обычным путём, иначе исход через интерфейс туннеля.
    Возвращает (ip, источник, ошибка)."""
    errs = []
    t0 = time.time()
    for name, url in IP_SERVICES[:limit]:
        for insecure in (False, True):
            if insecure and not url.startswith("https:"):
                continue
            if time.time() - t0 > budget:
                break
            cmd = ["curl", "-4", "-s", "--max-time", "7"]
            if insecure:
                cmd.append("-k")
            if dev:
                cmd += ["--interface", dev]
            out = run(cmd + [url], timeout=12).strip()
            if IPV4_RE.fullmatch(out):
                return out, name + ("/-k" if insecure else ""), ""
            errs.append("%s%s: %s" % (name, "/-k" if insecure else "", (out or "нет ответа")[:40]))
    return None, "", "; ".join(errs)[:300]


def egress_once():
    global EGRESS
    direct, dsrc, derr = probe_egress("")
    dev = tun_dev()
    if dev:
        tunnel, tsrc, terr = probe_egress(dev, limit=3)
    else:
        tunnel, tsrc, terr = None, "", "туннель не поднят"
    EGRESS = {"direct": direct, "tunnel": tunnel, "at": int(time.time()),
              "src_direct": dsrc, "src_tunnel": tsrc,
              "err_direct": derr, "err_tunnel": terr}
    return EGRESS


def egress_loop():
    while True:
        try:
            egress_once()
        except Exception:  # noqa: BLE001
            pass
        EGRESS_WAKE.wait(90)
        EGRESS_WAKE.clear()


AUX_LOCK = threading.Lock()


def dev_aux(pid, typ):
    """Имя интерфейса доп. туннеля — должно совпадать с dev_aux в net.sh."""
    s = re.sub(r"[^a-z0-9]", "", str(pid).lower())[:10] or "x"
    return ("wg" if typ == "wireguard" else "azp") + s


def dev_ip(dev):
    out = run(["ip", "-4", "-o", "addr", "show", "dev", dev])
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", out)
    return m.group(1) if m else ""


def dev_routes(dev):
    out = run(["ip", "-4", "route", "show", "dev", dev])
    return [l.strip() for l in out.splitlines()
            if l.strip() and not l.strip().startswith("default")]


def aux_info():
    """Доп. туннели: только маршруты к своим сетям, интернет через них не идёт."""
    res = []
    for pid in [l.strip() for l in read(os.path.join(STATE, "aux"), "").splitlines() if l.strip()]:
        pr = profile(pid)
        if not pr:
            continue
        typ = "wireguard" if pr.get("type") == "wireguard" else "openvpn"
        dev = dev_aux(pid, typ)
        ip = dev_ip(dev)
        res.append({"id": pid, "name": pr.get("name") or pid,
                    "type": pr.get("type"), "dev": dev, "ip": ip,
                    "up": bool(ip), "routes": dev_routes(dev)})
    return res


def status():
    ph = phase()
    aid = state("active")
    prof = profile(aid) if aid else None
    dev = tun_dev()
    # запоминаем фактический режим профиля: сервер может присылать redirect-gateway,
    # и тогда «split» в конфиге ничего не значит
    if ph == "on" and aid and dev:
        _f = os.path.join(STATE, "full_" + aid)
        _now = "1" if default_via_tunnel() else "0"
        if read(_f, "").strip() != _now:
            try:
                write(_f, _now)
            except OSError:
                pass
    st = {
        "version": VERSION,
        "time": int(time.time()),
        "phase": ph,
        "error": state("error"),
        "since": int(state("since") or 0),
        "active_id": aid,
        "active": prof,
        "profiles": profiles(),
        "tunnel": {
            "dev": dev,
            "ip": tun_ip() if dev else "",
            "routes": routes_count(),
            "routes_list": dev_routes(dev) if dev else [],
            "default_via_tunnel": default_via_tunnel(),
            "alive": bool(dev),
            "peers": wg_peers() if dev == "wg0" else [],
        },
        "dns": {"port": DNS_PORT, "listening": dns_listening(),
                "override": os.path.exists(os.path.join(STATE, "dns_on")),
                # DNS сервера не отвечал — временно спрашиваем резолверы хоста
                "fallback": os.path.exists(os.path.join(STATE, "dns_fallback")),
                # DNS, присланный сервером пушем (dhcp-option DNS): он же upstream резолвера
                "push": read(os.path.join(STATE, "push_dns")).split(),
                "host": host_resolvers(),
                # фактический список резолверов: пуш основной + DNS доп. туннелей
                "upstream": (read(os.path.join(STATE, "dns_upstream")).split() or
                             (read(os.path.join(STATE, "push_dns")).split() or host_resolvers()))},
        "autostart": os.path.exists(os.path.join(STATE, "autostart")),
        "warn": state("warn"),
        "lan": {"nat": os.path.exists(os.path.join(STATE, "lan_access"))},
        "aux": aux_info(),
        "egress": EGRESS,
        "direct_ok": probe_direct(),
        "tg": {"enabled": tg_enabled(), "configured": bool(tg_conf().get("token")),
               "at": _tg_sent_at(), "error": state("tg_error"),
               "chat_id": str(tg_conf().get("chat_id") or ""),
               "thread_id": str(tg_conf().get("thread_id") or "")},
    }
    return st


def probe_direct():
    for url in ("http://1.1.1.1/", "https://1.1.1.1/"):
        code = run(["curl", "-s", "-o", "/dev/null", "-m", "5", "-w", "%{http_code}", url])
        if code in ("200", "301", "302", "403", "404"):
            return True
    return False


def check_url(url, via=""):
    """Проверка сайта с сервера: via=tunnel — принудительно через интерфейс туннеля."""
    if not re.match(r"^https?://[^\s]+$", url or ""):
        return {"ok": False, "error": "нужен адрес вида https://site"}
    # -4: туннель IPv4-only, иначе curl уходит в AAAA и падает мгновенно
    cmd = ["curl", "-sS", "-4", "-o", "/dev/null", "-m", "15", "-k",
           "-w", "%{http_code} %{time_total} %{remote_ip}"]
    if via == "tunnel":
        dev = tun_dev()
        if not dev:
            return {"ok": False, "error": "туннель не поднят"}
        cmd += ["--interface", dev]
    out = run(cmd + [url], timeout=25)
    parts = (out or "").split()
    if len(parts) < 3 or not parts[0].isdigit():
        return {"ok": False, "via": via or "direct", "error": (out or "нет ответа")[:200]}
    code = int(parts[0])
    return {"ok": code < 400, "via": via or "direct", "code": code,
            "time": round(float(parts[1]), 2), "ip": parts[2]}


# ------------------------------------------------------------- telegram
# Сообщение в Telegram о том, какие адреса получил сервер: туннельный (по нему
# заходишь с телефона), LAN (в новом месте он каждый раз разный) и внешний.
# Токен и chat_id лежат в /data/telegram.json (0600) — в репозиторий не попадают.
APPS_DIR = os.environ.get("APPS_DIR", "/apps")
# Подстраховка на случай, если каталог приложений Umbrel ещё не смонтирован в /apps:
# порты стандартные для этих приложений. Как только /apps появится, список берётся
# из манифестов и этот не используется.
FALLBACK_LINKS = [("AdminPanelAZ", 8000), ("Baikal", 8890), ("Cloudflare Tunnel", 4499),
                  ("Hermes Agent", 18790), ("Immich", 2283), ("Murmur", 18793),
                  ("Nextcloud", 8081), ("VPN", 8666)]
TG_CONF = os.path.join(DATA, "telegram.json")
TG_ON = os.path.join(STATE, "tg_on")
TG_SENT = os.path.join(STATE, "tg_sent.json")
TG_LOCK = threading.Lock()


def tg_conf():
    try:
        c = json.loads(read(TG_CONF, "") or "{}")
    except Exception:  # noqa: BLE001
        return {}
    return c if isinstance(c, dict) else {}


def tg_enabled():
    return bool(tg_conf().get("token")) and os.path.exists(TG_ON)


def lan_addrs():
    """Адреса локальной сети: интерфейсы туннеля, docker и bridges не в счёт."""
    out = run(["ip", "-4", "-o", "addr", "show", "scope", "global"])
    res = []
    for line in (out or "").splitlines():
        f = line.split()
        if len(f) < 4:
            continue
        iface, cidr = f[1], f[3]
        # azp*/wg* — устройства доп. туннелей, это не локальная сеть
        if iface == "lo" or iface.startswith(("azvpn", "azp", "tun", "wg", "docker", "br-", "veth",
                                             "tap", "umbrel-vm", "kube", "lxc")):
            continue
        res.append("%s (%s)" % (cidr, iface))
    return res


def tg_send(text):
    c = tg_conf()
    if not c.get("token") or not c.get("chat_id"):
        return False, "нет token/chat_id в %s" % TG_CONF
    body = {"chat_id": str(c["chat_id"]), "text": text, "disable_web_page_preview": True}
    if c.get("thread_id"):
        try:
            body["message_thread_id"] = int(c["thread_id"])
        except (TypeError, ValueError):
            pass
    try:
        req = urllib.request.Request(
            "https://api.telegram.org/bot%s/sendMessage" % c["token"],
            data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=20) as r:
            j = json.loads(r.read().decode("utf-8", "replace"))
        return bool(j.get("ok")), (j.get("description") or "")
    except Exception as e:  # noqa: BLE001
        return False, str(e)


def app_links(ip):
    """Ссылки на всё, что запущено на Umbrel: имя и порт берутся из манифеста
    приложения (app-data монтируется в /apps), плюс подстраховочный список —
    он нужен, пока каталог не смонтирован, и для сервисов без манифеста."""
    items = [("Дашборд Umbrel", "http://%s/" % ip, 80)]
    seen = {80}
    if os.path.isdir(APPS_DIR):
        for name in sorted(os.listdir(APPS_DIR)):
            txt = read(os.path.join(APPS_DIR, name, "umbrel-app.yml"), "")
            if not txt:
                continue
            mport = re.search(r"^port:\s*[\"']?(\d+)", txt, re.M)
            if not mport:
                continue
            port = int(mport.group(1))
            if port in seen:
                continue
            mname = re.search(r"^name:\s*[\"']?(.+?)[\"']?\s*$", txt, re.M)
            items.append(((mname.group(1).strip() if mname else name),
                          "http://%s:%d/" % (ip, port), port))
            seen.add(port)
    if len(items) == 1:  # манифестов не видно — берём подстраховочный список
        for name, port in FALLBACK_LINKS:
            if port in seen:
                continue
            items.append((name, "http://%s:%d/" % (ip, port), port))
            seen.add(port)
    return items


def upstream_dns():
    """Резолверы, которыми сейчас пользуется локальный DNS приложения."""
    try:
        raw = read(os.path.join(STATE, "dns_upstream"), "")
    except Exception:  # noqa: BLE001
        raw = ""
    return [x for x in raw.split() if x]


def profile_full(pid):
    """Профиль целиком: метаданные + текст конфига — для карточки просмотра."""
    p = profile(pid)
    if not p:
        return None
    return {
        "id": pid, "name": p["name"], "type": p["type"],
        "config": p["config"], "text": read(find_conf(pid), ""),
        "full_tunnel": p["full_tunnel"], "mode": p.get("mode"), "remotes": p["remotes"],
        "has_pass": p["has_pass"], "has_creds": p["has_creds"],
        "noroute": p.get("noroute", False),   # без него галочка в диалоге всегда пустая
        "dnsx": p.get("dnsx", False),
        "files": p["files"], "missing": p["missing"],
    }


def tg_text(reason):
    st = status()
    tun = st.get("tunnel") or {}
    ip = tun.get("ip") or "—"
    lan = ", ".join(lan_addrs()) or "—"
    eg = (st.get("egress") or {}).get("tunnel") or "—"
    prof = (st.get("active") or {}).get("name") or st.get("active_id") or "—"
    mode = "весь трафик" if tun.get("default_via_tunnel") else "split"
    links = app_links(ip)
    lines = [
        "🛡 VPN · Umbrel — %s" % reason,
        "🔌 профиль: %s (%s)" % (prof, mode),
        "🌐 адрес в туннеле: %s" % ip,
        "🏠 LAN: %s" % lan,
        "🚀 выход в интернет: %s" % eg,
    ]
    for a in aux_info():
        if a.get("up"):
            lines.append("🔗 доп. туннель: %s — %s (%d маршр.)"
                         % (a["name"], a["ip"], len(a.get("routes") or [])))
    lines += [
        "",
        "📋 Ссылки:",
    ]
    for name, url, port in links:
        icon = "🖥" if port == 80 else ("🎛" if name.lower().startswith("vpn") else "📦")
        lines.append("%s %s — %s" % (icon, name, url))
    _aux = ",".join("%s=%s" % (a["id"], a["ip"]) for a in aux_info() if a.get("up"))
    return "\n".join(lines), "%s|%s|%s|%s|%s|%s" % (
        ip, lan, eg, prof, ",".join(str(x[2]) for x in links), _aux)


def tg_report(reason="подключено", force=False, tries=1, gap=8):
    """Отправить адреса в Telegram. Одинаковый набор адресов дважды не шлём.

    Сразу после подъёма туннеля сеть ещё может быть недоступна (маршруты
    перестраиваются, особенно при смене профиля) — поэтому несколько попыток.
    """
    if not tg_enabled():
        return
    if not TG_LOCK.acquire(blocking=False):
        return
    try:
        if not force and phase() != "on":
            return  # туннель не поднялся — отправлять нечего, а «—» в сообщении путает
        text, key = tg_text(reason)
        try:
            prev = json.loads(read(TG_SENT, "") or "{}")
        except Exception:  # noqa: BLE001
            prev = {}
        if not force and prev.get("key") == key:
            return
        ok, err = False, ""
        for i in range(max(1, tries)):
            ok, err = tg_send(text)
            if ok:
                break
            if i + 1 < max(1, tries):
                time.sleep(gap)
        if ok:
            write(TG_SENT, json.dumps({"key": key, "at": int(time.time())}, ensure_ascii=False))
            pe = os.path.join(STATE, "tg_error")
            if os.path.exists(pe):
                os.remove(pe)
        else:
            write(os.path.join(STATE, "tg_error"), err or "ошибка отправки")
    finally:
        TG_LOCK.release()


def _tg_sent_at():
    try:
        return int((json.loads(read(TG_SENT, "") or "{}") or {}).get("at") or 0)
    except Exception:  # noqa: BLE001
        return 0


def tg_report_later(reason, delay=3.0, tries=1):
    def _run():
        time.sleep(delay)
        try:
            # после подключения проба внешнего IP могла не успеть пересчитаться —
            # иначе в сообщении окажется адрес, снятый до подъёма туннеля
            if int(EGRESS.get("at") or 0) < time.time() - 45:
                egress_once()
            tg_report(reason, tries=tries)
        except Exception:  # noqa: BLE001
            pass
    threading.Thread(target=_run, daemon=True).start()


def do_aux(pid, on):
    """Поднять/снять доп. туннель (только маршруты к его сетям)."""
    if not AUX_LOCK.acquire(blocking=False):
        return
    try:
        if on:
            # доп. туннель не требует основного: он несёт только свои маршруты
            if os.path.exists(os.path.join(STATE, "error")):
                os.remove(os.path.join(STATE, "error"))
            net("aux", "up", pid, timeout=180)
            if phase() == "on":
                tg_report_later("доп. туннель", delay=1.0, tries=3)
        else:
            net("aux", "off", pid, timeout=60)
    finally:
        AUX_LOCK.release()


def do_connect(pid):
    if not CONN_LOCK.acquire(blocking=False):
        return False
    try:
        write(os.path.join(STATE, "phase"), "connecting")
        if os.path.exists(os.path.join(STATE, "error")):
            os.remove(os.path.join(STATE, "error"))
        net("disconnect", timeout=60)
        write(os.path.join(STATE, "active"), pid)
        write(os.path.join(STATE, "phase"), "connecting")
        net("connect", pid, timeout=240)
        if phase() == "on":
            tg_report_later("подключено", tries=6)
        return phase() == "on"
    finally:
        CONN_LOCK.release()
        EGRESS_WAKE.set()  # сразу пересчитать внешние IP, не ждать 90 с


def do_disconnect():
    net("disconnect", timeout=90)
    # пользователь выключил туннель руками: «вернуть как было» после ребута не надо,
    # но настройку «автоподключение при старте» не трогаем — это отдельный переключатель
    p = os.path.join(STATE, "want_on")
    if os.path.exists(p):
        os.remove(p)
    EGRESS_WAKE.set()


def watch_loop():
    while True:
        time.sleep(30)
        try:
            net("watch", timeout=120)
        except Exception:  # noqa: BLE001
            pass


def boot():
    os.makedirs(PROFILES, exist_ok=True)
    os.makedirs(STATE, exist_ok=True)
    threading.Thread(target=egress_loop, daemon=True).start()
    threading.Thread(target=watch_loop, daemon=True).start()
    time.sleep(2)
    ph = phase()
    _act = state("active")
    want = os.path.exists(os.path.join(STATE, "want_on")) and bool(_act)
    auto = os.path.exists(os.path.join(STATE, "autostart")) and bool(_act)
    if want or auto:
        # туннель был включён до перезагрузки сервера/перезапуска контейнера:
        # net.sh resume сам дождётся сети, поднимет профиль и повторит попытку при сбое
        _pid = _act

        def _resume():
            net("resume", _pid, timeout=300)
            EGRESS_WAKE.set()
            if phase() == "on":
                tg_report_later("сервер запущен, туннель поднят", delay=4, tries=6)
            elif tg_enabled():
                # о неудаче молчать нельзя: узнать о ней иначе можно только на месте
                _err = state("error") or phase()
                if read(os.path.join(STATE, "tg_fail")) != _err:
                    write(os.path.join(STATE, "tg_fail"), _err)
                    tg_send("VPN · Umbrel — туннель не поднялся\nстатус: %s\nLAN: %s"
                            % (_err, ", ".join(lan_addrs()) or "—"))

        threading.Thread(target=_resume, daemon=True).start()
    elif ph == "connecting":
        # контейнер упал посреди подключения — не оставляем полутуннель
        net("disconnect", timeout=60)
        write(os.path.join(STATE, "phase"), "failed")
        write(os.path.join(STATE, "error"), "подключение было прервано перезапуском — включи заново")
    elif ph == "on" and state("active"):
        threading.Thread(target=lambda: do_connect(state("active")), daemon=True).start()

    # Пакеты apk живут в слое контейнера и исчезают при каждом пересоздании, а без
    # туннеля у приложения НЕТ интернета (host-сеть, ТСПУ) — установка при старте
    # висит минутами, и приложение выглядит «не поднялось». Один раз, пока туннель
    # поднят, скачиваем полный набор в /data/apk-cache; дальше старт идёт офлайн.
    def _prefetch_cache():
        if os.path.exists(os.path.join(STATE, "apk_cache_full")):
            return
        for _ in range(180):
            if phase() == "on":
                net("prefetch", timeout=90)
                return
            time.sleep(10)

    threading.Thread(target=_prefetch_cache, daemon=True).start()


# ----------------------------------------------------------------- иконки PWA
def _png(size, pixels):
    raw = b"".join(b"\x00" + bytes(v for px in pixels[y] for v in px) for y in range(size))

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def _icon(size):
    bg = (14, 17, 22)
    accent = (61, 220, 132)
    white = (245, 248, 250)
    px: list = [[bg for _ in range(size)] for _ in range(size)]
    c = size / 2.0
    r_outer = size * 0.40
    r_inner = size * 0.34
    # круг-подложка
    for y in range(size):
        for x in range(size):
            d = ((x - c) ** 2 + (y - c) ** 2) ** 0.5
            if d <= r_outer:
                px[y][x] = accent if d <= r_inner else (30, 60, 45)
    # щит внутри
    top = size * 0.32
    bot = size * 0.70
    half = size * 0.11
    for y in range(int(top), int(bot * 1.02)):
        t = (y - top) / (bot - top)
        w = half * (1.0 - t * 0.55)
        if y > bot:
            w = half * 0.45 * max(0.0, 1 - (y - bot) / (size * 0.08))
        for x in range(int(c - w), int(c + w)):
            if 0 <= x < size and 0 <= y < size:
                px[y][x] = white
    # замок: дужка и тело
    lw = size * 0.045
    ring = size * 0.13
    for y in range(size):
        for x in range(size):
            dx, dy = x - c, y - (c - size * 0.03)
            d = (dx * dx + dy * dy) ** 0.5
            if y < c - size * 0.03 and abs(d - ring) <= lw * 0.55:
                px[y][x] = bg
    body_top = int(c - size * 0.01)
    body_bot = int(c + size * 0.09)
    body_l = int(c - size * 0.075)
    body_r = int(c + size * 0.075)
    for y in range(body_top, body_bot):
        for x in range(body_l, body_r):
            px[y][x] = bg
    return _png(size, px)


ICONS = {}


def icon(size):
    if size not in ICONS:
        ICONS[size] = _icon(size)
    return ICONS[size]


MANIFEST = {
    "name": "VPN",
    "short_name": "VPN",
    "start_url": "/",
    "display": "standalone",
    "background_color": "#0e1116",
    "theme_color": "#0e1116",
    "icons": [
        {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
        {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
    ],
}


# ----------------------------------------------------------------- UI
LOGIN_PAGE = """<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#0e1116">
<title>VPN</title><style>
body{margin:0;height:100vh;display:flex;align-items:center;justify-content:center;background:#0e1116;
color:#e8ecf1;font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
form{background:#161a21;border:1px solid #232936;border-radius:16px;padding:26px;width:min(340px,86vw)}
h1{font-size:18px;margin:0 0 4px}p{color:#8b93a1;font-size:13px;margin:0 0 18px}
input{width:100%;box-sizing:border-box;background:#0e1116;border:1px solid #2b3143;color:#e8ecf1;
border-radius:10px;padding:11px 12px;font-size:15px;margin-bottom:12px}
button{width:100%;background:#3ddc84;color:#08110c;border:0;border-radius:10px;padding:12px;
font-size:15px;font-weight:600;cursor:pointer}
</style></head><body>
<form method="post" action="/api/login">
  <h1>VPN</h1><p>Пароль приложения — в карточке приложения в Umbrel</p>
  <input type="password" name="password" placeholder="пароль" autofocus autocomplete="current-password">
  <button type="submit">Войти</button>
</form></body></html>"""

PAGE = """<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#0e1116"><link rel="manifest" href="/manifest.webmanifest">
<link rel="apple-touch-icon" href="/icon-192.png">
<title>VPN</title><style>
*{box-sizing:border-box}
body{margin:0;background:#0e1116;color:#e8ecf1;font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
padding:18px 16px calc(28px + env(safe-area-inset-bottom));max-width:680px;margin:0 auto}
h1{font-size:17px;margin:0;letter-spacing:.2px}
.top{display:flex;align-items:center;justify-content:space-between;margin-bottom:18px}
.pill{font-size:12px;padding:4px 10px;border-radius:999px;background:#1b2029;color:#8b93a1;border:1px solid #262c38}
.pill.on{background:#0f2a1e;color:#3ddc84;border-color:#1d4a34}
.pill.bad{background:#2a1414;color:#ff6b6b;border-color:#4a2020}
.power-wrap{display:flex;flex-direction:column;align-items:center;gap:12px;margin:6px 0 22px}
.power{width:150px;height:150px;border-radius:50%;border:0;cursor:pointer;position:relative;
background:radial-gradient(circle at 50% 40%,#1d2330,#141821);box-shadow:inset 0 0 0 1px #262d3b,0 8px 30px #0006;
transition:transform .12s ease,box-shadow .2s ease;display:flex;align-items:center;justify-content:center}
.power:active{transform:scale(.97)}
.power svg{width:54px;height:54px;fill:#8b93a1;transition:fill .2s}
.power.on{background:radial-gradient(circle at 50% 40%,#1e5f3f,#0e2a1c);box-shadow:inset 0 0 0 1px #2e7d52,0 0 40px #3ddc8440}
.power.on svg{fill:#3ddc84}
.power.busy svg{fill:#f0b429}
.power.err{background:radial-gradient(circle at 50% 40%,#4a2020,#221414);box-shadow:inset 0 0 0 1px #7d2e2e}
.power.err svg{fill:#ff6b6b}
.ptitle{font-size:16px;font-weight:600}
.psub{font-size:13px;color:#8b93a1;text-align:center;max-width:300px}
.psub.bad{color:#ff8080}
.card{background:#161a21;border:1px solid #232936;border-radius:14px;padding:14px;margin-bottom:12px}
.sec{font-size:12px;letter-spacing:.6px;text-transform:uppercase;color:#6b7385;margin:18px 0 8px}
.ph{font-size:12px;letter-spacing:.6px;text-transform:uppercase;color:#93a0b6;margin:16px 0 8px;
display:flex;align-items:center;gap:7px}
.ph i{font-style:normal;color:#5d6577;font-size:11px;letter-spacing:0}
.prof{display:flex;align-items:center;gap:12px;padding:12px;border-radius:12px;border:1px solid #232936;
background:#161a21;margin-bottom:8px;cursor:pointer;transition:border-color .15s}
.prof:hover{border-color:#33405a}
.prof.sel{border-color:#3ddc84;background:#132219}
.prof.aux{border-color:#3b7ea8;background:#101c25}
.prof.aux .dot{background:#4aa8ff;box-shadow:0 0 8px #4aa8ff}
.ico.on{color:#3ddc84;border-color:#2f5340;background:#14261b}
.pick{display:flex;align-items:center;gap:9px;padding:8px 10px;border-radius:9px;border:1px solid #232936;
background:#12161d;margin-bottom:6px;font-size:13px;cursor:pointer}
.pick.on{border-color:#3ddc84;background:#132219}
.pick .nm{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pick .tp{font-size:11px;color:#7d8698}
/* маршруты туннелей: карточка на каждый туннель, адреса — плитками */
.tun{padding:12px 0;border-bottom:1px solid #1e242e}
.tun:last-child{border-bottom:0}
.tunh{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.tunh b{font-size:13.5px;font-weight:600;color:#e6ebf3;min-width:0;overflow-wrap:anywhere}
.tdot{flex:0 0 auto;width:8px;height:8px;border-radius:50%;background:#3ddc84;box-shadow:0 0 0 3px #3ddc8422}
.tdot.bad{background:#ff6b6b;box-shadow:0 0 0 3px #ff6b6b22}
.tunh .ico{margin-left:auto}
.tunkv{display:flex;flex-wrap:wrap;gap:6px 16px;margin-top:8px}
.tunkv span{display:inline-flex;align-items:baseline;gap:6px;font-size:11px;color:#6f7a8b;
  text-transform:lowercase;letter-spacing:.02em}
.tunkv b{font:600 12px/1.3 ui-monospace,SFMono-Regular,Menlo,monospace;color:#c2cad8;letter-spacing:0}
.chips{display:flex;flex-wrap:wrap;gap:5px;margin-top:10px}
.chip{font:500 11px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace;padding:1px 7px;border-radius:6px;
  background:#161b23;border:1px solid #262e3a;color:#98a4b6;white-space:nowrap}
.chip.more{cursor:pointer;color:#6fb2e0;border-color:#24384c;background:#111a23}
.chip.more:hover{background:#16222e}
/* всплывающее сообщение */
#toast{position:fixed;left:50%;bottom:22px;transform:translate(-50%,14px);max-width:min(92vw,520px);
  padding:11px 14px;border-radius:12px;background:#1b2230;border:1px solid #2c3546;color:#dbe3ef;
  font-size:12.5px;line-height:1.4;box-shadow:0 8px 26px #0008;opacity:0;pointer-events:none;
  transition:opacity .18s,transform .18s;z-index:60}
#toast.show{opacity:1;transform:translate(-50%,0)}
/* галочки в диалоге профиля */
label.chk{display:flex;align-items:flex-start;gap:8px;font-size:12.5px;color:#c2cad8;line-height:1.35;
  text-transform:none;letter-spacing:0;cursor:pointer}
label.chk input{margin:2px 0 0;width:15px;height:15px;accent-color:#3ddc84;flex:0 0 auto}
/* инструменты диагностики */
.diagbts{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0 2px}
.diagbts button{flex:1 1 auto;min-width:96px;margin:0}
.badge{font-size:11px;padding:2px 7px;border-radius:7px;background:#20262f;color:#8a94a6}
.badge.ok{background:#14301f;color:#5fdc94}
.badge.bad{background:#331c1c;color:#e08585}
.dot{width:9px;height:9px;border-radius:50%;background:#2f3746;flex:0 0 9px}
.prof.sel .dot{background:#3ddc84;box-shadow:0 0 8px #3ddc84}
.prof.aux .pname:after{content:" · доп. туннель";font-size:11px;color:#6fb2e0;font-weight:400}
.pname{font-weight:600;font-size:14px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pmeta{font-size:12px;color:#7d8698;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.acts{margin-left:auto;display:flex;gap:6px;flex:0 0 auto}
.acts .ico{min-width:34px;min-height:32px;padding:6px 8px;font-size:14px}
.ico{background:#1e2431;border:1px solid #2b3344;color:#9aa4b6;border-radius:9px;padding:6px 9px;
font-size:12px;cursor:pointer}
.ico:hover{background:#262e3d;color:#e8ecf1}
.row{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:10px 0;border-bottom:1px solid #1e222d}
.row:last-child{border-bottom:0;padding-bottom:0}
.k{color:#8b93a1;font-size:13px}.v{font-variant-numeric:tabular-nums;font-size:13px;text-align:right;word-break:break-all}
.ok{color:#3ddc84}.bad{color:#ff6b6b}
.sw{width:44px;height:26px;border-radius:999px;background:#2a3242;position:relative;cursor:pointer;flex:0 0 44px;transition:background .18s}
.sw:after{content:"";position:absolute;top:3px;left:3px;width:20px;height:20px;border-radius:50%;background:#8b93a1;transition:.18s}
.sw.on{background:#1e5f3f}.sw.on:after{left:21px;background:#3ddc84}
button.primary{width:100%;background:#3ddc84;color:#08110c;border:0;border-radius:12px;padding:13px;
font-size:15px;font-weight:600;cursor:pointer;margin-top:4px}
button.mini{background:#1a1f29;border:1px solid #2b3344;color:#8b93a1;border-radius:9px;
width:30px;height:30px;font-size:14px;line-height:1;cursor:pointer;padding:0}
button.mini:hover{color:#3ddc84;border-color:#2f4a3b}
button.ghost{width:100%;background:#1a1f29;color:#c7cede;border:1px solid #2b3344;border-radius:12px;
padding:12px;font-size:14px;cursor:pointer}
dialog{border:0;border-radius:16px;background:#141821;color:#e8ecf1;padding:18px;width:min(560px,94vw)}
dialog::backdrop{background:#000a}
dialog h2{font-size:16px;margin:0 0 12px}
input[type=text],input[type=password],textarea{width:100%;background:#0e1116;border:1px solid #2b3143;
color:#e8ecf1;border-radius:10px;padding:10px 11px;font:14px/1.4 ui-monospace,monospace;margin-bottom:9px}
textarea{height:130px;resize:vertical}
label{font-size:12px;color:#8b93a1;display:block;margin:10px 0 4px}
pre{white-space:pre-wrap;font:11px/1.45 ui-monospace,monospace;color:#b9c0cf;max-height:280px;overflow:auto;
background:#0e1116;border-radius:10px;padding:10px;margin:8px 0 0}
.spin{display:inline-block;width:14px;height:14px;border:2px solid #3ddc8440;border-top-color:#3ddc84;
border-radius:50%;animation:r 1s linear infinite;vertical-align:-2px;margin-right:6px}
@keyframes r{to{transform:rotate(360deg)}}
.hint{font-size:12px;color:#7d8698;margin-top:8px}
/* знак вопроса рядом с названием функции: пояснение показывается при наведении
   (на тач-устройствах — по тапу, всплывает снизу экрана) */
.kw{display:flex;align-items:center;gap:7px;min-width:0}
.q{position:relative;flex:0 0 auto;width:15px;height:15px;border-radius:50%;border:1px solid #39414f;
background:#1b2029;color:#7d8698;font:600 10px/1 system-ui,sans-serif;display:inline-flex;
align-items:center;justify-content:center;cursor:help;user-select:none;-webkit-tap-highlight-color:transparent}
.q:hover,.q:focus,.q.open{border-color:#3ddc84;color:#3ddc84;outline:none}
.q::after{content:attr(data-tip);position:absolute;left:-6px;top:calc(100% + 8px);z-index:30;
width:274px;padding:9px 11px;border-radius:11px;background:#1c222c;border:1px solid #333c4c;
color:#c2cad8;font:400 12px/1.45 system-ui,sans-serif;text-align:left;box-shadow:0 12px 30px #000a;
opacity:0;visibility:hidden;transform:translateY(-4px);pointer-events:none;
transition:opacity .13s ease,transform .13s ease,visibility .13s}
.q:hover::after,.q:focus::after,.q.open::after{opacity:1;visibility:visible;transform:none}
@media (max-width:560px){
  .q::after{position:fixed;left:12px;right:12px;top:auto;width:auto;
    bottom:calc(14px + env(safe-area-inset-bottom));padding:11px 13px;transform:translateY(6px)}
  .q:hover::after,.q:focus::after,.q.open::after{transform:none}
}
</style></head><body>
<div class="top"><h1>VPN</h1><span class="pill" id="pill">…</span></div>

<div class="power-wrap">
  <button class="power" id="power" onclick="toggle()" aria-label="Включить или выключить">
    <svg viewBox="0 0 24 24"><path d="M13 3h-2v10h2V3zm4.83 2.17-1.42 1.42A6.92 6.92 0 0 1 19 12a7 7 0 1 1-14 0c0-2.14.96-4.05 2.59-5.41L6.17 5.17A8.93 8.93 0 0 0 3 12a9 9 0 1 0 14.83-6.83z"/></svg>
  </button>
  <div class="ptitle" id="ptitle">Выключено</div>
  <div class="psub" id="psub">Выбери профиль и нажми кнопку</div>
</div>

<div class="card">
  <div class="row"><span class="k">Внешний IP напрямую</span><span class="v"><span id="e1">—</span>
    <button class="ico" id="egb" onclick="refreshIp()" title="Проверить IP сейчас">⟳</button></span></div>
  <div class="row"><span class="k">Внешний IP через туннель</span><span class="v ok" id="e2">—</span></div>
  <div class="row"><span class="k">Адрес в туннеле</span><span class="v" id="tip">—</span></div>
  <div class="row"><span class="k">DNS сейчас</span><span class="v" id="dnsnow">—</span></div>
  <div class="row"><span class="k">Весь трафик через VPN</span><span class="v" id="full">—</span></div>
  <div class="hint" id="eghint">определяю внешний IP…</div>
</div>

<div class="sec">Профили</div>
<div class="ph">OpenVPN</div>
<div id="profiles-ovpn"></div>
<button class="ghost" onclick="openImport('openvpn')">+ Добавить OpenVPN</button>
<div class="ph">WireGuard</div>
<div id="profiles-wg"></div>
<button class="ghost" onclick="openImport('wireguard')">+ Добавить WireGuard</button>
<div class="hint">Кнопка «+» на карточке подключает профиль как дополнительный туннель: в него
уходят только его сети (корпоративная и т.п.), интернет идёт как обычно — через основной VPN,
если он включён, иначе напрямую. Доп. туннели работают и при выключенном основном.</div>

<div class="sec">Маршруты туннелей</div>
<div class="card">
  <div id="tunrows"></div>
  <div class="hint" id="tunempty">Туннелей нет. Включи основной профиль или нажми «+» на карточке,
  чтобы поднять его как дополнительный.</div>
</div>

<div class="sec">Сервис</div>
<div class="card">
  <div class="row"><span class="k kw"><span>Перехват DNS всех приложений</span><span class="q" tabindex="0" role="button" aria-label="Пояснение: перехват DNS" data-tip="Пока переключатель включён, все DNS-запросы приложений Umbrel (порт 53, UDP и TCP) идут в DNS, который прислал VPN-сервер, — то есть через туннель. Выключен — приложения спрашивают резолверы хоста. DoH/DoT (порты 443 и 853) не трогает. Без VPN перехват не активен.">?</span></span><div class="sw" id="swdns" onclick="setOpt('dns')"></div></div>
  <div class="row"><span class="k kw"><span>Автоподключение при старте</span><span class="q" tabindex="0" role="button" aria-label="Пояснение: автоподключение при старте" data-tip="Поднимать выбранный профиль сам после перезагрузки Umbrel или перезапуска приложения. Туннель, выключенный вручную, сам не включится.">?</span></span><span style="display:flex;align-items:center;gap:10px"><button class="mini" title="Что поднимать при старте" onclick="asOpen()">&#9881;</button><div class="sw" id="swauto" onclick="setOpt('auto')"></div></span></div>
  <div class="row"><span class="k kw"><span>NAT в домашнюю сеть</span><span class="q" tabindex="0" role="button" aria-label="Пояснение: NAT в домашнюю сеть" data-tip="Маскарад для клиентов VPN в локальную сеть этого Umbrel: телефон из VPN сможет зайти на NAS, принтер, веб-морду роутера. Маршрут к локальной подсети клиент должен знать сам — её актуальное значение приходит в уведомлении Telegram, строка LAN.">?</span></span><div class="sw" id="swlan" onclick="setOpt('lan')"></div></div>
  <div class="row"><span class="k kw"><span>Уведомления в Telegram</span><span class="q" tabindex="0" role="button" aria-label="Пояснение: уведомления в Telegram" data-tip="После подключения и после запуска сервера присылает в Telegram адрес в туннеле, LAN-адрес, внешний IP и ссылки на все приложения Umbrel — по ним видно, куда заходить с телефона. Одинаковые адреса дважды не отправляются.">?</span></span><span style="display:flex;align-items:center;gap:10px"><button class="mini" title="Настройки уведомлений" onclick="tgSetup()">&#9881;</button><div class="sw" id="swtg" onclick="setOpt('tg')"></div></span></div>
</div>
<div class="hint bad" id="warn" style="display:none"></div>
<button class="ghost" onclick="diag()">Диагностика и журнал</button>
<button class="ghost" onclick="tgTest()">Проверить уведомление</button>

<dialog id="pdlg">
  <h2 id="pdt">Профиль</h2>
  <div class="hint" id="pdmeta" style="margin:0 0 10px"></div>
  <label>Название</label>
  <input type="text" id="pdname" autocomplete="off">
  <div id="pdcreds" style="display:none">
    <label>Логин и пароль (если требует провайдер)</label>
    <input type="text" id="pduser" placeholder="логин" autocomplete="off">
    <input type="password" id="pdpass" placeholder="пароль (пусто — не менять)" autocomplete="new-password">
  </div>
  <div id="pdkey" style="display:none">
    <label>Пароль ключа (пусто — не менять)</label>
    <input type="password" id="pdkp" autocomplete="off">
  </div>
  <div id="pdnorbox" style="display:none;margin:10px 0 2px">
    <label class="chk"><input type="checkbox" id="pdnor">
      Не брать маршруты от сервера (route-nopull)</label>
    <div class="hint" style="margin-top:4px">Сервер не сможет подсунуть свои подсети и default:
      маршруты останутся только те, что вписаны в конфиг руками.</div>
    <label class="chk" style="margin-top:10px"><input type="checkbox" id="pddns">
      Брать DNS сервера (dhcp-option DNS)</label>
    <div class="hint" style="margin-top:4px">Резолверы этого профиля добавятся к общему DNS,
      пока туннель поднят. Нужно для внутренних имён, но публичные имена могут начать
      разрешаться по-разному: запрос уходит на все серверы сразу.</div>
  </div>
  <label>Конфиг</label>
  <textarea id="pdtext" style="min-height:190px" spellcheck="false"></textarea>
  <button class="primary" onclick="pdSave()">Сохранить</button>
  <button class="ghost" style="margin-top:8px" onclick="pdConnect()">Подключить основным</button>
  <button class="ghost" id="pdauxb" style="margin-top:8px" onclick="pdAux()">Подключить доп. туннелем</button>
  <button class="ghost" style="margin-top:8px;color:#ff6b6b;border-color:#4a2530" onclick="pdDelete()">Удалить профиль</button>
  <button class="ghost" style="margin-top:8px" onclick="document.getElementById('pdlg').close()">Закрыть</button>
  <pre id="pdout"></pre>
</dialog>

<dialog id="asdlg">
  <h2>Автоподключение при старте</h2>
  <div class="hint" style="margin:0 0 10px">Что поднимать после перезагрузки Umbrel или перезапуска
  приложения. Основной профиль даёт интернет, доп. туннели — только свои сети.</div>
  <label>Основной профиль</label>
  <div id="asprimary"></div>
  <label>Доп. туннели</label>
  <div id="asaux"></div>
  <button class="primary" onclick="asSave()">Сохранить</button>
  <button class="ghost" style="margin-top:8px" onclick="document.getElementById('asdlg').close()">Отмена</button>
  <pre id="asout"></pre>
</dialog>

<dialog id="imp">
  <h2 id="impttl">Новый профиль</h2>
  <label id="implbl">Файлы: .ovpn / .conf (+ ca.crt, ключи — можно пакетом)</label>
  <input type="file" id="files" multiple style="margin-bottom:10px">
  <label>…или вставь текст конфига</label>
  <textarea id="conftext" placeholder="client&#10;dev tun&#10;remote 1.2.3.4 1194&#10;..."></textarea>
  <div id="ovpncred">
    <label>Логин/пароль, если провайдер их требует</label>
    <input type="text" id="u" placeholder="логин (необязательно)" autocomplete="off">
    <input type="password" id="p" placeholder="пароль (необязательно)" autocomplete="new-password">
    <label>Пароль ключа, если ключ зашифрован</label>
    <input type="password" id="kp" placeholder="пароль ключа (необязательно)" autocomplete="off">
  </div>
  <div class="hint" id="wghint" style="display:none">WireGuard: ключи и адрес лежат внутри .conf —
  логин и пароль не нужны. Нужен файл с секцией [Interface] и [Peer] либо её текст.</div>
  <label>Название профиля</label>
  <input type="text" id="nm" placeholder="например: KZ полный туннель">
  <button class="primary" onclick="doImport()">Добавить</button>
  <button class="ghost" style="margin-top:8px" onclick="document.getElementById('imp').close()">Отмена</button>
  <pre id="impout"></pre>
</dialog>

<dialog id="kpd">
  <h2>Пароль ключа</h2>
  <div class="hint" style="margin:0 0 10px">Ключ в этом профиле зашифрован. Пароль хранится в
  данных профиля (файл только для владельца) и в чат не попадает.</div>
  <input type="password" id="kppass" autocomplete="off" placeholder="пароль ключа">
  <button class="primary" onclick="kpSave()">Сохранить</button>
  <button class="ghost" style="margin-top:8px" onclick="kpClear()">Стереть пароль</button>
  <button class="ghost" style="margin-top:8px" onclick="document.getElementById('kpd').close()">Отмена</button>
  <pre id="kpout"></pre>
</dialog>

<dialog id="tgdlg">
  <h2>Уведомления в Telegram</h2>
  <label>Токен бота (оставь пустым, чтобы не менять)</label>
  <input type="password" id="tgtoken" autocomplete="off" placeholder="123456:AA…">
  <label>chat_id</label>
  <input type="text" id="tgchat" placeholder="49923888 или -1001234567890">
  <label>ID темы в чате (необязательно)</label>
  <input type="text" id="tgthread" placeholder="например 552407">
  <button class="primary" onclick="tgSave()">Сохранить</button>
  <button class="ghost" style="margin-top:8px" onclick="document.getElementById('tgdlg').close()">Отмена</button>
  <pre id="tgout"></pre>
</dialog>

<dialog id="dlg"><h2 id="dlgt">Диагностика</h2>
  <label>Адрес для проверки</label>
  <input type="text" id="dgt" placeholder="например 1.1.1.1, openrouter.ai" autocomplete="off" spellcheck="false">
  <div class="diagbts">
    <button class="ghost" onclick="drun('ping')">Ping</button>
    <button class="ghost" onclick="drun('trace')">Трассировка</button>
    <button class="ghost" onclick="drun('dns')">DNS</button>
    <button class="ghost" onclick="drun('http')">HTTP</button>
  </div>
  <pre id="diagout">журнал загружается…</pre>
  <button class="ghost" style="margin-top:8px" onclick="diagLog()">Обновить журнал</button>
  <button class="ghost" style="margin-top:8px" onclick="document.getElementById('dlg').close()">Закрыть</button></dialog>

<script>
let S={}, busy=false;
async function api(path,opt){
  const r=await fetch(path,Object.assign({credentials:'same-origin'},opt||{}));
  if(r.status===401){location.href='/';return {};}
  return r.json().catch(function(){return {};});
}
async function load(){
  try{ S=await api('/api/status'); }catch(e){ return; }
  render();
}
function fmt(n){ n=+n||0; if(n>1073741824)return (n/1073741824).toFixed(1)+' ГБ';
  if(n>1048576)return (n/1048576).toFixed(1)+' МБ'; if(n>1024)return (n/1024).toFixed(0)+' КБ'; return n+' Б'; }
function dur(s){ if(!s||s<1)return '—'; s=Math.floor(s); const h=Math.floor(s/3600),m=Math.floor(s%3600/60);
  return (h?h+' ч ':'')+(m?m+' мин ':'')+(s%60)+' с'; }
function render(){
  const ph=S.phase||'off', p=document.getElementById('power'), pill=document.getElementById('pill');
  p.className='power'+(ph==='on'?' on':(ph==='connecting'?' busy':(ph==='failed'?' err':'')));
  const nm=(S.active&&S.active.name)||'профиль не выбран';
  const titles={off:'Выключено',on:'Подключено',connecting:'Подключаюсь…',failed:'Не подключилось'};
  document.getElementById('ptitle').textContent=titles[ph]||ph;
  let sub='';
  if(ph==='on'){ sub=nm+' · '+dur(S.time-(S.since||S.time)); }
  else if(ph==='connecting'){ sub='Идёт проверка туннеля, до 90 секунд'; }
  else if(ph==='failed'){ sub=S.error||'не удалось поднять туннель'; }
  else { sub=nm==='профиль не выбран'?'Выбери профиль и нажми кнопку':'Нажми, чтобы подключиться: '+nm; }
  const ps=document.getElementById('psub'); ps.textContent=sub;
  ps.className='psub'+(ph==='failed'?' bad':'');
  pill.textContent=ph==='on'?'ВКЛ':(ph==='connecting'?'ПОДКЛЮЧЕНИЕ':(ph==='failed'?'ОШИБКА':'ВЫКЛ'));
  pill.className='pill'+(ph==='on'?' on':(ph==='failed'?' bad':''));
  const eg=S.egress||{}, t=S.tunnel||{};
  document.getElementById('e1').textContent=eg.direct||'—';
  document.getElementById('e2').textContent=eg.tunnel||'—';
  document.getElementById('tip').textContent=t.ip||'—';
  (function(){
    // кого реально спрашивают приложения Umbrel прямо сейчас
    const d=S.dns||{};
    let ups=(d.upstream&&d.upstream.length)?d.upstream:((d.host||[]).slice(0,3));
    const viaPush=d.override&&((d.push||[]).length||(d.upstream||[]).length)&&t.alive;
    const el=document.getElementById('dnsnow');
    if(el){
      const src=viaPush?(d.fallback?' · хост (резерв)':' · сервер'):' · хост';
      el.textContent=(ups&&ups.length)?(ups.join(', ')+src):'—';
      el.className='v'+((viaPush&&!d.fallback)?' ok':'');
    }
  })();
  const fld=document.getElementById('full');
  fld.textContent=t.default_via_tunnel?'да':'нет';
  fld.className='v '+(t.default_via_tunnel?'ok':'');
  const eh=document.getElementById('eghint');
  if(!eg.at){ eh.textContent='определяю внешний IP…'; eh.className='hint'; }
  else{
    const tt=new Date(eg.at*1000).toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'});
    let m='проверено в '+tt;
    if(!eg.direct) m+=' · прямой IP не определился'+(eg.err_direct?' ('+String(eg.err_direct).slice(0,110)+')':'');
    if(t.dev&&!eg.tunnel){
      m+=' · через туннель не определился';
      if(!t.default_via_tunnel) m+=' (профиль сплит: в туннель идут только адреса из AllowedIPs)';
      else if(eg.err_tunnel) m+=' ('+String(eg.err_tunnel).slice(0,110)+')';
    }
    eh.textContent=m; eh.className='hint'+(eg.direct?'':' bad');
  }
  const wd=document.getElementById('warn');
  if(S.warn){ wd.style.display='block'; wd.textContent=S.warn; } else { wd.style.display='none'; }
  document.getElementById('swdns').className='sw'+(S.dns&&S.dns.override?' on':'');
  // подсказка к перехвату DNS: показываем, кого реально спрашивает резолвер
  (function(){
    var q=document.querySelector('[data-tip^="Пока переключатель включён"]');
    if(!q) return;
    var d=S.dns||{}, up=(d.upstream||[]).join(', ')||'—', host=(d.host||[]).join(', ')||'—';
    var on=!!d.override, push=(d.push||[]).length>0, tun=!!(S.tunnel&&S.tunnel.alive);
    var tip;
    if(!on) tip='Выключено: приложения Umbrel спрашивают DNS хоста ('+host+'). VPN на DNS не влияет.';
    else if(push&&tun) tip='Включено: все запросы на порт 53 (UDP и TCP) от приложений Umbrel идут в локальный резолвер, а он спрашивает DNS VPN-сервера ('+up+'). Запросы идут через туннель, подмены DNS у провайдера нет. DoH/DoT (порты 443 и 853) не трогает.';
    else tip='Включено, но сейчас не действует: туннель не поднят или сервер не прислал свой DNS. Приложения спрашивают DNS хоста ('+host+'). Перехват включится сам при подключении.';
    q.setAttribute('data-tip', tip);
  })();
  document.getElementById('swauto').className='sw'+(S.autostart?' on':'');
  document.getElementById('swlan').className='sw'+(S.lan&&S.lan.nat?' on':'');
  document.getElementById('swtg').className='sw'+(S.tg&&S.tg.enabled?' on':'');
  const list=S.profiles||[];
  function profCard(x){
    const sel=x.id===S.active_id;
    const ax=(S.aux||[]).filter(function(a){return a.id===x.id;})[0];
    let meta=((x.full_tunnel||x.mode==='full-server')?'весь трафик · ':'')+
      (x.remotes&&x.remotes.length?x.remotes[0]+' ':'')+
      (x.missing&&x.missing.length?'нет файлов: '+x.missing.join(','):'');
    if(ax) meta=(ax.up?ax.ip+' · ':'подключается… · ')+meta;
    const key=x.type!=='openvpn'?'':'<button class="ico'+(x.has_pass?' on':'')+'" data-act="key" title="'+
      (x.has_pass?'Пароль ключа задан — можно изменить или стереть':'Ключ профиля под паролем — задать пароль')+'">&#128273;</button>';
    const plus=(x.full_tunnel||sel)?'':'<button class="ico'+(ax?' on':'')+'" data-act="aux" title="'+
      (ax?'Отключить доп. туннель':'Подключить как доп.: в него уйдут только его сети, интернет останется у основного')+
      '">'+(ax?'−':'+')+'</button>';
    const nor=(x.noroute?'<span class="badge" style="background:#2a2338;color:#b9a6ff;margin-left:6px" '+
      'title="Не берёт маршруты от сервера (route-nopull)">без маршр.</span>':'')+
      (x.dnsx?'<span class="badge" style="background:#1c2f2b;color:#6fd8b8;margin-left:6px" '+
      'title="Берёт DNS сервера: его резолверы добавлены к общему DNS">DNS серв.</span>':'');
    return '<div class="prof'+(sel?' sel':'')+(ax?' aux':'')+'" data-id="'+esc(x.id)+'">'+
      '<span class="dot"></span><div style="min-width:0"><div class="pname">'+esc(x.name)+nor+'</div>'+
      '<div class="pmeta">'+esc(meta)+'</div></div>'+
      '<div class="acts"><button class="ico" data-act="go" title="Подключить основным">▶</button>'+plus+key+
      '<button class="ico" data-act="edit" title="Редактировать профиль">&#9998;</button></div></div>';
  }
  function paintProfiles(boxId, arr, empty){
    const box=document.getElementById(boxId);
    if(!arr.length){ box.innerHTML='<div class="card" style="color:#7d8698;font-size:13px">'+esc(empty)+'</div>'; return; }
    box.innerHTML=arr.map(profCard).join('');
    box.querySelectorAll('.prof').forEach(function(el){
      const id=el.getAttribute('data-id');
      const pr=(S.profiles||[]).filter(function(y){return y.id===id;})[0];
      el.addEventListener('click',function(e){
        if(e.target.closest('[data-act]')) return;
        pick(id);   // тап по карточке подключает профиль, правка — только карандашом
      });
      el.querySelector('[data-act="edit"]').addEventListener('click',function(e){
        e.stopPropagation(); openProfile(id); });
      el.querySelector('[data-act="go"]').addEventListener('click',function(e){ e.stopPropagation(); pick(id); });
      const kb=el.querySelector('[data-act="key"]');
      if(kb) kb.addEventListener('click',function(e){ e.stopPropagation(); keyPass(id,(pr&&pr.has_pass)); });
      const ab=el.querySelector('[data-act="aux"]');
      if(ab) ab.addEventListener('click',function(e){
        e.stopPropagation();
        const on=!!(S.aux||[]).filter(function(a){return a.id===id;})[0];
        fetch('/api/'+(on?'aux_off':'aux_on')+'?id='+encodeURIComponent(id),{method:'POST',credentials:'same-origin'})
          .then(function(){ load(); });
      });
    });
  }
  paintProfiles('profiles-ovpn', list.filter(function(x){return x.type==='openvpn';}),
    'Профилей OpenVPN нет — добавь .ovpn кнопкой ниже.');
  paintProfiles('profiles-wg', list.filter(function(x){return x.type!=='openvpn';}),
    'Профилей WireGuard нет — добавь .conf кнопкой ниже.');
  renderAux();
}

// ---- маршруты туннелей: основной и дополнительные в одном списке
// подсети туннеля без служебных: свои адреса узла, IPv6 и внутренние /30
function tunNets(routes){
  return (routes||[]).map(function(r){return String(r).split(' ')[0];}).filter(function(x){
    return x && x.indexOf(':')<0 && x.indexOf('10.28.')!==0 && x.indexOf('10.29.')!==0;
  });
}
// какие туннели развёрнуты вручную: панель перерисовывается каждые 3 с,
// поэтому состояние живёт здесь, а не в DOM
var TUN_OPEN={};

function renderAux(){
  const box=document.getElementById('tunrows'), empty=document.getElementById('tunempty');
  if(!box||!empty) return;
  const arr=[];
  if(S && S.phase==='on' && S.tunnel && S.tunnel.dev){
    arr.push({id:'__main', name:((S.active&&S.active.name)||'основной'), dev:S.tunnel.dev,
              ip:S.tunnel.ip, routes:S.tunnel.routes_list||[], up:true, main:true,
              dns:((S.dns&&S.dns.push)||[])});
  }
  ((S&&S.aux)||[]).forEach(function(a){ arr.push({id:a.id,name:a.name,dev:a.dev,ip:a.ip,
    routes:a.routes,up:a.up,main:false,dns:a.dns||[]}); });
  box.innerHTML='';
  empty.style.display=arr.length?'none':'block';

  function kv(label,val,cls){
    if(!val) return '';
    return '<span>'+esc(label)+' <b'+(cls?' class="'+cls+'"':'')+'>'+esc(val)+'</b></span>';
  }
  function chipsHTML(nets, limit, open){
    if(!nets.length) return '<div class="chips"><span class="chip" style="color:#5c6675">маршрутов нет</span></div>';
    const lim=limit||12;
    const shown=open?nets:nets.slice(0,lim);
    let h='<div class="chips">'+shown.map(function(n){return '<span class="chip">'+esc(n)+'</span>';}).join('');
    if(open && nets.length>lim) h+='<span class="chip more" data-less="1">свернуть</span>';
    else if(nets.length>shown.length) h+='<span class="chip more" data-more="1">+'+(nets.length-shown.length)+' ещё</span>';
    return h+'</div>';
  }

  arr.forEach(function(a){
    const d=document.createElement('div'); d.className='tun';
    const kind=a.main?'<span class="badge" style="background:#16301f;color:#5fdc94">основной</span>'
                     :'<span class="badge" style="background:#12283a;color:#6fb2e0">доп.</span>';
    const st=a.up?'<span class="badge ok">поднят</span>':'<span class="badge bad">не поднят</span>';
    const nets=tunNets(a.routes);
    const dns=((a.dns||[]).filter(Boolean));
    d.innerHTML=
      '<div class="tunh"><span class="tdot'+(a.up?'':' bad')+'"></span><b>'+esc(a.name||a.id)+'</b>'+
      kind+st+(a.main?'':'<button class="ico" title="Отключить доп. туннель">✕</button>')+'</div>'+
      '<div class="tunkv">'+
        kv('IP', a.ip)+kv('устройство', a.dev)+
        kv('маршрутов', String((a.routes||[]).length))+
        kv('DNS', dns.length?dns.join(', '):'')+
      '</div>'+
      chipsHTML(nets, 6, !!TUN_OPEN[a.id]);
    // разворот/сворачивание держится в TUN_OPEN и переживает автообновление панели
    const more=d.querySelector('[data-more]');
    if(more) more.addEventListener('click',function(e){
      e.stopPropagation();
      TUN_OPEN[a.id]=true;
      d.querySelector('.chips').outerHTML=chipsHTML(nets, 6, true);
      const less=d.querySelector('[data-less]');
      if(less) less.addEventListener('click',function(ev){
        ev.stopPropagation(); TUN_OPEN[a.id]=false; renderAux();
      });
    });
    const less=d.querySelector('[data-less]');
    if(less) less.addEventListener('click',function(ev){
      ev.stopPropagation(); TUN_OPEN[a.id]=false; renderAux();
    });
    const b=d.querySelector('.tunh .ico');
    if(b) b.addEventListener('click',function(){
      this.disabled=true;
      fetch('/api/aux_off?id='+encodeURIComponent(a.id),{method:'POST',credentials:'same-origin'})
        .then(function(){ load(); });
    });
    box.appendChild(d);
  });
}

// ---- карточка профиля: просмотр и правка
let PD={};
async function openProfile(id){
  const r=await api('/api/profile_text?id='+encodeURIComponent(id));
  if(!r||r.error){ alert((r&&r.error)||'не удалось прочитать профиль'); return; }
  PD=r;
  document.getElementById('pdt').textContent=(r.type==='openvpn'?'OpenVPN':'WireGuard')+' · '+esc(r.config||'');
  let meta=(r.remotes||[]).join(', ')||'адрес сервера не найден';
  const _ax=(S.aux||[]).filter(function(a){return a.id===id;})[0];
  if(_ax){
    // подключён как доп.: он по определению несёт только свои сети
    meta+=' · подключён доп. туннелем: '+((_ax.routes||[]).length)+' маршр., интернет не забирает'
        +(_ax.up?'':' (сейчас не поднят)');
  } else if(S.active_id===id && S.phase==='on'){
    meta+=' · сейчас: '+(S.tunnel.default_via_tunnel?'весь трафик':'split');
  } else {
    meta+=(r.mode==='full'?' · весь трафик (в конфиге)':
           (r.mode==='full-server'?' · весь трафик (сервер присылает redirect-gateway)':
            (r.mode==='split'?' · split':' · режим уточнится после первого подключения')));
  }
  if(r.has_creds) meta+=' · есть логин/пароль';
  if(r.has_pass) meta+=' · ключ под паролем';
  if((r.missing||[]).length) meta+=' · не хватает: '+r.missing.join(', ');
  document.getElementById('pdmeta').textContent=meta;
  document.getElementById('pdname').value=r.name||'';
  document.getElementById('pdtext').value=r.text||'';
  document.getElementById('pdcreds').style.display=r.type==='openvpn'?'block':'none';
  document.getElementById('pdkey').style.display=r.type==='openvpn'?'block':'none';
  document.getElementById('pdnorbox').style.display=r.type==='openvpn'?'block':'none';
  document.getElementById('pdnor').checked=!!r.noroute;
  document.getElementById('pddns').checked=!!r.dnsx;
  document.getElementById('pduser').value='';
  document.getElementById('pdpass').value='';
  document.getElementById('pdkp').value='';
  const act=(S&&S.active_id)===id;
  document.getElementById('pdauxb').style.display=(act||r.full_tunnel)?'none':'block';
  document.getElementById('pdout').textContent='';
  document.getElementById('pdlg').showModal();
}
async function pdSave(){
  const o=document.getElementById('pdout'); o.textContent='…';
  const r=await api('/api/profile_save',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({id:PD.id,name:document.getElementById('pdname').value.trim(),
                         text:document.getElementById('pdtext').value})});
  if(!r||!r.ok){ o.textContent='не сохранилось: '+((r&&r.error)||'нет ответа'); return; }
  const nr=await api('/api/noroute',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({id:PD.id,on:document.getElementById('pdnor').checked})});
  if(document.getElementById('pdnorbox').style.display!=='none'){
    await api('/api/auxdns',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({id:PD.id,on:document.getElementById('pddns').checked})});
  }
  const hint=(nr&&nr.hint)||'';
  const u=document.getElementById('pduser').value.trim();
  const p=document.getElementById('pdpass').value;
  if(u&&p){
    await api('/api/creds',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({id:PD.id,user:u,pass:p})});
  }
  const kp=document.getElementById('pdkp').value;
  if(kp){
    await api('/api/keypass',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({id:PD.id,pass:kp})});
  }
  o.textContent=hint||'сохранено';
  load();
}
function pdConnect(){
  const id=PD.id; document.getElementById('pdlg').close(); pick(id);
}
function pdAux(){
  const id=PD.id; document.getElementById('pdlg').close();
  fetch('/api/aux_on?id='+encodeURIComponent(id),{method:'POST',credentials:'same-origin'})
    .then(function(){ load(); });
}

// ---- автоподключение: выбор профилей
function asOpen(){
  const prim=(S&&S.active_id)||'';
  const aux=((S&&S.aux)||[]).map(function(a){return a.id;});
  const all=(S&&S.profiles)||[];
  const box=document.getElementById('asprimary'); box.innerHTML='';
  all.forEach(function(p){
    const d=document.createElement('div'); d.className='pick'+(p.id===prim?' on':'');
    d.innerHTML='<input type="radio" name="asprim" value="'+esc(p.id)+'"'+(p.id===prim?' checked':'')+
      '><span class="nm">'+esc(p.name)+'</span><span class="tp">'+
      (p.type==='openvpn'?'OpenVPN':'WireGuard')+(p.full_tunnel?' · весь':'')+'</span>';
    d.addEventListener('click',function(){
      [].forEach.call(box.children,function(c){ c.classList.remove('on'); });
      d.classList.add('on'); d.querySelector('input').checked=true;
      asFillAux();
    });
    box.appendChild(d);
  });
  asFillAux();
  document.getElementById('asout').textContent='';
  document.getElementById('asdlg').showModal();
}
function asFillAux(){
  const pr=document.querySelector('#asprimary input:checked');
  const prim=pr?pr.value:'';
  const aux=((S&&S.aux)||[]).map(function(a){return a.id;});
  const ab=document.getElementById('asaux'); ab.innerHTML='';
  ((S&&S.profiles)||[]).filter(function(p){return p.id!==prim && !p.full_tunnel;}).forEach(function(p){
    const on=aux.indexOf(p.id)>=0;
    const d=document.createElement('div'); d.className='pick'+(on?' on':'');
    d.innerHTML='<input type="checkbox" value="'+esc(p.id)+'"'+(on?' checked':'')+
      '><span class="nm">'+esc(p.name)+'</span><span class="tp">'+
      (p.type==='openvpn'?'OpenVPN':'WireGuard')+'</span>';
    d.addEventListener('click',function(e){
      const c=d.querySelector('input');
      if(e.target!==c) c.checked=!c.checked;
      d.classList.toggle('on',c.checked);
    });
    ab.appendChild(d);
  });
  if(!ab.children.length) ab.innerHTML='<div class="hint">Других split-профилей нет.</div>';
}
async function asSave(){
  const pr=document.querySelector('#asprimary input:checked');
  if(!pr){ document.getElementById('asout').textContent='выбери основной профиль'; return; }
  const aux=[].map.call(document.querySelectorAll('#asaux input:checked'),function(c){return c.value;});
  const o=document.getElementById('asout'); o.textContent='…';
  const r=await api('/api/autostart',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({primary:pr.value,aux:aux,on:true})});
  if(r&&r.ok){
    o.textContent='сохранено';
    setTimeout(function(){ document.getElementById('asdlg').close(); },700);
    load();
  } else o.textContent='не сохранилось: '+((r&&r.error)||'нет ответа');
}
function esc(s){ return String(s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];}); }
async function toggle(){
  if(busy)return; busy=true;
  if(S.phase==='on'){ await api('/api/disconnect',{method:'POST'}); }
  else if(S.active_id){ await api('/api/connect?id='+encodeURIComponent(S.active_id),{method:'POST'}); }
  else {
    // раньше здесь открывался диалог импорта — кнопка питания не должна звать редактор
    busy=false;
    const ps=document.getElementById('psub');
    if(ps){ ps.textContent='Сначала выбери профиль в списке ниже'; ps.className='psub bad'; }
    const box=document.getElementById('profiles-ovpn');
    if(box) box.scrollIntoView({behavior:'smooth',block:'center'});
    return;
  }
  await load(); busy=false;
}
// короткое сообщение снизу экрана (автоскрытие)
function toast(msg){
  let t=document.getElementById('toast');
  if(!t){ t=document.createElement('div'); t.id='toast'; document.body.appendChild(t); }
  t.textContent=msg; t.className='show';
  clearTimeout(window.__toastT);
  window.__toastT=setTimeout(function(){ t.className=''; },7000);
}

async function pick(id){
  if(id===S.active_id && S.phase==='on') return;
  // профиль уже работает доп. туннелем: подключение «основным» сняло бы текущий
  // основной туннель — это и выглядело как «переключение доп. выключает основной»
  const ax=(S.aux||[]).filter(function(a){ return a.id===id; })[0];
  if(ax){
    toast('«'+(ax.name||id)+'» уже работает доп. туннелем. Если подключить его основным, '+
          'текущий основной отключится — сначала снимите доп. кнопкой −');
    return;
  }
  await api('/api/connect?id='+encodeURIComponent(id),{method:'POST'});
  load();
}
async function setOpt(what){
  let on;
  if(what==='dns') on=!(S.dns&&S.dns.override);
  else if(what==='auto') on=!S.autostart;
  else if(what==='tg') on=!(S.tg&&S.tg.enabled);
  else on=!(S.lan&&S.lan.nat);
  const r=await api('/api/'+what+(on?'_on':'_off'),{method:'POST'});
  if((what==='auto'||what==='tg')&&r&&r.ok===false){ alert(r.error||'не удалось включить'); }
  load();
}
function tgSetup(){
  document.getElementById('tgtoken').value='';
  document.getElementById('tgchat').value=(S.tg&&S.tg.chat_id)||'';
  document.getElementById('tgthread').value=(S.tg&&S.tg.thread_id)||'';
  document.getElementById('tgout').textContent=(S.tg&&S.tg.configured)?'уведомления настроены':'токен ещё не задан';
  document.getElementById('tgdlg').showModal();
}
async function tgSave(){
  const o=document.getElementById('tgout'); o.textContent='…';
  const body={chat_id:document.getElementById('tgchat').value.trim(),
              thread_id:document.getElementById('tgthread').value.trim()};
  const tok=document.getElementById('tgtoken').value.trim();
  if(tok) body.token=tok;
  const r=await api('/api/tg_setup',{method:'POST',headers:{'Content-Type':'application/json'},
                                     body:JSON.stringify(body)});
  if(r&&r.ok){
    o.textContent='сохранено';
    setTimeout(function(){document.getElementById('tgdlg').close();},700);
    load();
  } else o.textContent='не сохранилось: '+((r&&r.error)||'нет ответа');
}
let KPID='';
function keyPass(id,has){
  KPID=id;
  document.getElementById('kppass').value='';
  document.getElementById('kpout').textContent=has?'пароль уже задан':'пароль не задан';
  document.getElementById('kpd').showModal();
}
async function kpSend(pw){
  const o=document.getElementById('kpout'); o.textContent='…';
  const r=await api('/api/keypass',{method:'POST',headers:{'Content-Type':'application/json'},
                                    body:JSON.stringify({id:KPID,pass:pw})});
  if(r&&r.ok){ o.textContent=pw?'сохранено':'пароль стёрт';
    setTimeout(function(){document.getElementById('kpd').close();},600); load(); }
  else o.textContent='не сохранилось: '+((r&&r.error)||'нет ответа');
}
function kpSave(){ kpSend(document.getElementById('kppass').value.trim()); }
function kpClear(){ kpSend(''); }
async function tgTest(){
  const r=await api('/api/tg_test',{method:'POST'});
  if(r&&r.ok) alert('Сообщение отправлено');
  else alert('Не удалось отправить: '+((r&&r.error)||'нет ответа'));
  load();
}
async function refreshIp(){
  const b=document.getElementById('egb'); b.disabled=true; b.textContent='…';
  await api('/api/egress',{method:'POST'});
  setTimeout(load,1500); setTimeout(load,5000);
  setTimeout(function(){ b.disabled=false; b.textContent='⟳'; },6500);
}
async function del(id){
  if(!confirm('Удалить профиль?'))return;
  await api('/api/delete?id='+encodeURIComponent(id),{method:'POST'}); load();
}
// удаление живёт только в диалоге редактирования: на карточке случайно не нажать
async function pdDelete(){
  if(!PD||!PD.id) return;
  if(!confirm('Удалить профиль «'+(PD.name||PD.id)+'»? Это необратимо.')) return;
  const r=await api('/api/delete?id='+encodeURIComponent(PD.id),{method:'POST'});
  if(r&&r.error){ alert(r.error); return; }
  document.getElementById('pdlg').close();
  load();
}
async function askRename(id,cur){
  const n=prompt('Название профиля',cur); if(!n)return;
  await api('/api/rename?id='+encodeURIComponent(id)+'&name='+encodeURIComponent(n),{method:'POST'}); load();
}
let IMPPROTO='openvpn';
function openImport(proto){
  IMPPROTO=(proto==='wireguard')?'wireguard':'openvpn';
  const wg=IMPPROTO==='wireguard';
  document.getElementById('impttl').textContent='Новый профиль '+(wg?'WireGuard':'OpenVPN');
  document.getElementById('implbl').textContent=wg
    ?'Файлы .conf (+ ключи, если лежат отдельно) или вставь текст'
    :'Файлы .ovpn (+ ca.crt, ключи — можно пакетом) или вставь текст';
  document.getElementById('files').setAttribute('accept', wg?'.conf':'*.ovpn,.ovpn');
  document.getElementById('ovpncred').style.display=wg?'none':'block';
  document.getElementById('wghint').style.display=wg?'block':'none';
  document.getElementById('conftext').placeholder=wg
    ?'[Interface] PrivateKey = ... Address = 10.0.0.2/32  /  [Peer] PublicKey = ... Endpoint = host:51820 AllowedIPs = 10.0.0.0/24'
    :'client, dev tun, remote 1.2.3.4 1194, ...';
  document.getElementById('files').value='';
  document.getElementById('conftext').value='';
  document.getElementById('nm').value='';
  document.getElementById('u').value='';
  document.getElementById('p').value='';
  document.getElementById('kp').value='';
  document.getElementById('impout').textContent='';
  document.getElementById('imp').showModal();
}
async function doImport(){
  const out=document.getElementById('impout'); out.textContent='загрузка…';
  const fd=new FormData();
  const fs=document.getElementById('files').files;
  for(let i=0;i<fs.length;i++) fd.append('file'+i,fs[i],fs[i].name);
  const txt=document.getElementById('conftext').value.trim();
  if(txt) fd.append('config',new Blob([txt],{type:'text/plain'}), txt.indexOf('[Interface]')>=0?'profile.conf':'profile.ovpn');
  fd.append('expect',IMPPROTO);
  fd.append('keypass',document.getElementById('kp').value);
  fd.append('name',document.getElementById('nm').value.trim());
  fd.append('user',document.getElementById('u').value);
  fd.append('pass',document.getElementById('p').value);
  const r=await fetch('/api/import',{method:'POST',body:fd,credentials:'same-origin'});
  const j=await r.json().catch(function(){return{}});
  out.textContent=j.ok?('добавлено: '+(j.profile&&j.profile.name||'')+(j.warnings&&j.warnings.length?'\\n'+j.warnings.join('\\n'):'')):('ошибка: '+(j.error||r.status));
  if(j.ok){ setTimeout(function(){document.getElementById('imp').close(); load();},900); }
}
async function diag(){
  document.getElementById('dlg').showModal();
  const t=document.getElementById('dgt');
  if(t && !t.value) t.value='1.1.1.1';
  diagLog();
}
async function diagLog(){
  const o=document.getElementById('diagout'); o.textContent='…';
  const j=await api('/api/diag'); o.textContent=j.diag||'нет данных';
}
// пинг, трассировка, резолв и HTTP-проверка прямо из панели: выполняет приложение
async function drun(tool){
  const el=document.getElementById('dgt');
  const target=(el&&el.value||'').trim();
  const o=document.getElementById('diagout');
  if(!target){ o.textContent='Укажи адрес: домен или IP.'; return; }
  o.textContent='выполняю '+tool+' '+target+' …';
  const r=await api('/api/diag_run',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({tool:tool,target:target})});
  o.textContent=(r&&(r.out||r.error))||'нет ответа';
  o.scrollTop=0;
}
// пояснения к функциям: на десктопе показываются при наведении (CSS :hover),
// на тач-экранах наведения нет — включаем по тапу, закрываем по тапу мимо или Esc
document.addEventListener('click',function(e){
  var q=e.target.closest?e.target.closest('.q'):null, all=document.querySelectorAll('.q.open');
  for(var i=0;i<all.length;i++){ if(all[i]!==q) all[i].classList.remove('open'); }
  if(q) q.classList.toggle('open');
});
document.addEventListener('keydown',function(e){
  if(e.key==='Escape'||e.keyCode===27){
    var all=document.querySelectorAll('.q.open');
    for(var i=0;i<all.length;i++) all[i].classList.remove('open');
  }
});
load(); setInterval(load,3000);
document.addEventListener('visibilitychange',function(){ if(!document.hidden) load(); });
</script></body></html>"""


# ----------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "vpn-az/3"
    protocol_version = "HTTP/1.1"

    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _cookie_ok(self):
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                if k == COOKIE and hmac.compare_digest(v, session_value()):
                    return True
        return False

    def _auth(self, u):
        if self._cookie_ok():
            return True
        tok = self.headers.get("X-Auth-Token") or (parse_qs(u.query).get("token") or [""])[0]
        return bool(tok) and hmac.compare_digest(tok, api_token())

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        u = urlparse(self.path)
        if u.path in ("/", "/index.html"):
            if self._auth(u):
                return self._send(200, PAGE, "text/html; charset=utf-8")
            return self._send(200, LOGIN_PAGE, "text/html; charset=utf-8")
        if u.path == "/manifest.webmanifest":
            return self._send(200, json.dumps(MANIFEST), "application/manifest+json")
        if u.path in ("/icon-192.png", "/icon-512.png"):
            return self._send(200, icon(192 if "192" in u.path else 512), "image/png")
        if u.path == "/favicon.ico":
            return self._send(200, icon(192), "image/png")
        if not self._auth(u):
            return self._send(401, json.dumps({"error": "auth"}))
        if u.path == "/api/status":
            return self._send(200, json.dumps(status(), ensure_ascii=False))
        if u.path == "/api/diag":
            script = ("sh %s status 2>&1; echo '--- tun ---'; ls -l /dev/net/tun 2>&1; "
                      "echo '--- ovpn.log ---'; tail -16 %s/ovpn.log 2>&1; "
                      "echo '--- aux logs ---'; tail -12 %s/aux-*.log 2>&1; "
                      "echo '--- net.log ---'; tail -10 %s/net.log 2>&1; "
                      "echo '--- ip route ---'; ip -4 route 2>&1 | head -80"% (NET_SH, DATA, DATA, DATA))
            return self._send(200, json.dumps({"diag": sh(script, timeout=40)}, ensure_ascii=False))
        if u.path == "/api/profile_text":
            q = parse_qs(u.query)
            pf = profile_full((q.get("id") or [""])[0])
            if not pf:
                return self._send(404, json.dumps({"error": "нет такого профиля"},
                                                  ensure_ascii=False))
            return self._send(200, json.dumps(pf, ensure_ascii=False))
        if u.path == "/api/check":
            q = parse_qs(u.query)
            url = (q.get("url") or [""])[0]
            via = (q.get("via") or [""])[0]
            return self._send(200, json.dumps(check_url(url, via), ensure_ascii=False))
        return self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            return self._send(413, json.dumps({"error": "слишком большой файл"}))
        body = self.rfile.read(n) if n else b""

        if u.path == "/api/login":
            form = parse_qs(body.decode("utf-8", "replace"))
            pwd = (form.get("password") or [""])[0]
            if PASSWORD and hmac.compare_digest(pwd, PASSWORD):
                return self._send(302, "", "text/plain", [("Location", "/"),
                                   ("Set-Cookie", "%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000"
                                    % (COOKIE, session_value()))])
            return self._send(401, LOGIN_PAGE, "text/html; charset=utf-8")

        if not self._auth(u):
            return self._send(401, json.dumps({"error": "auth"}))

        if u.path == "/api/import":
            try:
                pid, warnings = import_any(body, self.headers.get("Content-Type", ""), q,
                                              expect=(q.get("expect") or [""])[0] or None,
                                              keypass=(q.get("keypass") or [""])[0])
            except Exception as e:  # noqa: BLE001
                return self._send(400, json.dumps({"error": str(e)}, ensure_ascii=False))
            return self._send(200, json.dumps({"ok": True, "profile": profile(pid),
                                               "warnings": warnings}, ensure_ascii=False))

        if u.path == "/api/diag_run":
            try:
                o = json.loads(body.decode() or "{}")
            except Exception:  # noqa: BLE001
                o = {}
            tool = str(o.get("tool") or "")
            target = str(o.get("target") or "").strip()
            # только буквы/цифры/точка/дефис/двоеточие — никакой оболочки в аргументе
            if tool not in ("ping", "trace", "dns", "http"):
                return self._send(400, json.dumps({"error": "неизвестный инструмент"}))
            if not re.match(r"^[A-Za-z0-9._:\-]{1,253}$", target):
                return self._send(400, json.dumps(
                    {"error": "адрес не похож на домен или IP"}, ensure_ascii=False))
            tgt = target
            if tool == "ping":
                cmd = "ping -c 4 -W 3 %s 2>&1" % tgt
            elif tool == "trace":
                cmd = ("if command -v traceroute >/dev/null 2>&1; then "
                       "traceroute -n -w 2 -q 1 -m 15 %s 2>&1; "
                       "else echo 'traceroute не установлен в образе'; fi" % tgt)
            elif tool == "dns":
                cmd = ("echo '== резолвер, который использует приложение =='; "
                       "nslookup %s 2>&1; echo; echo '== DNS сервера (10.29.0.1) =='; "
                       "nslookup %s 10.29.0.1 2>&1" % (tgt, tgt))
            else:
                # формат curl содержит %{...}, поэтому склеиваем строки, а не %-формат.
                # если в образе нет свежего CA-бандла, повторяем без проверки сертификата
                # и честно пишем об этом в выводе
                _w = "-w 'код %{http_code} · время %{time_total} c · адрес %{remote_ip}\\n'"
                cmd = ("_r=$(curl -sS --max-time 12 -o /dev/null " + _w + " https://" + tgt + " 2>&1); "
                       "echo \"$_r\"; "
                       "case \"$_r\" in *'(60)'*|*'000'*) echo '— повтор без проверки TLS —'; "
                       "curl -skS --max-time 12 -o /dev/null " + _w + " https://" + tgt + " 2>&1 ;; esac")
            out = sh(cmd, timeout=75)
            if len(out) > 6000:
                out = out[:6000] + "\n… (обрезано)"
            return self._send(200, json.dumps({"out": out}, ensure_ascii=False))

        if u.path == "/api/auxdns":
            try:
                o = json.loads(body.decode() or "{}")
            except Exception:  # noqa: BLE001
                o = {}
            pid = str(o.get("id") or "")
            if not profile(pid):
                return self._send(404, json.dumps({"error": "нет такого профиля"},
                                                  ensure_ascii=False))
            marker = os.path.join(profile_dir(pid), "dnsx")
            if o.get("on"):
                write(marker, "%d\n" % int(time.time()))
            elif os.path.exists(marker):
                os.remove(marker)
            # переподключение не нужно: DNS берётся из лога уже поднятого туннеля
            st = status()
            if any(a.get("id") == pid for a in (st.get("aux") or [])):
                net("auxdns", pid, timeout=40)
            up = upstream_dns()
            return self._send(200, json.dumps(
                {"ok": True, "dns": up,
                 "hint": ("Резолвер сейчас: %s" % ", ".join(up)) if up else ""},
                ensure_ascii=False))

        if u.path == "/api/noroute":
            try:
                o = json.loads(body.decode() or "{}")
            except Exception:  # noqa: BLE001
                o = {}
            pid = str(o.get("id") or "")
            if not profile(pid):
                return self._send(404, json.dumps({"error": "нет такого профиля"},
                                                  ensure_ascii=False))
            marker = os.path.join(profile_dir(pid), "noroute")
            if o.get("on"):
                write(marker, "%d\n" % int(time.time()))
            elif os.path.exists(marker):
                os.remove(marker)
            # флаг только сохраняем: переподключать нельзя — у части серверов
            # (например 3proxy) между сеансами пауза около минуты, и мгновенный
            # перезапуск роняет рабочий туннель. Применится при следующем подключении.
            st = status()
            live = (str(st.get("active_id") or "") == pid or
                    any(a.get("id") == pid for a in (st.get("aux") or [])))
            hint = ("Сохранено. Профиль сейчас подключён — режим применится после "
                    "переподключения (сервер пускает не сразу: у 3proxy пауза ~минута)."
                    if live else "")
            return self._send(200, json.dumps({"ok": True, "hint": hint}, ensure_ascii=False))

        if u.path == "/api/connect":
            pid = (q.get("id") or [""])[0]
            if not pid and body:
                try:
                    pid = (json.loads(body.decode()) or {}).get("id", "")
                except Exception:  # noqa: BLE001
                    pid = ""
            if not profile(pid):
                return self._send(404, json.dumps({"error": "нет такого профиля"}))
            threading.Thread(target=do_connect, args=(pid,), daemon=True).start()
            return self._send(200, json.dumps({"ok": True, "phase": "connecting"}))

        if u.path == "/api/keypass":
            try:
                o = json.loads(body.decode() or "{}")
            except Exception:  # noqa: BLE001
                o = {}
            pid = str(o.get("id") or "")
            if not profile(pid):
                return self._send(404, json.dumps({"error": "нет такого профиля"}))
            pf = os.path.join(profile_dir(pid), "pass.txt")
            pw = str(o.get("pass") or "")
            if pw:
                write(pf, pw + "\n")
                try:
                    os.chmod(pf, 0o600)
                except OSError:
                    pass
            elif os.path.exists(pf):
                os.remove(pf)
            return self._send(200, json.dumps({"ok": True, "has_pass": bool(pw)}))

        if u.path == "/api/creds":
            try:
                o = json.loads(body.decode() or "{}")
            except Exception:  # noqa: BLE001
                o = {}
            pid = str(o.get("id") or "")
            if not profile(pid):
                return self._send(404, json.dumps({"error": "нет такого профиля"}))
            cf = os.path.join(profile_dir(pid), "cred.txt")
            usr = str(o.get("user") or "")
            pw = str(o.get("pass") or "")
            if usr and pw:
                write(cf, usr + "\n" + pw + "\n")
                try:
                    os.chmod(cf, 0o600)
                except OSError:
                    pass
                return self._send(200, json.dumps({"ok": True}, ensure_ascii=False))
            if os.path.exists(cf):
                os.remove(cf)
            return self._send(200, json.dumps({"ok": True}, ensure_ascii=False))

        if u.path == "/api/mode":
            # ручная фиксация режима профиля: авто (по факту при подключении),
            # full (весь трафик) или split. Нужна, когда сервер присылает
            # redirect-gateway, а конфиг об этом молчит.
            pid = (q.get("id") or [""])[0]
            mode = (q.get("mode") or ["auto"])[0]
            _p = profile(pid)
            if not _p:
                return self._send(404, json.dumps({"error": "нет такого профиля"},
                                                  ensure_ascii=False))
            f = os.path.join(STATE, "full_" + pid)
            if mode == "auto":
                if os.path.exists(f):
                    os.remove(f)
            else:
                write(f, "1" if mode == "full" else "0")
            _p2 = profile(pid) or {}
            return self._send(200, json.dumps({"ok": True, "mode": _p2.get("mode")},
                                              ensure_ascii=False))

        if u.path in ("/api/aux_on", "/api/aux_off"):
            pid = (q.get("id") or [""])[0]
            if not pid and body:
                try:
                    pid = (json.loads(body.decode()) or {}).get("id", "")
                except Exception:  # noqa: BLE001
                    pid = ""
            if not profile(pid):
                return self._send(404, json.dumps({"error": "нет такого профиля"}))
            threading.Thread(target=do_aux, args=(pid, u.path.endswith("aux_on")),
                             daemon=True).start()
            return self._send(200, json.dumps({"ok": True}))

        if u.path == "/api/disconnect":
            threading.Thread(target=do_disconnect, daemon=True).start()
            return self._send(200, json.dumps({"ok": True, "phase": "off"}))

        if u.path in ("/api/auto_on", "/api/auto_off"):
            flag = os.path.join(STATE, "autostart")
            on = u.path.endswith("_on")
            if on:
                if not state("active"):
                    return self._send(400, json.dumps(
                        {"ok": False, "error": "сначала выбери профиль — тогда будет что включать"},
                        ensure_ascii=False))
                write(flag, "1\n")
                # туннель сейчас включён — запомним и «вернуть как было», чтобы после
                # ребута поднялся именно этот профиль
                if phase() == "on":
                    write(os.path.join(STATE, "want_on"), "1\n")
            else:
                for f in ("autostart", "want_on"):
                    p = os.path.join(STATE, f)
                    if os.path.exists(p):
                        os.remove(p)
                # не автоподключаемся — значит и восстанавливать после ребута нечего
            return self._send(200, json.dumps({"ok": True, "on": on}))

        if u.path == "/api/egress":
            # пересчёт внешних IP в фоне: проба ходит по 4-5 сервисам и может
            # занимать до 20 с, а панель опрашивает статус каждые 3 с
            threading.Thread(target=egress_once, daemon=True).start()
            return self._send(200, json.dumps({"ok": True, "egress": EGRESS}, ensure_ascii=False))

        if u.path in ("/api/tg_on", "/api/tg_off"):
            on = u.path.endswith("_on")
            if on:
                if not tg_conf().get("token"):
                    return self._send(400, json.dumps(
                        {"ok": False, "error": "уведомления не настроены: нет %s" % TG_CONF},
                        ensure_ascii=False))
                write(TG_ON, "1\n")
                tg_report_later("уведомления включены", delay=0.5)
            elif os.path.exists(TG_ON):
                os.remove(TG_ON)
            return self._send(200, json.dumps({"ok": True, "on": on}))

        if u.path == "/api/tg_setup":
            try:
                d = json.loads(body.decode() or "{}")
            except Exception:  # noqa: BLE001
                d = {}
            if not isinstance(d, dict):
                d = {}
            c = tg_conf()
            tok = (d.get("token") or "").strip()
            if tok:
                c["token"] = tok
            cid = str(d.get("chat_id") or "").strip()
            if cid:
                c["chat_id"] = cid
            if "thread_id" in d:
                tid = str(d.get("thread_id") or "").strip()
                if tid:
                    c["thread_id"] = tid
                else:
                    c.pop("thread_id", None)
            if not c.get("token") or not c.get("chat_id"):
                return self._send(400, json.dumps(
                    {"ok": False, "error": "нужны токен бота и chat_id"}, ensure_ascii=False))
            try:
                os.makedirs(os.path.dirname(TG_CONF), exist_ok=True)
                fd = os.open(TG_CONF, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as fh:
                    json.dump(c, fh)
                os.chmod(TG_CONF, 0o600)
            except Exception as e:  # noqa: BLE001
                return self._send(500, json.dumps({"ok": False, "error": str(e)}, ensure_ascii=False))
            return self._send(200, json.dumps({"ok": True, "chat_id": c["chat_id"],
                                               "thread_id": c.get("thread_id", "")}, ensure_ascii=False))

        if u.path == "/api/tg_test":
            if not tg_conf().get("token"):
                return self._send(400, json.dumps(
                    {"ok": False, "error": "уведомления не настроены: нет %s" % TG_CONF},
                    ensure_ascii=False))
            _txt, _ = tg_text("проверка связи")
            _ok, _err = tg_send(_txt)
            _pe = os.path.join(STATE, "tg_error")
            if _ok and os.path.exists(_pe):
                os.remove(_pe)  # удачная отправка снимает прошлую ошибку из статуса
            # текст возвращаем, чтобы было видно, что именно ушло (секретов в нём нет)
            return self._send(200 if _ok else 502,
                              json.dumps({"ok": _ok, "error": _err, "text": _txt},
                                         ensure_ascii=False))

        if u.path in ("/api/dns_on", "/api/dns_off", "/api/lan_on", "/api/lan_off"):
            what = "dns" if "dns" in u.path else "lan"
            on = u.path.endswith("_on")
            flag = os.path.join(STATE, "dns_on" if what == "dns" else "lan_access")
            if on:
                write(flag, "1\n")
            elif os.path.exists(flag):
                os.remove(flag)
            net(what, "on" if on else "off", timeout=60)
            return self._send(200, json.dumps({"ok": True, "on": on}))

        if u.path == "/api/delete":
            pid = (q.get("id") or [""])[0]
            if pid and os.path.isdir(profile_dir(pid)):
                if state("active") == pid:
                    net("disconnect", timeout=90)
                    net("forget", timeout=30)
                    for f in ("active", "since"):
                        p = os.path.join(STATE, f)
                        if os.path.exists(p):
                            os.remove(p)
                    write(os.path.join(STATE, "phase"), "off")
                # профиль мог быть помечен как доп. туннель: снимаем его из списка
                # ДО удаления каталога. Иначе в state/aux остаётся запись, и watch
                # каждые 30 с пытается поднять уже удалённый конфиг («не поднялся»).
                net("aux", "off", pid, timeout=60)
                for f in ("full_" + pid, "ovpnx.%s.pid" % pid):
                    _p = os.path.join(STATE, f)
                    if os.path.exists(_p):
                        os.remove(_p)
                shutil.rmtree(profile_dir(pid), ignore_errors=True)
                return self._send(200, json.dumps({"ok": True}))
            return self._send(404, json.dumps({"error": "нет такого профиля"}))

        if u.path == "/api/profile_text":
            pid = (q.get("id") or [""])[0]
            pf = profile_full(pid)
            if not pf:
                return self._send(404, json.dumps({"error": "нет такого профиля"},
                                                  ensure_ascii=False))
            return self._send(200, json.dumps(pf, ensure_ascii=False))

        if u.path == "/api/profile_save":
            try:
                o = json.loads(body.decode() or "{}")
            except Exception:  # noqa: BLE001
                o = {}
            pid = str(o.get("id") or "")
            p = profile(pid)
            if not p:
                return self._send(404, json.dumps({"error": "нет такого профиля"}))
            name = str(o.get("name") or "").strip()
            text = o.get("text")
            if text is not None:
                t = str(text)
                if p["type"] == "openvpn" and "remote " not in t:
                    return self._send(400, json.dumps(
                        {"error": "в конфиге OpenVPN нет строки remote — сохранять нечего"},
                        ensure_ascii=False))
                if p["type"] == "wireguard" and ("[Interface]" not in t or "PrivateKey" not in t):
                    return self._send(400, json.dumps(
                        {"error": "в конфиге WireGuard нет [Interface]/PrivateKey"},
                        ensure_ascii=False))
                t, _swapped = swap_inline_certkey(t)
                write(find_conf(pid), t if t.endswith("\n") else t + "\n")
            if name:
                d = profile_dir(pid)
                try:
                    pj = json.loads(read(os.path.join(d, "profile.json"), "{}") or "{}")
                except Exception:  # noqa: BLE001
                    pj = {}
                pj.update({"name": name})
                write(os.path.join(d, "profile.json"), json.dumps(pj, ensure_ascii=False))
            return self._send(200, json.dumps({"ok": True, "profile": profile(pid)},
                                              ensure_ascii=False))

        if u.path == "/api/autostart":
            try:
                o = json.loads(body.decode() or "{}")
            except Exception:  # noqa: BLE001
                o = {}
            prim = str(o.get("primary") or "")
            aux = [str(x) for x in (o.get("aux") or []) if str(x)]
            on = bool(o.get("on", True))
            if on and not prim:
                return self._send(400, json.dumps({"error": "выбери основной профиль"},
                                                  ensure_ascii=False))
            for x in aux + ([prim] if prim else []):
                if not profile(x):
                    return self._send(400, json.dumps({"error": "нет профиля %s" % x},
                                                      ensure_ascii=False))
            if prim in aux:
                aux.remove(prim)
            prev = state("active")
            if prim:
                write(os.path.join(STATE, "active"), prim)
            write(os.path.join(STATE, "aux"), "".join(x + "\n" for x in aux))
            if on:
                write(os.path.join(STATE, "autostart"), "1")
            elif os.path.exists(os.path.join(STATE, "autostart")):
                os.remove(os.path.join(STATE, "autostart"))
            # если туннель уже работает — приводим его к выбранному набору
            if phase() == "on" and prim:
                if prim != prev:
                    threading.Thread(target=do_connect, args=(prim,), daemon=True).start()
                else:
                    for x in aux:
                        net("aux", "up", x, timeout=180)
                    for x in [a["id"] for a in aux_info() if a["id"] not in aux]:
                        net("aux", "off", x, timeout=60)
            return self._send(200, json.dumps({"ok": True}, ensure_ascii=False))

        if u.path == "/api/rename":
            pid = (q.get("id") or [""])[0]
            name = ((q.get("name") or [""])[0]).strip()
            p = profile(pid)
            if not p or not name:
                return self._send(400, json.dumps({"error": "id и name обязательны"}))
            pj = {}
            try:
                pj = json.loads(read(os.path.join(profile_dir(pid), "profile.json"), "{}") or "{}")
            except Exception:  # noqa: BLE001
                pass
            pj.update({"name": name})
            write(os.path.join(profile_dir(pid), "profile.json"), json.dumps(pj, ensure_ascii=False))
            return self._send(200, json.dumps({"ok": True}))

        return self._send(404, json.dumps({"error": "not found"}))


def main():
    os.makedirs(PROFILES, exist_ok=True)
    os.makedirs(STATE, exist_ok=True)
    api_token()
    threading.Thread(target=boot, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()

# 3.8.2: перезапуск статус-сервера после правки net.sh (однократный прогрев кэша пакетов)

# nudge
