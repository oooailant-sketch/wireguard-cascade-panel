#!/usr/bin/env python3
"""wgpanel: веб-панель управления каскадом WireGuard на сервере A (только stdlib)."""
import hmac, http.server, ipaddress, json, os, re, secrets, subprocess as sp, threading, time

D = "/etc/wgpanel"
TOK, CL, ST = D + "/token", D + "/clients.json", D + "/settings.json"
WG0 = "/etc/wireguard/wg0.conf"
MARK = "# --- wgpanel peers (ниже править только через панель) ---"
EXN, RUN = "/etc/nftables.d/ru_extra.nft", "/usr/local/sbin/update-ru-nft.sh"
NET = ipaddress.ip_network("10.10.0.0/24")
DEF = {"endpoint": "A_IP:51820", "dns": "1.1.1.1", "mtu": "1420"}
LOCK, TOKEN = threading.Lock(), ""


def sh(a, inp=None, ok=False):
    r = sp.run(a, input=inp, capture_output=True, text=True, timeout=90)
    if ok:
        if r.returncode:
            raise RuntimeError((r.stderr or r.stdout).strip() or " ".join(a))
        return r.stdout.strip()
    return (r.stdout + r.stderr).strip()


def rd(p, d=""):
    try:
        return open(p, encoding="utf-8").read().strip()
    except OSError:
        return d


def jl(p, d):
    try:
        return json.load(open(p, encoding="utf-8"))
    except FileNotFoundError:
        return d


def wr(p, s, mode=0o600):
    t = p + ".tmp"
    fd = os.open(t, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(s)
    os.replace(t, p)


def safe_dump():
    lines = []
    for line in sh(["wg", "show", "all", "dump"], ok=True).splitlines():
        fields = line.split("\t")
        if len(fields) == 5:
            fields[1] = "(redacted)"
        elif len(fields) == 9:
            fields[2] = "(redacted)"
        else:
            raise ValueError("Unexpected WireGuard dump format")
        lines.append("\t".join(fields))
    return "\n".join(lines)


def status():
    f = "/etc/nftables.d/ru4.nft"

    def cnt(a):
        m = sh(a).split("elements = {")
        return len(m[1].split("}")[0].split(",")) if len(m) > 1 else 0

    return {"time": int(time.time()), "host": os.uname().nodename,
            "wg": safe_dump(), "rules": sh(["ip", "rule"]),
            "t100": sh(["ip", "route", "show", "table", "100"]),
            "fwd": sh(["nft", "list", "chain", "inet", "filter", "forward"]),
            "ru4": cnt(["nft", "list", "set", "ip", "router", "ru4"]),
            "ru4_age": int(time.time() - os.path.getmtime(f)) if os.path.exists(f) else -1,
            "ipfwd": rd("/proc/sys/net/ipv4/ip_forward"),
            "cc": rd("/proc/sys/net/ipv4/tcp_congestion_control"),
            "qd": rd("/proc/sys/net/core/default_qdisc"),
            "rp": rd("/proc/sys/net/ipv4/conf/all/rp_filter"),
            "ct": rd("/proc/sys/net/netfilter/nf_conntrack_count"),
            "ctmax": rd("/proc/sys/net/netfilter/nf_conntrack_max"),
            "mtu0": rd("/sys/class/net/wg0/mtu"), "mtu1": rd("/sys/class/net/wg1/mtu")}


def peers_live():
    out, now = {}, int(time.time())
    for l in sh(["wg", "show", "wg0", "dump"], ok=True).splitlines()[1:]:
        f = l.split("\t")
        if len(f) == 8:
            out[f[0]] = {"age": now - int(f[4]) if int(f[4]) else -1, "rx": int(f[5]), "tx": int(f[6])}
    return out


def sync(cl):
    c = rd(WG0).split(MARK)[0].rstrip() + "\n\n" + MARK + "\n"
    for n, v in cl.items():
        c += f"\n# {n}\n[Peer]\nPublicKey = {v['pub']}\nPresharedKey = {v['psk']}\nAllowedIPs = {v['ip']}/32\n"
    wr(WG0, c)


def add(name):
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", name):
        raise ValueError("Имя: латиница, цифры, - и _, до 32 знаков")
    cl = jl(CL, {})
    if not isinstance(cl, dict):
        raise ValueError("Invalid clients database")
    if not os.path.exists(CL) and MARK in rd(WG0):
        raise ValueError("clients.json is missing: restore the database before changing peers")
    if name in cl:
        raise ValueError("Клиент с таким именем уже есть")
    used = {v["ip"] for v in cl.values()} | {"10.10.0.1"}
    used |= set(re.findall(r"AllowedIPs\s*=\s*(10\.10\.0\.\d+)/32", rd(WG0)))
    ip = next((str(h) for h in NET.hosts() if str(h) not in used), None)
    if not ip:
        raise ValueError("Свободных адресов нет")
    priv = sh(["wg", "genkey"], ok=True)
    pub = sh(["wg", "pubkey"], inp=priv, ok=True)
    psk = sh(["wg", "genpsk"], ok=True)
    pf = D + "/.psk"
    wr(pf, psk + "\n")
    try:
        sh(["wg", "set", "wg0", "peer", pub, "preshared-key", pf, "allowed-ips", ip + "/32"], ok=True)
    finally:
        os.remove(pf)
    cl[name] = {"ip": ip, "priv": priv, "pub": pub, "psk": psk, "created": int(time.time())}
    wr(CL, json.dumps(cl, indent=1))
    sync(cl)


def rm(name):
    cl = jl(CL, {})
    if not isinstance(cl, dict):
        raise ValueError("Invalid clients database")
    if not os.path.exists(CL) and MARK in rd(WG0):
        raise ValueError("clients.json is missing: restore the database before changing peers")
    v = cl.pop(name, None)
    if not v:
        raise ValueError("Клиент не найден")
    sh(["wg", "set", "wg0", "peer", v["pub"], "remove"], ok=True)
    wr(CL, json.dumps(cl, indent=1))
    sync(cl)


def conf(name):
    v, s = jl(CL, {}).get(name), {**DEF, **jl(ST, {})}
    if not v:
        raise ValueError("Клиент не найден")
    spub = sh(["wg", "show", "wg0", "public-key"], ok=True)
    return (f"[Interface]\nPrivateKey = {v['priv']}\nAddress = {v['ip']}/32\nDNS = {s['dns']}\nMTU = {s['mtu']}\n\n"
            f"[Peer]\nPublicKey = {spub}\nPresharedKey = {v['psk']}\nEndpoint = {s['endpoint']}\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n")


def settings_set(b):
    s = {"endpoint": str(b.get("endpoint", "")).strip(), "dns": str(b.get("dns", "")).strip(),
         "mtu": str(b.get("mtu", "")).strip()}
    match = re.fullmatch(r"(?:([A-Za-z0-9.\-]{1,253})|\[([0-9A-Fa-f:]+)\]):(\d{1,5})", s["endpoint"])
    if not match or not 1 <= int(match[3]) <= 65535:
        raise ValueError("Endpoint: host:port or [IPv6]:port, port 1..65535")
    if match[2]:
        ipaddress.IPv6Address(match[2])
    ipaddress.ip_address(s["dns"])
    if not (s["mtu"].isdigit() and 1280 <= int(s["mtu"]) <= 1500):
        raise ValueError("MTU от 1280 до 1500")
    wr(ST, json.dumps(s))


def extra_set(lst):
    nets = sorted({str(ipaddress.ip_network(x, strict=False)) for x in lst if x})
    if any(":" in n for n in nets):
        raise ValueError("Только IPv4")
    el = ", ".join(nets) or "192.0.2.1/32"  # заглушка (TEST-NET-1), чтобы множество не было пустым
    live = f"flush set ip router ru_extra\nadd element ip router ru_extra {{ {el} }}\n"
    sh(["nft", "-c", "-f", "/dev/stdin"], inp=live, ok=True)
    sh(["nft", "-f", "/dev/stdin"], inp=live, ok=True)
    wr(EXN, f"define EXTRA = {{ {el} }}\n", 0o644)
    wr(D + "/ru_extra.json", json.dumps(nets))


def route(m, p, b):
    if m == "GET" and p == "/api/status":
        return status()
    if p == "/api/clients":
        if m == "GET":
            live = peers_live()
            return [{"name": k, "ip": v["ip"], **live.get(v["pub"], {"age": -1, "rx": 0, "tx": 0})}
                    for k, v in jl(CL, {}).items()]
        if m == "POST":
            add(str(b.get("name", "")))
            return {"ok": 1}
    mo = re.fullmatch(r"/api/clients/([\w-]+)(/conf)?", p)
    if mo:
        if m == "DELETE" and not mo[2]:
            rm(mo[1])
            return {"ok": 1}
        if m == "GET" and mo[2]:
            return {"conf": conf(mo[1])}
    if p == "/api/extra":
        if m == "GET":
            return {"list": jl(D + "/ru_extra.json", [])}
        if m == "POST":
            extra_set([str(x) for x in b.get("list", [])])
            return {"ok": 1}
    if p == "/api/settings":
        if m == "GET":
            return {**DEF, **jl(ST, {})}
        if m == "POST":
            settings_set(b)
            return {"ok": 1}
    if m == "POST" and p == "/api/action":
        a = b.get("do")
        if a == "update_ru":
            return {"out": sh([RUN], ok=True)[-600:]}
        if a == "restart_wg1":
            return {"out": sh(["systemctl", "restart", "wg-quick@wg1"], ok=True) or "wg1 перезапущен"}
    raise ValueError("Неизвестный запрос")


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ct="application/json"):
        b = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        for k, v in (("Content-Type", ct + "; charset=utf-8"), ("Cache-Control", "no-store"),
                     ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                     ("Content-Length", str(len(b)))):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def go(self, m):
        p = self.path.split("?")[0]
        if m == "GET" and p in ("/", "/index.html"):
            f = os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html")
            return self.send(200, open(f, "rb").read(), "text/html")
        if not p.startswith("/api/"):
            return self.send(404, {"error": "нет такой страницы"})
        a = self.headers.get("Authorization", "")
        if not (a.startswith("Bearer ") and hmac.compare_digest(a[7:], TOKEN)):
            return self.send(401, {"error": "Неверный или отсутствующий токен"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if not 0 <= n <= 65536:
                raise ValueError("Слишком большой запрос")
            body = json.loads(self.rfile.read(n)) if n else {}
            if not isinstance(body, dict):
                raise ValueError("JSON object required")
            with LOCK:
                self.send(200, route(m, p, body))
        except (ValueError, KeyError, TypeError) as e:
            self.send(400, {"error": str(e)})
        except Exception as e:
            self.send(500, {"error": str(e)[:300]})

    def do_GET(self): self.go("GET")
    def do_POST(self): self.go("POST")
    def do_DELETE(self): self.go("DELETE")


if __name__ == "__main__":
    os.makedirs(D, mode=0o700, exist_ok=True)
    if not os.path.exists(TOK):
        wr(TOK, secrets.token_urlsafe(32) + "\n")
    TOKEN = rd(TOK)
    host = os.environ.get("WGPANEL_BIND", "127.0.0.1")
    port = int(os.environ.get("WGPANEL_PORT", "8080"))
    http.server.ThreadingHTTPServer((host, port), H).serve_forever()
