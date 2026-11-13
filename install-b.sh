#!/usr/bin/env bash
# Dedicated server B (Europe). Run this file as root; never curl | bash.
set -euo pipefail
umask 077
[ "$(id -u)" -eq 0 ] || { echo 'Запустите от root: sudo bash install-b.sh'; exit 1; }
[ -d /run/systemd/system ] || { echo 'Нужна система с systemd'; exit 1; }
. /etc/os-release
case "$ID:$VERSION_ID" in
  debian:12|ubuntu:24.04) ;;
  *) echo 'Поддерживаются Debian 12 и Ubuntu 24.04'; exit 1 ;;
esac
exec 9>/run/install-wg-cascade-b.lock
flock -n 9 || { echo 'Другой установщик уже работает'; exit 1; }
export SSH_CONNECTION="${SSH_CONNECTION:-}"
if ! command -v wg >/dev/null || ! command -v wg-quick >/dev/null || ! command -v nft >/dev/null || ! command -v python3 >/dev/null || ! command -v curl >/dev/null || ! command -v ip >/dev/null || [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y wireguard nftables python3 curl ca-certificates iproute2
fi
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
sed '1,/^__PYTHON_B__$/d; /^__END_PYTHON_B__$/,$d' "$0" > "$T/server_b.py"
python3 "$T/server_b.py"
exit 0
: <<'__END_PYTHON_B__'
__PYTHON_B__
#!/usr/bin/env python3
"""Installer for a dedicated, otherwise unconfigured European WireGuard VPS."""
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

STATE = Path('/etc/wg-cascade-b')
TABLE = 'wg_cascade_b'


def run(args, check=True, data=None):
    result = subprocess.run(args, input=data, text=True, capture_output=True, timeout=120)
    if check and result.returncode:
        # Do not include stdin: it can contain key material.
        raise RuntimeError(' '.join(args[:3]) + ': ' + result.stderr.strip()[:500])
    return result


def write(path, text, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.cascade-tmp')
    fd = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, mode)
    os.fchmod(fd, mode)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        stream.write(text)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def public_ip(value, version):
    address = ipaddress.ip_address(value.strip())
    if address.version != version or not address.is_global:
        raise ValueError('Нужен публичный IPv' + str(version))
    return str(address)


def public_key(value):
    value = value.strip()
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ValueError('Некорректный публичный ключ WireGuard') from exc
    if len(raw) != 32 or not any(raw) or base64.b64encode(raw).decode() != value:
        raise ValueError('Некорректный публичный ключ WireGuard')
    return value


def detect(version):
    urls = ['https://api.ipify.org', 'https://ipv4.icanhazip.com'] if version == 4 else ['https://api6.ipify.org', 'https://ipv6.icanhazip.com']
    for url in urls:
        result = run(['curl', '--noproxy', '*', '-' + str(version), '-fsS', '--connect-timeout', '5', '--max-time', '10', url], check=False)
        if result.returncode == 0:
            try:
                return public_ip(result.stdout, version)
            except ValueError:
                pass
    return None


def ask(label, validator, env_name=None, default=None):
    value = os.environ.get(env_name, '') if env_name else ''
    if value:
        return validator(value)
    prompt = label + (f' [{default}]' if default else '') + ': '
    return validator(input(prompt).strip() or str(default or ''))


def port(value):
    if not value.isdigit() or not 1 <= int(value) <= 65535:
        raise ValueError('SSH-порт должен быть от 1 до 65535')
    return int(value)


def firewall(a_ip, wan, ssh_port):
    a_ip = public_ip(a_ip, 4)
    ssh_port = port(str(ssh_port))
    if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}', wan):
        raise ValueError('Неподдерживаемое имя WAN-интерфейса')
    return f'''# Managed by install-b.sh. Dedicated server B only.
table inet {TABLE} {{
  chain input {{
    type filter hook input priority 0; policy drop;
    iifname "lo" accept
    ct state established,related accept
    ct state invalid drop
    meta l4proto icmp accept
    meta l4proto ipv6-icmp accept
    iifname "{wan}" udp sport 67 udp dport 68 accept
    iifname "{wan}" ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept
    tcp dport {ssh_port} accept
    udp dport 51821 ip saddr {a_ip} accept
  }}
  chain mss {{
    type filter hook forward priority mangle; policy accept;
    tcp flags syn tcp option maxseg size set rt mtu
  }}
  chain forward {{
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    ct state invalid drop
    iifname "wg1" oifname "{wan}" ip saddr 10.10.0.0/24 accept
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    oifname "{wan}" ip saddr 10.10.0.0/24 masquerade
  }}
}}
'''


def refuse_existing():
    for unit in ('ufw', 'firewalld', 'docker', 'nftables', 'wg-quick@wg1'):
        if run(['systemctl', 'is-active', '--quiet', unit], check=False).returncode == 0:
            raise RuntimeError(f'Уже работает {unit}. Автоматическая установка рассчитана на чистый VPS; существующие настройки не заменены.')
    rules = json.loads(run(['nft', '-j', 'list', 'ruleset']).stdout)
    if any('table' in item for item in rules.get('nftables', [])):
        raise RuntimeError('Обнаружен действующий nftables ruleset; требуется ручная адаптация.')
    if run(['wg', 'show', 'interfaces']).stdout.strip() or list(Path('/etc/wireguard').glob('*.conf')):
        raise RuntimeError('WireGuard уже настроен; автоматическая замена отключена.')
    # Legacy iptables rules are not visible through nft list ruleset.
    import shutil
    for binary in ('iptables-save', 'ip6tables-save', 'iptables-legacy-save', 'ip6tables-legacy-save'):
        if shutil.which(binary):
            result = run([binary], check=False)
            if result.returncode:
                raise RuntimeError(f'Не удалось проверить {binary}; настройте сервер вручную.')
            for line in result.stdout.splitlines():
                if line.startswith('-A ') or (line.startswith(':') and line.split()[1] not in ('ACCEPT', '-')):
                    raise RuntimeError('Обнаружены правила iptables; требуется ручная адаптация.')
    routes = json.loads(run(['ip', '-j', '-4', 'route', 'show', 'table', 'all']).stdout)
    reserved = [ipaddress.ip_network('10.10.0.0/24'), ipaddress.ip_network('10.20.0.0/30')]
    for route in routes:
        dst = route.get('dst', 'default')
        if dst == 'default':
            continue
        network = ipaddress.ip_network(dst, strict=False)
        if any(network.overlaps(net) for net in reserved):
            raise RuntimeError('Подсети 10.10.0.0/24 или 10.20.0.0/30 пересекаются с сетью VPS.')


def show_result():
    manifest = json.loads((STATE / 'manifest.json').read_text())
    for name, expected in manifest['hashes'].items():
        path = Path(name)
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise RuntimeError(f'После установки изменён {name}. Не перезаписываю; проверьте конфигурацию вручную.')
    print('\nНастройка B сохранена. Повторный запуск не меняет ключи и не перезапускает службы.')
    print('IPv4 B:', manifest['ipv4'], '| IPv6:', manifest['ipv6'] or 'не определён')
    print('Статус служб (на повторном запуске они автоматически не запускаются):')
    print(run(['systemctl', 'is-active', 'nftables', 'wg-quick@wg1'], check=False).stdout.strip())
    print('\nВставьте эту секцию [Peer] в /etc/wireguard/wg1.conf на A:')
    print((STATE / 'peer-for-a.conf').read_text())
    print('PSK в этом блоке — секрет. Не публикуйте его на GitHub.')
    print('Разрешите в firewall провайдера B UDP 51821 от ' + manifest['a_ip'])
    print('Затем запустите wg1 на A и проверьте wg show wg1 на обоих серверах.')


def main():
    if os.geteuid() != 0:
        raise RuntimeError('Запустите от root')
    os.umask(0o077)
    if (STATE / 'manifest.json').exists():
        show_result()
        return
    if STATE.exists():
        raise RuntimeError('Найдены следы незавершённой установки в /etc/wg-cascade-b. Проверьте резервную копию, не перезаписывайте ключи.')
    refuse_existing()
    print('Настройка выделенного сервера B. Нужны IPv4 и публичный ключ wg1 сервера A.')
    a_ip = ask('Публичный IPv4 A', lambda v: public_ip(v, 4), 'A_PUBLIC_IPV4')
    a_key = ask('Публичный ключ wg1 на A (не приватный)', public_key, 'A_WG1_PUBLIC_KEY')
    ssh_default = os.environ.get('SSH_CONNECTION', '').split()
    ssh_port = ask('SSH-порт этого сервера B', port, 'SSH_PORT', ssh_default[3] if len(ssh_default) == 4 else '22')
    ipv4 = detect(4)
    ipv6 = detect(6)
    if os.environ.get('PUBLIC_IPV4'):
        ipv4 = public_ip(os.environ['PUBLIC_IPV4'], 4)
    if not ipv4:
        ipv4 = ask('Не удалось определить IPv4 B. Введите адрес из панели VPS', lambda v: public_ip(v, 4))
    route = json.loads(run(['ip', '-j', '-4', 'route', 'get', '1.1.1.1']).stdout)[0]
    wan = route['dev']
    print(f'B: IPv4 {ipv4}; IPv6 {ipv6 or "не определён"}; интерфейс {wan}; SSH {ssh_port}')
    nft_text = firewall(a_ip, wan, ssh_port)
    private = run(['wg', 'genkey']).stdout.strip()
    pub = run(['wg', 'pubkey'], data=private + '\n').stdout.strip()
    psk = run(['wg', 'genpsk']).stdout.strip()
    STATE.mkdir(mode=0o700)
    backup = STATE / 'backup'
    backup.mkdir(mode=0o700)
    peer = f'[Peer]\nPublicKey = {pub}\nPresharedKey = {psk}\nEndpoint = {ipv4}:51821\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n'
    files = {
        '/etc/wireguard/wg1.conf': f'[Interface]\nAddress = 10.20.0.2/30\nListenPort = 51821\nPrivateKey = {private}\nMTU = 1420\n\n[Peer]\nPublicKey = {a_key}\nPresharedKey = {psk}\nAllowedIPs = 10.20.0.1/32, 10.10.0.0/24\n',
        '/etc/nftables.d/wg-cascade-b.nft': nft_text,
        '/etc/nftables.conf': '# Managed by install-b.sh\ninclude "/etc/nftables.d/wg-cascade-b.nft"\n',
        '/etc/sysctl.d/99-zz-wg-cascade-b.conf': 'net.ipv4.ip_forward=1\nnet.ipv4.conf.all.rp_filter=2\nnet.ipv4.conf.default.rp_filter=2\nnet.ipv6.conf.all.forwarding=0\n',
        '/etc/systemd/system/wg-quick@wg1.service.d/firewall.conf': '[Unit]\nRequires=nftables.service\nAfter=nftables.service\n',
        str(STATE / 'peer-for-a.conf'): peer,
    }
    old_files = {}
    old_sysctl = {}
    enabled = {}
    touched = []
    try:
        for unit in ('nftables', 'wg-quick@wg1'):
            enabled[unit] = run(['systemctl', 'is-enabled', unit], check=False).stdout.strip()
            if enabled[unit] not in ('enabled', 'disabled', 'not-found'):
                raise RuntimeError(f'Неподдерживаемый статус службы {unit}: {enabled[unit]}')
        for key in ('net.ipv4.ip_forward', 'net.ipv4.conf.all.rp_filter', 'net.ipv4.conf.default.rp_filter', 'net.ipv6.conf.all.forwarding'):
            old_sysctl[key] = run(['sysctl', '-n', key]).stdout.strip()
        for name, content in files.items():
            path = Path(name)
            old_files[name] = (path.read_text(), path.stat().st_mode & 0o777) if path.exists() else None
            if path.exists():
                write(backup / name.lstrip('/'), path.read_text())
            touched.append(name)
            write(path, content)
        run(['nft', '-c', '-f', '/etc/nftables.conf'])
        run(['wg-quick', 'strip', 'wg1'])
        run(['sysctl', '-p', '/etc/sysctl.d/99-zz-wg-cascade-b.conf'])
        run(['systemctl', 'daemon-reload'])
        run(['systemctl', 'start', 'nftables'])
        run(['systemctl', 'start', 'wg-quick@wg1'])
        run(['systemctl', 'is-active', '--quiet', 'nftables', 'wg-quick@wg1'])
        run(['nft', 'list', 'table', 'inet', TABLE])
        run(['wg', 'show', 'wg1'])
        run(['systemctl', 'enable', 'nftables', 'wg-quick@wg1'])
        manifest = {'ipv4': ipv4, 'ipv6': ipv6, 'a_ip': a_ip, 'wan': wan, 'created': int(time.time()),
                    'hashes': {name: hashlib.sha256(Path(name).read_bytes()).hexdigest() for name in files}}
        write(STATE / 'manifest.json', json.dumps(manifest, indent=2) + '\n')
    except BaseException:
        print('Ошибка установки. Восстанавливаю файлы и параметры; резервная копия: ' + str(backup), file=sys.stderr)
        run(['systemctl', 'stop', 'wg-quick@wg1'], check=False)
        run(['systemctl', 'stop', 'nftables'], check=False)
        run(['nft', 'delete', 'table', 'inet', TABLE], check=False)
        for unit, previous in enabled.items():
            if previous in ('disabled', 'not-found'):
                run(['systemctl', 'disable', unit], check=False)
        for name in reversed(touched):
            old = old_files[name]
            if old is None:
                Path(name).unlink(missing_ok=True)
            else:
                write(name, old[0], old[1])
        for key, value in old_sysctl.items():
            run(['sysctl', '-w', key + '=' + value], check=False)
        run(['systemctl', 'daemon-reload'], check=False)
        raise
    show_result()


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        print('Установка остановлена: ' + str(exc), file=sys.stderr)
        sys.exit(1)

__END_PYTHON_B__
