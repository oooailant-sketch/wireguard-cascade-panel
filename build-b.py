from pathlib import Path

root = Path(__file__).resolve().parent
header = '''#!/usr/bin/env bash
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
'''
(root / 'install-b.sh').write_text(header + (root / 'server_b.py').read_text(encoding='utf-8') + '\n__END_PYTHON_B__\n', encoding='utf-8', newline='\n')
print('Built install-b.sh')
