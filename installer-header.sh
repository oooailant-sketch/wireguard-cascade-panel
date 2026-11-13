#!/usr/bin/env bash
# Panel installer for an already configured cascade, server A only.
set -euo pipefail
umask 077
[ "$(id -u)" -eq 0 ] || { echo 'Run as root'; exit 1; }
exec 9>/run/wgpanel-install.lock
flock -n 9 || { echo 'Another installation is running'; exit 1; }
BIND="${BIND:-127.0.0.1}"
PORT="${PORT:-8080}"
export BIND PORT
for cmd in wg nft systemctl; do command -v "$cmd" >/dev/null || { echo "Missing $cmd; configure the base cascade first"; exit 1; }; done
[ -f /etc/wireguard/wg0.conf ] || { echo 'Configure wg0 first'; exit 1; }
wg show wg0 >/dev/null
nft list set ip router ru_extra >/dev/null
if ! command -v python3 >/dev/null || ! command -v curl >/dev/null; then
  apt-get update
  apt-get install -y python3 curl ca-certificates
fi
python3 - <<'PY'
import ipaddress,os
ipaddress.IPv4Address(os.environ['BIND'])
assert 1 <= int(os.environ['PORT']) <= 65535, 'Invalid PORT'
assert os.environ['BIND'] in ('127.0.0.1','10.10.0.1'), 'Use localhost or the VPN address'
PY
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
sed '1,/^__PAYLOAD__$/d' "$0" | base64 -d | tar xz -C "$T"
install -d -m 755 /opt/wgpanel /etc/nftables.d
# Configure before replacing the running program; exits on any failure.
python3 "$T/configure.py"
STAMP="$(date +%Y%m%d-%H%M%S)-$$"
if [ -f /opt/wgpanel/wgpanel.py ]; then
  cp -a /opt/wgpanel "/opt/wgpanel.backup-$STAMP"
fi
install -m 755 "$T/wgpanel.py" /opt/wgpanel/wgpanel.py
install -m 644 "$T/index.html" /opt/wgpanel/index.html
sed -e "s/^Environment=WGPANEL_BIND=.*/Environment=WGPANEL_BIND=$BIND/" \
    -e "s/^Environment=WGPANEL_PORT=.*/Environment=WGPANEL_PORT=$PORT/" \
    "$T/wgpanel.service" > /etc/systemd/system/wgpanel.service
systemctl daemon-reload
systemctl enable wgpanel
systemctl restart wgpanel
for _ in 1 2 3 4 5; do
  if curl --noproxy '*' -fsS --max-time 2 "http://$BIND:$PORT/" >/dev/null && [ -s /etc/wgpanel/token ]; then break; fi
  sleep 1
done
systemctl is-active --quiet wgpanel
curl --noproxy '*' -fsS --max-time 2 "http://$BIND:$PORT/" >/dev/null
echo "Panel: $BIND:$PORT"
printf 'Token: '; cat /etc/wgpanel/token
echo
if [ "$BIND" = 127.0.0.1 ]; then
  echo "On your computer: ssh -N -L $PORT:127.0.0.1:$PORT root@SERVER_A"
  echo "Then open http://127.0.0.1:$PORT"
else
  echo "VPN access requires an input rule on A: iifname \"wg0\" ip saddr 10.10.0.0/24 tcp dport $PORT accept"
fi
echo 'This installs the panel only. IPv6 address detection does not enable IPv6 forwarding.'
exit 0
