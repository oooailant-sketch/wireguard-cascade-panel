#!/bin/bash
# Non-root code install. Only Ubuntu packages require sudo.
set -euo pipefail
umask 077
die() { echo "$*" >&2; exit 1; }
[[ $(id -u) != 0 ]] || die 'Run as an ordinary Ubuntu user with sudo.'
. /etc/os-release
[[ $ID == ubuntu ]] || die 'Ubuntu required'
case "${1:-}" in
  --test) test_only=1 ;;
  '') test_only=0 ;;
  *) die 'Usage: bash install-lab.sh [--test]' ;;
esac
rev=830a7bf3b03131b2aed2c080b502cb951a304a96
dest=$HOME/.local/share/akapu-orbit/$rev
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
if ! command -v age >/dev/null || ! /usr/bin/python3 -c 'import bcrypt,cryptography' 2>/dev/null; then
  sudo apt-get -qq update
  sudo apt-get install -y --no-install-recommends age python3-bcrypt python3-cryptography
fi
for file in install.sh lab.py orbit.html; do
  curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 --max-time 60 "https://raw.githubusercontent.com/oooailant-sketch/wireguard-cascade-panel/$rev/recovery/$file" -o "$file"
done
cat >SHA256SUMS <<'HASHES'
5206018cd9f5cd3a6a0d83ca6dc219936ce1e5295f0bd80209a2c10acd175b84  lab.py
d722955e6edf13cbfa767ae05cba546a102563bf0a5145611306b7d3a1a82027  install.sh
a1e9cd45f89eb3b2a7fddf256fc978275537011e934144a5ba49ef3c7f474046  orbit.html
HASHES
sha256sum -c SHA256SUMS
CHECK_AGE=1 /usr/bin/python3 -I lab.py --test
if [[ $test_only == 1 ]]; then exit 0; fi
mkdir -p "$dest" "$HOME/.config/systemd/user"
if [[ ! -e "$HOME/.akapu-orbit-lab/security.db" ]]; then
  /usr/bin/python3 -I lab.py --init </dev/tty
fi
install -m 600 lab.py orbit.html install.sh SHA256SUMS "$dest/"
cat >"$HOME/.config/systemd/user/akapu-orbit-lab.service" <<EOF
[Unit]
Description=AKAPU Orbit isolated recovery lab
[Service]
WorkingDirectory=%h/.local/share/akapu-orbit/$rev
ExecStartPre=/usr/bin/sha256sum -c SHA256SUMS
ExecStart=/usr/bin/python3 -I lab.py
NoNewPrivileges=true
UMask=0077
Restart=on-failure
[Install]
WantedBy=default.target
EOF
systemctl --user daemon-reload
systemctl --user enable akapu-orbit-lab.service
systemctl --user restart akapu-orbit-lab.service
for i in {1..20}; do
  if curl -fsS --noproxy '*' --resolve lab.akapu.ru:1990:127.0.0.1 http://lab.akapu.ru:1990/demo -o page.html && cmp -s page.html orbit.html; then
    echo 'AKAPU Orbit Lab ready. Forward SSH port 1990 to 127.0.0.1:1990 and open http://127.0.0.1:1990/demo'
    exit 0
  fi
  sleep 0.5
done
die 'Lab service did not pass the HTTP check'

