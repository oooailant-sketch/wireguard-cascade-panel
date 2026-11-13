# Базовые конфигурации A и B

Шаблоны для ручной настройки, не автоматический установщик. Замените все `<...>`, примеры IP и имя WAN-интерфейса. На действующих серверах сначала адаптируйте firewall: `flush ruleset` удаляет сторонние правила. Внесены исправления fail-closed и первого запуска RU-списка.

## Схема

Клиент ──wg0──> A (РФ) ──wg1──> B (EU) ──> интернет
- Два отдельных туннеля, не вложенных. Оба MTU 1420.
- A: клиентский трафик с dst не из `ru4`/`lan4`/`ru_extra` помечается `ct mark 0x1` и по `ip rule fwmark 0x1` уходит в таблицу 100 (default dev wg1). RU-трафик идёт напрямую через eth0 с masquerade.
- B: masquerade для 10.10.0.0/24 на eth0. Между A и B чистый L3, без NAT.
- Fail-closed обеспечивается также первым правилом forward на A: помеченный трафик не может выйти мимо wg1, даже после удаления ip rule.
- Метка хранится в conntrack, поэтому обновление списка RU не рвёт активные сессии.
- IPv6: у клиента `::/0` в AllowedIPs, на A адресов нет, пакеты отбрасываются.
- ОС: Debian 12 / Ubuntu 24.04. Интерфейс `eth0` заменить на реальный.

## sysctl (оба сервера) /etc/sysctl.d/99-vpn.conf

```
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=0
net.ipv4.conf.all.rp_filter=2
net.ipv4.conf.default.rp_filter=2
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.core.rmem_max=33554432
net.core.wmem_max=33554432
net.core.rmem_default=1048576
net.core.wmem_default=1048576
net.ipv4.tcp_rmem=4096 131072 33554432
net.ipv4.tcp_wmem=4096 65536 33554432
net.core.netdev_max_backlog=16384
net.core.somaxconn=4096
net.ipv4.tcp_mtu_probing=1
net.ipv4.tcp_slow_start_after_idle=0
net.netfilter.nf_conntrack_max=1048576
net.netfilter.nf_conntrack_udp_timeout=30
net.netfilter.nf_conntrack_udp_timeout_stream=120
net.netfilter.nf_conntrack_tcp_timeout_established=7200
```
/etc/modprobe.d/conntrack.conf: `options nf_conntrack hashsize=262144`

## Сервер B

Пошаговая инструкция с пакетами, ключами и запуском: [SERVER_B_RU.md](SERVER_B_RU.md).

/etc/wireguard/wg1.conf
```
[Interface]
Address = 10.20.0.2/30
ListenPort = 51821
PrivateKey = <B_PRIV>
MTU = 1420

[Peer]
PublicKey = <A_PUB_UPLINK>
PresharedKey = <PSK_AB>
AllowedIPs = 10.20.0.1/32, 10.10.0.0/24
```

/etc/nftables.conf
```
#!/usr/sbin/nft -f
flush ruleset
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iif lo accept
    ct state established,related accept
    ct state invalid drop
    meta l4proto icmp accept
    meta l4proto ipv6-icmp accept
    tcp dport 22 accept
    udp dport 51821 ip saddr <A_PUBLIC_IP> accept
  }
  chain mss {
    type filter hook forward priority mangle; policy accept;
    tcp flags syn tcp option maxseg size set rt mtu
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    ct state invalid drop
    iifname "wg1" oifname "eth0" ip saddr 10.10.0.0/24 accept
  }
}
table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "eth0" ip saddr 10.10.0.0/24 masquerade
  }
}
```

## Сервер A

/etc/wireguard/wg0.conf (вход клиентов)
```
[Interface]
Address = 10.10.0.1/24
ListenPort = 51820
PrivateKey = <A_PRIV_CLIENTS>
MTU = 1420

[Peer]
PublicKey = <C1_PUB>
PresharedKey = <PSK_C1>
AllowedIPs = 10.10.0.2/32
```

/etc/wireguard/wg1.conf (плечо к B)
```
[Interface]
Address = 10.20.0.1/30
ListenPort = 51822
PrivateKey = <A_PRIV_UPLINK>
MTU = 1420
Table = off
PostUp   = ip route replace blackhole default metric 4096 table 100
PostUp   = ip route replace default dev wg1 metric 10 table 100
PostUp   = ip rule add fwmark 0x1 table 100 priority 100
PostDown = ip rule del fwmark 0x1 table 100 priority 100

[Peer]
PublicKey = <B_PUB>
PresharedKey = <PSK_AB>
Endpoint = <B_PUBLIC_IP>:51821
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
```
(blackhole при PostDown не удаляется намеренно)

/etc/nftables.conf
```
#!/usr/sbin/nft -f
flush ruleset
include "/etc/nftables.d/ru4.nft"

table ip router {
  set ru4 {
    type ipv4_addr; flags interval; auto-merge;
    elements = $RU4
  }
  set ru_extra {          # ручные исключения: RU-сервисы на зарубежных IP
    type ipv4_addr; flags interval; auto-merge;
    elements = { 203.0.113.0/24 }
  }
  set lan4 {
    type ipv4_addr; flags interval; auto-merge;
    elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
                 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 }
  }
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    iifname "wg0" meta mark set ct mark
    iifname "wg0" ct state new ip daddr != @ru4 ip daddr != @lan4 ip daddr != @ru_extra ct mark set 0x1 meta mark set 0x1
  }
}
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iif lo accept
    ct state established,related accept
    ct state invalid drop
    meta l4proto icmp accept
    meta l4proto ipv6-icmp accept
    tcp dport 22 accept
    udp dport 51820 accept
  }
  chain mss {
    type filter hook forward priority mangle; policy accept;
    tcp flags syn tcp option maxseg size set rt mtu
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    iifname "wg0" meta mark 0x1 oifname != "wg1" drop
    ct state established,related accept
    ct state invalid drop
    iifname "wg0" oifname { "wg1", "eth0" } accept
  }
}
table ip nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "eth0" ip saddr 10.10.0.0/24 masquerade
  }
}
```
Порядок запуска и зависимости systemd: см. [INSTALL_RU.md](INSTALL_RU.md). Сначала обновление RU, затем nftables, затем wg1 и wg0 отдельными командами.

## Обновление RU-подсетей (на A)

/usr/local/sbin/update-ru-nft.sh
```bash
#!/usr/bin/env bash
set -euo pipefail
exec 9>/run/update-ru.lock; flock -n 9 || exit 0
URL="https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone"
DST=/etc/nftables.d/ru4.nft
mkdir -p /etc/nftables.d
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT

curl -fsSL --retry 3 --max-time 60 "$URL" -o "$W/raw"
grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$' "$W/raw" > "$W/list" || true
N=$(wc -l < "$W/list")
[ "$N" -ge 1000 ] && [ "$N" -le 50000 ] || { echo "аномальный размер: $N" >&2; exit 1; }
ELEMS=$(paste -sd, "$W/list" | sed 's/,/, /g')

cat > "$W/live.nft" <<EOF
flush set ip router ru4
add element ip router ru4 { $ELEMS }
EOF
if nft list set ip router ru4 >/dev/null 2>&1; then
  nft -c -f "$W/live.nft"
  nft -f "$W/live.nft"     # атомарная транзакция
fi

echo "define RU4 = { $ELEMS }" > "$DST.new" && mv "$DST.new" "$DST"
echo "ok: $N prefixes"
```
/etc/cron.d/update-ru
```
17 4 * * * root /usr/local/sbin/update-ru-nft.sh >> /var/log/update-ru.log 2>&1
```

## Клиент

```
[Interface]
PrivateKey = <C1_PRIV>
Address = 10.10.0.2/32
DNS = 1.1.1.1
MTU = 1420

[Peer]
PublicKey = <A_PUB_CLIENTS>
PresharedKey = <PSK_C1>
Endpoint = <A_PUBLIC_IP>:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

## Известные оговорки (не считать ошибками)
- BBR влияет только на локальные сокеты серверов, не на форвардинг.
- Плечо A↔B при блокировке ТСПУ можно перевести на AmneziaWG (идентичные Jc/Jmin/Jmax/S1/S2/H1–H4 на обеих сторонах), это опция, а не часть базовой схемы.
- eBPF/XDP, flowtable и ethtool-тюнинг сознательно не используются.