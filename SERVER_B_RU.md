# Сервер B (Европа): установка одной командой

На B устанавливаются **WireGuard + nftables**, включаются NAT, маршрутизация и автозапуск. Панель на B не нужна. Целевые ОС: **Ubuntu 24.04 LTS или Debian 12**, отдельный чистый VPS с публичным IPv4. IPv6 определяется для информации; клиентский IPv6 не маршрутизируется.

## Шаг 1. Получить данные с A

Нужны **публичный IPv4 A** (из панели провайдера) и **публичный ключ wg1 на A**. Это не ключ клиента и не ключ wg0.

Если wg1 на A уже работает, выполните на A:

```bash
wg show wg1 public-key
```

Если A совершенно новый и WireGuard ещё не настроен, выполните на A от root:

```bash
apt update && apt install -y wireguard
install -d -m 700 /etc/wireguard
umask 077
test -e /etc/wireguard/a1.key || wg genkey > /etc/wireguard/a1.key
wg pubkey < /etc/wireguard/a1.key
```

Скопируйте показанный **публичный** ключ. Приватный `/etc/wireguard/a1.key` сохраните на A: его содержимое затем нужно вставить в `PrivateKey` секции `[Interface]` wg1.conf на A. Если A уже настроен, но wg1 выключен, используйте публичный ключ существующего приватного ключа; новый ключ не создавайте.

## Шаг 2. Выполнить одну команду на B

Подключитесь к европейскому VPS, перейдите в root (`sudo -i`) и выполните:

```bash
apt-get update && apt-get install -y curl ca-certificates && curl -fL --proto '=https' https://raw.githubusercontent.com/oooailant-sketch/wireguard-cascade-panel/main/install-b.sh -o /root/install-b.sh && bash /root/install-b.sh
```

Команда включает установку curl для чистой системы. Скрипт скачивается в файл, а не запускается через `curl | bash`.

Установщик спросит:

1. Публичный IPv4 сервера **A**.
2. Публичный ключ **wg1 на A**, полученный на шаге 1.
3. SSH-порт сервера **B** — проверьте предложенное значение, чтобы сохранить доступ.

IPv4/IPv6 B и внешний интерфейс определяются автоматически. Если IPv4 определить не получилось, скрипт попросит адрес B из панели VPS. При необходимости его можно задать через `PUBLIC_IPV4=... bash /root/install-b.sh`. Адрес, определённый через внешний сервис, является исходящим: входящий UDP за NAT нужно обеспечить у провайдера.

Скрипт настроит wg1 на 10.20.0.2/30, порт UDP 51821, маршруты клиентов 10.10.0.0/24, NAT и firewall. Входящий WireGuard разрешён только от указанного IPv4 A. SSH-порт, ICMP и служебные ответы DHCP сохраняются. Включается автозапуск nftables и wg1 с зависимостью от firewall.

Установщик останавливается при работающем WireGuard/firewall/Docker, имеющихся правилах nftables/iptables или конфликте подсетей. Он не предназначен для автоматической переделки занятого VPS. Доступ к консоли провайдера полезен при любой первой настройке firewall.

## Шаг 3. Забрать результат B и вставить на A

В конце B напечатает готовую секцию:

```ini
[Peer]
PublicKey = ПУБЛИЧНЫЙ_КЛЮЧ_B
PresharedKey = ОБЩИЙ_СЕКРЕТ
Endpoint = IPv4_СЕРВЕРА_B:51821
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
```

**Используйте настоящий вывод скрипта, не заглушки из этого примера.** Скопируйте блок на A в `/etc/wireguard/wg1.conf`, заменив секцию Peer для B. Он не заменяет секцию Interface.

На новом A весь wg1.conf собирается так: сначала секция Interface ниже, затем реальная секция Peer, которую напечатал B:

```ini
[Interface]
Address = 10.20.0.1/30
ListenPort = 51822
PrivateKey = ПРИВАТНЫЙ_КЛЮЧ_A_ИЗ_ФАЙЛА_a1.key
MTU = 1420
Table = off
PostUp = ip route replace blackhole default metric 4096 table 100
PostUp = ip route replace default dev wg1 metric 10 table 100
PostUp = ip rule add fwmark 0x1 table 100 priority 100
PostDown = ip rule del fwmark 0x1 table 100 priority 100
```

Приватный ключ A должен соответствовать публичному ключу, введённому на B. Права конфигурации: `chmod 600 /etc/wireguard/wg1.conf`.

**На A ещё нужны wg0, nftables, RU-список и sysctl** — см. [базовые конфиги](BASE_CONFIGS_RU.md) и [порядок настройки A](INSTALL_RU.md). Установщик B не настраивает A удалённо. До перезапуска wg1 на A первым правилом forward должно быть:

```nft
iifname "wg0" meta mark 0x1 oifname != "wg1" drop
```

Если A уже настроен и вы только подключаете B, после сохранения новых ключей перезапустите `systemctl restart wg-quick@wg1` на A. Если это первая настройка, следуйте порядку из инструкции A.

Результат B также хранится в `/etc/wg-cascade-b/peer-for-a.conf` с правами root. В нём есть секретный PSK — не выкладывайте его в GitHub или публичный чат.

## Шаг 4. Разрешить порт и проверить связь

В firewall провайдера B разрешите **входящий UDP 51821 от публичного IPv4 A**. Linux-firewall скрипт уже настроил, но правила провайдера он изменить не может.

После запуска A на обоих серверах:

```bash
wg show wg1
```

Должен появиться свежий handshake. На B:

```bash
systemctl is-active nftables wg-quick@wg1
ip -4 route get 10.10.0.2
sysctl net.ipv4.ip_forward
```

Ожидаются активные службы, маршрут через wg1 и ip_forward=1. Пока A не запущен, отсутствие handshake на B нормально.

С клиента проверьте зарубежное направление: `curl -4 https://ifconfig.me` должно показать IP B, если текущий IP сервиса идёт по зарубежному маршруту. Это проверка одного направления, не всех списков. Подробная проверка RU и fail-closed — в [INSTALL_RU.md](INSTALL_RU.md).

## Повторный запуск, ошибки и ограничения

- `bash /root/install-b.sh` повторно показывает сохранённый результат и проверяет файлы: ключи не меняются, службы не перезапускаются. Если файлы изменены вручную, скрипт остановится и не затрёт изменения.
- При ошибке применения скрипт пытается восстановить прежние файлы и sysctl и остановить созданные службы. Резервные копии находятся в `/etc/wg-cascade-b/backup`. Пакеты не удаляются.
- После незавершённой установки скрипт останавливается при повторном запуске: сначала нужно проверить причину, файлы и резервную копию. Внезапное выключение питания не позволяет выполнить автоматический откат.
- Нестандартная сеть, IPv6-only VPS, другие VPN/контейнеры требуют ручной адаптации.
- Локально проверены синтаксис и имитационные сценарии установки, повторного запуска, отказа при существующем firewall и отката при ошибке. **Реальная установка на двух VPS ещё не проверена.**

## Ручная установка — альтернативный вариант

Ниже сохранена инструкция для ручной настройки. **Не выполняйте её поверх уже успешной автоматической установки.**

## 1. Установить пакеты на B

Подключитесь к B через SSH. Дальнейшие команды выполняйте на B от root (`sudo -i`, если вошли обычным пользователем):

```bash
apt update && apt install -y wireguard nftables
install -d -m 700 /etc/wireguard
umask 077
```

Узнайте внешний интерфейс:

```bash
ip -4 route get 1.1.1.1
```

Имя после `dev` (например, `ens3`) заменяет `eth0` в firewall ниже. На A и B имена могут различаться. Публичный IPv4 B возьмите из панели VPS: его нужно указать в Endpoint на A. Исходящий публичный адрес за NAT сам по себе не гарантирует входящую доступность — провайдер должен обеспечивать доставку UDP 51821 к B.

## 2. Создать ключи B и общий PSK

Выполните один раз на новом B. При существующей настройке не перегенерируйте ключи:

```bash
if [ -e /etc/wireguard/b.key ] || [ -e /etc/wireguard/ab.psk ]; then
  echo 'Ключи уже существуют: используйте их, не перезаписывайте.'
else
  wg genkey > /etc/wireguard/b.key
  wg genpsk > /etc/wireguard/ab.psk
fi
wg pubkey < /etc/wireguard/b.key
```

Последняя команда показывает **публичный ключ B**. Передайте его на A. Приватный `b.key` остаётся только на B. Файл `ab.psk` — общий секрет, он должен быть одинаковым на A и B; передайте его через защищённое SSH/SCP-соединение, не через GitHub.

От A получите публичный ключ **его wg1**, не клиентского wg0. Если ключ wg1 на новом A ещё не создан, на A выполните:

```bash
install -d -m 700 /etc/wireguard
umask 077
test -e /etc/wireguard/a1.key || wg genkey > /etc/wireguard/a1.key
wg pubkey < /etc/wireguard/a1.key
```

| Данные | Куда подставить |
|---|---|
| Приватный ключ B из `b.key` | `PrivateKey` в wg1.conf на B |
| Публичный ключ A/wg1 | `PublicKey` в секции Peer на B |
| Публичный ключ B | `PublicKey` в секции Peer на A |
| Приватный ключ A/wg1 | `PrivateKey` в wg1.conf на A |
| Содержимое `ab.psk` | `PresharedKey` на обеих сторонах |

## 3. Создать туннель на B

Сохраните `/etc/wireguard/wg1.conf`, заменив все `<...>` настоящими значениями. `PrivateKey` и `PresharedKey` содержат **сами ключи**, не пути к файлам:

```ini
[Interface]
Address = 10.20.0.2/30
ListenPort = 51821
PrivateKey = <B_PRIVATE_KEY>
MTU = 1420

[Peer]
PublicKey = <A_WG1_PUBLIC_KEY>
PresharedKey = <AB_PRESHARED_KEY>
AllowedIPs = 10.20.0.1/32, 10.10.0.0/24
```

```bash
chmod 600 /etc/wireguard/wg1.conf
```

На B Endpoint не требуется: соединение инициирует A. Подсеть `10.10.0.0/24` нужна для обратного маршрута к клиентам и проверки источника пакетов. Она должна совпадать с клиентской подсетью на A.

## 4. Включить маршрутизацию на B

Для базовой работы достаточно этих параметров. Сохраните `/etc/sysctl.d/99-vpn.conf`:

```ini
net.ipv4.ip_forward=1
net.ipv4.conf.all.rp_filter=2
net.ipv4.conf.default.rp_filter=2
net.ipv6.conf.all.forwarding=0
```

```bash
sysctl --system
sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter
```

Ожидаются `ip_forward = 1` и `rp_filter = 2`. Расширенный sysctl из BASE_CONFIGS_RU.md — отдельные настройки; они не обязательны для первого запуска. Здесь IPv6-трафик клиентов не маршрутизируется.

## 5. Настроить firewall и NAT на B

Перед применением замените **A_PUBLIC_IPV4** на публичный исходящий IPv4 A, **eth0** на интерфейс B и **22** на фактический SSH-порт B, если он другой. Шаблон содержит `flush ruleset` и предназначен только для выделенного сервера без чужих правил. Он не должен заменять работающие правила Docker/UFW/другого VPN.

Сохраните копию старого конфигурационного файла, если он есть:

```bash
test ! -f /etc/nftables.conf || cp -a /etc/nftables.conf /etc/nftables.conf.before-cascade
```

Сохраните `/etc/nftables.conf`:

```nft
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
    udp dport 51821 ip saddr A_PUBLIC_IPV4 accept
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

В firewall панели провайдера B также разрешите:

- входящий UDP 51821 **от публичного IPv4 A**;
- ваш SSH-порт для административного доступа;
- исходящий трафик в интернет (он обычно уже разрешён).

Порт 51820 и порт панели 8080 на B открывать не нужно. Правило внутри Linux не отменяет блокировку в firewall провайдера.

## 6. Настроить автозапуск и запустить B

Создайте `/etc/systemd/system/wg-quick@wg1.service.d/firewall.conf` (сначала каталог `mkdir -p /etc/systemd/system/wg-quick@wg1.service.d`):

```ini
[Unit]
Requires=nftables.service
After=nftables.service
```

Проверьте конфиг и выполните команды последовательно. При ошибке остановитесь; не переходите к следующей команде:

```bash
nft -c -f /etc/nftables.conf
nft -f /etc/nftables.conf
systemctl enable --now nftables
systemctl daemon-reload
systemctl enable --now wg-quick@wg1
```

Явный `nft -f` применяет файл даже если служба nftables уже была активна. Сохраняйте текущую SSH-сессию и проверьте вход второй сессией после применения firewall.

## 7. Указать B на сервере A

В wg1.conf на A должны быть соответствующие значения:

```ini
[Peer]
PublicKey = <B_PUBLIC_KEY>
PresharedKey = <AB_PRESHARED_KEY>
Endpoint = <B_PUBLIC_IPV4>:51821
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
```

Это только секция Peer, а не весь конфиг A. Полный конфиг и обязательное правило fail-closed на A находятся в [базовых конфигурациях](BASE_CONFIGS_RU.md). Затем запустите настроенный wg1 на A. Пока A не настроен, отсутствие handshake на B ожидаемо.

## 8. Проверить результат

На B:

```bash
systemctl is-active nftables wg-quick@wg1
wg show wg1
ip -4 route get 10.10.0.2
sysctl net.ipv4.ip_forward
```

Ожидаются активные службы, свежий handshake после запуска A, маршрут к 10.10.0.2 через wg1 и ip_forward=1. Обычный `wg show` скрывает секретные ключи; не публикуйте вывод `wg show all dump`.

После включения клиента направьте запрос к зарубежному IPv4 через VPN. Например, `curl -4 https://ifconfig.me` на клиенте должен показать публичный IP B, если текущий IP этого сервиса относится к зарубежному маршруту. Такой запрос на самом A не проверяет клиентскую маршрутизацию, а один сайт не проверяет весь split-routing.

Если handshake отсутствует: проверьте ключи/PSK, Endpoint A, входящий UDP 51821 и адрес A в обоих firewall. Если handshake есть, но интернета нет: проверьте ip_forward, WAN-интерфейс, NAT, AllowedIPs на B и правила маршрутизации A. Логи: `journalctl -u wg-quick@wg1 -n 50 --no-pager`.

Реальный прогон этой инструкции на двух VPS ещё не выполнен. Полная последовательность и тест fail-closed: [INSTALL_RU.md](INSTALL_RU.md).
