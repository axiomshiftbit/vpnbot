#!/bin/sh
# Адрес сервера для make: он попадает в Endpoint клиентов без домена. За NAT 1:1
# первый адрес хоста частный — тогда спрашиваем внешний, как scripts/compose_up.sh.
ip=$(hostname -I | awk '{print $1}')
if printf '%s\n' "$ip" | grep -qE '^(10|192\.168|172\.(1[6-9]|2[0-9]|3[01])|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7]))\.'; then
    wan=$(curl -fsS --max-time 5 https://ipinfo.io/ip 2>/dev/null | grep -xE '[0-9]+(\.[0-9]+){3}')
    ip=${wan:-$ip}
fi
echo "$ip"
