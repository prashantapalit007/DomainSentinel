#!/bin/sh
# First-run setup: rndc key, empty policy zones, permissions. Then start named.
set -e
DATA=/var/lib/dnsfw
mkdir -p "$DATA/keys" "$DATA/zones" "$DATA/logs"

[ -f "$DATA/keys/rndc.key" ] || rndc-confgen -a -c "$DATA/keys/rndc.key"

for zone in allow block; do
    file="$DATA/zones/db.rpz.$zone"
    [ -f "$file" ] || printf '$TTL 60\n@ IN SOA localhost. admin.localhost. 1 3600 600 86400 60\n@ IN NS localhost.\n' > "$file"
done

chown -R bind:bind "$DATA"
chmod 640 "$DATA/keys/rndc.key"
mkdir -p /run/named && chown bind:bind /run/named /var/cache/bind

exec named -f -u bind -c /etc/bind/named.conf
