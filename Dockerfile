FROM debian:bookworm-slim
LABEL org.opencontainers.image.title="dns-firewall" \
      org.opencontainers.image.description="BIND 9 RPZ DNS firewall with a Flask dashboard" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/S4shouraV/dns-firewall"
RUN apt-get update \
 && apt-get install -y --no-install-recommends bind9 bind9-utils bind9-dnsutils ca-certificates python3 python3-flask gunicorn \
 && rm -rf /var/lib/apt/lists/*
COPY bind/named.conf /etc/bind/named.conf
COPY bind/entrypoint.sh /entrypoint.sh
COPY dashboard /app
RUN chmod 755 /entrypoint.sh
