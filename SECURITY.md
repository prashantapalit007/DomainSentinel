# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |
| older | No |

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/S4shouraV/dns-firewall/security/advisories/new)
("Report a vulnerability" on the Security tab). Do not open a public issue.

Include: what the vulnerability is, how to reproduce it, the affected
component (BIND config, dashboard, compose setup) and any log evidence.
You will get an answer within a few days, and fixes will be released as soon
as practical, credited if you wish.

## Scope and hardening guidance

In scope: anything in this repository — the Flask dashboard (authentication,
CSRF, zone-file injection), the BIND configuration (recursion ACL, cache
poisoning, RPZ handling), the Docker setup and the supplied configs.

Not in scope, by design: DNS filtering can be bypassed with hard-coded IPs,
a different resolver or DoH. Blocking those paths is a network-firewall task;
the README's *Security notes* section covers it.

When deploying, follow the README's security notes: keep port 53 off the
internet, keep the dashboard on localhost or behind a TLS proxy, and set a
long `DASHBOARD_PASSWORD`.
