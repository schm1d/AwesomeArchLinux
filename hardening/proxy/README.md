# Hardened Transparent Proxy

Installs and configures a hardened [Squid](http://www.squid-cache.org/) transparent proxy on Arch Linux with domain blocklists, optional SSL bump (HTTPS inspection), and optional DNS filtering.

## Quick Start

```bash
# Basic transparent HTTP proxy
sudo ./proxy.sh -n 192.168.1.0/24

# Full setup: SSL bump + DNS filtering + larger cache
sudo ./proxy.sh -n 10.0.0.0/8 -c 20000 --ssl-bump --dns-filter

# Preview planned configuration and firewall rules without modifying the system
sudo ./proxy.sh -n 192.168.1.0/24 --dry-run
```

### Prerequisites

1. **Arch Linux** with root access
2. **Gateway position** — clients must route through this host
3. **nftables** for transparent interception

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `-n CIDR` | LAN network CIDR | *required* |
| `-p PORT` | HTTP intercept port (decimal; a leading zero is ignored) | `3128` |
| `-P PORT` | HTTPS intercept port (decimal; a leading zero is ignored) | `3129` |
| `-c SIZE_MB` | Disk cache size in MB | `10000` |
| `-e EMAIL` | Admin email | `admin@hostname` |
| `--ssl-bump` | Enable HTTPS interception (peek-and-splice) | |
| `--dns-filter` | Enable DNS-level blocking of the same blocklists via dnsmasq | |
| `--dry-run` | Preview planned configuration and firewall rules without modifying the system | |
| `-h` | Show help | |

## Architecture

```
     Clients (192.168.1.0/24)
              │
     ┌────────┴────────┐
     │  nftables NAT   │──── REDIRECT port 80 → 3128
     │  (prerouting)   │     REDIRECT port 443 → 3129 (if --ssl-bump)
     └────────┬────────┘
              │
     ┌────────┴────────┐         ┌──────────────┐
     │  Squid Proxy    │────────►│  Blocklists   │
     │  (intercept)    │         │  ads/malware  │
     └────────┬────────┘         └──────────────┘
              │
     ┌────────┴────────┐         ┌──────────────┐
     │  SSL Bump       │         │  DNS Filter   │
     │  peek-and-      │         │  (dnsmasq)    │
     │  splice         │         └──────────────┘
     └────────┬────────┘
              │
         Origin Servers

     Source scope: only the configured LAN reaches intercept ports
```

## What It Does

### Transparent Interception

Traffic from the configured network is transparently redirected to Squid via nftables REDIRECT rules. No client-side proxy configuration is needed — clients just need to route through this host.

| Component | Detail |
|-----------|--------|
| **nftables table** | `ip squid_proxy` with source-scoped prerouting REDIRECT |
| **Input filter** | Only the configured LAN CIDR (`/1`–`/32`) may reach Squid intercept ports (and port 53 when `--dns-filter` is enabled) |
| **Loopback port** | `127.0.0.1:3127` (`3126` if `3127` is used for interception) — forward-proxy & `squid-internal-mgr` port required by Squid 7+ |
| **HTTP** | Port 80 → `$HTTP_PORT` (intercept mode) |
| **HTTPS** | Port 443 → `$HTTPS_PORT` (if `--ssl-bump`) |
| **sysctl** | `ip_forward=1`, `route_localnet=0` via `/etc/sysctl.d/99-z-squid-proxy.conf` |

> **Gateway forwarding note:** This script redirects TCP port 80 (and TCP port 443 with `--ssl-bump`) into Squid on the local host. Non-intercepted routed traffic (such as TCP 443 without `--ssl-bump`, QUIC/UDP 443, NTP, or client DNS when `--dns-filter` is off) is governed by the host's `inet filter forward` chain and outbound NAT masquerade rules, which default to drop on the hardened base ruleset until explicitly permitted for your LAN/WAN interfaces.

### Security Hardening

| Feature | Setting | Purpose |
|---------|---------|---------|
| **Via header** | `off` | Hide proxy presence |
| **X-Forwarded-For** | `delete` | Don't expose client IPs |
| **Server header** | Stripped | Don't reveal origin server |
| **X-Cache headers** | Stripped | Don't leak cache internals |
| **Version string** | Suppressed | Don't reveal Squid version |
| **CONNECT** | SSL ports only | Block tunneling to arbitrary ports |
| **Unsafe ports** | Denied | Only allow standard ports |
| **Conn limit** | 64/IP | Prevent resource exhaustion |
| **Delay pools** | 10 MB/s per client | Rate limiting |
| **Query strings** | Stripped from logs | Log privacy |

### Domain Blocklists

- **`ads.txt` — ads, malware, tracking**: [StevenBlack unified hosts](https://github.com/StevenBlack/hosts) (100K+ domains)
- **`malware.txt` — the unified list plus fake news, gambling and adult content**: StevenBlack `alternates/fakenews-gambling-porn`. The file name is historical; this list is a content filter, not a malware feed, so gambling and adult sites are blocked for every client as well
- **Choosing other lists**: the updater reads `AAL_ADS_BLOCKLIST_URL` and `AAL_MALWARE_BLOCKLIST_URL` (any hosts-format list). For example, to block fake news only, without the gambling and adult categories:
  ```bash
  sudo AAL_MALWARE_BLOCKLIST_URL=https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews/hosts ./proxy.sh -n 192.168.1.0/24
  sudo systemctl edit squid-blocklist-update.service   # add the same value as [Service] Environment=AAL_MALWARE_BLOCKLIST_URL=... for the daily timer
  ```
- **Whitelist**: Custom destination overrides, evaluated only after the client matches the trusted LAN or localhost ACL
- **Auto-update**: systemd timer runs daily at 03:00 using `/usr/local/bin/awesome-squid-blocklist-update`
- **Failure safety**: both downloads are staged and size-checked before any Squid or dnsmasq list is replaced; parse or reload failure restores the previous files, reapplies them to the daemons, and fails the unit visibly

### SSL Bump (Optional)

When `--ssl-bump` is enabled:

- **Peek-and-splice mode**: Reads the SNI (server name) from the TLS ClientHello, then splices (passes through) by default — no decryption
- **Selective bumping**: Can be configured to decrypt specific domains for inspection
- **Dynamic certs**: Generates certificates on-the-fly signed by the proxy CA
- **TLS 1.2+**: Outbound connections use ECDHE/AEAD ciphers only
- **CA cert**: Must be deployed to client trust stores

### DNS Filtering (Optional)

When `--dns-filter` is enabled:

- **dnsmasq** provides DNS-level blocking using the same blocklists (`conf-dir=/etc/dnsmasq.d/,*.conf`, `no-resolv`)
- Blocks domains at the DNS layer before HTTP requests are made
- Upstream resolvers: Quad9 (`9.9.9.9` and `149.112.112.112`)
- Handles systemd-resolved conflict automatically: the stub listener is disabled through `/etc/systemd/resolved.conf.d/disable-stub.conf` so dnsmasq can bind port 53
- systemd hardening applied to dnsmasq (`/run/dnsmasq/dnsmasq.pid` under `ProtectSystem=strict`). The capability set keeps `CAP_NET_RAW`, which dnsmasq requires at start-up when it runs with `--enable-dbus`
- dnsmasq is restarted on every run, so configuration changes apply to an instance that is already running. If it does not start, the script re-enables the resolved stub listener (so the host keeps resolving names) and stops with an error
- Re-running the script **without** `--dns-filter` removes the filter again: the two `proxy-*.conf` files and the dnsmasq hardening drop-in are deleted, dnsmasq is stopped and disabled when nothing else is configured in `/etc/dnsmasq.d`, and the resolved stub listener is re-enabled

### Cache

| Setting | Value | Purpose |
|---------|-------|---------|
| **Store type** | `rock` | SSD-friendly (no directory churn) |
| **Disk cache** | Configurable (default 10 GB) | Main object store |
| **Memory cache** | 256 MB | Hot objects |
| **Max object** | 256 MB | Large file caching |
| **Collapsed forwarding** | On | Deduplicates concurrent requests |
| **Refresh patterns** | Standard | FTP, dynamic, static content |

### systemd Hardening

- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`
- `ProtectKernel{Tunables,Modules,Logs}=yes`
- `LockPersonality=yes`, `RestrictRealtime=yes`
- `CapabilityBoundingSet` limited to `CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_NET_ADMIN CAP_IPC_LOCK CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_CHOWN CAP_KILL` (no ambient capabilities)
- `LimitNOFILE=65536`
- `NoNewPrivileges=no` (required — Squid internally drops privileges)

## Post-Installation

### Client Setup

Clients need to use this host as their default gateway:

```bash
# On client (or configure via DHCP)
ip route add default via <proxy-host-ip>
```

Or configure your DHCP server to hand out this host's IP as the default gateway.

### Customize Blocklists

```bash
# Add domains to whitelist
echo ".example.com" >> /etc/squid/blocklists/whitelist.txt
squid -k reconfigure

# Add custom blocked domains
echo ".badsite.com" >> /etc/squid/blocklists/ads.txt
squid -k reconfigure
```

### Deploy SSL CA Certificate (if --ssl-bump)

Clients must trust the proxy CA to avoid certificate warnings:

```bash
# Linux clients
cp /etc/squid/ssl/squid-ca.pem /usr/local/share/ca-certificates/squid-proxy.crt
update-ca-trust

# Export for other platforms
# The CA cert is at: /etc/squid/ssl/squid-ca.pem
```

### Selective SSL Bumping

To decrypt specific domains, edit `squid.conf`:

```
# Before the "ssl_bump splice all" line, add:
acl bump_domains dstdomain .suspicious-site.org .inspect-this.com
ssl_bump bump bump_domains
```

Then `squid -k reconfigure`.

## Testing

### Verify Proxy is Working

```bash
# Direct forward-proxy test via loopback management port
curl -x http://127.0.0.1:3127 http://example.com

# Verify transparent interception (from a client on the LAN)
curl http://example.com   # Should work without proxy config

# Check a blocked domain
curl -x http://127.0.0.1:3127 http://ads.example.com
# Should return 403 Forbidden
```

### Monitor Traffic

```bash
# Watch access log
tail -f /var/log/squid/access.log

# Cache statistics (Squid 7+ internal manager via curl; squidclient was removed)
curl -fsS http://127.0.0.1:3127/squid-internal-mgr/info
curl -fsS http://127.0.0.1:3127/squid-internal-mgr/5min
curl -fsS http://127.0.0.1:3127/squid-internal-mgr/utilization

# Cache hit ratio
curl -fsS http://127.0.0.1:3127/squid-internal-mgr/info | grep "Hit Ratios"
```

### Verify nftables Rules

```bash
# View interception rules
nft list table ip squid_proxy
nft -a list chain inet filter input | grep awesome-squid
```

### Validate Configuration

```bash
squid -k parse      # Validate config syntax
squid -k check      # Full validation
```

## Troubleshooting

### Squid won't start

```bash
systemctl status squid
journalctl -u squid -e
squid -k parse    # Check for config errors

# If systemd hardening is too restrictive
systemctl revert squid
systemctl restart squid
```

### Client traffic is not intercepted

```bash
# Verify the client's source is inside the configured LAN CIDR and inspect rules
nft list table ip squid_proxy
nft -a list chain inet filter input | grep awesome-squid
```

### DNS not resolving (with --dns-filter)

```bash
# Check dnsmasq
systemctl status dnsmasq
journalctl -u dnsmasq -e

# Check if port 53 (UDP/TCP) is bound
ss -tulnp | grep ':53 '

# Test DNS directly
dig @127.0.0.1 example.com
```

### SSL bump certificate warnings

Ensure the CA cert is deployed to client trust stores. The CA cert is at `/etc/squid/ssl/squid-ca.pem`.

### Cache not working (all misses)

```bash
# Check cache directory permissions
ls -la /var/cache/squid/

# Re-initialize cache
systemctl stop squid
squid -z --foreground
chown -R proxy:proxy /var/cache/squid
rm -f /dev/shm/squid*.shm
systemctl start squid
```

## TPROXY Alternative

TPROXY preserves the original client source IP (the origin server sees the real client IP instead of the proxy's IP). See `/etc/squid/conf.d/tproxy-alternative.txt` for setup instructions.

## Generated Files

| Path | Description |
|------|-------------|
| `/etc/squid/squid.conf` | Main Squid configuration |
| `/etc/squid/blocklists/ads.txt` | Ads/tracking blocklist |
| `/etc/squid/blocklists/malware.txt` | Extended blocklist (unified list + fake news, gambling, adult content) |
| `/etc/squid/blocklists/whitelist.txt` | Custom whitelist |
| `/etc/squid/ssl/squid-ca.{pem,key}` | SSL bump CA (if enabled) |
| `/etc/squid/ssl/dhparam.pem` | DH parameters (if SSL bump) |
| `/etc/squid/conf.d/tproxy-alternative.txt` | TPROXY setup guide |
| `/etc/sysctl.d/99-z-squid-proxy.conf` | ip_forward override |
| `/etc/systemd/system/squid.service.d/hardening.conf` | systemd hardening |
| `/etc/systemd/system/squid-blocklist-update.{service,timer}` | Auto-update |
| `/etc/logrotate.d/squid` | Log rotation (14 days) |
| `/etc/dnsmasq.d/proxy-{blocklist,dns}.conf` | DNS filtering (if enabled) |
| `/etc/systemd/system/dnsmasq.service.d/hardening.conf` | dnsmasq hardening (if enabled) |
| `/etc/systemd/resolved.conf.d/disable-stub.conf` | Disables the systemd-resolved stub listener (if DNS filtering is enabled and resolved was using port 53) |

## Post-quantum transport

The SSL-bump listener retains DH parameters without pinning one ECDH curve. This allows a supporting OpenSSL to negotiate hybrid TLS 1.3. Verify the client-to-proxy and proxy-to-origin legs separately; the proxy's interception CA remains a conventional certificate authority. TLS tunnels use the client and origin's negotiated policy. See the [service coverage and verification guide](../post-quantum/README.md#service-coverage-2026-12-28).

## References

- [Squid Documentation](http://www.squid-cache.org/Doc/)
- [Squid Transparent Proxy](https://wiki.squid-cache.org/SquidFaq/InterceptionProxy)
- [Squid SSL Bump](https://wiki.squid-cache.org/Features/SslPeekAndSplice)
- [Squid configuration directive index](https://www.squid-cache.org/Doc/config/)
- [dnsmasq upstream manual](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html)
- [StevenBlack Hosts](https://github.com/StevenBlack/hosts)
- [nftables Wiki](https://wiki.nftables.org/)
- [Arch Wiki — Squid](https://wiki.archlinux.org/title/Squid)
- [Arch Wiki — dnsmasq](https://wiki.archlinux.org/title/Dnsmasq)
- [systemd service sandboxing](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
