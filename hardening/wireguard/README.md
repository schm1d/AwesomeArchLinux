# WireGuard VPN Server Setup for Arch Linux

Automated WireGuard VPN server provisioning with hardened defaults, nftables integration, pre-shared keys for quantum resistance, and QR code generation for mobile clients.

## Quick Start

```bash
# Default setup: 1 client, port 51820, subnet 10.0.0.0/24, Quad9 DNS
sudo ./wireguard.sh

# Custom setup: 5 clients, custom port and subnet
sudo ./wireguard.sh -p 443 -s 172.16.0.0/24 -n 5 -c phone

# Use Cloudflare DNS instead of Quad9
sudo ./wireguard.sh -d 1.1.1.1,1.0.0.1

# The server's own network already uses 10.0.0.0/24: pick another VPN subnet
sudo ./wireguard.sh -s 10.66.66.0/24

# Do not let the clients' IPv6 traffic bypass the IPv4-only tunnel
sudo ./wireguard.sh --block-ipv6
```

## Usage

```
sudo ./wireguard.sh [-p PORT] [-s SUBNET] [-c CLIENT_NAME] [-n NUM_CLIENTS] [-d DNS] [-e ENDPOINT] [--add-client NAME] [--block-ipv6] [--force] [-h]
```

| Flag | Default | Description |
|------|---------|-------------|
| `-p PORT` | `51820` | WireGuard listen port (UDP) |
| `-s SUBNET` | `10.0.0.0/24` | VPN subnet in IPv4 CIDR notation (`/8`–`/30`). Must not overlap any network the server is attached to or has a route for; the script checks this and stops before changing anything |
| `-c CLIENT_NAME` | `client` | Base name for client config files |
| `-n NUM_CLIENTS` | `1` | Number of client configs to generate |
| `-d DNS` | `9.9.9.9,149.112.112.112` | Comma-separated DNS server IPs pushed to clients (Quad9; inherited from existing clients on `--add-client` unless `-d` is passed) |
| `-e ENDPOINT` | auto-detected | Public IPv4 or DNS hostname written to client `Endpoint` (inherited from existing clients on `--add-client` unless `-e` is passed) |
| `--add-client NAME` | | Safely add one new peer to an existing `wg0.conf` and live-sync `wg0` |
| `--block-ipv6` | off | Write `AllowedIPs = 0.0.0.0/0, ::/0` into the client configs so IPv6 is sent into the tunnel and dropped there instead of bypassing the VPN (inherited from existing clients on `--add-client`) |
| `--force` | off | Back up existing `wg0.conf` and allow overwriting existing client keys/configs |
| `-h` | | Show help |

## What the Script Does

1. **Installs packages** -- `wireguard-tools`, `qrencode`, and `nftables` via pacman
2. **Enables IPv4 forwarding** -- writes `/etc/sysctl.d/99-wireguard.conf` with `net.ipv4.ip_forward=1`
3. **Generates server keys** -- private and public keys in `/etc/wireguard/`
4. **Creates server config** -- `/etc/wireguard/wg0.conf` without lifecycle firewall side effects
5. **Generates client configs** -- each with its own private key, public key, and pre-shared key
6. **Adds clients as peers** -- `[Peer]` sections appended to `wg0.conf`
7. **Sets strict permissions** -- `600` on all keys and configs, `root:root` ownership
8. **Integrates nftables rules** -- inserts a marked block into `/etc/nftables.conf`, validates it, and updates only WireGuard-owned live rules
9. **Enables the service** -- `wg-quick@wg0` enabled and started via systemd
10. **Displays QR codes** -- scannable from the WireGuard mobile app

### VPN subnet must be unused on the server

`wg-quick` routes the whole VPN subnet through `wg0`. If the server's LAN, a second interface, a container bridge or a static route uses an overlapping range (10.0.0.0/24 is a common LAN and cloud-VPC range), bringing the tunnel up would send replies for that network into the tunnel: the server loses its LAN and the SSH session that started the script. The script therefore compares the subnet with every IPv4 address and route of the host (apart from `wg0` itself) and exits with the conflicting entry before installing or changing anything. Choose a free private range with `-s`.

## File Layout

```
/etc/wireguard/
  wg0.conf                  # Server config (Interface + Peers)
  server_private.key
  server_public.key
  client_private.key         # Per-client key files
  client_public.key
  client_preshared.key
  clients/
    client.conf              # Client tunnel config (ready to import)
    client2.conf
    ...

/etc/sysctl.d/
  99-wireguard.conf          # IP forwarding settings
```

## Adding More Clients

After the initial setup, add a new client without restarting `wg0` or touching existing peers:

```bash
sudo ./wireguard.sh --add-client tablet
```

Or add clients manually:

```bash
# Generate keys
wg genkey | tee /etc/wireguard/newclient_private.key | wg pubkey > /etc/wireguard/newclient_public.key
wg genpsk > /etc/wireguard/newclient_preshared.key
chmod 600 /etc/wireguard/newclient_*.key

# Determine the next available IP in your subnet
# (check existing peers in wg0.conf to avoid conflicts)
CLIENT_IP="10.0.0.5"

# Read keys
CLIENT_PRIVKEY=$(cat /etc/wireguard/newclient_private.key)
CLIENT_PUBKEY=$(cat /etc/wireguard/newclient_public.key)
PSK=$(cat /etc/wireguard/newclient_preshared.key)
SERVER_PUBKEY=$(cat /etc/wireguard/server_public.key)

# Add peer to server config
cat >> /etc/wireguard/wg0.conf <<EOF

# Peer: newclient
[Peer]
PublicKey = $CLIENT_PUBKEY
PresharedKey = $PSK
AllowedIPs = ${CLIENT_IP}/32
EOF

# Create client config
cat > /etc/wireguard/clients/newclient.conf <<EOF
[Interface]
Address = ${CLIENT_IP}/32
PrivateKey = $CLIENT_PRIVKEY
DNS = 9.9.9.9,149.112.112.112

[Peer]
PublicKey = $SERVER_PUBKEY
PresharedKey = $PSK
Endpoint = YOUR_SERVER_IP:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF

chmod 600 /etc/wireguard/clients/newclient.conf

# Reload WireGuard (no downtime for existing peers)
wg syncconf wg0 <(wg-quick strip wg0)

# Generate QR code
qrencode -t ansiutf8 < /etc/wireguard/clients/newclient.conf
```

## Revoking Clients

To revoke a client's access:

```bash
# 1. Remove the [Peer] section from wg0.conf
#    Find and delete the block matching the client's PublicKey.
#    You can identify the client by their public key or comment.

# 2. Reload the running config without restarting
wg syncconf wg0 <(wg-quick strip wg0)

# 3. Remove client files (optional but recommended)
rm /etc/wireguard/clients/clientname.conf
rm /etc/wireguard/clientname_private.key
rm /etc/wireguard/clientname_public.key
rm /etc/wireguard/clientname_preshared.key

# 4. Verify the peer is gone
wg show wg0
```

**Note:** Since WireGuard uses public-key authentication, removing the `[Peer]` entry from the server config is sufficient to deny access. The client will no longer be able to complete the handshake.

## nftables Integration

The script updates one marked `wireguard` block in `/etc/nftables.conf`, validates the complete candidate ruleset, and then applies the equivalent live changes without flushing unrelated state. Input and forwarding accepts are inserted into the installer's existing default-deny chains, so a second policy-accept base chain cannot be overruled by the original drop chain. NAT exists once in the dedicated `ip wireguard_nat` table; `wg0.conf` contains no duplicate `PostUp`/`PostDown` rules.

### Equivalent rules for a custom nftables manager

If you manage nftables differently, here are the equivalent manual rules (replace `eth0` with your interface and `51820` with your port):

```bash
# Allow WireGuard UDP port
nft insert rule inet filter input ct state new udp dport 51820 accept

# Allow forwarding for wg0
nft insert rule inet filter forward iifname "wg0" accept
nft insert rule inet filter forward oifname "wg0" ct state established,related accept

# NAT masquerade
nft add table ip nat
nft add chain ip nat postrouting { type nat hook postrouting priority 100 \; }
nft add rule ip nat postrouting ip saddr 10.0.0.0/24 oifname "eth0" masquerade
```

## Mobile Setup (iOS / Android)

### Using QR Code (Recommended)

1. Install the **WireGuard** app from the App Store or Play Store.
2. Open the app and tap **+** (Add a tunnel).
3. Select **Create from QR code**.
4. Scan the QR code displayed by the setup script.
5. Name the tunnel (e.g., "Home VPN") and activate it.

### Using Config File

1. Securely transfer the `.conf` file to your device:
   - `scp /etc/wireguard/clients/client.conf user@phone:/tmp/` (then AirDrop/share)
   - Or use a temporary secure sharing method
2. Open the WireGuard app.
3. Tap **+** > **Import from file or archive**.
4. Select the `.conf` file.
5. Activate the tunnel.

### Verifying the Connection

After activating the tunnel on your device:

```bash
# On the server, check the peer's latest handshake
wg show wg0

# You should see a recent handshake timestamp and transfer data
# for the connected client
```

On the client device, visit [https://www.dnsleaktest.com](https://www.dnsleaktest.com) to verify:
- Your IP shows as the server's public IP
- DNS queries go through the configured DNS servers (Quad9 by default)

## Split Tunnel Configuration

The generated tunnel is IPv4-only, and the default client config routes **all IPv4 traffic** through it (`AllowedIPs = 0.0.0.0/0`). To route only specific subnets, edit the client config:

```ini
[Peer]
# Only route the VPN subnet and a specific remote network
AllowedIPs = 10.0.0.0/24, 192.168.1.0/24
```

This is useful when you only need access to resources on the VPN network without routing all internet traffic through the server.

## IPv6 Leak

With the default `AllowedIPs = 0.0.0.0/0` the client's IPv6 traffic does **not** enter the tunnel. On a client network that provides IPv6 (most mobile carriers and many home ISPs), dual-stack sites are reached directly over IPv6: the site sees the client's real IPv6 address and the traffic is not protected by the VPN. An IPv4-only check such as "what is my IP" does not reveal this; test with a dual-stack leak test.

`--block-ipv6` writes `AllowedIPs = 0.0.0.0/0, ::/0` instead. The client then routes IPv6 into the tunnel, where the server (which has no IPv6 inside the tunnel) discards it, so applications fall back to IPv4 through the VPN. Trade-offs:

- Applications without Happy Eyeballs may wait for a timeout before they fall back to IPv4.
- A Linux client with IPv6 disabled by sysctl (`net.ipv6.conf.all.disable_ipv6 = 1`) cannot install the `::/0` route, and `wg-quick up` fails. Such a client has no IPv6 to leak; give it a config without `::/0`.

To switch existing clients, edit `AllowedIPs` in their configs (the server side needs no change), or regenerate them with `--force --block-ipv6`. Alternatively, disable IPv6 on the client while the tunnel is up.

## Troubleshooting

| Problem | Solution |
|---------|----------|
| Handshake never completes | Check that UDP port is open and forwarded. Verify `Endpoint` IP is correct. |
| Connected but no internet | Verify IP forwarding: `sysctl net.ipv4.ip_forward`. Check NAT rules: `nft list ruleset`. |
| DNS not resolving | Ensure the `DNS` line in client config is correct. Try `1.1.1.1` to rule out Quad9 issues. |
| `wg-quick` fails to start | Check `journalctl -xeu wg-quick@wg0`. Common cause: syntax error in `wg0.conf`. |
| "Address already in use" | Another WireGuard instance is running. Stop it: `systemctl stop wg-quick@wg0`. |
| `VPN subnet ... overlaps ...` | The subnet is in use on the server (LAN, container bridge, static route). Re-run with `-s <unused range>`. |
| Real IPv6 address visible while connected | The tunnel is IPv4-only; see "IPv6 Leak" and use `--block-ipv6`. |
| Slow performance | Try a different port (some ISPs throttle UDP 51820). Use `-p 443` for better results. |

## Security Notes

- **Pre-shared keys** are generated for every client, providing an additional layer of symmetric encryption on top of the Curve25519 key exchange. This is additional symmetric protection, not an ML-KEM handshake or post-quantum identity authentication. Transfer each configuration/PSK through an independently trusted secure channel: sending it over a classical-only connection does not provide independent protection for that transfer. See the [post-quantum guide](../post-quantum/README.md).
- All key files and configs are set to mode `600` (owner read/write only) with `root:root` ownership.
- `SaveConfig = false` prevents WireGuard from overwriting your carefully crafted config on shutdown.
- Firewall and NAT rules are persistent and owned by the marked WireGuard block in `/etc/nftables.conf`.
- **Never transmit private keys or config files over unencrypted channels.** Use QR codes, `scp`, or another encrypted method.

## References

- [WireGuard conceptual overview](https://www.wireguard.com/)
- [WireGuard quick start](https://www.wireguard.com/quickstart/)
- [WireGuard protocol and cryptography](https://www.wireguard.com/protocol/)
- [WireGuard technical whitepaper](https://www.wireguard.com/papers/wireguard.pdf)
- [`wg(8)`](https://man.archlinux.org/man/wg.8.en)
- [`wg-quick(8)`](https://man.archlinux.org/man/wg-quick.8.en)
- [WireGuard — ArchWiki](https://wiki.archlinux.org/title/WireGuard)
- [nftables NAT documentation](https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_%28NAT%29)
