# Post-quantum configuration and hardening review

Repository configuration review, 2026-12-27. This covers the generated transport
policies, installer wiring, SSH client configuration and audit/CI gaps. It is
not a penetration test or a certification of a deployed host. No installer or
hardening script was applied to the development machine.

## Findings addressed

| Gap | Change |
| --- | --- |
| Fixed SSH lists excluded ML-KEM and kept older finite-field choices | Select supported hybrid exchanges through `ssh -Q kex`; prefer ML-KEM/X25519, then SNTRUP/X25519, with Curve25519 compatibility fallback |
| No way to require PQ agreement | Optional SSH `-q` / client `--require-pq`; nginx `--require-pq` |
| nginx's classical-only curve override disabled modern library defaults | Use `ssl_ecdh_curve auto`; OpenSSL 3.5+ defaults include hybrid PQ |
| Installer user configs could override the new system policy | Newly generated user configs inherit the system SSH KEX policy |
| Client config was replaced without parsing, and earlier wildcard settings could win | Private candidate, `ssh -G` validation, backup, atomic replacement and specific host first; create `.ssh` before key generation |
| Audit did not distinguish PQ availability from enforcement | Inspect effective `sshd -T`, report fallback and fail when that query fails; remove the “fully hardened” conclusion |
| Config-only changes could skip CI | Include `.conf`/`.modules` paths; set workflow token to read-only; exercise nginx TLS templates |

The existing kernel profiles, firewall ownership checks, SSH rollback, reviewed
AUR builds, audit rules and boot-profile separation remain useful layers. More
restrictive kernel switches are workload-dependent; the repository already has
an explicit strict profile rather than applying them universally.

## Apply and verify SSH

Keep an existing administrative session and console recovery access available.
Replace `alice` and the destination with your own values. Run from the checkout:

```bash
# Default compatibility policy; old classical peers can still connect.
sudo ./hardening/ssh/ssh.sh -u alice

# Test from each administrative client before requiring PQ on the server.
ssh -vv -o KexAlgorithms=mlkem768x25519-sha256 alice@server.example

# Optional: require a hybrid exchange for incoming and system-wide outgoing SSH.
sudo ./hardening/ssh/ssh.sh -u alice -q

sudo sshd -t
sudo sshd -T | grep -i '^kexalgorithms '
ssh -G server.example | grep -i '^kexalgorithms '
sudo ./utils/audit-check.sh --verbose
```

Use a supported SNTRUP hybrid for the connection test if the client predates
ML-KEM support. The helper refuses builds with no supported hybrid, including
when its capability query fails. The server and system client configuration are
parsed before the firewall/reload step. Client preferences determine the actual
negotiated SSH exchange: a PQ-first server list alone does not enforce PQ.
Read the `kex: algorithm:` line in `ssh -vv` output to verify the session.

The user-specific setup accepts `./hardening/ssh/ssh_client.sh --require-pq`
after editing its connection variables. Old per-user `KexAlgorithms` overrides
need review because they take precedence over `/etc/ssh/ssh_config`.
Rerunning without the strict flag restores the compatibility policy.
Rerun after OpenSSH upgrades to include newly available hybrid algorithms in
the generated allowlist.

## Apply and verify TLS

```bash
# Existing certificate and normal client compatibility:
sudo ./hardening/nginx/nginx.sh -d example.com --skip-certbot

# Optional: controlled clients only; requires nginx linked to a supporting library.
sudo ./hardening/nginx/nginx.sh -d example.com --skip-certbot --require-pq

nginx -V
sudo nginx -t
sudo nginx -T
openssl s_client -connect example.com:443 -servername example.com \
    -verify_hostname example.com -verify_return_error \
    -tls1_3 -groups X25519MLKEM768 -brief </dev/null
```

The last command needs a supporting OpenSSL client. Confirm that it reports
X25519MLKEM768 and successful certificate verification. An older `openssl`
executable does not establish what library nginx uses: inspect `nginx -V` and
the actual handshake. Standard public certificates are retained.

Strict mode writes TLS 1.3 and X25519MLKEM768 only; old clients fail to connect.
Test that a connection forced to `-tls1_3 -groups X25519` is rejected and that
TLS 1.2 is rejected. Unsupported configurations fail nginx validation and
restore the script's backed-up files. Rerun without `--require-pq` to restore
compatibility. Test every TLS listener and SNI name: existing vhosts, reverse
proxies, CDNs and load balancers can override or terminate this policy. React
and WordPress vhosts inherit it when using the common nginx hardening config;
standalone setups need separate verification.

## Remaining deployment checks and limits

- **Authentication:** hybrid KEX does not replace SSH host/user signatures, TLS
  certificate signatures, Secure Boot keys or TPM trust. Do not advertise this
  configuration as end-to-end post-quantum authentication.
- **Other TLS services:** mail, PostgreSQL, MariaDB, authenticated time and DNS
  use their own libraries and policies. No global `openssl.cnf` override or
  third-party provider is installed. Check each endpoint before claiming PQ
  coverage; TLS 1.2 does not provide these hybrid TLS 1.3 exchanges.
- **WireGuard:** the existing per-peer random PSKs add symmetric protection;
  they are not ML-KEM key exchange. Protect PSKs/config backups and distribute
  them through an independently trusted channel. Transporting a PSK over a
  classical-only connection does not give that transfer independent PQ protection.
- **Updates and recovery:** install Arch updates as a complete upgrade, keep
  off-machine recovery keys and backups, test restores, verify Secure Boot/TPM
  state after boot, and review AppArmor complain-mode findings. These operational
  checks cannot be established from repository settings alone.
- **Validation boundary:** `sshd -T`, `ssh -G` and `nginx -t` parse effective
  configuration but do not prove a new remote login or every application's
  compatibility. PQ hybrid handshakes are larger; test the real network path.

## References

- [OpenSSH post-quantum guidance](https://www.openssh.org/pq.html): hybrid key
  agreement support, defaults and the distinction from authentication.
- [OpenSSH server configuration](https://man.openbsd.org/sshd_config#KexAlgorithms):
  exchange policy and configuration precedence.
- [nginx TLS configuration](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve):
  `auto`, hybrid groups and linked-library behavior.
- [OpenSSL 3.5 TLS configuration](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/):
  hybrid groups and defaults.
- [WireGuard protocol documentation](https://www.wireguard.com/protocol/):
  optional preshared-key mixing.

## Validation for this change

- All 76 shell scripts passed `bash -n`; all 12 regression suites passed after
  updating the installer staging fixtures for the new helper. The host skipped
  its nginx parser test because nginx is absent; all four PQ tests passed in an
  isolated Alpine container with nginx installed.
- Live container handshakes verified X25519MLKEM768 in both modes. Compatibility
  mode accepted classical TLS 1.3 and TLS 1.2; PQ-only mode rejected both.
- Generated SSH server configurations passed parser checks in both modes.
- ShellCheck passed for the new security code. The repository-wide scan still
  reports existing overlapping GPU-selection patterns in `base/chroot.sh` and
  `mkdir -p -m` warnings in unrelated utilities/tests.

Run `bash tests/run-tests.sh` for regression checks. CI installs nginx and
OpenSSH so the TLS parser tests cannot silently skip there. These isolated
checks do not replace an Arch installation and remote-access acceptance test.
