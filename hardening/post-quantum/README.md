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

## Service coverage (2026-12-28)

The default policy enables hybrid post-quantum key exchange wherever the service
and its TLS library support it, while retaining classical compatibility. This
is not PQ-only enforcement: an older peer can still negotiate classical TLS.
Run a complete Arch upgrade before rerunning the relevant setup scripts; an
updated `openssl` CLI alone does not upgrade a bundled or separately linked TLS
library. Existing running services must be restarted to load new libraries.

| Service | Generated policy and verification boundary |
| --- | --- |
| SSH, including SSH-based Git/transfers | Supported ML-KEM/X25519 and SNTRUP/X25519 exchanges first. `-q` requires a hybrid exchange. Per-user SSH overrides still need review. |
| nginx; Node.js, React and WordPress vhosts | Linked OpenSSL defaults allow hybrid TLS 1.3; shared nginx `--require-pq` enforces X25519MLKEM768. Check each vhost for overrides. |
| PostgreSQL | On 18+ with `ssl_groups` and detected OpenSSL support, explicitly prefer `X25519MLKEM768:X25519:prime256v1`. Older builds warn and keep native settings; they are not reported as PQ-enabled. |
| Postfix SMTP client and server | 3.10 clears both legacy group lists so OpenSSL selects its modern defaults. 3.11+ retains the native PQ-aware defaults, including its SMTP compatibility handling. Earlier versions warn that an upgrade is needed. OpenSSL 3.5+ is required for its built-in hybrid groups. |
| Dovecot IMAP | Explicitly empty `ssl_curve_list` retains OpenSSL defaults for inbound and outbound TLS. |
| MariaDB | TLS 1.3 is enabled and no classical group override is imposed. A supporting OpenSSL build and connector are needed; other TLS backends must be tested separately. |
| Squid | Remove the single-curve prefix from `tls-dh`, retaining DH parameters while allowing modern OpenSSL group defaults. Verify both the browser-to-proxy and proxy-to-origin legs when using SSL bump. Tunnels negotiate end-to-end between client and origin. |
| Node.js/OpenClaw outbound HTTPS, curl and package downloads | No classical group override is added. Negotiation depends on the runtime's actual TLS library, application overrides and destination. |
| DNS-over-TLS and Chrony NTS | Keep their library policy. These cannot be declared PQ-enabled from `DNSOverTLS=yes` or `nts`: the backend, its effective group list and the upstream all matter. See the GnuTLS note below. |
| WireGuard | Each peer already gets a random preshared key. This is symmetric protection, not ML-KEM negotiation. |
| LUKS/Borg and stored mail | Keep their established symmetric encryption formats. A TLS group setting does not migrate stored-data formats or key wrapping. |

PostgreSQL's native group list is classical even with a newer OpenSSL, which is
why an explicit supported group list is necessary. Postfix has different
behavior before and after 3.11; blindly applying one static list would override
newer upstream defaults. See [PostgreSQL TLS settings](https://www.postgresql.org/docs/18/runtime-config-connection.html#GUC-SSL-GROUPS),
[Postfix 3.10](https://www.postfix.org/announcements/postfix-3.10.0.html), and
[Postfix 3.11](https://www.postfix.org/announcements/postfix-3.11.0.html).
Dovecot documents the empty-list behavior in its
[TLS settings](https://doc.dovecot.org/main/core/config/dict.html#ssl_curve_list).
Squid's [group configuration implementation](https://github.com/squid-cache/squid/blob/v7/src/security/ServerOptions.cc)
shows why specifying a single ECDH curve suppresses the library's other groups.

### Verify deployed service handshakes

Use the real hostname covered by the certificate, with a trusted CA or an
explicit `-CAfile /path/to/your-ca.pem`. These checks verify transport only; they
do not log into a database or mailbox. A successful session must report the
hybrid group **and** successful certificate verification.

```bash
openssl s_client -connect db.example.com:5432 -starttls postgres \
    -servername db.example.com -verify_hostname db.example.com -verify_return_error \
    -tls1_3 -groups X25519MLKEM768 -brief </dev/null

openssl s_client -connect db.example.com:3306 -starttls mysql \
    -servername db.example.com -verify_hostname db.example.com -verify_return_error \
    -tls1_3 -groups X25519MLKEM768 -brief </dev/null

openssl s_client -connect mail.example.com:25 -starttls smtp \
    -servername mail.example.com -verify_hostname mail.example.com -verify_return_error \
    -tls1_3 -groups X25519MLKEM768 -brief </dev/null

openssl s_client -connect mail.example.com:993 \
    -servername mail.example.com -verify_hostname mail.example.com -verify_return_error \
    -tls1_3 -groups X25519MLKEM768 -brief </dev/null
```

Also repeat without `-groups` to observe normal negotiation, and with
`-groups X25519` to confirm the intended compatibility fallback. For outbound
SMTP, use `posttls-finger` and inspect the logged negotiated group against a
known supporting destination. A database query reporting only `TLSv1.3` or an
AES cipher does not establish that hybrid key exchange was used.

### GnuTLS and authentication limits

GnuTLS builds can support hybrid groups without including them in `NORMAL`.
Inspect the effective priority list with `gnutls-cli --priority NORMAL --list`;
do not treat the existence of an algorithm in `gnutls-cli --list` as proof that
Chrony or the DNS client uses it. Chrony restricts NTS to TLS 1.3 but uses its
backend's priority policy. There is no portable Chrony configuration directive
that turns on ML-KEM across GnuTLS and OpenSSL builds. This repository does not
replace system-wide GnuTLS/OpenSSL policy, install experimental providers, or
silently switch DNS/NTS implementations. Deployments using a GnuTLS build whose
default groups omit hybrid PQ need an explicitly managed library policy and
handshake verification. See [GnuTLS priority policy](https://gnutls.org/manual/html_node/Overriding-the-default-priority-string.html)
and [Chrony's GnuTLS configuration](https://github.com/mlichvar/chrony/blob/master/tls_gnutls.c).

Standard SSH identities, public TLS certificates, DKIM, DNSSEC, Secure Boot and
TPM signatures remain subject to their own protocol and trust-chain support.
They are not automatically converted to post-quantum signatures by these
transport changes.

### Reproduce the service transport tests

The optional integration fixture starts disposable PostgreSQL, Postfix, Squid,
MariaDB and Dovecot instances. It checks certificate verification, forced hybrid
negotiation, normal client negotiation, classical TLS 1.3 fallback, and Squid's
TLS 1.2 compatibility. It modifies mail configuration **inside the disposable
container**; it refuses to run without an explicit container-test opt-in.
Run from the repository root:

```bash
podman run --rm --network=private --shm-size=256m \
    -e AAL_PQ_TEST_CONTAINER=1 -e LC_ALL=C \
    -v "$PWD:/work:ro" -w /work docker.io/library/alpine:3.23 \
    sh -c 'apk add --no-cache bash coreutils gawk grep sed openssl util-linux iproute2 postgresql18 postgresql18-client postfix dovecot squid mariadb mariadb-client && bash tests/integration/pq-services.sh'
```

This verifies the generated group policies against real TLS implementations,
not a complete Arch installation or application login. It does not establish
PQ support in an external CDN, mail relay, database connector or NTS provider.
The regular `bash tests/run-tests.sh` suite tests capability detection, old
versions, failed queries and template wiring without starting these services.

## Remaining deployment checks and limits

- **Authentication:** hybrid KEX does not replace SSH host/user signatures, TLS
  certificate signatures, Secure Boot keys or TPM trust. Do not advertise this
  configuration as end-to-end post-quantum authentication.
- **Other TLS services:** use the service coverage table above and verify each
  endpoint before claiming PQ coverage. TLS 1.2 does not provide these hybrid
  TLS 1.3 exchanges. No global `openssl.cnf` override or third-party provider is
  installed.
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

## Validation of the additional service policies

All 14 regression suites passed. The host's two nginx checks were skipped
because nginx is absent; both passed in the isolated container. ShellCheck
passed for all changed shell scripts. The optional integration fixture passed
certificate-verified hybrid, default-client and classical fallback handshakes
against PostgreSQL 18.7, Postfix 3.10.15, Squid 7.6, MariaDB and Dovecot 2.4.5
using OpenSSL 3.5.10. Squid's TLS 1.2 fallback also passed. These are container
fixture results, not claims about any deployed server.

## Validation of the initial SSH/nginx change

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
