#!/usr/bin/env bash

# =============================================================================
# Script:      mariadb.sh
# Description: Installs and hardens MariaDB on Arch Linux for production use,
#              targeting:
#                - Secure default configuration (no anonymous users, no test DB)
#                - Network hardening (local-only by default)
#                - Strict SQL mode and file access restrictions
#                - Optional TLS encryption
#                - systemd service hardening
#                - Slow query logging and log rotation
#
# Author:      Bruno Schmid @brulliant
# LinkedIn:    https://www.linkedin.com/in/schmidbruno/
#
# Usage:       sudo ./mariadb.sh [-p PORT] [--ssl] [--rotate-ssl]
#                                [--local-only | --no-local]
#                                [--rotate-root-password] [-h]
#
# Requirements:
#   - Arch Linux with pacman
#   - Root privileges
#
# What this script does:
#   1. Installs mariadb
#   2. Initializes the database (if not already initialized)
#   3. Runs security hardening (mysql_secure_installation equivalent)
#   4. Writes a hardened configuration file
#   5. Creates log and security directories
#   6. Generates self-signed SSL certificates (if --ssl)
#   7. Hardens file permissions
#   8. Applies systemd service hardening
#   9. Configures logrotate
#  10. Restarts and verifies MariaDB
# =============================================================================

set -euo pipefail
umask 022

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/nftables.sh
source "$SCRIPT_DIR/../lib/nftables.sh"
# shellcheck source=../lib/validation.sh
source "$SCRIPT_DIR/../lib/validation.sh"

# --- Colors ---
readonly C_BLUE='\033[1;34m'
readonly C_RED='\033[1;31m'
readonly C_GREEN='\033[1;32m'
readonly C_YELLOW='\033[1;33m'
readonly C_NC='\033[0m'

msg()  { printf "%b[+]%b %s\n" "$C_GREEN"  "$C_NC" "$1"; }
info() { printf "%b[*]%b %s\n" "$C_BLUE"   "$C_NC" "$1"; }
warn() { printf "%b[!]%b %s\n" "$C_YELLOW" "$C_NC" "$1"; }
err()  { printf "%b[!]%b %s\n" "$C_RED"    "$C_NC" "$1" >&2; exit 1; }

# --- Defaults ---
PORT=3306
ENABLE_SSL=false
ROTATE_SSL=false
LOCAL_ONLY=true
REMOTE_CIDR=""
ROTATE_ROOT_PASS=false
HARDENING_CONF="/etc/my.cnf.d/hardening.cnf"
ROOT_PASS_FILE="/root/.mariadb-root-pass"
LOGFILE="/var/log/mariadb-hardening-$(date +%Y%m%d-%H%M%S).log"

# --- Usage ---
usage() {
    cat <<EOF
Usage: sudo $0 [options]

Options:
  -p PORT                 MariaDB listen port (default: $PORT)
  --ssl                   Enable TLS (preserves existing certs; generates self-signed if absent)
  --rotate-ssl            Enable TLS and regenerate self-signed certificates even if present
  --local-only            Bind to 127.0.0.1 only (default: enabled)
  --no-local              Bind to 0.0.0.0 (requires --ssl and --allow-cidr)
  --allow-cidr CIDR       Allow only this IPv4 client network (remote mode only)
  --rotate-root-password  Generate a new MariaDB root password even if $ROOT_PASS_FILE exists
  -h, --help              Show this help

Examples:
  sudo $0                           # Defaults: port 3306, local-only
  sudo $0 -p 3307 --ssl             # Custom port with TLS
  sudo $0 --ssl --no-local --allow-cidr 192.0.2.0/24

Re-runs: stop mariadb.service first. The script refuses to run beside a live
server because it starts a temporary instance on the same data directory; it
starts MariaDB again when it finishes.
EOF
    exit 0
}

# --- Parse Arguments ---
while [[ $# -gt 0 ]]; do
    case "$1" in
        -p)
            [[ $# -ge 2 && -n "${2:-}" ]] || err "Option -p requires a port number"
            PORT="$2"
            shift 2
            ;;
        --ssl)                  ENABLE_SSL=true; shift ;;
        --rotate-ssl)           ENABLE_SSL=true; ROTATE_SSL=true; shift ;;
        --local-only)           LOCAL_ONLY=true; shift ;;
        --no-local)             LOCAL_ONLY=false; shift ;;
        --allow-cidr)
            [[ $# -ge 2 && -n "${2:-}" ]] || err "--allow-cidr requires an IPv4 network"
            REMOTE_CIDR="$2"; shift 2 ;;
        --rotate-root-password) ROTATE_ROOT_PASS=true; shift ;;
        -h|--help)              usage ;;
        *)                      err "Unknown option: $1" ;;
    esac
done

# --- Validate ---
[[ $(id -u) -eq 0 ]] || err "Must be run as root"

if ! [[ "$PORT" =~ ^[0-9]{1,5}$ ]] || (( 10#$PORT < 1 || 10#$PORT > 65535 )); then
    err "Invalid port: $PORT (must be 1-65535)"
fi
PORT=$((10#$PORT))

# Refuse unsafe remote mode before installing packages or touching data.
if [[ "$LOCAL_ONLY" == false ]]; then
    [[ "$ENABLE_SSL" == true ]] || err "--no-local requires --ssl"
    aal_valid_ipv4_network "$REMOTE_CIDR" || err "--no-local requires --allow-cidr with an explicit IPv4 network (/1 through /32, no host bits)"
    command -v nft >/dev/null || err "Remote mode requires nftables"
    [[ -f "${AAL_NFT_CONFIG:-/etc/nftables.conf}" ]] || err "Remote mode requires the installer's persistent nftables ruleset"
    grep -Eq '^[[:space:]]*flush[[:space:]]+ruleset([[:space:]]|$)' "${AAL_NFT_CONFIG:-/etc/nftables.conf}" || err "nftables.conf must own the complete ruleset (flush ruleset)"
    nft list chain inet filter input >/dev/null || err "Remote mode requires the inet filter input chain"
    nft -c -f "${AAL_NFT_CONFIG:-/etc/nftables.conf}" || err "Invalid persistent nftables ruleset"
elif [[ -n "$REMOTE_CIDR" ]]; then
    err "--allow-cidr requires --no-local"
fi

configure_mariadb_firewall() {
    local transaction handle comment
    if [[ "$LOCAL_ONLY" == true ]]; then
        if [[ -f "${AAL_NFT_CONFIG:-/etc/nftables.conf}" ]] && command -v nft >/dev/null; then
            local block
            for block in mariadb-remote-access mariadb-remote-guard; do
                if grep -qFx "# BEGIN AwesomeArchLinux: $block" "${AAL_NFT_CONFIG:-/etc/nftables.conf}"; then
                    aal_nft_persist_block "$block" </dev/null || return
                fi
            done
            for comment in awesome-mariadb-remote awesome-mariadb-guard-v4 awesome-mariadb-guard-v6; do
                aal_nft_remove_live_rules inet filter input "$comment" || return
            done
        fi
        return
    fi

    # Persist drops first, so even an interrupted setup cannot persist a broad
    # opening. Guards precede existing broad accepts/established-state rules.
    aal_nft_persist_block mariadb-remote-guard <<EOF || return
insert rule inet filter input iifname != "lo" ip saddr != $REMOTE_CIDR tcp dport $PORT drop comment "awesome-mariadb-guard-v4"
insert rule inet filter input iifname != "lo" meta nfproto ipv6 tcp dport $PORT drop comment "awesome-mariadb-guard-v6"
EOF
    aal_nft_persist_block mariadb-remote-access <<EOF || return
insert rule inet filter input ip saddr $REMOTE_CIDR tcp dport $PORT ct state new accept comment "awesome-mariadb-remote"
EOF
    transaction=$(
        for comment in awesome-mariadb-remote awesome-mariadb-guard-v4 awesome-mariadb-guard-v6; do
            while IFS= read -r handle; do
                [[ "$handle" =~ ^[0-9]+$ ]] || continue
                printf 'delete rule inet filter input handle %s\n' "$handle"
            done < <(_aal_nft_rule_handles inet filter input "$comment")
        done
        printf 'insert rule inet filter input ip saddr %s tcp dport %s ct state new accept comment "awesome-mariadb-remote"\n' "$REMOTE_CIDR" "$PORT"
        printf 'insert rule inet filter input iifname != "lo" ip saddr != %s tcp dport %s drop comment "awesome-mariadb-guard-v4"\n' "$REMOTE_CIDR" "$PORT"
        printf 'insert rule inet filter input iifname != "lo" meta nfproto ipv6 tcp dport %s drop comment "awesome-mariadb-guard-v6"\n' "$PORT"
    )
    # One atomic transaction replaces only our live rules, including old ports.
    nft -f - <<< "$transaction" || return
    aal_nft_raise_guard_rules
}

# Redirect output to logfile as well
install -o root -g root -m 0600 /dev/null "$LOGFILE"
exec > >(tee -a "$LOGFILE") 2>&1

BIND_ADDRESS="127.0.0.1"
if [[ "$LOCAL_ONLY" == false ]]; then
    BIND_ADDRESS="0.0.0.0"
fi

info "Port:        $PORT"
info "Bind:        $BIND_ADDRESS"
info "SSL:         $ENABLE_SSL"
info "Local only:  $LOCAL_ONLY"
info "Log:         $LOGFILE"

# =============================================================================
# 1. INSTALL MARIADB
# =============================================================================

msg "Installing MariaDB and logrotate..."
pacman -Syu --noconfirm --needed mariadb logrotate
msg "Packages installed/verified"

# =============================================================================
# 2. INITIALIZE DATABASE
# =============================================================================

if [[ -d /var/lib/mysql/mysql ]]; then
    info "Database already initialized (skipping mariadb-install-db)"
else
    msg "Initializing MariaDB data directory..."
    mariadb-install-db --user=mysql --basedir=/usr --datadir=/var/lib/mysql
    msg "Database initialized"
fi

# =============================================================================
# 3. START AN ISOLATED MARIADB BOOTSTRAP INSTANCE
# =============================================================================

msg "Starting an isolated MariaDB instance for security hardening..."

# Never run a skip-grant-tables process beside a production server. Apart from
# the risk of sharing the data directory, an unqualified client could connect
# to the production socket and the cleanup path could stop the wrong process.
if systemctl is-active --quiet mariadb.service; then
    err "MariaDB is already running. Schedule a maintenance window, run 'systemctl stop mariadb.service', then re-run this script (it starts MariaDB again when it finishes)."
fi

for server_name in mariadbd mysqld mysqld_safe; do
    if pgrep -x "$server_name" &>/dev/null; then
        err "A '$server_name' process is already running. Refusing to start an isolated bootstrap instance."
    fi
done

MARIADB_SERVER=$(command -v mariadbd || command -v mysqld || true)
[[ -n "$MARIADB_SERVER" ]] || err "Neither mariadbd nor mysqld was found"

MARIADB_RUNTIME=$(mktemp -d /run/mariadb-hardening.XXXXXX)
MARIADB_SOCKET="$MARIADB_RUNTIME/mariadb.sock"
MARIADB_PID_FILE="$MARIADB_RUNTIME/mariadb.pid"
MARIADB_ERROR_LOG="$MARIADB_RUNTIME/mariadb-error.log"
MARIADB_PID=""
chown mysql:mysql "$MARIADB_RUNTIME"
chmod 0700 "$MARIADB_RUNTIME"

cleanup_bootstrap_instance() {
    local retries=15

    set +e
    if [[ -n "$MARIADB_PID" ]] && kill -0 "$MARIADB_PID" 2>/dev/null; then
        kill -TERM "$MARIADB_PID" 2>/dev/null
        while kill -0 "$MARIADB_PID" 2>/dev/null && (( retries > 0 )); do
            sleep 1
            retries=$((retries - 1))
        done
        if kill -0 "$MARIADB_PID" 2>/dev/null; then
            warn "Bootstrap MariaDB did not stop cleanly; killing only PID $MARIADB_PID"
            kill -KILL "$MARIADB_PID" 2>/dev/null
        fi
        wait "$MARIADB_PID" 2>/dev/null
    fi

    rm -f -- "$MARIADB_SOCKET" "$MARIADB_PID_FILE" "$MARIADB_ERROR_LOG"
    rmdir -- "$MARIADB_RUNTIME" 2>/dev/null
    set -e
}
trap cleanup_bootstrap_instance EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# A unique socket and PID file make every client and cleanup operation target
# only the process launched here. Networking remains disabled during bootstrap.
# --no-defaults MUST be the first argument so a stale /etc/my.cnf.d/hardening.cnf
# from an earlier run cannot abort bootstrap before Step 6/7 rewrites it.
"$MARIADB_SERVER" \
    --no-defaults \
    --user=mysql \
    --basedir=/usr \
    --datadir=/var/lib/mysql \
    --socket="$MARIADB_SOCKET" \
    --pid-file="$MARIADB_PID_FILE" \
    --log-error="$MARIADB_ERROR_LOG" \
    --skip-grant-tables \
    --skip-networking &
MARIADB_PID=$!

# Wait for this exact socket rather than the system-wide default socket.
RETRIES=30
until mariadb --no-defaults --protocol=socket --socket="$MARIADB_SOCKET" -u root -e "SELECT 1" &>/dev/null; do
    if ! kill -0 "$MARIADB_PID" 2>/dev/null; then
        [[ -f "$MARIADB_ERROR_LOG" ]] && tail -n 50 "$MARIADB_ERROR_LOG"
        err "Isolated MariaDB bootstrap process exited before becoming ready"
    fi
    RETRIES=$((RETRIES - 1))
    if (( RETRIES <= 0 )); then
        [[ -f "$MARIADB_ERROR_LOG" ]] && tail -n 50 "$MARIADB_ERROR_LOG"
        err "MariaDB failed to start within 30 seconds"
    fi
    sleep 1
done

info "MariaDB is ready"

# =============================================================================
# 4. SECURITY HARDENING (mysql_secure_installation equivalent)
# =============================================================================

msg "Running security hardening..."

REUSED_ROOT_PASS=false
ROOT_PASS=""
if [[ "$ROTATE_ROOT_PASS" == false && -f "$ROOT_PASS_FILE" ]]; then
    ROOT_PASS=$(sed -n 's/^root_password=//p' "$ROOT_PASS_FILE" 2>/dev/null | head -n 1 || true)
    if [[ -n "$ROOT_PASS" ]]; then
        REUSED_ROOT_PASS=true
        info "Reusing existing root password from $ROOT_PASS_FILE (pass --rotate-root-password to rotate)"
    fi
fi

if [[ -z "$ROOT_PASS" ]]; then
    # Generate a strong random root password
    ROOT_PASS="$(openssl rand -base64 32 | tr -d '/+=\n' | head -c 32)"
fi

SQL_ROOT_PASS="${ROOT_PASS//\\/\\\\}"
SQL_ROOT_PASS="${SQL_ROOT_PASS//\'/\'\'}"

mariadb --no-defaults --protocol=socket --socket="$MARIADB_SOCKET" -u root <<EOSQL
-- Flush privileges first to enable grant tables
FLUSH PRIVILEGES;

-- Set root password
ALTER USER 'root'@'localhost' IDENTIFIED BY '${SQL_ROOT_PASS}';

-- Remove anonymous users
DELETE FROM mysql.global_priv WHERE User='';

-- Disallow remote root login
DELETE FROM mysql.global_priv WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');

-- Remove test database
DROP DATABASE IF EXISTS test;
DELETE FROM mysql.db WHERE Db='test' OR Db='test\\_%';

-- Apply changes
FLUSH PRIVILEGES;
EOSQL

msg "Security hardening applied"

# Log rotation reopens the logs through mariadb-admin as the unix_socket
# authenticated mysql@localhost account (mariadb-install-db --user=mysql creates
# it; an older or customised data directory may lack it). FLUSH PRIVILEGES above
# re-enabled authentication, so this connection needs the root password; pass it
# through the environment rather than argv. Non-fatal: a failure here only
# affects log rotation and must not abort the hardening run.
if MYSQL_PWD="$ROOT_PASS" mariadb --no-defaults --protocol=socket --socket="$MARIADB_SOCKET" -u root <<'EOSQL'
CREATE USER IF NOT EXISTS 'mysql'@'localhost' IDENTIFIED VIA unix_socket;
GRANT RELOAD ON *.* TO 'mysql'@'localhost';
EOSQL
then
    info "Log rotation account mysql@localhost (unix_socket, RELOAD) is present"
else
    warn "Could not verify the mysql@localhost unix_socket account; logrotate may not be able to reopen MariaDB logs"
fi

# Save root password securely
if [[ "$REUSED_ROOT_PASS" == false ]]; then
    (
        umask 077
        cat > "$ROOT_PASS_FILE" <<EOF
# MariaDB root password
# Generated by AwesomeArchLinux/hardening/mariadb/mariadb.sh on $(date)
# Keep this file secure. Delete after storing in a password manager.
root_password=${ROOT_PASS}
EOF
    )
    msg "Root password saved to $ROOT_PASS_FILE (mode 600)"
fi

chmod 0600 "$ROOT_PASS_FILE"
chown root:root "$ROOT_PASS_FILE"

# Stop and clean up only the bootstrap process launched above.
cleanup_bootstrap_instance
trap - EXIT INT TERM
info "Isolated MariaDB bootstrap instance stopped"

# =============================================================================
# 5. CREATE LOG AND SECURITY DIRECTORIES
# =============================================================================

msg "Creating directories..."

# Log directory
mkdir -p /var/log/mysql
chown mysql:mysql /var/log/mysql
chmod 750 /var/log/mysql

# Secure file directory (for LOAD DATA / SELECT INTO)
mkdir -p /var/lib/mysql-files
chown mysql:mysql /var/lib/mysql-files
chmod 750 /var/lib/mysql-files

# Runtime directory
mkdir -p /run/mysqld
chown mysql:mysql /run/mysqld
chmod 755 /run/mysqld

msg "Directories created"

# =============================================================================
# 6. SSL CERTIFICATES (if --ssl)
# =============================================================================

if [[ "$ENABLE_SSL" == true ]]; then
    SSL_DIR="/etc/mysql/ssl"
    install -d -o root -g mysql -m 0750 /etc/mysql "$SSL_DIR"

    if [[ "$ROTATE_SSL" == false && \
          -s "$SSL_DIR/ca-cert.pem" && \
          -s "$SSL_DIR/server-cert.pem" && \
          -s "$SSL_DIR/server-key.pem" ]]; then
        info "Preserving existing SSL certificates in $SSL_DIR (pass --rotate-ssl to regenerate)"
    else
        msg "Generating self-signed SSL certificates..."
        SERVER_CN="${HOSTNAME:-$(cat /etc/hostname 2>/dev/null || uname -n)}"
        SERVER_CN="${SERVER_CN:-localhost}"

        (
            umask 077
            # Generate CA key and certificate
            openssl genrsa 4096 > "$SSL_DIR/ca-key.pem"
            openssl req -new -x509 -nodes -days 3650 \
                -key "$SSL_DIR/ca-key.pem" \
                -out "$SSL_DIR/ca-cert.pem" \
                -subj "/CN=MariaDB-CA/O=AwesomeArchLinux"

            # Generate server key and certificate
            openssl genrsa 4096 > "$SSL_DIR/server-key.pem"
            openssl req -new -nodes \
                -key "$SSL_DIR/server-key.pem" \
                -out "$SSL_DIR/server-req.pem" \
                -subj "/CN=${SERVER_CN}/O=AwesomeArchLinux"
            openssl x509 -req -days 3650 \
                -in "$SSL_DIR/server-req.pem" \
                -CA "$SSL_DIR/ca-cert.pem" \
                -CAkey "$SSL_DIR/ca-key.pem" \
                -CAcreateserial \
                -out "$SSL_DIR/server-cert.pem"

            # Generate client key and certificate (for client authentication)
            openssl genrsa 4096 > "$SSL_DIR/client-key.pem"
            openssl req -new -nodes \
                -key "$SSL_DIR/client-key.pem" \
                -out "$SSL_DIR/client-req.pem" \
                -subj "/CN=MariaDB-Client/O=AwesomeArchLinux"
            openssl x509 -req -days 3650 \
                -in "$SSL_DIR/client-req.pem" \
                -CA "$SSL_DIR/ca-cert.pem" \
                -CAkey "$SSL_DIR/ca-key.pem" \
                -CAcreateserial \
                -out "$SSL_DIR/client-cert.pem"
        )

        # Clean up CSR files
        rm -f "$SSL_DIR/server-req.pem" "$SSL_DIR/client-req.pem"
        msg "SSL certificates generated in $SSL_DIR"
    fi

    # Set permissions (0600 on private keys, 0644 on certificates). mysqld only
    # needs its own key: the CA key (which can sign new certificates) and the
    # client key stay root-only instead of belonging to the mysql user. Anything
    # else in the directory loses group/other access before the directories are
    # opened up, so clients running as other users can read ca-cert.pem and
    # client-cert.pem without exposing unrelated files.
    for ssl_file in "$SSL_DIR"/*; do
        [[ -f "$ssl_file" && ! -L "$ssl_file" ]] || continue
        case "${ssl_file##*/}" in
            ca-cert.pem|server-cert.pem|client-cert.pem)
                chown root:root "$ssl_file"
                chmod 0644 "$ssl_file"
                ;;
            server-key.pem)
                chown mysql:mysql "$ssl_file"
                chmod 0600 "$ssl_file"
                ;;
            ca-key.pem|client-key.pem)
                chown root:root "$ssl_file"
                chmod 0600 "$ssl_file"
                ;;
            *)
                chmod go-rwx "$ssl_file"
                ;;
        esac
    done
    unset ssl_file
    chown root:root /etc/mysql "$SSL_DIR"
    chmod 0755 /etc/mysql "$SSL_DIR"
fi

# =============================================================================
# 7. WRITE HARDENED CONFIGURATION
# =============================================================================

msg "Writing hardened configuration to $HARDENING_CONF..."

# Back up existing config if present
if [[ -f "$HARDENING_CONF" ]]; then
    BACKUP="${HARDENING_CONF}.bak.$(date +%Y%m%d-%H%M%S)"
    cp "$HARDENING_CONF" "$BACKUP"
    info "Existing config backed up to $BACKUP"
fi

cat > "$HARDENING_CONF" <<EOF
# =============================================================================
# MariaDB Production Hardening Configuration
# Generated by AwesomeArchLinux/hardening/mariadb/mariadb.sh on $(date)
#
# This file is loaded after server.cnf. Settings here override defaults.
# =============================================================================

[mysqld]

# --- Network ---
bind-address            = ${BIND_ADDRESS}
port                    = ${PORT}
skip-name-resolve
max_connections         = 100
max_connect_errors      = 10
wait_timeout            = 600
interactive_timeout     = 600

# --- Security ---
local-infile            = 0
skip-symbolic-links
secure-file-priv        = /var/lib/mysql-files
sql-mode                = STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION

EOF

# Append SSL settings if enabled
if [[ "$ENABLE_SSL" == true ]]; then
    cat >> "$HARDENING_CONF" <<EOF
# --- SSL/TLS ---
# Keep the linked TLS library's group defaults (hybrid PQ on OpenSSL 3.5+).
# TLS 1.3 and a compatible client are required to negotiate hybrid PQ.
ssl-ca                  = /etc/mysql/ssl/ca-cert.pem
ssl-cert                = /etc/mysql/ssl/server-cert.pem
ssl-key                 = /etc/mysql/ssl/server-key.pem
tls-version             = TLSv1.2,TLSv1.3
require-secure-transport = ON

EOF
fi

cat >> "$HARDENING_CONF" <<'EOF'
# --- Logging ---
log-error               = /var/log/mysql/error.log
general-log             = 0
general-log-file        = /var/log/mysql/general.log
slow-query-log          = 1
slow-query-log-file     = /var/log/mysql/slow.log
long-query-time         = 2
log-queries-not-using-indexes = 1
log-warnings            = 2

# --- Performance (reasonable defaults) ---
innodb-buffer-pool-size = 256M
innodb-log-file-size    = 64M
innodb-flush-log-at-trx-commit = 1
innodb-file-per-table   = 1
key-buffer-size         = 32M
max-allowed-packet      = 16M
tmp-table-size          = 32M
max-heap-table-size     = 32M
table-open-cache        = 400
sort-buffer-size        = 2M
read-buffer-size        = 2M

[client]
default-character-set   = utf8mb4
EOF

chmod 640 "$HARDENING_CONF"
chown root:mysql "$HARDENING_CONF"

msg "Hardened configuration written"

# =============================================================================
# 8. HARDEN FILE PERMISSIONS
# =============================================================================

msg "Hardening file permissions..."

# Data directory
chown -R mysql:mysql /var/lib/mysql
chmod 750 /var/lib/mysql

# Configuration files
for f in /etc/my.cnf.d/*.cnf; do
    if [[ -f "$f" ]]; then
        chmod 640 "$f"
        chown root:mysql "$f"
    fi
done

if [[ -f /etc/my.cnf ]]; then
    chmod 640 /etc/my.cnf
    chown root:mysql /etc/my.cnf
fi

msg "File permissions hardened"

# =============================================================================
# 9. HARDEN SYSTEMD SERVICE
# =============================================================================

msg "Writing systemd hardening override for MariaDB..."

install -d -m 0755 /etc/systemd/system/mariadb.service.d

# Determine capabilities (empty reset lines replace upstream unit capabilities instead of merging)
CAPABILITY_SETTING="CapabilityBoundingSet=
AmbientCapabilities="
if (( PORT < 1024 )); then
    CAPABILITY_SETTING="CapabilityBoundingSet=
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=
AmbientCapabilities=CAP_NET_BIND_SERVICE"
    info "Port $PORT < 1024: adding CAP_NET_BIND_SERVICE (bounding + ambient)"
fi

cat > /etc/systemd/system/mariadb.service.d/hardening.conf <<EOF
# =============================================================================
# MariaDB systemd hardening override
# Generated by AwesomeArchLinux/hardening/mariadb/mariadb.sh
# =============================================================================

[Service]
# Filesystem protection
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RuntimeDirectory=mysqld
RuntimeDirectoryMode=0755

# Writable paths required by MariaDB
ReadWritePaths=/var/lib/mysql /var/log/mysql -/run/mysqld /var/lib/mysql-files

# Privilege restrictions
NoNewPrivileges=yes
${CAPABILITY_SETTING}

# Kernel protection
ProtectKernelTunables=yes
ProtectKernelModules=yes

# Network
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6

# MariaDB uses memory-mapped files; do not deny write-execute
MemoryDenyWriteExecute=no
EOF
chmod 0644 /etc/systemd/system/mariadb.service.d/hardening.conf

systemctl daemon-reload

msg "systemd hardening override applied"

# =============================================================================
# 10. CONFIGURE LOGROTATE
# =============================================================================

msg "Configuring logrotate for MariaDB logs..."

install -d -m 0755 /etc/logrotate.d
cat > /etc/logrotate.d/mariadb <<'EOF'
/var/log/mysql/*.log {
    weekly
    rotate 12
    compress
    delaycompress
    missingok
    notifempty
    create 640 mysql mysql
    # /var/log/mysql belongs to mysql: rotate as that user, never as root.
    su mysql mysql
    sharedscripts
    postrotate
        # Reopen the logs through the client. MariaDB has no SIGUSR1 handler
        # (the signal's default action terminates mariadbd), and SIGHUP also
        # flushes tables and reloads grants. logrotate runs this script as
        # root even with "su", and root@localhost uses password authentication
        # after hardening, so connect as the unix_socket authenticated
        # mysql@localhost account (needs only RELOAD).
        if systemctl is-active --quiet mariadb.service; then
            runuser -u mysql -- /usr/bin/mariadb-admin --local \
                flush-error-log flush-engine-log flush-general-log flush-slow-log \
                >/dev/null 2>&1 || \
                logger -p daemon.warning -t logrotate-mariadb \
                    "mariadb-admin flush failed; MariaDB keeps writing to the rotated log files"
        fi
    endscript
}
EOF

chmod 0644 /etc/logrotate.d/mariadb

msg "Logrotate configured"

# =============================================================================
# 11. RESTART AND VERIFY
# =============================================================================

msg "Enabling and starting MariaDB..."

configure_mariadb_firewall

systemctl enable mariadb
systemctl restart mariadb

# Wait for MariaDB to be ready
sleep 3

if systemctl is-active --quiet mariadb; then
    msg "MariaDB is running"
else
    err "MariaDB failed to start. Check: journalctl -u mariadb -e"
fi

# Verify we can connect with the root password without exposing it in argv
AUTH_CNF=$(umask 077; mktemp /run/mariadb-verify.XXXXXX)
CNF_ROOT_PASS="${ROOT_PASS//\\/\\\\}"
CNF_ROOT_PASS="${CNF_ROOT_PASS//\"/\\\"}"
(
    umask 077
    cat > "$AUTH_CNF" <<EOF
[client]
user=root
password="${CNF_ROOT_PASS}"
EOF
)
chmod 0600 "$AUTH_CNF"

if mariadb-admin --defaults-extra-file="$AUTH_CNF" ping &>/dev/null && \
   mariadb --defaults-extra-file="$AUTH_CNF" -e "SELECT 1" &>/dev/null; then
    rm -f -- "$AUTH_CNF"
    msg "Root authentication verified"
else
    rm -f -- "$AUTH_CNF"
    warn "Could not verify root authentication. Check $ROOT_PASS_FILE for the password."
fi

# =============================================================================
# 12. SUMMARY
# =============================================================================

echo
echo -e "${C_GREEN}========================================================================${C_NC}"
echo -e "${C_GREEN} MariaDB production hardening complete!${C_NC}"
echo -e "${C_GREEN}========================================================================${C_NC}"
echo

echo -e "${C_BLUE}Configuration:${C_NC}"
echo "  Hardening config:     $HARDENING_CONF"
echo "  Root password:        $ROOT_PASS_FILE"
echo "  Data directory:       /var/lib/mysql"
echo "  Secure file dir:      /var/lib/mysql-files"
echo "  systemd hardening:    /etc/systemd/system/mariadb.service.d/hardening.conf"
echo "  Logrotate:            /etc/logrotate.d/mariadb"
echo "  Log:                  $LOGFILE"
echo

echo -e "${C_BLUE}Network:${C_NC}"
echo "  Bind address:         $BIND_ADDRESS"
echo "  Port:                 $PORT"
echo "  DNS lookups:          disabled (skip-name-resolve)"
echo "  Max connections:      100"
echo

echo -e "${C_BLUE}Security:${C_NC}"
echo "  Anonymous users:      removed"
echo "  Remote root login:    disabled"
echo "  Test database:        removed"
echo "  LOAD DATA LOCAL:      disabled"
echo "  Symbolic links:       disabled"
echo "  Strict SQL mode:      enabled"
echo "  Statement logging:    general log disabled (only slow queries are logged)"

if [[ "$ENABLE_SSL" == true ]]; then
    echo
    echo -e "${C_BLUE}SSL/TLS:${C_NC}"
    echo "  CA certificate:       /etc/mysql/ssl/ca-cert.pem"
    echo "  Server certificate:   /etc/mysql/ssl/server-cert.pem"
    echo "  Server key:           /etc/mysql/ssl/server-key.pem"
    echo "  Client certificate:   /etc/mysql/ssl/client-cert.pem"
    echo "  Client key:           /etc/mysql/ssl/client-key.pem (root-only; copy it to the client that needs it)"
    echo "  CA key:               /etc/mysql/ssl/ca-key.pem (root-only; move it offline once certificates are issued)"
    echo "  TLS versions:         TLSv1.2, TLSv1.3"
    echo "  Require secure:       ON"
fi

echo
echo -e "${C_BLUE}Logging:${C_NC}"
echo "  Error log:            /var/log/mysql/error.log"
echo "  Slow query log:       /var/log/mysql/slow.log (threshold: 2s)"
echo "  General log:          OFF (enable for debugging only)"
echo "  Logrotate:            weekly, 12 rotations, compressed"
echo

echo -e "${C_BLUE}systemd Hardening:${C_NC}"
echo "  ProtectSystem:        strict"
echo "  ProtectHome:          yes"
echo "  PrivateTmp:           yes"
echo "  PrivateDevices:       yes"
echo "  NoNewPrivileges:      yes"
echo "  ProtectKernelTunables: yes"
echo "  ProtectKernelModules: yes"
echo

echo -e "${C_YELLOW}IMPORTANT next steps:${C_NC}"
echo "  1. Save the root password from $ROOT_PASS_FILE to a password manager,"
echo "     then delete the file: shred -u $ROOT_PASS_FILE"
echo "  2. Create application-specific users (never use root for applications):"
echo
echo "     mariadb -u root -p"
echo "     CREATE DATABASE myapp CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
echo "     CREATE USER 'myapp'@'localhost' IDENTIFIED BY 'strong-password-here';"
echo "     GRANT SELECT, INSERT, UPDATE, DELETE ON myapp.* TO 'myapp'@'localhost';"
echo "     FLUSH PRIVILEGES;"
echo

if [[ "$ENABLE_SSL" == true ]]; then
    echo "  3. Replace self-signed certificates with real ones for production."
    echo "     Copy your CA, cert, and key to /etc/mysql/ssl/ and restart MariaDB."
    echo
    echo "  4. Connect with SSL:"
    echo "     mariadb -u root -p --ssl-ca=/etc/mysql/ssl/ca-cert.pem"
    echo
fi

echo -e "${C_YELLOW}Useful commands:${C_NC}"
echo "  systemctl status mariadb                  # Check service status"
echo "  journalctl -u mariadb -f                  # Follow MariaDB logs"
echo "  mariadb -u root -p                        # Connect as root"
echo "  mariadb -u root -p -e 'SHOW VARIABLES'    # Show all server variables"
echo "  mariadb -u root -p -e 'SHOW STATUS'       # Show server status"
echo "  mariadb-admin -u root -p processlist      # Show active connections"
echo

echo -e "${C_GREEN}Done.${C_NC}"
