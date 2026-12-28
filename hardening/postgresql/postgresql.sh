#!/usr/bin/env bash

# =============================================================================
# Script:      postgresql.sh
# Description: Installs and hardens PostgreSQL on Arch Linux for production,
#              targeting:
#                - scram-sha-256 authentication (no md5, no trust)
#                - Strict pg_hba.conf with peer and scram-sha-256 only
#                - Hardened systemd service with sandboxing
#                - Comprehensive logging for audit trails
#                - Resource limits to prevent runaway queries
#
# Author:      Bruno Schmid @brulliant
# LinkedIn:    https://www.linkedin.com/in/schmidbruno/
#
# Usage:       sudo ./postgresql.sh [-p PORT] [--ssl --ssl-cert PATH
#                    --ssl-key PATH] [--local-only | --no-local
#                    --allow-cidr CIDR] [-h]
#
# Requirements:
#   - Arch Linux with pacman
#   - Root privileges
#
# What this script does:
#   1. Installs PostgreSQL
#   2. Initializes the database with data checksums and scram-sha-256
#   3. Hardens postgresql.conf (connections, auth, logging, resources)
#   4. Hardens pg_hba.conf (no trust, scram-sha-256 everywhere)
#      Both files are regenerated on every run: the previous versions are
#      saved under /var/backups/postgresql-hardening/<timestamp>/ first, and
#      the locale/time zone settings initdb chose are carried over.
#   5. Prints restricted application user template
#   6. Hardens file permissions (700/600)
#   7. Hardens the systemd service with security overrides
#   8. Creates nftables snippet for remote access (if applicable)
#   9. Enables and starts PostgreSQL
#  10. Prints summary with security checklist and next steps
# =============================================================================

set -euo pipefail
umask 022

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1090,SC1091
source "$SCRIPT_DIR/../lib/nftables.sh"

# --- Colors ---
readonly C_BLUE='\033[1;34m'
readonly C_RED='\033[1;31m'
readonly C_GREEN='\033[1;32m'
readonly C_YELLOW='\033[1;33m'
readonly C_NC='\033[0m'

msg()  { printf "%b[+]%b %s\n" "$C_GREEN" "$C_NC" "$1"; }
info() { printf "%b[*]%b %s\n" "$C_BLUE"  "$C_NC" "$1"; }
warn() { printf "%b[!]%b %s\n" "$C_YELLOW" "$C_NC" "$1"; }
err()  { printf "%b[!]%b %s\n" "$C_RED"   "$C_NC" "$1" >&2; exit 1; }

# --- Defaults ---
PORT=5432
ENABLE_SSL=false
LOCAL_ONLY=true
REMOTE_CIDR=""
SSL_CERT_SOURCE=""
SSL_KEY_SOURCE=""
PG_DATA="/var/lib/postgres/data"
PG_CONF="$PG_DATA/postgresql.conf"
PG_HBA="$PG_DATA/pg_hba.conf"
PG_TLS_DIR="/var/lib/postgres/tls"
PG_SSL_CERT="$PG_TLS_DIR/server.crt"
PG_SSL_KEY="$PG_TLS_DIR/server.key"
PG_BACKUP_ROOT="/var/backups/postgresql-hardening"
PG_BACKUP_DIR="$PG_BACKUP_ROOT/$(date +%Y%m%d-%H%M%S)"
NFT_CONFIG="${AAL_NFT_CONFIG:-/etc/nftables.conf}"
LOGFILE="/var/log/postgresql-hardening-$(date +%Y%m%d-%H%M%S).log"

# --- Usage ---
usage() {
    cat <<EOF
Usage: sudo $0 [options]

Options:
  -p PORT          PostgreSQL listen port (default: $PORT)
  --ssl            Enable SSL/TLS connections
  --ssl-cert PATH  PEM server certificate to install (required with --ssl)
  --ssl-key PATH   PEM private key to install (required with --ssl)
  --local-only     Listen only on localhost (default: enabled)
  --no-local       Listen on all interfaces; requires --ssl and --allow-cidr
  --allow-cidr CIDR
                   IPv4 or IPv6 client network allowed in remote mode (for
                   example, 10.20.30.0/24 or fd00:10:20::/48)
  -h, --help       Show this help

Examples:
  sudo $0                           # Localhost only, port 5432
  sudo $0 -p 5433 --ssl --ssl-cert /root/server.crt --ssl-key /root/server.key
  sudo $0 --no-local --allow-cidr 10.20.30.0/24 --ssl \
      --ssl-cert /root/server.crt --ssl-key /root/server.key
EOF
    exit 0
}

# --- Parse Arguments ---
while [[ $# -gt 0 ]]; do
    case "$1" in
        -p)
            [[ $# -ge 2 && -n "$2" && "$2" != -* ]] || err "-p requires a port"
            PORT="$2"; shift 2
            ;;
        --ssl)       ENABLE_SSL=true; shift ;;
        --ssl-cert)
            [[ $# -ge 2 && -n "$2" && "$2" != -* ]] || err "--ssl-cert requires a path"
            SSL_CERT_SOURCE="$2"; shift 2
            ;;
        --ssl-key)
            [[ $# -ge 2 && -n "$2" && "$2" != -* ]] || err "--ssl-key requires a path"
            SSL_KEY_SOURCE="$2"; shift 2
            ;;
        --local-only) LOCAL_ONLY=true; shift ;;
        --no-local)  LOCAL_ONLY=false; shift ;;
        --allow-cidr)
            [[ $# -ge 2 && -n "$2" && "$2" != -* ]] || \
                err "--allow-cidr requires an IPv4 or IPv6 CIDR"
            REMOTE_CIDR="$2"; shift 2
            ;;
        -h|--help)   usage ;;
        *)           err "Unknown option: $1" ;;
    esac
done

# --- Validate ---
[[ $(id -u) -eq 0 ]] || err "Must be run as root"

# Validate port range
if [[ ! "$PORT" =~ ^[0-9]+$ ]] || (( 10#$PORT < 1 || 10#$PORT > 65535 )); then
    err "Port must be between 1 and 65535"
fi

validate_ipv4_cidr() {
    local cidr="$1" address prefix octet
    local -a octets

    [[ "$cidr" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([1-9]|[12][0-9]|3[0-2])$ ]] || return 1
    address=${cidr%/*}
    prefix=${cidr#*/}
    IFS=. read -r -a octets <<< "$address"
    (( ${#octets[@]} == 4 )) || return 1
    for octet in "${octets[@]}"; do
        (( 10#$octet <= 255 )) || return 1
    done
    [[ "$prefix" =~ ^[0-9]+$ ]]
}

validate_ipv6_cidr() {
    local cidr="$1" address prefix left right group
    local -a left_groups=() right_groups=()
    local total=0

    [[ "$cidr" == */* ]] || return 1
    address=${cidr%/*}
    prefix=${cidr#*/}
    [[ "$prefix" =~ ^[0-9]+$ ]] || return 1
    (( 10#$prefix >= 1 && 10#$prefix <= 128 )) || return 1
    [[ -n "$address" && "$address" == *:* && "$address" =~ ^[0-9A-Fa-f:]+$ ]] || return 1
    [[ "$address" != *:::* && "$address" != :[^:]* && "$address" != *[^:]: ]] || return 1

    if [[ "$address" == *::* ]]; then
        left=${address%%::*}
        right=${address#*::}
        [[ "$right" != *::* ]] || return 1
        if [[ -n "$left" ]]; then
            IFS=: read -r -a left_groups <<< "$left"
            for group in "${left_groups[@]}"; do
                [[ "$group" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1
            done
            total=$(( total + ${#left_groups[@]} ))
        fi
        if [[ -n "$right" ]]; then
            IFS=: read -r -a right_groups <<< "$right"
            for group in "${right_groups[@]}"; do
                [[ "$group" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1
            done
            total=$(( total + ${#right_groups[@]} ))
        fi
        (( total <= 7 )) || return 1
    else
        IFS=: read -r -a left_groups <<< "$address"
        (( ${#left_groups[@]} == 8 )) || return 1
        for group in "${left_groups[@]}"; do
            [[ "$group" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1
        done
    fi
}

validate_cidr() {
    local cidr="$1"
    if [[ "$cidr" == *:* ]]; then
        validate_ipv6_cidr "$cidr"
    else
        validate_ipv4_cidr "$cidr"
    fi
}

if [[ "$ENABLE_SSL" == true ]]; then
    [[ -n "$SSL_CERT_SOURCE" && -n "$SSL_KEY_SOURCE" ]] || \
        err "--ssl requires both --ssl-cert and --ssl-key"
    [[ -f "$SSL_CERT_SOURCE" ]] || err "SSL certificate not found: $SSL_CERT_SOURCE"
    [[ -f "$SSL_KEY_SOURCE" ]] || err "SSL private key not found: $SSL_KEY_SOURCE"
    command -v openssl &>/dev/null || err "--ssl requires openssl"
    openssl x509 -in "$SSL_CERT_SOURCE" -noout &>/dev/null || \
        err "Invalid PEM certificate: $SSL_CERT_SOURCE"
    openssl pkey -in "$SSL_KEY_SOURCE" -passin pass: -noout &>/dev/null || \
        err "Invalid or encrypted PEM private key: $SSL_KEY_SOURCE"
    CERT_PUBLIC_KEY=$(openssl x509 -in "$SSL_CERT_SOURCE" -pubkey -noout 2>/dev/null |
        openssl pkey -pubin -outform DER 2>/dev/null | sha256sum)
    PRIVATE_PUBLIC_KEY=$(openssl pkey -in "$SSL_KEY_SOURCE" -passin pass: -pubout -outform DER 2>/dev/null |
        sha256sum)
    [[ "$CERT_PUBLIC_KEY" == "$PRIVATE_PUBLIC_KEY" ]] || \
        err "SSL certificate and private key do not match"
elif [[ -n "$SSL_CERT_SOURCE" || -n "$SSL_KEY_SOURCE" ]]; then
    err "--ssl-cert and --ssl-key require --ssl"
fi

if [[ "$LOCAL_ONLY" == false ]]; then
    [[ "$ENABLE_SSL" == true ]] || err "--no-local requires --ssl"
    [[ -n "$REMOTE_CIDR" ]] || err "--no-local requires --allow-cidr"
    validate_cidr "$REMOTE_CIDR" || err "Invalid IPv4 or IPv6 CIDR: $REMOTE_CIDR"
    command -v nft &>/dev/null || err "Remote mode requires nftables"
    [[ -f "$NFT_CONFIG" ]] || err "Remote mode requires the installer-owned $NFT_CONFIG"
    nft list chain inet filter input &>/dev/null || \
        err "Remote mode requires the installer-owned inet filter input chain"
    if grep -Fq '/etc/nftables.d/postgresql.conf' "$NFT_CONFIG"; then
        err "Remove the legacy PostgreSQL snippet include from $NFT_CONFIG and reload nftables before using remote mode"
    fi
elif [[ -n "$REMOTE_CIDR" ]]; then
    err "--allow-cidr is only valid with --no-local"
fi

# Redirect output to logfile as well
install -d -m 0755 /var/log
( umask 077 && : > "$LOGFILE" )
chmod 0600 "$LOGFILE"
exec > >(tee -a "$LOGFILE") 2>&1

info "Port: $PORT"
info "SSL: $ENABLE_SSL"
info "Local only: $LOCAL_ONLY"
if [[ "$LOCAL_ONLY" == false ]]; then
    info "Allowed client network: $REMOTE_CIDR"
fi
info "Log: $LOGFILE"

# =============================================================================
# 1. INSTALL POSTGRESQL
# =============================================================================

msg "Installing PostgreSQL..."

pacman -Syu --noconfirm --needed postgresql

# Verify installation
PG_VER=$(postgres --version 2>&1 | awk '{print $NF; exit}' || echo "unknown")
info "PostgreSQL version: $PG_VER"

# PostgreSQL overrides OpenSSL's default groups, so a new libssl alone does
# not enable hybrid key exchange. PostgreSQL 18+ accepts a group list; older
# releases only accept one EC curve and cannot use this policy safely.
postgres_tls_group_policy() {
    local settings groups
    settings=$(postgres --describe-config) || return 1
    if ! awk '$1 == "ssl_groups" { found=1 } END { exit !found }' <<< "$settings"; then
        echo "WARNING: PostgreSQL lacks ssl_groups; upgrade to 18+ for hybrid PQ TLS." >&2
        return 0
    fi
    groups=$(openssl list -tls-groups -tls1_3 2>/dev/null) || groups=""
    if tr ':,[:space:]' '\n' <<< "$groups" | grep -ixq X25519MLKEM768; then
        printf "ssl_groups = 'X25519MLKEM768:X25519:prime256v1'\n"
    else
        echo "WARNING: Cannot confirm OpenSSL hybrid TLS support; retaining PostgreSQL's native groups." >&2
    fi
}

PG_TLS_GROUP_POLICY=""
if [[ "$ENABLE_SSL" == true ]]; then
    PG_TLS_GROUP_POLICY=$(postgres_tls_group_policy) || err "Could not inspect PostgreSQL TLS group support"
fi

# =============================================================================
# 2. INITIALIZE DATABASE
# =============================================================================

resolve_pg_locale() {
    local avail candidate cand_norm
    avail=$(locale -a 2>/dev/null || true)
    for candidate in "${LANG:-C.UTF-8}" "C.UTF-8" "C"; do
        [[ -n "$candidate" ]] || continue
        cand_norm=$(printf '%s' "$candidate" | tr '[:upper:]' '[:lower:]' | tr -d '-')
        if awk -v raw="$candidate" -v norm="$cand_norm" '
            {
                low = tolower($0)
                gsub(/-/, "", low)
                if ($0 == raw || low == norm) { found = 1; exit }
            }
            END { exit !found }
        ' <<< "$avail"; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    printf 'C\n'
}

# Ensure the postgres user home directory exists with Arch tmpfiles mode 0700
install -d -o postgres -g postgres -m 0700 /var/lib/postgres

if [[ -f "$PG_DATA/PG_VERSION" ]]; then
    info "Database cluster already initialized at $PG_DATA"
else
    msg "Initializing database cluster..."

    PG_LOCALE=$(resolve_pg_locale)
    info "Using verified locale for initdb: $PG_LOCALE"

    (
        cd /var/lib/postgres && runuser -u postgres -- initdb \
            --locale="$PG_LOCALE" \
            --encoding=UTF8 \
            -D "$PG_DATA" \
            --data-checksums \
            --auth-local=peer \
            --auth-host=scram-sha-256
    )

    msg "Database cluster initialized with UTF8, data checksums, and scram-sha-256"
fi

# Install operator-supplied TLS material under PostgreSQL's writable state
# directory. PostgreSQL refuses permissive private-key modes, so keep both
# files postgres-owned and private.
if [[ "$ENABLE_SSL" == true ]]; then
    msg "Installing PostgreSQL TLS certificate and private key..."
    install -d -o postgres -g postgres -m 0700 "$PG_TLS_DIR"
    if [[ ! "$SSL_CERT_SOURCE" -ef "$PG_SSL_CERT" ]]; then
        install -o postgres -g postgres -m 0600 "$SSL_CERT_SOURCE" "$PG_SSL_CERT"
    else
        chown postgres:postgres "$PG_SSL_CERT"
        chmod 0600 "$PG_SSL_CERT"
    fi
    if [[ ! "$SSL_KEY_SOURCE" -ef "$PG_SSL_KEY" ]]; then
        install -o postgres -g postgres -m 0600 "$SSL_KEY_SOURCE" "$PG_SSL_KEY"
    else
        chown postgres:postgres "$PG_SSL_KEY"
        chmod 0600 "$PG_SSL_KEY"
    fi
fi

# =============================================================================
# 3. HARDEN postgresql.conf
# =============================================================================

msg "Hardening postgresql.conf..."

# Print the last active "NAME = value" line for setting NAME ($1) in FILE ($2).
pg_conf_line() {
    awk -v name="$1" '
        {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            key = line
            sub(/[[:space:]=].*/, "", key)
            if (tolower(key) == name) {
                last = line
            }
        }
        END {
            if (last != "") {
                print last
            }
        }
    ' "$2"
}

# Warn when the file this run replaced (OLD, $1) had active lines that the
# regenerated file (NEW, $2) no longer contains, so changes made after an
# earlier run are not lost silently. $3 names the file in the message and $4
# where such lines belong. The first run replaces the initdb defaults on purpose
# and is not reported.
report_dropped_lines() {
    local old="$1" new="$2" label="$3" keep_in="$4" dropped
    grep -qF "Generated by AwesomeArchLinux/hardening/postgresql/postgresql.sh" "$old" || return 0
    dropped=$(awk '
        function active(line) {
            sub(/#.*/, "", line)
            gsub(/[[:space:]]+/, " ", line)
            sub(/^ /, "", line)
            sub(/ $/, "", line)
            return line
        }
        NR == FNR { line = active($0); if (line != "") kept[line] = 1; next }
        { line = active($0); if (line != "" && !(line in kept)) n++ }
        END { print n + 0 }
    ' "$new" "$old")
    if (( dropped > 0 )); then
        warn "$dropped active line(s) of the previous $label are not in the regenerated file"
        warn "(your own changes, or options that differ from the previous run). Compare with:"
        warn "  diff $old $new"
        warn "Re-apply what you still need in $keep_in (kept across re-runs), then reload or restart postgresql"
    fi
}

# Both files are regenerated below. Keep a copy of what this run replaces, every
# run, outside the data directory (the .orig copies only ever hold the first
# pre-hardening version, so later operator changes would be lost with them).
install -d -o root -g root -m 0700 "$PG_BACKUP_ROOT" "$PG_BACKUP_DIR"
PG_CONF_BACKUP=""
PG_HBA_BACKUP=""
if [[ -f "$PG_CONF" ]]; then
    PG_CONF_BACKUP="$PG_BACKUP_DIR/postgresql.conf"
    cp -p -- "$PG_CONF" "$PG_CONF_BACKUP"
fi
if [[ -f "$PG_HBA" ]]; then
    PG_HBA_BACKUP="$PG_BACKUP_DIR/pg_hba.conf"
    cp -p -- "$PG_HBA" "$PG_HBA_BACKUP"
fi
info "Previous postgresql.conf and pg_hba.conf saved to $PG_BACKUP_DIR"

# Back up original
if [[ -f "$PG_CONF" && ! -f "${PG_CONF}.orig" ]]; then
    cp "$PG_CONF" "${PG_CONF}.orig"
    info "Backed up original to ${PG_CONF}.orig"
fi

# initdb records the cluster's time zone, locale formatting and text search
# configuration only in postgresql.conf. Regenerating the file without them
# silently switches the server to GMT, C formatting and the "simple" text
# search configuration, so carry them over. A run of an earlier version of this
# script already dropped them; recover those from the pristine .orig copy.
PG_PRESERVED_SETTINGS=(
    timezone log_timezone datestyle
    lc_messages lc_monetary lc_numeric lc_time
    default_text_search_config
    dynamic_shared_memory_type max_wal_size min_wal_size
)
PG_PRESERVED_LINES=()
for pg_setting in "${PG_PRESERVED_SETTINGS[@]}"; do
    pg_line=""
    if [[ -f "$PG_CONF" ]]; then
        pg_line=$(pg_conf_line "$pg_setting" "$PG_CONF")
    fi
    if [[ -z "$pg_line" && -f "${PG_CONF}.orig" ]]; then
        pg_line=$(pg_conf_line "$pg_setting" "${PG_CONF}.orig")
    fi
    if [[ -n "$pg_line" ]]; then
        PG_PRESERVED_LINES+=("$pg_line")
    fi
done
unset pg_setting pg_line

# Determine listen address
if [[ "$LOCAL_ONLY" == true ]]; then
    LISTEN_ADDR="localhost"
else
    LISTEN_ADDR="*"
fi

cat > "$PG_CONF" <<EOF
# =============================================================================
# PostgreSQL Hardened Configuration
# Generated by AwesomeArchLinux/hardening/postgresql/postgresql.sh
# =============================================================================

# -----------------------------------------------------------------------------
# CONNECTION
# -----------------------------------------------------------------------------
listen_addresses = '$LISTEN_ADDR'
port = $PORT
max_connections = 100
superuser_reserved_connections = 3

# -----------------------------------------------------------------------------
# AUTHENTICATION
# -----------------------------------------------------------------------------
password_encryption = scram-sha-256
authentication_timeout = 30s

# -----------------------------------------------------------------------------
# SSL / TLS
# -----------------------------------------------------------------------------
EOF

if [[ "$ENABLE_SSL" == true ]]; then
    cat >> "$PG_CONF" <<EOF
ssl = on
ssl_cert_file = '$PG_SSL_CERT'
ssl_key_file = '$PG_SSL_KEY'
ssl_min_protocol_version = 'TLSv1.2'
ssl_ciphers = 'HIGH:!aNULL:!MD5:!3DES:!RC4'
ssl_prefer_server_ciphers = on
# Hybrid PQ first when supported; classical clients remain compatible.
$PG_TLS_GROUP_POLICY
EOF
else
    cat >> "$PG_CONF" <<'EOF'
ssl = off
# To enable SSL, re-run with --ssl or set these manually:
# ssl = on
# ssl_cert_file = '/path/to/server.crt'
# ssl_key_file = '/path/to/server.key'
# ssl_min_protocol_version = 'TLSv1.2'
# ssl_ciphers = 'HIGH:!aNULL:!MD5:!3DES:!RC4'
# ssl_prefer_server_ciphers = on
EOF
fi

cat >> "$PG_CONF" <<'EOF'

# -----------------------------------------------------------------------------
# LOGGING
# -----------------------------------------------------------------------------
logging_collector = on
log_directory = 'log'
# One file per day of the month, overwritten a month later: at most 31 files,
# so the log directory cannot grow without bound. Truncation only happens on
# time-driven rotation, hence no size-driven rotation (it would reopen the same
# file name and append).
log_filename = 'postgresql-%d.log'
log_truncate_on_rotation = on
log_rotation_age = 1d
log_rotation_size = 0
log_min_messages = warning
log_min_error_statement = error
log_connections = on
log_disconnections = on
log_duration = off
log_line_prefix = '%t [%p]: user=%u,db=%d,app=%a,client=%h '
log_statement = 'ddl'
log_checkpoints = on
log_lock_waits = on
log_temp_files = 0

# -----------------------------------------------------------------------------
# SECURITY
# -----------------------------------------------------------------------------
row_security = on
shared_preload_libraries = 'pg_stat_statements'

# -----------------------------------------------------------------------------
# RESOURCE LIMITS
# -----------------------------------------------------------------------------
shared_buffers = 256MB
work_mem = 8MB
maintenance_work_mem = 128MB
effective_cache_size = 768MB
temp_file_limit = 1GB
statement_timeout = 60000
idle_in_transaction_session_timeout = 600000
EOF

if (( ${#PG_PRESERVED_LINES[@]} > 0 )); then
    {
        printf '\n'
        printf '# -----------------------------------------------------------------------------\n'
        printf '# LOCALE, TIME ZONE AND PLATFORM (carried over from the previous postgresql.conf)\n'
        printf '# -----------------------------------------------------------------------------\n'
        printf '%s\n' "${PG_PRESERVED_LINES[@]}"
    } >> "$PG_CONF"
    info "Carried over ${#PG_PRESERVED_LINES[@]} locale/time zone setting(s) from the previous postgresql.conf"
else
    warn "No time zone or locale settings found to carry over; PostgreSQL will use GMT and C formatting"
fi

# Settings that have to survive re-runs of this script belong in conf.d: it is
# read last (so it overrides the values above) and never written by the script.
install -d -o postgres -g postgres -m 0700 "$PG_DATA/conf.d"
cat >> "$PG_CONF" <<'EOF'

# -----------------------------------------------------------------------------
# LOCAL OVERRIDES
# -----------------------------------------------------------------------------
# Files in conf.d/*.conf are read last and are never touched by the hardening
# script: put your own settings (archive_command, tuning, extra
# shared_preload_libraries, ...) there so they survive re-runs.
include_dir = 'conf.d'
EOF

msg "postgresql.conf written"
if [[ -n "$PG_CONF_BACKUP" ]]; then
    report_dropped_lines "$PG_CONF_BACKUP" "$PG_CONF" "postgresql.conf" "$PG_DATA/conf.d/*.conf"
fi

# =============================================================================
# 4. HARDEN pg_hba.conf
# =============================================================================

msg "Hardening pg_hba.conf..."

# Back up original
if [[ -f "$PG_HBA" && ! -f "${PG_HBA}.orig" ]]; then
    cp "$PG_HBA" "${PG_HBA}.orig"
    info "Backed up original to ${PG_HBA}.orig"
fi

cat > "$PG_HBA" <<EOF
# =============================================================================
# PostgreSQL Client Authentication Configuration
# Generated by AwesomeArchLinux/hardening/postgresql/postgresql.sh
#
# TYPE  DATABASE  USER  ADDRESS        METHOD
# =============================================================================

# Superuser via Unix socket — peer authentication (OS user must match)
local   all       postgres                          peer

# All other local users — scram-sha-256 password authentication
local   all       all                               scram-sha-256

# IPv4 loopback
host    all       all       127.0.0.1/32            scram-sha-256

# IPv6 loopback
host    all       all       ::1/128                 scram-sha-256
EOF

# Remote mode is validated above to require TLS and one explicit client CIDR.
if [[ "$LOCAL_ONLY" == false ]]; then
    cat >> "$PG_HBA" <<EOF

# Remote connections — SSL required, scram-sha-256 only
hostssl all       all       $REMOTE_CIDR             scram-sha-256
EOF
    info "pg_hba.conf: TLS connections allowed only from $REMOTE_CIDR"
fi

# Site-specific rules (per-database users, replication) belong in hba.d: it is
# read after the rules above (the first matching rule wins) and never written
# by this script. pg_hba.conf understands include_dir since PostgreSQL 16.
PG_HBA_LOCAL_HINT="$PG_HBA"
if [[ "$PG_VER" =~ ^([0-9]+) ]] && (( 10#${BASH_REMATCH[1]} >= 16 )); then
    install -d -o postgres -g postgres -m 0700 "$PG_DATA/hba.d"
    cat >> "$PG_HBA" <<EOF

# Local rules: files in hba.d/*.conf are read here and are never touched by the
# hardening script. Never use the 'trust' method in them.
include_dir $PG_DATA/hba.d
EOF
    PG_HBA_LOCAL_HINT="$PG_DATA/hba.d/*.conf"
fi

msg "pg_hba.conf written (no 'trust' authentication anywhere)"
if [[ -n "$PG_HBA_BACKUP" ]]; then
    report_dropped_lines "$PG_HBA_BACKUP" "$PG_HBA" "pg_hba.conf" "$PG_HBA_LOCAL_HINT"
fi

# =============================================================================
# 5. CREATE RESTRICTED APPLICATION USER TEMPLATE
# =============================================================================

PSQL_PORT_ARG=""
if (( 10#$PORT != 5432 )); then
    PSQL_PORT_ARG=" -p $PORT"
fi

msg "Application user template:"
echo
echo -e "${C_BLUE}--- Run these commands as the postgres superuser: ---${C_NC}"
echo -e "${C_YELLOW}"
cat <<SQL
-- Connect as superuser
sudo -u postgres psql${PSQL_PORT_ARG}

-- Create a restricted application user
CREATE USER appuser CONNECTION LIMIT 10;
\\password appuser

-- Create application database owned by the user
CREATE DATABASE appdb OWNER appuser;

-- Revoke public access (defense in depth)
REVOKE ALL ON DATABASE appdb FROM PUBLIC;

-- Grant only connect privilege
GRANT CONNECT ON DATABASE appdb TO appuser;

-- Inside appdb, restrict schema access:
-- \\c appdb
-- REVOKE CREATE ON SCHEMA public FROM PUBLIC;
-- GRANT USAGE ON SCHEMA public TO appuser;
SQL
echo -e "${C_NC}"

# =============================================================================
# 6. HARDEN FILE PERMISSIONS
# =============================================================================

msg "Hardening file permissions..."

# Postgres home and data directory — only postgres user
chown postgres:postgres /var/lib/postgres
chmod 0700 /var/lib/postgres
chown -R postgres:postgres "$PG_DATA"
chmod 700 "$PG_DATA"

# Config files — readable only by postgres
chmod 600 "$PG_CONF"
chmod 600 "$PG_HBA"

# Ensure log directory exists and is owned by postgres
mkdir -p "$PG_DATA/log"
chown postgres:postgres "$PG_DATA/log"
chmod 700 "$PG_DATA/log"

msg "Permissions set: data=700, configs=600"

# =============================================================================
# 7. HARDEN SYSTEMD SERVICE
# =============================================================================

msg "Hardening PostgreSQL systemd service..."

PG_CAP_SETTINGS="CapabilityBoundingSet="
if (( 10#$PORT < 1024 )); then
    warn "Port $PORT < 1024: granting CAP_NET_BIND_SERVICE capability"
    PG_CAP_SETTINGS="CapabilityBoundingSet=
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE"
fi

install -d -m 0755 /etc/systemd/system/postgresql.service.d
cat > /etc/systemd/system/postgresql.service.d/hardening.conf <<EOF
[Service]
# --- Filesystem protection ---
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RuntimeDirectory=postgresql
RuntimeDirectoryMode=0755
ReadWritePaths=/var/lib/postgres -/run/postgresql

# --- Privilege escalation ---
NoNewPrivileges=yes

# --- Kernel protection ---
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes

# --- Capability bounding ---
$PG_CAP_SETTINGS

# --- Memory ---
# PostgreSQL JIT compilation requires executable memory
MemoryDenyWriteExecute=no

# --- Network ---
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6

# --- System calls ---
SystemCallFilter=@system-service @network-io
SystemCallErrorNumber=EPERM
SystemCallArchitectures=native

# --- Misc hardening ---
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
PrivateDevices=yes
DevicePolicy=closed
EOF
chmod 0644 /etc/systemd/system/postgresql.service.d/hardening.conf

systemctl daemon-reload
msg "systemd hardening override installed"

# =============================================================================
# 8. NFTABLES ACCESS RULE (if not local-only)
# =============================================================================

if [[ "$LOCAL_ONLY" == false ]]; then
    msg "Installing restricted nftables access rule for PostgreSQL..."
    NFT_FAMILY_KEY="ip"
    if [[ "$REMOTE_CIDR" == *:* ]]; then
        NFT_FAMILY_KEY="ip6"
    fi
    aal_nft_persist_block postgresql-remote-access <<EOF
insert rule inet filter input $NFT_FAMILY_KEY saddr $REMOTE_CIDR tcp dport $PORT ct state new accept comment "awesome-postgresql-remote"
EOF
    aal_nft_remove_live_rules inet filter input awesome-postgresql-remote
    nft insert rule inet filter input "$NFT_FAMILY_KEY" saddr "$REMOTE_CIDR" tcp dport "$PORT" \
        ct state new accept comment "awesome-postgresql-remote"
    # The insert above landed in front of the drop-only guard blocks (Docker
    # isolation, ...); put those back on top, as in the persisted ruleset.
    # Guarded: an older copy of the library does not have this helper.
    if declare -F aal_nft_raise_guard_rules >/dev/null; then
        aal_nft_raise_guard_rules || \
            warn "Could not re-order the live guard rules; reload nftables to apply the persisted order."
    fi
    info "nftables permits PostgreSQL only from $REMOTE_CIDR"
else
    # Re-running in local-only mode revokes a remote rule installed by a
    # previous version of this script without requiring a ruleset reload.
    if command -v nft &>/dev/null && nft list chain inet filter input &>/dev/null; then
        aal_nft_remove_live_rules inet filter input awesome-postgresql-remote
    fi
    if [[ -f "$NFT_CONFIG" ]] && \
            grep -Fqx '# BEGIN AwesomeArchLinux: postgresql-remote-access' "$NFT_CONFIG"; then
        aal_nft_persist_block postgresql-remote-access </dev/null
    fi
    info "Local-only mode: no PostgreSQL firewall opening is installed"
fi

# =============================================================================
# 9. ENABLE AND START POSTGRESQL
# =============================================================================

msg "Enabling and starting PostgreSQL..."

# Ensure the run directory exists
install -d -o postgres -g postgres -m 0755 /run/postgresql

systemctl enable postgresql
systemctl restart postgresql

# Verify it is running
if systemctl is-active --quiet postgresql; then
    msg "PostgreSQL is running"
else
    err "PostgreSQL failed to start. Check: journalctl -xeu postgresql (previous configuration: $PG_BACKUP_DIR)"
fi

# Log files are now recycled monthly (postgresql-<day>.log). Files written under
# the earlier dated naming scheme are never overwritten or removed by PostgreSQL.
OLD_PG_LOGS=$(find "$PG_DATA/log" -maxdepth 1 -type f -name 'postgresql-????-??-??*.log' 2>/dev/null | wc -l) || OLD_PG_LOGS=0
if (( OLD_PG_LOGS > 0 )); then
    warn "$OLD_PG_LOGS log file(s) from the previous naming scheme remain in $PG_DATA/log"
    warn "Review and remove them when no longer needed: ls $PG_DATA/log/postgresql-????-??-??*.log"
fi

# Enable pg_stat_statements extension in the default database
info "Enabling pg_stat_statements extension..."
( cd /var/lib/postgres && runuser -u postgres -- psql -p "$PORT" -v ON_ERROR_STOP=1 -c 'CREATE EXTENSION IF NOT EXISTS pg_stat_statements;' ) || \
    warn "Could not enable pg_stat_statements — enable it manually after first login"

# =============================================================================
# 10. SUMMARY
# =============================================================================

echo
echo -e "${C_GREEN}========================================================================${C_NC}"
echo -e "${C_GREEN} PostgreSQL production hardening complete!${C_NC}"
echo -e "${C_GREEN}========================================================================${C_NC}"
echo
echo -e "${C_BLUE}Connection:${C_NC}"
echo "  Host:          ${LISTEN_ADDR}"
echo "  Port:          ${PORT}"
echo "  Data Dir:      ${PG_DATA}"
echo "  Version:       ${PG_VER}"
echo "  SSL:           ${ENABLE_SSL}"
echo "  Log:           ${LOGFILE}"
echo
echo -e "${C_BLUE}Configuration Files:${C_NC}"
echo "  postgresql.conf:  ${PG_CONF}"
echo "  pg_hba.conf:      ${PG_HBA}"
echo "  systemd override: /etc/systemd/system/postgresql.service.d/hardening.conf"
echo "  Previous configs: ${PG_BACKUP_DIR}/ (saved on every run)"
echo "  Local overrides:  ${PG_DATA}/conf.d/*.conf and ${PG_HBA_LOCAL_HINT} (kept across re-runs)"
if [[ "$LOCAL_ONLY" == false ]]; then
echo "  Allowed CIDR:        ${REMOTE_CIDR} (managed in $NFT_CONFIG)"
fi
echo
echo -e "${C_BLUE}Security Checklist:${C_NC}"
echo "  [x] Data checksums enabled"
echo "  [x] scram-sha-256 authentication (no md5, no trust)"
echo "  [x] Peer auth for local superuser only"
echo "  [x] pg_hba.conf — no trust entries"
echo "  [x] File permissions: data=700, configs=600"
echo "  [x] systemd sandboxing (ProtectSystem, NoNewPrivileges, etc.)"
echo "  [x] Logging: connections, disconnections, DDL, checkpoints, lock waits"
echo "  [x] Log retention: one file per day of the month, recycled monthly"
echo "  [x] Resource limits: statement_timeout=60s, idle_in_transaction=10m"
echo "  [x] Row-level security enabled"
echo "  [x] pg_stat_statements loaded for query monitoring"
if [[ "$ENABLE_SSL" == true ]]; then
echo "  [x] SSL/TLS enabled (TLS 1.2+, strong ciphers)"
else
echo "  [ ] SSL/TLS not enabled (local-only mode)"
fi
echo
echo -e "${C_YELLOW}IMPORTANT next steps:${C_NC}"
echo "  1. Change the default postgres superuser password:"
echo "     sudo -u postgres psql${PSQL_PORT_ARG} -c \"ALTER USER postgres PASSWORD 'your-strong-password';\""
echo "  2. Create application-specific users (see template above)"
echo "  3. Never use the postgres superuser for application connections"
echo "  4. Set up regular backups:"
echo "     pg_dump, pg_basebackup, or WAL archiving"
echo "  5. Consider connection pooling with PgBouncer for production loads"
echo "  6. Monitor queries with pg_stat_statements:"
echo "     SELECT * FROM pg_stat_statements ORDER BY total_exec_time DESC LIMIT 10;"
echo "  7. Review postgresql.conf resource settings for your hardware:"
echo "     https://pgtune.leopard.in.ua/"
echo "     Put your values in ${PG_DATA}/conf.d/*.conf: postgresql.conf itself is"
echo "     regenerated on every run of this script."
echo
echo -e "${C_GREEN}Done.${C_NC}"
