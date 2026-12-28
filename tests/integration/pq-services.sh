#!/usr/bin/env bash
# Disposable Alpine service fixtures; never run against a deployed container.
# The required opt-in and container marker prevent execution by the host suite.
set -euo pipefail
[[ ${AAL_PQ_TEST_CONTAINER:-} == 1 && ( -f /run/.containerenv || -f /.dockerenv ) ]] || { echo 'Run only in the isolated test container'; exit 1; }
# shellcheck source=../lib.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)/lib.sh"
TMPDIR=$(mktemp -d)
export TMPDIR
chmod 755 "$TMPDIR"
CERT="$TMPDIR/cert.pem" KEY="$TMPDIR/key.pem"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$KEY" -out "$CERT" -subj /CN=pq.example -addext subjectAltName=DNS:pq.example -days 2 >/dev/null 2>&1
chmod 644 "$CERT"
cleanup() {
    runuser -u postgres -- pg_ctl -D "$TMPDIR/pg" -m immediate stop >/dev/null 2>&1 || true
    postfix stop >/dev/null 2>&1 || true
    [[ -z ${DOVE_PID:-} ]] || kill "$DOVE_PID" 2>/dev/null || true
    [[ -z ${SQUID_PID:-} ]] || kill "$SQUID_PID" 2>/dev/null || true
    [[ -z ${MARIA_PID:-} ]] || kill "$MARIA_PID" 2>/dev/null || true
}
trap cleanup EXIT
wait_port() {
    local port=$1 attempt
    for ((attempt=0; attempt<100; attempt++)); do
        [[ -n $(ss -H -ltn "sport = :$port") ]] && return 0
        sleep 0.1
    done
    echo "Listener $port never started" >&2
    return 1
}
handshake() {
    local port=$1 group=$2 name=$3 tls_version=${TLS_TEST_VERSION:--tls1_3}
    local -a group_args=(-groups "$group")
    if [[ $group == default ]]; then group=X25519MLKEM768; group_args=(); fi
    shift 3
    # Services may close after TLS without a protocol login; check the
    # negotiated group and certificate result, not an application-level EOF.
    timeout 10 openssl s_client -connect "127.0.0.1:$port" -servername pq.example \
        -verify_hostname pq.example -verify_return_error -CAfile "$CERT" \
        "$tls_version" "${group_args[@]}" -brief "$@" </dev/null > "$TMPDIR/handshake" 2>&1 || true
    if ! grep -q 'Verification: OK' "$TMPDIR/handshake" || ! grep -Eiq "(Negotiated TLS1.3 group:|Server Temp Key:|Peer Temp Key:) $group([ ,]|$)" "$TMPDIR/handshake"; then
        cat "$TMPDIR/handshake" >&2
        echo "FAIL: $name did not negotiate $group with a verified certificate" >&2
        return 1
    fi
    printf 'PASS: %s negotiated %s with a verified certificate (%s)\n' "$name" "$group" "$tls_version"
}

# PostgreSQL: use the installer's actual policy selection.
eval "$(extract_shell_function hardening/postgresql/postgresql.sh postgres_tls_group_policy)"
PG_GROUPS=$(postgres_tls_group_policy)
[[ $PG_GROUPS == *X25519MLKEM768* ]]
install -d -o postgres -g postgres -m 700 "$TMPDIR/pg"
runuser -u postgres -- initdb -D "$TMPDIR/pg" --auth-local=peer --auth-host=scram-sha-256 --no-instructions >/dev/null
install -o postgres -g postgres -m 600 "$KEY" "$TMPDIR/pg/key.pem"
cat >> "$TMPDIR/pg/postgresql.conf" <<PG
listen_addresses = '127.0.0.1'
port = 18432
unix_socket_directories = ''
ssl = on
ssl_cert_file = '$CERT'
ssl_key_file = '$TMPDIR/pg/key.pem'
ssl_min_protocol_version = 'TLSv1.2'
ssl_prefer_server_ciphers = on
$PG_GROUPS
PG
runuser -u postgres -- pg_ctl -D "$TMPDIR/pg" -l "$TMPDIR/pg/startup.log" -w start >/dev/null
handshake 18432 X25519MLKEM768 PostgreSQL -starttls postgres
handshake 18432 default PostgreSQL -starttls postgres
handshake 18432 X25519 PostgreSQL -starttls postgres

# Postfix: exercise the 3.10 compatibility branch with a real SMTP service.
eval "$(extract_shell_function hardening/postfix/postfix.sh postfix_tls_group_policy)"
MAIL_VERSION=$(postconf -dh mail_version)
MAIL_POLICY=$(postfix_tls_group_policy "${MAIL_VERSION%.*}")
postconf -e 'myhostname=pq.example' 'inet_interfaces=127.0.0.1' 'inet_protocols=ipv4' \
    'smtpd_tls_security_level=may' "smtpd_tls_cert_file=$CERT" "smtpd_tls_key_file=$KEY" \
    'smtpd_tls_protocols=>=TLSv1.2' 'smtpd_recipient_restrictions=reject'
while IFS= read -r setting; do
    if [[ $setting == tls_* ]]; then postconf -e "$setting"; fi
done <<< "$MAIL_POLICY"
printf '127.0.0.1:18425 inet n - n - - smtpd\nproxymap unix - - n - - proxymap\ntlsmgr unix - - n 1000? 1 tlsmgr\nanvil unix - - n - 1 anvil\n' > /etc/postfix/master.cf
postconf -X smtpd_tls_eecdh_grade
chmod 644 /etc/postfix/main.cf /etc/postfix/master.cf
postfix start
wait_port 18425
handshake 18425 X25519MLKEM768 Postfix -starttls smtp
handshake 18425 default Postfix -starttls smtp
handshake 18425 X25519 Postfix -starttls smtp

# Squid: use the exact generated tls-dh option with no classical curve prefix.
DH_OPTION=$(sed -n 's/^  \(tls-dh=.*\)$/\1/p' /work/hardening/proxy/proxy.sh)
SQUID_SSL_DIR="$TMPDIR"
DH_OPTION=${DH_OPTION//'${SQUID_SSL_DIR}'/$SQUID_SSL_DIR}
openssl genpkey -genparam -algorithm DH -pkeyopt group:ffdhe2048 -out "$TMPDIR/dhparam.pem" >/dev/null 2>&1
# Only fixture keys are made group-readable for the proxy's unprivileged worker.
chgrp squid "$KEY"; chmod 640 "$KEY"
mkdir "$TMPDIR/squid"
chown squid:squid "$TMPDIR/squid"
cat > "$TMPDIR/squid.conf" <<SQ
http_port 127.0.0.1:18328
https_port 127.0.0.1:18443 accel tls-cert=$CERT tls-key=$KEY $DH_OPTION
visible_hostname pq.example
http_access deny all
cache_dir null $TMPDIR/squid
cache_log $TMPDIR/squid/cache.log
access_log none
pid_filename $TMPDIR/squid/pid
coredump_dir $TMPDIR/squid
SQ
squid -k parse -f "$TMPDIR/squid.conf" > "$TMPDIR/squid-parse.log" 2>&1
squid -N -f "$TMPDIR/squid.conf" > "$TMPDIR/squid-start.log" 2>&1 & SQUID_PID=$!
wait_port 18443
handshake 18443 X25519MLKEM768 Squid
handshake 18443 default Squid
handshake 18443 X25519 Squid
TLS_TEST_VERSION=-tls1_2 handshake 18443 X25519 Squid-TLS12

# MariaDB: no curve override, as in the generated server configuration.
install -d -o mysql -g mysql -m 700 "$TMPDIR/mysql"
install -o mysql -g mysql -m 600 "$KEY" "$TMPDIR/mysql/key.pem"
mariadb-install-db --user=mysql --datadir="$TMPDIR/mysql" --tmpdir="$TMPDIR/mysql" --skip-test-db > "$TMPDIR/maria-init.log" 2>&1
MYSQL_SOCKET_DIR=$(mktemp -d /dev/shm/pq-mysql.XXXXXX)
chown mysql:mysql "$MYSQL_SOCKET_DIR"
mariadbd --no-defaults --user=mysql --datadir="$TMPDIR/mysql" --tmpdir="$TMPDIR/mysql" --socket="$MYSQL_SOCKET_DIR/socket" \
    --pid-file="$TMPDIR/mysql/pid" --bind-address=127.0.0.1 --port=18306 \
    --ssl-cert="$CERT" --ssl-key="$TMPDIR/mysql/key.pem" --tls-version=TLSv1.2,TLSv1.3 \
    --require-secure-transport=ON > "$TMPDIR/maria-start.log" 2>&1 & MARIA_PID=$!
wait_port 18306
handshake 18306 X25519MLKEM768 MariaDB -starttls mysql
handshake 18306 default MariaDB -starttls mysql
handshake 18306 X25519 MariaDB -starttls mysql

# Dovecot: an empty curve list deliberately retains library defaults.
DOVE_BASE=$(mktemp -d /dev/shm/pq-dove.XXXXXX)
chmod 755 "$DOVE_BASE"
touch "$TMPDIR/users"
cat > "$TMPDIR/dovecot.conf" <<DOVE
dovecot_config_version = 2.4.0
dovecot_storage_version = 2.4.0
base_dir = $DOVE_BASE
protocols = imap
listen = 127.0.0.1
log_path = $TMPDIR/dovecot.log
ssl = required
ssl_min_protocol = TLSv1.2
ssl_curve_list =
ssl_server {
  cert_file = $CERT
  key_file = $KEY
  prefer_ciphers = server
}
passdb passwd-file {
  passwd_file_path = $TMPDIR/users
}
service imap-login {
  inet_listener imap {
    port = 0
  }
  inet_listener imaps {
    port = 18993
    ssl = yes
  }
}
DOVE
doveconf -c "$TMPDIR/dovecot.conf" -n > "$TMPDIR/dove-parsed"
dovecot -F -c "$TMPDIR/dovecot.conf" & DOVE_PID=$!
wait_port 18993
handshake 18993 X25519MLKEM768 Dovecot
handshake 18993 default Dovecot
handshake 18993 X25519 Dovecot
