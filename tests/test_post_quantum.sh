#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
source "$REPO_ROOT/hardening/lib/ssh-crypto.sh"

test_kex_capabilities() {
    local actual
    ssh() { printf '%s\n' curve25519-sha256 sntrup761x25519-sha512@openssh.com mlkem768x25519-sha256 sntrup761x25519-sha512; }
    actual=$(aal_ssh_kex_algorithms)
    assert_eq "$actual" 'mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256'
    actual=$(aal_ssh_kex_algorithms required)
    assert_eq "$actual" 'mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com'

    # OpenSSH before ML-KEM support still gets its supported hybrid exchange.
    ssh() { printf '%s\n' sntrup761x25519-sha512@openssh.com curve25519-sha256; }
    actual=$(aal_ssh_kex_algorithms)
    assert_eq "$actual" 'sntrup761x25519-sha512@openssh.com,curve25519-sha256'
    assert_eq "$(aal_ssh_kex_algorithms required)" sntrup761x25519-sha512@openssh.com

    ssh() { printf '%s\n' curve25519-sha256 diffie-hellman-group14-sha256; }
    if aal_ssh_kex_algorithms >/dev/null 2>&1; then fail 'classical-only builds must be refused'; fi
    ssh() { return 1; }
    if aal_ssh_kex_algorithms >/dev/null 2>&1; then fail 'failed capability query must be refused'; fi
    if aal_ssh_kex_algorithms typo >/dev/null 2>&1; then fail 'unknown policies must be refused'; fi
}

test_client_transaction() {
    command -v ssh >/dev/null || { echo 'openssh client unavailable'; return 77; }
    local client_home="$TMPDIR/home with spaces" CONFIG_FILE KEY_FILE SSH_KEX_ALGORITHMS
    local SERVER_IP=example.invalid SSH_PORT=2222 USERNAME=alice BBlue='' NC='' effective backup
    CONFIG_FILE="$client_home/.ssh/config"
    KEY_FILE="$client_home/.ssh/id_ed25519"
    SSH_KEX_ALGORITHMS=$(aal_ssh_kex_algorithms required)
    mkdir -p "$client_home/.ssh"
    cat > "$CONFIG_FILE" <<'EOF'
Host *
    KexAlgorithms curve25519-sha256
Host myserver
    HostName old.invalid
Host other
    HostName other.invalid
EOF
    eval "$(extract_shell_function hardening/ssh/ssh_client.sh configure_ssh_client)"
    configure_ssh_client
    effective=$(ssh -G -F "$CONFIG_FILE" myserver 2>/dev/null)
    assert_contains "$effective" "kexalgorithms $SSH_KEX_ALGORITHMS" 'specific PQ block precedes wildcard settings'
    assert_contains "$effective" 'hostname example.invalid'
    assert_contains "$effective" "identityfile $KEY_FILE" 'identity paths with spaces parse correctly'
    assert_file_mode "$CONFIG_FILE" 600
    for backup in "$client_home"/.ssh/config.bak.*; do assert_file_mode "$backup" 600; done
    effective=$(ssh -G -F "$CONFIG_FILE" other 2>/dev/null)
    assert_contains "$effective" 'hostname other.invalid' 'other hosts survive the rewrite'
    assert_contains "$effective" 'kexalgorithms curve25519-sha256' 'other hosts retain their settings'
    configure_ssh_client
    assert_eq "$(grep -c '^Host myserver$' "$CONFIG_FILE")" 1 'reruns replace the managed host'

    cp "$CONFIG_FILE" "$TMPDIR/before"
    # Execute in a separate shell so errexit is not disabled by the test's if.
    export CONFIG_FILE KEY_FILE SSH_KEX_ALGORITHMS SERVER_IP SSH_PORT USERNAME BBlue NC
    if bash -c 'set -euo pipefail; eval "$1"; ssh() { return 1; }; configure_ssh_client' _ \
        "$(extract_shell_function hardening/ssh/ssh_client.sh configure_ssh_client)"; then
        fail 'parser failure must stop the update'
    fi
    cmp -s "$CONFIG_FILE" "$TMPDIR/before" || fail 'failed validation changed the config'
    if compgen -G "$client_home/.ssh/.config.*" >/dev/null; then fail 'candidate files leaked'; fi
}

test_pq_audit() {
    local output kex_value='' sshd_status=0
    category_header() { :; }
    result_pass() { printf 'PASS: %s\n' "$1"; }
    result_warn() { printf 'WARN: %s\n' "$1"; }
    result_fail() { printf 'FAIL: %s\n' "$1"; }
    sshd() { printf 'KexAlgorithms %s\n' "$kex_value"; return "$sshd_status"; }
    eval "$(extract_shell_function utils/audit-check.sh check_ssh_post_quantum)"
    kex_value='mlkem768x25519-sha256,curve25519-sha256'
    output=$(check_ssh_post_quantum)
    assert_contains "$output" 'PASS: sshd offers hybrid'
    assert_contains "$output" 'WARN: SSH permits classical fallback'
    assert_not_contains "$output" 'PASS: sshd requires'
    kex_value='sntrup761x25519-sha512@openssh.com'
    output=$(check_ssh_post_quantum)
    assert_contains "$output" 'PASS: sshd requires hybrid'
    assert_not_contains "$output" 'WARN:'
    kex_value='curve25519-sha256,mlkem768x25519-sha256'
    assert_contains "$(check_ssh_post_quantum)" 'WARN: Hybrid post-quantum KEX is available but not listed first'
    kex_value=curve25519-sha256
    assert_contains "$(check_ssh_post_quantum)" 'WARN: No supported hybrid'
    sshd_status=1
    output=$(check_ssh_post_quantum)
    assert_contains "$output" 'FAIL: Cannot validate effective sshd'
    assert_not_contains "$output" 'PASS:' 'failed sshd query cannot pass a PQ check'
}

# The extracted heredoc consumes TLS_PROTOCOLS, TLS_GROUPS and CERT_DIR via eval.
# shellcheck disable=SC2034
test_nginx_tls_config() {
    command -v nginx >/dev/null || { echo 'nginx unavailable'; return 77; }
    command -v openssl >/dev/null || { echo 'openssl unavailable'; return 77; }
    local SSL_CONF="$TMPDIR/ssl.conf" CERT_DIR="$TMPDIR/cert" TLS_PROTOCOLS TLS_GROUPS block mode
    mkdir -p "$CERT_DIR"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
        -keyout "$CERT_DIR/privkey.pem" -out "$CERT_DIR/fullchain.pem" \
        -subj /CN=localhost -days 1 >/dev/null 2>&1
    block=$(awk '/^cat > "\$SSL_CONF" <<EOF$/ { emit=1 } emit { print } emit && /^EOF$/ { exit }' \
        "$REPO_ROOT/hardening/nginx/nginx.sh")
    [[ -n "$block" ]] || fail 'nginx TLS template missing'
    for mode in prefer required; do
        TLS_PROTOCOLS='TLSv1.2 TLSv1.3'; TLS_GROUPS=auto
        if [[ "$mode" == required ]]; then
            TLS_PROTOCOLS=TLSv1.3; TLS_GROUPS=X25519MLKEM768
        fi
        eval "$block"
        cat > "$TMPDIR/nginx.conf" <<EOF
pid $TMPDIR/nginx.pid;
error_log stderr;
events {}
http {
    access_log off;
    include $SSL_CONF;
    server { listen 127.0.0.1:18443 ssl; }
}
EOF
        # Old TLS libraries must reject PQ-only mode instead of silently downgrading.
        if [[ "$mode" == required ]] && ! openssl list -tls-groups -tls1_3 2>/dev/null | grep -qi X25519MLKEM768; then
            if nginx -t -p "$TMPDIR/" -c "$TMPDIR/nginx.conf"; then
                fail 'PQ-only mode unexpectedly accepted by an older TLS library'
            fi
        else
            nginx -t -p "$TMPDIR/" -c "$TMPDIR/nginx.conf"
        fi
    done
}

test_database_and_mail_groups() {
    eval "$(extract_shell_function hardening/postgresql/postgresql.sh postgres_tls_group_policy)"
    eval "$(extract_shell_function hardening/postfix/postfix.sh postfix_tls_group_policy)"
    local PG_DESCRIBE='ssl_groups string default' SSL_GROUPS='x25519:X25519MLKEM768:secp256r1' PG_QUERY_FAIL=false
    postgres() { [[ "$PG_QUERY_FAIL" == false ]] || return 1; printf '%s\n' "$PG_DESCRIBE"; }
    openssl() { printf '%s\n' "$SSL_GROUPS"; }
    assert_eq "$(postgres_tls_group_policy)" "ssl_groups = 'X25519MLKEM768:X25519:prime256v1'"
    SSL_GROUPS='x25519:secp256r1'
    assert_eq "$(postgres_tls_group_policy 2>"$TMPDIR/warning")" ''
    assert_contains "$(cat "$TMPDIR/warning")" 'Cannot confirm'
    SSL_GROUPS=X25519MLKEM768; PG_DESCRIBE='ssl_ecdh_curve string prime256v1'
    assert_eq "$(postgres_tls_group_policy 2>"$TMPDIR/warning")" ''
    assert_contains "$(cat "$TMPDIR/warning")" 'upgrade to 18+'
    PG_QUERY_FAIL=true
    if postgres_tls_group_policy; then fail 'failed PostgreSQL query accepted'; fi
    PG_QUERY_FAIL=false; PG_DESCRIBE='ssl_groups string default'
    openssl() { return 1; }
    assert_eq "$(postgres_tls_group_policy 2>"$TMPDIR/warning")" ''
    assert_contains "$(cat "$TMPDIR/warning")" 'Cannot confirm'
    local policy version
    policy=$(postfix_tls_group_policy 3.10)
    assert_contains "$policy" 'tls_eecdh_auto_curves ='
    assert_contains "$policy" 'tls_ffdhe_auto_groups ='
    for version in 3.11 3.12 4.0; do
        policy=$(postfix_tls_group_policy "$version")
        assert_not_contains "$policy" 'tls_eecdh_auto_curves ='
        assert_contains "$policy" 'native Postfix'
    done
    policy=$(postfix_tls_group_policy 3.9 2>"$TMPDIR/warning")
    assert_not_contains "$policy" 'tls_eecdh_auto_curves ='
    assert_contains "$(cat "$TMPDIR/warning")" 'Upgrade Postfix'
    if postfix_tls_group_policy broken; then fail 'invalid Postfix version accepted'; fi
}

test_service_group_wiring() {
    # The extracted template consumes TLS_CIPHERS through eval.
    # shellcheck disable=SC2034
    local block config TLS_CIPHERS=fixture POSTFIX_GROUP_POLICY
    POSTFIX_GROUP_POLICY=$(extract_shell_function hardening/postfix/postfix.sh postfix_tls_group_policy)
    eval "$POSTFIX_GROUP_POLICY"
    POSTFIX_GROUP_POLICY=$(postfix_tls_group_policy 3.10)
    block=$(awk '/^tls_high_cipherlist = / { emit=1 } emit { print } emit && /^smtpd_tls_loglevel = / { exit }' "$REPO_ROOT/hardening/postfix/postfix.sh")
    config=$(eval 'cat <<EOF
'"$block"'
EOF')
    assert_contains "$config" 'tls_eecdh_auto_curves ='
    assert_contains "$config" 'tls_ffdhe_auto_groups ='
    block=$(awk '/^ssl = required$/ { emit=1 } emit { print } emit && /^ssl_server / { exit }' "$REPO_ROOT/hardening/postfix/postfix.sh")
    assert_contains "$block" $'ssl_curve_list =\n'
    # Squid's optional curve prefix overrides every TLS group's library
    # default, including TLS 1.3. Keep DH params without pinning an EC curve.
    local proxy
    proxy=$(script_code "$REPO_ROOT/hardening/proxy/proxy.sh")
    assert_contains "$proxy" 'tls-dh=${SQUID_SSL_DIR}/dhparam.pem'
    assert_not_contains "$proxy" 'tls-dh=prime256v1:'
    local pg
    pg=$(script_code "$REPO_ROOT/hardening/postgresql/postgresql.sh")
    assert_contains "$pg" 'PG_TLS_GROUP_POLICY=$(postgres_tls_group_policy)'
    assert_contains "$pg" $'\n$PG_TLS_GROUP_POLICY\nEOF'
}

run_test 'SSH capability selection, compatibility, strict mode and failure cases' test_kex_capabilities
run_test 'SSH client atomic validation, precedence, permissions and reruns' test_client_transaction
run_test 'PQ audit distinguishes availability, requirement and failed queries' test_pq_audit
run_test 'nginx parses generated default and PQ-only TLS configurations' test_nginx_tls_config
run_test 'PostgreSQL and Postfix choose version-compatible hybrid group policies' test_database_and_mail_groups
run_test 'Generated database, mail and proxy settings preserve hybrid group negotiation' test_service_group_wiring
finish_test_file test_post_quantum.sh
