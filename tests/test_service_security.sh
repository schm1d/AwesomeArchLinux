#!/usr/bin/env bash
# Service security regressions; installers are never run against the host.
# Variables below are consumed by extracted production functions/templates.
# shellcheck disable=SC2034
set -euo pipefail
# shellcheck disable=SC1090,SC1091
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

# shellcheck disable=SC1091
source "$REPO_ROOT/hardening/lib/validation.sh"

test_remote_preflight() {
    local cidr out rc
    for cidr in 192.0.2.0/24 198.51.100.25/32 10.0.0.0/8; do
        aal_valid_ipv4_network "$cidr" || fail "rejected $cidr"
    done
    for cidr in '' 0.0.0.0/0 10.0.0.1/24 300.0.0.0/8 010.0.0.0/8 10.0.0.0/33 '10.0.0.0/8; accept' $'10.0.0.0/8\naccept'; do
        if aal_valid_ipv4_network "$cidr"; then fail "accepted $cidr"; fi
    done
    id() { echo 0; }
    export -f id
    # Every case must exit at preflight, before logs, package installs or data writes.
    local args
    for args in '--no-local' '--no-local --ssl' '--no-local --ssl --allow-cidr 0.0.0.0/0' '--allow-cidr 192.0.2.0/24'; do
        rc=0
        # shellcheck disable=SC2086
        out=$(bash "$REPO_ROOT/hardening/mariadb/mariadb.sh" $args 2>&1) || rc=$?
        assert_eq "$rc" 1
        assert_contains "$out" 'requires'
    done
}

test_service_firewalls() {
    # Use the real persistence helper with an nft command fixture. It captures
    # transactions without touching host firewall state.
    # shellcheck disable=SC1091
    source "$REPO_ROOT/hardening/lib/nftables.sh"
    eval "$(extract_shell_function hardening/mariadb/mariadb.sh configure_mariadb_firewall)"
    eval "$(extract_shell_function hardening/nodejs/nodejs.sh protect_node_backend)"
    local AAL_NFT_CONFIG="$TMPDIR/nftables.conf" LOCAL_ONLY=false REMOTE_CIDR=192.0.2.0/24 PORT=3306 APP_NAME=api
    local NFT_CALLS="$TMPDIR/calls" NFT_APPLY_FAIL=false NFT_VALIDATE_FAIL=false OLD_LISTENER=""
    ss() { printf '%s' "$OLD_LISTENER"; }
    warn() { :; }
    printf 'flush ruleset\ntable inet filter { chain input { type filter hook input priority 0; policy accept; } }\n' > "$AAL_NFT_CONFIG"
    install() {
        [[ "$1 $2 $3 $4" == '-o root -g root' ]] || return 99
        shift 4
        command install "$@"
    }
    nft() {
        if [[ "$1" == -c && "$NFT_VALIDATE_FAIL" == true ]]; then return 1; fi
        if [[ "$*" == '-a list chain inet filter input' ]]; then
            printf 'tcp dport 3307 accept comment "awesome-mariadb-remote" # handle 7\n'
            return
        fi
        if [[ "$*" == '-f -' ]]; then
            cat >> "$NFT_CALLS"
            [[ "$NFT_APPLY_FAIL" != true ]]
        fi
    }
    configure_mariadb_firewall
    local persisted transaction
    persisted=$(cat "$AAL_NFT_CONFIG"); transaction=$(cat "$NFT_CALLS")
    assert_contains "$persisted" 'ip saddr != 192.0.2.0/24 tcp dport 3306 drop'
    assert_contains "$persisted" 'meta nfproto ipv6 tcp dport 3306 drop'
    assert_contains "$transaction" 'delete rule inet filter input handle 7'
    assert_contains "$transaction" 'ip saddr 192.0.2.0/24 tcp dport 3306 ct state new accept'
    assert_eq "$(awk '/^# BEGIN/ { last=$0 } END { print last }' "$AAL_NFT_CONFIG")" '# BEGIN AwesomeArchLinux: mariadb-remote-guard'
    configure_mariadb_firewall
    assert_eq "$(cat "$AAL_NFT_CONFIG")" "$persisted" 'remote rerun is idempotent'
    PORT=3000
    protect_node_backend
    assert_contains "$(cat "$AAL_NFT_CONFIG")" 'iifname != "lo" tcp dport 3000 drop'
    PORT=3001
    protect_node_backend
    assert_contains "$(cat "$AAL_NFT_CONFIG")" 'tcp dport 3000 drop' 'old guard retained during migration'
    OLD_LISTENER='LISTEN 0 128 0.0.0.0:3000 0.0.0.0:*'
    protect_node_backend finalize
    assert_contains "$(cat "$AAL_NFT_CONFIG")" 'tcp dport 3000 drop' 'still-listening old backend stays guarded'
    OLD_LISTENER=""
    protect_node_backend finalize
    assert_not_contains "$(cat "$AAL_NFT_CONFIG")" 'tcp dport 3000'
    assert_contains "$(cat "$AAL_NFT_CONFIG")" 'tcp dport 3001 drop'
    LOCAL_ONLY=true
    configure_mariadb_firewall
    assert_not_contains "$(cat "$AAL_NFT_CONFIG")" 'tcp dport 3306'
    assert_contains "$(cat "$AAL_NFT_CONFIG")" 'tcp dport 3001 drop'
    NFT_APPLY_FAIL=true
    if protect_node_backend; then fail 'backend firewall error ignored'; fi
    LOCAL_ONLY=false
    if configure_mariadb_firewall; then fail 'database firewall error ignored'; fi
    NFT_APPLY_FAIL=false; NFT_VALIDATE_FAIL=true
    transaction=$(cat "$NFT_CALLS")
    if protect_node_backend; then fail 'invalid persistent firewall accepted'; fi
    assert_eq "$(cat "$NFT_CALLS")" "$transaction" 'invalid persistence never applied live'
}

test_scan_evidence() {
    eval "$(extract_shell_function utils/audit-check.sh check_package_security)"
    local failures=0 passes=0 timer_ok=true service_result=success service_exit=0
    category_header() { :; }
    result_pass() { passes=$((passes + 1)); }
    result_fail() { failures=$((failures + 1)); }
    systemctl() {
        case "$*" in
            *' -p Result --value') echo "$service_result" ;;
            *' -p ExecMainStatus --value') echo "$service_exit" ;;
            *) [[ "$timer_ok" == true ]] ;;
        esac
    }
    mkdir -p "$TMPDIR/var/log"
    local status="$TMPDIR/var/log/arch-audit.status" report="$TMPDIR/var/log/arch-audit.log" state now
    now=$(date +%s)
    check_package_security "$TMPDIR"
    assert_eq "$failures" 1 'timer alone is insufficient'
    touch "$report"
    for state in "clean $((now-172801))" "clean $((now+100))" "error $now" "findings $now" "running $now" 'clean garbage' 'clean 1 extra'; do
        failures=0
        printf '%s\n' "$state" > "$status"
        check_package_security "$TMPDIR"
        assert_eq "$failures" 1 "reject $state"
    done
    printf 'clean %s\n' "$now" > "$status"
    failures=0; passes=0
    check_package_security "$TMPDIR"
    assert_eq "$failures" 0
    assert_eq "$passes" 2
    printf 'vulnerable package\n' > "$report"
    check_package_security "$TMPDIR"
    assert_eq "$failures" 1 'nonempty report cannot pass'
    : > "$report"
    failures=0; service_result=timeout
    check_package_security "$TMPDIR"
    assert_eq "$failures" 1 'failed service cannot reuse old clean evidence'
    failures=0; service_result=success; timer_ok=false
    check_package_security "$TMPDIR"
    assert_eq "$failures" 1 'disabled timer fails even after a clean scan'
}

test_node_certificate_validation() {
    command -v openssl >/dev/null || return 77
    # Relocate only the allowed certificate directory into the fixture; spoof
    # uid for non-root test runners, but use real key modes and OpenSSL checks.
    local fn TLS_CERT="$TMPDIR/etc/nginx/fullchain.pem" TLS_KEY="$TMPDIR/etc/nginx/key.pem" DOMAIN=app.example.com
    mkdir -p "$TMPDIR/etc/nginx"
    fn=$(extract_shell_function hardening/nodejs/nodejs.sh validate_node_tls)
    fn="${fn/\^\/etc\//^$TMPDIR/etc/}"
    eval "$fn"
    stat() { printf '0:%s\n' "$(command stat -Lc '%a' "${@: -1}")"; }
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout "$TLS_KEY" -out "$TLS_CERT" -subj /CN=app.example.com \
        -addext subjectAltName=DNS:app.example.com -days 3 >/dev/null 2>&1
    chmod 600 "$TLS_KEY"
    validate_node_tls
    DOMAIN=wrong.example.com
    if validate_node_tls; then fail 'wrong hostname accepted'; fi
    DOMAIN=app.example.com
    chmod 644 "$TLS_KEY"
    if validate_node_tls; then fail 'publicly readable private key accepted'; fi
    chmod 600 "$TLS_KEY"
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$TLS_KEY" >/dev/null 2>&1
    if validate_node_tls; then fail 'mismatched key accepted'; fi
    rm "$TLS_CERT"
    if validate_node_tls; then fail 'missing certificate accepted'; fi
}

test_nginx_service_templates() {
    command -v nginx >/dev/null || return 77
    command -v openssl >/dev/null || return 77
    local APP_NAME=api PORT=3000 DOMAIN=app.example.com TLS_CERT="$TMPDIR/cert.pem" TLS_KEY="$TMPDIR/key.pem"
    local NODE_TLS_POLICY='    ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve auto;' SECURITY_CONF="$TMPDIR/headers.conf" block
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout "$TLS_KEY" -out "$TLS_CERT" -subj /CN=app.example.com -days 3 >/dev/null 2>&1
    eval "$(extract_shell_function hardening/nodejs/nodejs.sh render_node_nginx_site)"
    render_node_nginx_site > "$TMPDIR/site.conf"
    mkdir -p "$TMPDIR/logs"
    assert_eq "$(awk '/^# ACME-Webroot:/ { print $3 }' "$TMPDIR/site.conf")" /var/www/letsencrypt 'nginx certificate tooling can discover the challenge root'
    local http_block
    http_block=$(sed -n '/# HTTP exposes/,/listen 443 ssl/p' "$TMPDIR/site.conf")
    assert_contains "$http_block" 'return 308 https://app.example.com$request_uri'
    assert_not_contains "$http_block" proxy_pass
    assert_contains "$(cat "$TMPDIR/site.conf")" 'ssl_early_data off;'
    block=$(awk '/^cat > "\$SECURITY_CONF" <<'"'"'HEADERS'"'"'$/ { emit=1 } emit { print } emit && /^HEADERS$/ { exit }' "$REPO_ROOT/hardening/nginx/nginx.sh")
    [[ -n "$block" ]] || fail 'security header template missing'
    eval "$block"
    assert_not_contains "$(cat "$SECURITY_CONF")" "'unsafe-inline'"
    assert_not_contains "$(cat "$SECURITY_CONF")" google
    assert_contains "$(cat "$SECURITY_CONF")" "object-src 'none'"
    # The optional headers-more module is unavailable on some CI nginx builds.
    sed -i '/^more_clear_headers /d' "$SECURITY_CONF"
    cat > "$TMPDIR/nginx.conf" <<CONF
pid $TMPDIR/nginx.pid;
error_log stderr;
events {}
http {
    access_log off;
    include $TMPDIR/site.conf;
    server { listen 127.0.0.1:18444; include $SECURITY_CONF; }
}
CONF
    nginx -t -p "$TMPDIR/" -c "$TMPDIR/nginx.conf"
}

run_test 'MariaDB rejects remote access without TLS and a narrow network' test_remote_preflight
run_test 'Service firewall allowlists, guards, reruns and failure handling' test_service_firewalls
run_test 'Package audit requires fresh successful clean scan evidence' test_scan_evidence
run_test 'Node TLS validates hostname, key, permissions and missing files' test_node_certificate_validation
run_test 'Real nginx parses HTTPS proxy and restrictive CSP templates' test_nginx_service_templates
finish_test_file test_service_security.sh
