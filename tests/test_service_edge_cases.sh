#!/usr/bin/env bash
# Regression fixtures never invoke an installer or mutate host services.
# shellcheck disable=SC2034
set -euo pipefail
# shellcheck disable=SC1090,SC1091
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

test_node_port_ownership() {
    eval "$(extract_shell_function hardening/nodejs/nodejs.sh validate_node_backend_port)"
    local PORT=22 APP_NAME=api MOCK_LISTENERS='LISTEN 0 128 *:22 *:* users:(("sshd",pid=123,fd=3))'
    local managed=false MOCK_PROCESS_GROUP=/system.slice/sshd.service socket_failure=false
    ss() { [[ "$socket_failure" == false ]] || return 1; printf '%s' "$MOCK_LISTENERS"; }
    generated_here() { [[ "$managed" == true ]]; }
    systemctl() { echo /system.slice/api.service; }
    awk() { printf '%s\n' "$MOCK_PROCESS_GROUP"; }
    if validate_node_backend_port; then fail 'occupied SSH port accepted'; fi
    managed=true
    if validate_node_backend_port; then fail 'foreign process accepted with a managed app unit'; fi
    PORT=3000; MOCK_PROCESS_GROUP=/system.slice/api.service
    MOCK_LISTENERS='LISTEN 0 128 127.0.0.1:3000 *:* users:(("node",pid=123,fd=3))'
    validate_node_backend_port
    validate_node_backend_port true
    MOCK_PROCESS_GROUP=/system.slice/api.service/worker
    validate_node_backend_port true
    MOCK_PROCESS_GROUP=/system.slice/api.service-other
    if validate_node_backend_port; then fail 'similar cgroup prefix accepted'; fi
    MOCK_PROCESS_GROUP=/system.slice/api.service
    MOCK_LISTENERS+=$'\nLISTEN 0 128 [::]:3000 [::]:*'
    if validate_node_backend_port; then fail 'listener with hidden PID accepted'; fi
    MOCK_LISTENERS=""
    validate_node_backend_port
    if validate_node_backend_port true; then fail 'no listener counted as ready'; fi
    socket_failure=true
    if validate_node_backend_port; then fail 'failed socket query accepted'; fi
}

test_node_startup_status() {
    eval "$(extract_shell_function hardening/nodejs/nodejs.sh start_node_application)"
    local ENTRY_POINT="$TMPDIR/main.js" APP_NAME=api PORT=3000 mode=ready checks=0 restarts=0 sleeps=0
    warn() { :; }
    sleep() { sleeps=$((sleeps + 1)); }
    systemctl() {
        case "$1" in
            restart) restarts=$((restarts + 1)); [[ "$mode" != restart_failure ]] ;;
            is-active) [[ "$mode" != inactive ]] ;;
            *) return 0 ;;
        esac
    }
    validate_node_backend_port() {
        checks=$((checks + 1))
        [[ "$mode" == ready || ( "$mode" == delayed && "$checks" -ge 3 ) ]]
    }
    if start_node_application; then fail 'missing entry point accepted'; fi
    assert_eq "$restarts" 0
    touch "$ENTRY_POINT"
    mode=restart_failure
    if start_node_application; then fail 'restart failure accepted'; fi
    for mode in inactive unbound; do
        sleeps=0
        if start_node_application; then fail "$mode service accepted"; fi
        assert_eq "$sleeps" 15 'bounded readiness wait'
    done
    mode=delayed; checks=0
    start_node_application
    assert_eq "$checks" 3 'waited for owned listener'
    mode=ready
    start_node_application
}

test_node_startup_rollback() {
    eval "$(extract_shell_function hardening/nodejs/nodejs.sh restore_nginx_site)"
    local APP_NAME=api PORT=3001 NGINX_MAIN_BACKUP="" NGINX_SITE="$TMPDIR/api.conf"
    local NGINX_SITE_BACKUP="$TMPDIR/api.conf.bak" block rc=0
    printf 'previous backend 3000\n' > "$NGINX_SITE_BACKUP"
    printf 'new backend 3001\n' > "$NGINX_SITE"
    block=$(awk '/^if ! start_node_application; then$/ { capture=1 } capture { print } capture && /^msg "\$APP_NAME service is running/ { exit }' "$REPO_ROOT/hardening/nodejs/nodejs.sh")
    [[ -n "$block" ]] || fail 'startup completion block missing'
    start_node_application() { return 1; }
    warn() { :; }
    err() { exit 1; }
    nginx() { return 0; }
    systemctl() { printf '%s\n' "$*" >> "$TMPDIR/systemctl"; }
    protect_node_backend() { touch "$TMPDIR/guard-cleaned"; }
    msg() { touch "$TMPDIR/success"; }
    ( eval "$block" ) || rc=$?
    assert_eq "$rc" 1 'startup failure reaches caller'
    assert_eq "$(cat "$NGINX_SITE")" 'previous backend 3000'
    assert_contains "$(cat "$TMPDIR/systemctl")" 'reload nginx'
    [[ ! -e "$TMPDIR/guard-cleaned" ]] || fail 'old guards cleaned after failed startup'
    [[ ! -e "$TMPDIR/success" ]] || fail 'success reported after failed startup'
    # A failed first installation removes its new vhost instead of leaving a
    # proxy enabled for a process which never became ready.
    NGINX_SITE_BACKUP=""
    ( eval "$block" ) || rc=$?
    [[ ! -e "$NGINX_SITE" ]] || fail 'new vhost left enabled after failed startup'
}

test_guard_reordering_preserves_migration() {
    # shellcheck disable=SC1091
    source "$REPO_ROOT/hardening/lib/nftables.sh"
    local AAL_NFT_CONFIG="$TMPDIR/nftables.conf" transaction
    cat > "$AAL_NFT_CONFIG" <<'RULES'
# BEGIN AwesomeArchLinux: node-migration
insert rule inet filter input iifname != "lo" tcp dport 3000 drop comment "awesome-node"
insert rule inet filter input iifname != "lo" tcp dport 3001 drop comment "awesome-node"
# END AwesomeArchLinux: node-migration
RULES
    nft() {
        if [[ "$*" == '-a list chain inet filter input' ]]; then
            printf 'tcp dport 3000 drop comment "awesome-node" # handle 7\n'
            printf 'tcp dport 3001 drop comment "awesome-node" # handle 8\n'
        elif [[ "$*" == '-f -' ]]; then
            [[ ! -e "$TMPDIR/transaction" ]] || return 98
            cat > "$TMPDIR/transaction"
        else
            return 99
        fi
    }
    aal_nft_raise_guard_rules
    transaction=$(cat "$TMPDIR/transaction")
    assert_contains "$transaction" 'tcp dport 3000 drop'
    assert_contains "$transaction" 'tcp dport 3001 drop'
    assert_eq "$(grep -c '^delete rule .* handle 7$' "$TMPDIR/transaction")" 1
    assert_eq "$(grep -c '^delete rule .* handle 8$' "$TMPDIR/transaction")" 1
    assert_eq "$(grep -c '^insert rule ' "$TMPDIR/transaction")" 2 'both guards are reinserted'
}

test_npm_audit_exit_status() {
    local APP_PATH="$TMPDIR/app" APP_NAME=api AUDIT_SCRIPT="$TMPDIR/audit.sh" block rc expected
    mkdir -p "$APP_PATH"
    block=$(awk '/^cat > "\$AUDIT_SCRIPT" <<EOF$/ { capture=1 } capture { print } capture && /^EOF$/ { exit }' "$REPO_ROOT/hardening/nodejs/nodejs.sh")
    [[ -n "$block" ]] || fail 'audit template missing'
    eval "$block"
    sed -i "s|/var/log/|$TMPDIR/logs/|g" "$AUDIT_SCRIPT"
    npm() { return "$FAKE_NPM_STATUS"; }
    export -f npm
    for expected in 0 1 42; do
        rc=0
        FAKE_NPM_STATUS="$expected" bash "$AUDIT_SCRIPT" || rc=$?
        assert_eq "$rc" "$expected" 'preserves npm findings/fetch-failure status'
    done
}

test_web_backup_sources() {
    eval "$(extract_shell_function utils/backup.sh backup_source_paths)"
    local paths
    paths=$(backup_source_paths "$TMPDIR")
    assert_not_contains "$paths" "$TMPDIR/var/www"
    assert_not_contains "$paths" "$TMPDIR/srv"
    mkdir -p "$TMPDIR/var/www/wordpress/wp-content/uploads" "$TMPDIR/srv/api"
    paths=$(backup_source_paths "$TMPDIR")
    assert_contains "$paths" "$TMPDIR/var/www"
    assert_contains "$paths" "$TMPDIR/srv"
    assert_contains "$paths" "$TMPDIR/var/lib"
    # Exercise the actual Borg command with only Borg itself replaced.
    local -a BACKUP_PATHS
    mapfile -t BACKUP_PATHS <<< "$paths"
    local REPO="$TMPDIR/repo" ARCHIVE_NAME=fixture LOGFILE="$TMPDIR/log" block
    borg() { printf '%s\n' "$@" > "$TMPDIR/borg-args"; }
    block=$(awk '/^    borg_rc=0$/ { capture=1 } capture { print } capture && /"\$\{BACKUP_PATHS\[@\]\}" \|\| borg_rc=/ { exit }' "$REPO_ROOT/utils/backup.sh")
    [[ -n "$block" ]] || fail 'Borg command missing'
    eval "$block"
    assert_contains "$(cat "$TMPDIR/borg-args")" "$TMPDIR/var/www"
    assert_contains "$(cat "$TMPDIR/borg-args")" "$TMPDIR/srv"
}

test_nft_concurrent_updates() {
    # shellcheck disable=SC1091
    source "$REPO_ROOT/hardening/lib/nftables.sh"
    local AAL_NFT_CONFIG="$TMPDIR/nftables.conf" pid_a pid_b attempt
    printf 'flush ruleset\ntable inet filter { chain input { type filter hook input priority 0; policy drop; } }\n' > "$AAL_NFT_CONFIG"
    install() { shift 4; command install "$@"; }
    nft() {
        [[ "$1" == -c ]] || return 99
        # Hold writer A inside validation while writer B attempts to enter.
        if [[ "$WRITER" == a ]]; then
            touch "$TMPDIR/a-validating"
            local attempt
            for ((attempt=0; attempt<500; attempt++)); do
                [[ -f "$TMPDIR/release-a" ]] && return 0
                sleep 0.01
            done
            return 98
        fi
        touch "$TMPDIR/b-validating"
        grep -q 'BEGIN AwesomeArchLinux: concurrent-a' "$3"
    }
    WRITER=a aal_nft_persist_block concurrent-a <<< 'insert rule inet filter input tcp dport 3000 drop' & pid_a=$!
    for ((attempt=0; attempt<500; attempt++)); do
        [[ -f "$TMPDIR/a-validating" ]] && break
        sleep 0.01
    done
    [[ -f "$TMPDIR/a-validating" ]] || fail 'first writer never validated'
    # A second file descriptor must see the writer's lock before B starts.
    if flock -n "${AAL_NFT_CONFIG}.lock" true; then
        touch "$TMPDIR/release-a"
        wait "$pid_a"
        fail 'configuration was read without holding the shared lock'
    fi
    WRITER=b aal_nft_persist_block concurrent-b <<< 'insert rule inet filter input tcp dport 3306 drop' & pid_b=$!
    touch "$TMPDIR/release-a"
    wait "$pid_a"
    wait "$pid_b"
    assert_contains "$(cat "$AAL_NFT_CONFIG")" 'concurrent-a'
    assert_contains "$(cat "$AAL_NFT_CONFIG")" 'concurrent-b'
    assert_file_mode "${AAL_NFT_CONFIG}.lock" 600
    # A validation failure must release the lock for the next update.
    nft() { return 1; }
    if aal_nft_persist_block invalid <<< 'bad rule'; then fail 'invalid rule accepted'; fi
    nft() { return 0; }
    aal_nft_persist_block following <<< 'insert rule inet filter input tcp dport 5432 drop'
    assert_contains "$(cat "$AAL_NFT_CONFIG")" 'concurrent-a'
    assert_contains "$(cat "$AAL_NFT_CONFIG")" 'following'
}

run_test 'Node refuses occupied foreign ports and requires visible service ownership' test_node_port_ownership
run_test 'Node startup fails on restart/readiness errors and waits for its listener' test_node_startup_status
run_test 'Failed Node startup restores nginx and retains migration guards' test_node_startup_rollback
run_test 'Guard reordering preserves every port in one atomic transaction' test_guard_reordering_preserves_migration
run_test 'npm audit propagates findings and operational errors' test_npm_audit_exit_status
run_test 'Borg includes existing website and service trees' test_web_backup_sources
run_test 'Concurrent nftables updates retain both blocks and release locks on failure' test_nft_concurrent_updates
finish_test_file test_service_edge_cases.sh
