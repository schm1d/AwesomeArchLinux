#!/usr/bin/env bash
# Sourced helper. Query the installed OpenSSH instead of guessing from versions.
# https://www.openssh.org/pq.html

aal_ssh_kex_algorithms() {
    local policy="${1:-prefer}" available algorithm
    local -a selected=()
    case "$policy" in
        prefer|required) ;;
        *) echo "ERROR: Unknown SSH post-quantum policy: $policy" >&2; return 1 ;;
    esac
    available=$(ssh -Q kex) || {
        echo "ERROR: Cannot query OpenSSH key exchanges; no configuration changed." >&2
        return 1
    }
    for algorithm in mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com; do
        if grep -Fxq -- "$algorithm" <<< "$available"; then
            selected+=("$algorithm")
        fi
    done
    if (( ${#selected[@]} == 0 )); then
        echo "ERROR: OpenSSH has no supported hybrid post-quantum KEX. Upgrade openssh before hardening." >&2
        return 1
    fi
    if [[ "$policy" == prefer ]]; then
        for algorithm in curve25519-sha256 curve25519-sha256@libssh.org; do
            if grep -Fxq -- "$algorithm" <<< "$available"; then
                selected+=("$algorithm")
            fi
        done
    fi
    local IFS=,
    printf '%s\n' "${selected[*]}"
}
