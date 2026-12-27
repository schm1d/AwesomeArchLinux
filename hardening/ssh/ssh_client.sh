#!/usr/bin/env bash

# Description: This script configures a client machine to connect to a hardened SSH server.
# It generates an SSH key pair, configures SSH client settings, and assists in copying
# the public key to the server.
# Author: Bruno Schmid @brulliant
# LinkedIn: https://www.linkedin.com/in/schmidbruno/


set -euo pipefail
umask 077

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=../lib/ssh-crypto.sh
source "$SCRIPT_DIR/../lib/ssh-crypto.sh"
PQ_POLICY=prefer
ALLOW_ROOT=false
for arg in "$@"; do
    case "$arg" in
        --require-pq) PQ_POLICY=required ;;
        --allow-root) ALLOW_ROOT=true ;;
        *) echo "Usage: $0 [--require-pq] [--allow-root]" >&2; exit 1 ;;
    esac
done

# Set up the variables
BBlue='\033[1;34m'
NC='\033[0m'

# Variables (adjust as needed)
SSH_PORT=22                        # Replace with the SSH port of the server if different
SERVER_IP="your_server_ip"         # Replace with your server's IP address or hostname
USERNAME="${USER:-$(id -un)}"      # Replace with your username on the server if different
CONFIG_FILE="$HOME/.ssh/config"
KEY_TYPE="ed25519"
KEY_FILE="$HOME/.ssh/id_$KEY_TYPE"

# Functions
check_ssh_version() {
    echo -e "${BBlue}Checking SSH client version...${NC}"
    SSH_VERSION=$(ssh -V 2>&1)
    echo "SSH Client Version: $SSH_VERSION"

    # Capability detection covers backports and custom builds as well as versions.
    SSH_KEX_ALGORITHMS=$(aal_ssh_kex_algorithms "$PQ_POLICY")
}

generate_ssh_key() {
    install -d -m 0700 "$HOME/.ssh"
    if [ ! -f "$KEY_FILE" ]; then
        echo -e "${BBlue}Generating a new SSH key pair ($KEY_TYPE)...${NC}"
        ssh-keygen -t "$KEY_TYPE" -C "$USERNAME" -f "$KEY_FILE"
    else
        echo -e "${BBlue}SSH key ($KEY_FILE) already exists.${NC}"
    fi
}

copy_public_key() {
    echo -e "${BBlue}Attempting to copy public key to the server...${NC}"

    read -r -p "Do you have existing SSH access to the server? (y/n): " HAS_ACCESS
    if [ "$HAS_ACCESS" == "y" ]; then
        # Use ssh-copy-id
        ssh-copy-id -i "$KEY_FILE.pub" -p "$SSH_PORT" "$USERNAME@$SERVER_IP"
    else
        echo "Cannot copy public key automatically without existing access."
        echo "Please copy your public key manually to the server's ~/.ssh/authorized_keys."
        echo "Your public key is located at $KEY_FILE.pub"
    fi
}

configure_ssh_client() {
    echo -e "${BBlue}Configuring SSH client settings in $CONFIG_FILE...${NC}"

    # Stage privately; a failed parser check leaves the previous config intact.
    (
    set -e
    umask 077
    config_dir=${CONFIG_FILE%/*}
    install -d -m 0700 "$config_dir"
    candidate=$(mktemp "$config_dir/.config.XXXXXX")
    trap 'rm -f -- "$candidate"' EXIT
    key_path=${KEY_FILE//\\/\\\\}
    key_path=${key_path//\"/\\\"}

    # Specific host first: a preceding Host * would otherwise win.
    cat > "$candidate" <<EOF

Host myserver
    HostName $SERVER_IP
    Port $SSH_PORT
    User $USERNAME
    HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256
    KexAlgorithms $SSH_KEX_ALGORITHMS
    Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
    MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com
    PubkeyAuthentication yes
    PasswordAuthentication no
    ForwardAgent no
    StrictHostKeyChecking ask
    HashKnownHosts yes
    IdentitiesOnly yes
    IdentityFile "$key_path"
    ServerAliveInterval 10
    ServerAliveCountMax 2

# Reset scope before preserving the user's other settings.
Host *
EOF
    if [[ -f "$CONFIG_FILE" ]]; then
        # Replace only a dedicated myserver block; preserve multi-host blocks.
        awk '
            tolower($0) ~ /^[[:space:]]*host[[:space:]]+myserver[[:space:]]*(#.*)?$/ { skip=1; next }
            tolower($0) ~ /^[[:space:]]*(host|match)[[:space:]]+/ && skip { skip=0 }
            !skip
        ' "$CONFIG_FILE" >> "$candidate"
    fi
    if ! ssh -G -F "$candidate" myserver >/dev/null; then
        echo "ERROR: SSH client configuration rejected; existing config preserved." >&2
        exit 1
    fi
    if [[ -f "$CONFIG_FILE" ]]; then
        backup=$(mktemp "$config_dir/config.bak.XXXXXX")
        cp -- "$CONFIG_FILE" "$backup"
        chmod 0600 "$backup"
    fi
    chmod 0600 "$candidate"
    mv -f -- "$candidate" "$CONFIG_FILE"
    )

    echo "SSH client configuration updated."
}

hash_known_hosts() {
    echo -e "${BBlue}Hashing known_hosts file...${NC}"
    ssh-keygen -H -f "$HOME/.ssh/known_hosts" 2>/dev/null || true
    rm -f "$HOME/.ssh/known_hosts.old"
}

test_connection() {
    echo -e "${BBlue}Attempting to connect to the server...${NC}"
    ssh myserver
}

# Main script execution
if [[ "$(id -u)" -eq 0 && "$ALLOW_ROOT" != true ]]; then
    echo "ERROR: Run ssh_client.sh as your normal user (without sudo), or pass --allow-root to configure /root/.ssh." >&2
    exit 1
fi

# Prompt to adjust variables
echo -e "${BBlue}Before proceeding, ensure you've updated the script variables with your server's information.${NC}"
echo "Current settings:"
echo "SSH_PORT = $SSH_PORT"
echo "SERVER_IP = $SERVER_IP"
echo "USERNAME = $USERNAME"
read -r -p "Have you updated the variables accordingly? (y/n): " VAR_CONFIRM
if [ "$VAR_CONFIRM" != "y" ]; then
    echo -e "${BBlue}Please edit the script to set the correct SERVER_IP, USERNAME, and SSH_PORT.${NC}"
    exit 1
fi

# These values are inserted into SSH configuration, so reject whitespace/options.
[[ "$SERVER_IP" =~ ^[A-Za-z0-9:][A-Za-z0-9.:%_-]*$ && "$SERVER_IP" != your_server_ip ]] || {
    echo "ERROR: Set SERVER_IP to a hostname or IP address." >&2; exit 1;
}
[[ "$USERNAME" =~ ^[a-z_][a-z0-9_-]*[$]?$ ]] || { echo "ERROR: Invalid username." >&2; exit 1; }
[[ "$SSH_PORT" =~ ^[0-9]{1,5}$ ]] && (( 10#$SSH_PORT >= 1 && 10#$SSH_PORT <= 65535 )) || {
    echo "ERROR: Invalid SSH port." >&2; exit 1;
}
SSH_PORT=$((10#$SSH_PORT))
check_ssh_version
generate_ssh_key
copy_public_key
configure_ssh_client
hash_known_hosts

echo -e "${BBlue}Client configuration complete.${NC}"

read -r -p "Do you want to test the SSH connection now? (y/n): " TEST_CONN
if [ "$TEST_CONN" == "y" ]; then
    test_connection
else
    echo -e "${BBlue}You can connect to the server using 'ssh myserver'${NC}"
fi

# Set correct permissions on the client SSH directory
LOCAL_USER="${USER:-$(id -un)}"
LOCAL_GROUP="$(id -gn "$LOCAL_USER")"
chmod 700 "$HOME/.ssh"
chmod 600 "$KEY_FILE" 2>/dev/null || true
chmod 644 "$KEY_FILE.pub" 2>/dev/null || true
chmod 600 "$CONFIG_FILE"
chown -R "$LOCAL_USER:$LOCAL_GROUP" "$HOME/.ssh"
