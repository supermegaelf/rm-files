#!/bin/bash

#===================
# XHTTP YA CDN NODE
#===================

readonly RED='\033[0;31m'
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[1;33m'
readonly PURPLE='\033[0;35m'
readonly CYAN='\033[0;36m'
readonly WHITE='\033[1;37m'
readonly GRAY='\033[0;90m'
readonly NC='\033[0m'

readonly CHECK="✓"
readonly CROSS="✗"
readonly WARNING="!"
readonly INFO="*"
readonly ARROW="→"

DIR_REMNAWAVE="/usr/local/remnawave/"

NODE_VERSION="3.4.6"
CDN_PROFILE_NAME="YaCDNConfig"
CDN_PROFILE_OWNER_TAG="XHTTP_YA_CDN_NODE"

#======================
# VALIDATION FUNCTIONS
#======================

validate_domain() {
    local domain="$1"
    local label='[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?'
    [ "${#domain}" -le 253 ] && [[ "$domain" =~ ^($label\.)+[a-zA-Z]{2,63}$ ]]
}

validate_ip() {
    local ip="$1"
    local octet
    local octets

    [[ "$ip" =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || return 1
    IFS=. read -r -a octets <<< "$ip"
    for octet in "${octets[@]}"; do
        [ "$octet" -le 255 ] || return 1
    done
}

validate_uuid() {
    [[ "$1" =~ ^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$ ]]
}

#========================
# SYSTEM CHECK FUNCTIONS
#========================

error() {
    echo -e "${RED}${CROSS}${NC} $1"
    echo
    exit 1
}

check_os() {
    if ! grep -Fxq 'ID=ubuntu' /etc/os-release ||
        ! grep -Eq '^VERSION_ID="?(22\.04|24\.04)"?$' /etc/os-release; then
        error "Supported only Ubuntu 22.04/24.04"
    fi
}

check_root() {
    if [[ $EUID -ne 0 ]]; then
        error "Script must be run as root"
    fi
}

#=====================
# MAIN MENU FUNCTIONS
#=====================

show_main_menu() {
    local exit_option=2

    echo
    echo -e "${PURPLE}==================${NC}"
    echo -e "${WHITE}XHTTP YA CDN NODE${NC}"
    echo -e "${PURPLE}==================${NC}"
    echo
    echo -e "${CYAN}Node version: ${WHITE}${NODE_VERSION}${NC}"
    echo
    echo -e "${CYAN}Please select an option:${NC}"
    echo
    case "$INSTALL_STAGE" in
        new)
            echo -e "${GREEN}1.${NC} Add Node"
            ;;
        cdn)
            echo -e "${GREEN}1.${NC} Continue CDN Setup"
            echo -e "${RED}2.${NC} Delete Node"
            exit_option=3
            ;;
        setup|complete|deleting)
            echo -e "${RED}1.${NC} Delete Node"
            ;;
        *)
            echo -e "${YELLOW}${WARNING}${NC} Existing node has no installation ownership record"
            ;;
    esac
    echo -e "${YELLOW}${exit_option}.${NC} Exit"
    echo
    echo -ne "${CYAN}Enter your choice: ${NC}"
}

#===================
# UTILITY FUNCTIONS
#===================

log_entry() {
    mkdir -p ${DIR_REMNAWAVE}
    LOGFILE="${DIR_REMNAWAVE}remnawave_reverse.log"
    exec > >(tee -a "$LOGFILE") 2>&1
    LOG_TEE_PID=$!
    # Drain terminal output before the caller's shell displays its prompt.
    trap '
        exec 1>&- 2>&-
        wait "$LOG_TEE_PID" || true
    ' EXIT
}

write_shell_assignment() {
    local name="$1"
    local value="$2"
    value=${value//\'/\'\\\'\'}
    printf "%s='%s'\n" "$name" "$value"
}

add_cron_rule() {
    local rule="$1"
    local logged_rule="${rule} >> ${DIR_REMNAWAVE}cron_jobs.log 2>&1"
    local legacy_rule="${rule} >> /usr/local/remnawave_reverse/cron_jobs.log 2>&1"
    local entries

    if ! crontab -u root -l > /dev/null 2>&1; then
        crontab -u root -l 2>/dev/null | crontab -u root -
    fi

    entries=$(crontab -u root -l) || error "Failed to read the root crontab"
    if grep -Fxq "$legacy_rule" <<< "$entries"; then
        awk -v old="$legacy_rule" -v new="$logged_rule" '
            $0 == old || $0 == new {
                if (!written) print new
                written = 1
                next
            }
            { print }
        ' <<< "$entries" | crontab -u root -
    elif ! grep -Fxq "$logged_rule" <<< "$entries"; then
        (crontab -u root -l 2>/dev/null; echo "$logged_rule") | crontab -u root -
    fi
}

pause_step() {
    echo
    echo -ne "${YELLOW}Press Enter once the step above is done...${NC}"
    read -r _ || { echo; error "Input ended before the manual step was confirmed"; }
}

#=================
# INPUT FUNCTIONS
#=================

read_confirmation() {
    local variable_name="$1"
    local prompt="$2"
    local input_value
    local LC_ALL=C.UTF-8

    printf -v prompt '\001%b\002%s\001%b\002' "$YELLOW" "$prompt" "$NC"
    if ! IFS= read -r -e -p "$prompt" input_value 2>&1; then
        echo
        error "Input ended"
    fi

    input_value="${input_value#"${input_value%%[![:space:]]*}"}"
    input_value="${input_value%"${input_value##*[![:space:]]}"}"
    printf -v "$variable_name" '%s' "$input_value"
}

input_cloudflare_api_key() {
    echo -ne "${CYAN}Cloudflare Global API Key: ${NC}"
    read -r CLOUDFLARE_API_KEY || { echo; error "Input ended"; }
    while [[ -z "$CLOUDFLARE_API_KEY" ]]; do
        echo
        echo -e "${RED}${CROSS}${NC} Cloudflare Global API Key cannot be empty!"
        echo
        echo -ne "${CYAN}Cloudflare Global API Key: ${NC}"
        read -r CLOUDFLARE_API_KEY || { echo; error "Input ended"; }
    done
}

input_cloudflare_email() {
    echo -ne "${CYAN}Cloudflare Email: ${NC}"
    read -r CLOUDFLARE_EMAIL || { echo; error "Input ended"; }
    while [[ -z "$CLOUDFLARE_EMAIL" ]]; do
        echo
        echo -e "${RED}${CROSS}${NC} Cloudflare Email cannot be empty!"
        echo
        echo -ne "${CYAN}Cloudflare Email: ${NC}"
        read -r CLOUDFLARE_EMAIL || { echo; error "Input ended"; }
    done
}

input_node_selfsteal_domain() {
    echo -ne "${CYAN}Node self-steal domain (e.g., example.com): ${NC}"
    read -r SELFSTEAL_DOMAIN || { echo; error "Input ended"; }
    while ! validate_domain "$SELFSTEAL_DOMAIN" || ! validate_domain "cdn.$SELFSTEAL_DOMAIN"; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
        echo
        echo -ne "${CYAN}Node self-steal domain (e.g., example.com): ${NC}"
        read -r SELFSTEAL_DOMAIN || { echo; error "Input ended"; }
    done
    CDN_DOMAIN="cdn.$SELFSTEAL_DOMAIN"
}

input_cdn_ip() {
    echo -ne "${CYAN}CDN connection IPv4 address (e.g., 188.72.112.1): ${NC}"
    read -r CDN_IP || { echo; error "Input ended"; }
    while [ -z "$CDN_IP" ] || ! validate_ip "$CDN_IP"; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid IP! Please enter a valid IPv4 address."
        echo
        echo -ne "${CYAN}CDN connection IPv4 address: ${NC}"
        read -r CDN_IP || { echo; error "Input ended"; }
    done
}

input_panel_ip() {
    echo -ne "${CYAN}Panel IP address: ${NC}"
    read -r PANEL_IP || { echo; error "Input ended"; }
    while [[ -z "$PANEL_IP" ]] || ! validate_ip "$PANEL_IP"; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid IP! Please enter a valid IPv4 address (e.g., 1.2.3.4)."
        echo
        echo -ne "${CYAN}Panel IP address: ${NC}"
        read -r PANEL_IP || { echo; error "Input ended"; }
    done
}

input_node_panel_domain() {
    echo -ne "${CYAN}Panel domain (e.g., example.com): ${NC}"
    read -r PANEL_NODE_DOMAIN || { echo; error "Input ended"; }
    while [[ -z "$PANEL_NODE_DOMAIN" ]] || ! validate_domain "$PANEL_NODE_DOMAIN"; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
        echo
        echo -ne "${CYAN}Panel domain: ${NC}"
        read -r PANEL_NODE_DOMAIN || { echo; error "Input ended"; }
    done
    PANEL_NODE_URL="https://${PANEL_NODE_DOMAIN}"
}

input_node_api_token() {
    echo -ne "${CYAN}API token (e.g., eyJhbGciOi...): ${NC}"
    read -r PANEL_NODE_TOKEN || { echo; error "Input ended"; }
    PANEL_NODE_TOKEN=$(printf '%s' "$PANEL_NODE_TOKEN" | tr -d '[:space:]')
    while [[ -z "$PANEL_NODE_TOKEN" ]]; do
        echo
        echo -e "${RED}${CROSS}${NC} API token cannot be empty!"
        echo
        echo -ne "${CYAN}API token (e.g., eyJhbGciOi...): ${NC}"
        read -r PANEL_NODE_TOKEN || { echo; error "Input ended"; }
        PANEL_NODE_TOKEN=$(printf '%s' "$PANEL_NODE_TOKEN" | tr -d '[:space:]')
    done
}

NODE_CREDS_FILE="/opt/remnanode/rm-node-config.env"

save_node_credentials() {
    local temp_file
    temp_file=$(mktemp "${NODE_CREDS_FILE}.XXXXXX") || error "Failed to prepare node credentials"
    if ! (
        local name
        for name in INSTALL_STAGE OWNCLOUD_CREATED HTTPS_UFW_LABEL PANEL_UFW_LABEL \
            PANEL_NODE_DOMAIN PANEL_NODE_TOKEN PANEL_IP SELFSTEAL_DOMAIN CDN_DOMAIN CDN_IP \
            NODE_NAME HOST_REMARK CDN_HOST_UUID NODE_UUID PROFILE_UUID CDN_PROFILE_CREATED \
            XHTTP_INBOUND_UUID XHTTP_INBOUND_TAG XHTTP_INBOUND_PORT; do
            write_shell_assignment "$name" "${!name}" || exit 1
        done
    ) > "$temp_file" || ! mv -fT "$temp_file" "$NODE_CREDS_FILE"; then
        rm -f -- "$temp_file"
        error "Failed to save node credentials"
    fi
}

load_saved_node_credentials() {
    INSTALL_STAGE=new
    OWNCLOUD_CREATED=false
    HTTPS_UFW_LABEL=""
    PANEL_UFW_LABEL=""
    CDN_HOST_UUID=""
    NODE_UUID=""
    PROFILE_UUID=""
    CDN_PROFILE_CREATED=false
    XHTTP_INBOUND_UUID=""
    XHTTP_INBOUND_TAG=""
    XHTTP_INBOUND_PORT=10000

    if [ -e /opt/remnanode ] || [ -L /opt/remnanode ]; then
        INSTALL_STAGE=unmanaged
        if [ -d /opt/remnanode ] && [ ! -L /opt/remnanode ] &&
            [ -f "$NODE_CREDS_FILE" ] && [ ! -L "$NODE_CREDS_FILE" ]; then
            source "$NODE_CREDS_FILE" || error "Failed to load node credentials"
            PANEL_NODE_URL="https://${PANEL_NODE_DOMAIN}"
        fi
    fi
}

save_node_variables_to_file() {
    echo -e "${CYAN}${INFO}${NC} Saving node configuration variables..."
    echo -e "${GRAY}  ${ARROW}${NC} Creating variables file"
    NODE_VARS_FILE="$PWD/remnawave-node-vars.sh"
    (
        umask 077
        local name
        for name in SELFSTEAL_DOMAIN CDN_DOMAIN CDN_IP PANEL_IP PANEL_NODE_DOMAIN PANEL_NODE_TOKEN PANEL_NODE_URL NODE_NAME HOST_REMARK; do
            printf 'export '
            write_shell_assignment "$name" "${!name}"
        done > "$NODE_VARS_FILE"
    ) || error "Failed to save node configuration variables"
    chmod 600 "$NODE_VARS_FILE"

    echo -e "${GRAY}  ${ARROW}${NC} Loading environment variables"
    source "$NODE_VARS_FILE"
    echo -e "${GREEN}${CHECK}${NC} Variables saved to remnawave-node-vars.sh"
}

move_variables_file() {
    echo -e "${CYAN}${INFO}${NC} Moving configuration files..."
    echo -e "${GRAY}  ${ARROW}${NC} Moving variables file to project directory"
    if [ -f "$NODE_VARS_FILE" ] && [ "$NODE_VARS_FILE" != "$APP_DIR/remnawave-node-vars.sh" ]; then
        mv "$NODE_VARS_FILE" "$APP_DIR/"
        NODE_VARS_FILE="$APP_DIR/remnawave-node-vars.sh"
    fi
    echo -e "${GREEN}${CHECK}${NC} Configuration files moved"
}

#===============================
# SYSTEM INSTALLATION FUNCTIONS
#===============================

ensure_panel_api_dependencies() {
    if command -v curl >/dev/null 2>&1 && command -v jq >/dev/null 2>&1 &&
        [ -s /etc/ssl/certs/ca-certificates.crt ]; then
        return 0
    fi

    echo
    echo -e "${GREEN}Preparing panel API${NC}"
    echo -e "${GREEN}===================${NC}"
    echo
    echo -e "${CYAN}${INFO}${NC} Preparing panel API dependencies..."
    echo -e "${GRAY}  ${ARROW}${NC} Updating package lists"
    if ! apt-get update -y > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to update package list"
        echo
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Installing curl, jq and CA certificates"
    if ! apt-get install -y curl jq ca-certificates > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to install panel API dependencies"
        echo
        return 1
    fi

    echo -e "${GREEN}${CHECK}${NC} Panel API dependencies ready"
}

install_system_packages() {
    echo -e "${CYAN}${INFO}${NC} Installing basic packages..."
    echo -e "${GRAY}  ${ARROW}${NC} Updating package lists"

    if ! apt-get update -y > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to update package list"
        echo
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Installing essential packages"
    if ! apt-get install -y ca-certificates curl jq ufw wget gnupg unzip nano dialog git certbot python3-certbot-dns-cloudflare unattended-upgrades locales dnsutils coreutils grep gawk > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to install required packages"
        echo
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Installing and configuring cron service"
    if ! dpkg -l cron 2>/dev/null | grep -q '^ii'; then
        if ! apt-get install -y cron > /dev/null 2>&1; then
            echo -e "${RED}${CROSS}${NC} Failed to install cron"
            echo
            return 1
        fi
    fi

    if ! systemctl is-active --quiet cron; then
        if ! systemctl start cron > /dev/null 2>&1; then
            echo -e "${RED}${CROSS}${NC} Not able to start cron. Please start it manually."
            echo
            return 1
        fi
    fi
    if ! systemctl is-enabled --quiet cron; then
        if ! systemctl enable cron > /dev/null 2>&1; then
            echo -e "${RED}${CROSS}${NC} Not able to start cron. Please start it manually."
            echo
            return 1
        fi
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Configuring locales"
    if [ ! -f /etc/locale.gen ]; then
        echo "en_US.UTF-8 UTF-8" > /etc/locale.gen
    fi
    if ! grep -q "^en_US.UTF-8 UTF-8" /etc/locale.gen; then
        if grep -q "^# en_US.UTF-8 UTF-8" /etc/locale.gen; then
            sed -i 's/^# en_US.UTF-8 UTF-8/en_US.UTF-8 UTF-8/' /etc/locale.gen
        else
            echo "en_US.UTF-8 UTF-8" >> /etc/locale.gen
        fi
    fi
    if ! locale-gen > /dev/null 2>&1 || ! update-locale LANG=en_US.UTF-8 > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to configure locales"
        echo
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Checking Docker DNS connectivity"
    if ! curl -s --max-time 5 https://download.docker.com >/dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Unable to reach download.docker.com. Check your DNS settings."
        echo
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Adding Docker repository"
    install -m 0755 -d /etc/apt/keyrings
    if ! curl -fsSL --connect-timeout 10 --max-time 30 \
        https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc; then
        echo -e "${RED}${CROSS}${NC} Failed to download Docker GPG key"
        echo
        return 1
    fi
    chmod a+r /etc/apt/keyrings/docker.asc
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" > /etc/apt/sources.list.d/docker.list

    echo -e "${GRAY}  ${ARROW}${NC} Updating package list after adding Docker repository"
    if ! apt-get update > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to update package list after adding Docker repository"
        echo
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Installing Docker packages"
    if ! apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to install Docker"
        echo
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Verifying Docker installation"
    if ! command -v docker >/dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Docker is not installed"
        echo
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Starting Docker service"
    if ! systemctl is-active --quiet docker; then
        if ! systemctl start docker > /dev/null 2>&1; then
            echo -e "${RED}${CROSS}${NC} Failed to start Docker"
            echo
            return 1
        fi
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Enabling Docker auto-start"
    if ! systemctl is-enabled --quiet docker; then
        if ! systemctl enable docker > /dev/null 2>&1; then
            echo -e "${RED}${CROSS}${NC} Failed to enable Docker auto-start"
            echo
            return 1
        fi
    fi

    if ! docker info >/dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Docker is not working properly"
        echo
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Configuring automatic security updates"
    echo 'Unattended-Upgrade::Mail "root";' >> /etc/apt/apt.conf.d/50unattended-upgrades
    echo unattended-upgrades unattended-upgrades/enable_auto_updates boolean true | debconf-set-selections
    if ! dpkg-reconfigure -f noninteractive unattended-upgrades > /dev/null 2>&1 || ! systemctl restart unattended-upgrades > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to configure unattended-upgrades"
        echo
        return 1
    fi

    echo -e "${GREEN}${CHECK}${NC} System packages configured"
}

add_node_ufw_rule() {
    local -n saved_label="$1"
    shift
    local rules suffix
    local rule="ufw allow $*"
    rules=$(LC_ALL=C ufw show added) || error "Failed to read UFW rules"
    if awk -v rule="$rule" '$0 == rule || index($0, rule " comment ") == 1 { found=1 } END { exit !found }' <<< "$rules"; then
        echo -e "${GRAY}  ${ARROW}${NC} Existing UFW rule kept: $rule"
        return 0
    fi

    suffix=$(openssl rand -hex 8) || error "Failed to generate UFW rule label"
    if ! ufw allow "$@" comment "XHTTP-YA-$suffix" > /dev/null 2>&1; then
        error "Failed to add UFW rule: $rule"
    fi
    saved_label="XHTTP-YA-$suffix"
    save_node_credentials
}

remove_node_ufw_rule() {
    local label="$1"
    shift
    [[ "$label" =~ ^XHTTP-YA-[0-9a-f]{16}$ ]] || return 0

    local rules line
    local rule="ufw allow $*"
    local owned=false
    rules=$(LC_ALL=C ufw show added) || error "Failed to read UFW rules"
    # A single delete can affect both address families. Keep conflicting rules.
    while IFS= read -r line; do
        if [ "$line" = "$rule comment '$label'" ]; then
            owned=true
        elif [[ "$line" == "$rule" || "$line" == "$rule comment "* ]]; then
            echo -e "${YELLOW}  ${WARNING}${NC} UFW rule ownership changed, keeping $rule"
            return 0
        fi
    done <<< "$rules"
    if [ "$owned" = true ]; then
        ufw --force delete allow "$@" > /dev/null 2>&1 || error "Failed to remove UFW rule: $rule"
    fi
}

configure_node_firewall() {
    echo -e "${CYAN}${INFO}${NC} Configuring UFW firewall..."
    local ssh_port="${SSH_CONNECTION##* }"
    if [ -z "$ssh_port" ]; then
        ssh_port=$(sshd -T 2>/dev/null | awk '$1 == "port" { print $2; exit }')
    fi
    if ! [[ "$ssh_port" =~ ^[0-9]{1,5}$ ]] || [ "$ssh_port" -lt 1 ] || [ "$ssh_port" -gt 65535 ]; then
        error "Failed to determine the SSH port; firewall unchanged"
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Allowing SSH on port $ssh_port"
    ufw allow "$ssh_port/tcp" comment 'SSH' > /dev/null 2>&1 || error "Failed to allow SSH"
    echo -e "${GRAY}  ${ARROW}${NC} Allowing origin HTTPS"
    add_node_ufw_rule HTTPS_UFW_LABEL 443/tcp
    ufw --force enable > /dev/null 2>&1 || error "Failed to enable UFW"
    echo -e "${GREEN}${CHECK}${NC} UFW firewall configured"
}

configure_tcp_optimizations() {
    echo -e "${CYAN}${INFO}${NC} Applying TCP optimizations..."
    echo -e "${GRAY}  ${ARROW}${NC} Writing sysctl configuration"
    cat > /etc/sysctl.d/99-xray.conf << 'EOF'
# Connection queues
net.core.somaxconn = 65535
net.ipv4.tcp_max_syn_backlog = 8192

# Ephemeral ports
net.ipv4.ip_local_port_range = 10240 65535

# Fast connection release
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_tw_reuse = 1

# Socket buffers (TLS / gRPC / XHTTP)
net.core.rmem_max = 67108864
net.core.wmem_max = 67108864
net.ipv4.tcp_rmem = 4096 87380 67108864
net.ipv4.tcp_wmem = 4096 65536 67108864

# TCP behavior
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_fastopen = 3

# Protection
net.ipv4.tcp_syncookies = 1
fs.file-max = 1000000
EOF
    if ! sysctl -p /etc/sysctl.d/99-xray.conf > /dev/null 2>&1; then
        echo -e "${YELLOW}  ${WARNING}${NC} Some TCP optimizations are not supported on this server, skipping them"
    fi
    echo -e "${GREEN}${CHECK}${NC} TCP optimizations configured"
}

#========================
# DOMAIN CHECK FUNCTIONS
#========================

check_domain() {
    local domain="$1"
    local show_warning="${2:-true}"

    local domain_ip=$(dig +time=3 +tries=2 +short A "$domain" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -n 1)
    local server_ip=$(curl -fs4 --max-time 5 https://ifconfig.me/ip ||
        curl -fs4 --max-time 5 https://api.ipify.org || curl -fs4 --max-time 5 https://ipinfo.io/ip)
    local local_ips=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1)

    if [ -z "$domain_ip" ] || [ -z "$server_ip" ]; then
        if [ "$show_warning" = true ]; then
            echo -e "${YELLOW}${WARNING}${NC} Failed to determine the domain or server IP address."
            printf "  Ensure that the domain %s is correctly configured and points to this server (%s).\n" "$domain" "$server_ip"
            echo
            echo -ne "${YELLOW}Continue? (y/n): ${NC}"
            read confirm
            confirm=$(printf '%s' "$confirm" | tr -cd 'a-zA-Z')
            echo
            if [[ "$confirm" == "y" || "$confirm" == "Y" ]]; then
                return 0
            else
                return 2
            fi
        fi
        return 1
    fi

    if [ "$domain_ip" = "$server_ip" ] || printf '%s\n' $local_ips | grep -qxF "$domain_ip"; then
        return 0
    fi

    if [ "$show_warning" = true ]; then
        echo -e "${YELLOW}${WARNING}${NC} The domain $domain points to IP address $domain_ip, which differs from this server's IP ($server_ip)."
        echo -e "  For proper operation, the domain must point to the current server (DNS only, not proxied)."
        echo
        echo -ne "${YELLOW}Continue? (y/n): ${NC}"
        read confirm
        confirm=$(printf '%s' "$confirm" | tr -cd 'a-zA-Z')
        echo
        if [[ "$confirm" == "y" || "$confirm" == "Y" ]]; then
            return 0
        else
            return 2
        fi
    fi
    return 1
}

check_api() {
    local attempts=3
    local attempt=1
    local api_response

    while [ $attempt -le $attempts ]; do
        if api_response=$(curl --silent --show-error --connect-timeout 10 --max-time 30 \
            --request GET --url https://api.cloudflare.com/client/v4/zones \
            --header "X-Auth-Key: ${CLOUDFLARE_API_KEY}" \
            --header "X-Auth-Email: ${CLOUDFLARE_EMAIL}") &&
            jq -e '.success == true' <<< "$api_response" > /dev/null 2>&1; then
            echo -e "${GRAY}  ${ARROW}${NC} Cloudflare Global API Key and email are valid"
            return 0
        fi

        echo -e "${RED}${CROSS}${NC} Invalid Cloudflare Global API Key or email. Attempt $attempt of $attempts."
        echo
        if [ $attempt -lt $attempts ]; then
            input_cloudflare_api_key
            input_cloudflare_email
        fi
        attempt=$((attempt + 1))
    done
    echo -e "${RED}${CROSS}${NC} Invalid Cloudflare Global API Key or email after $attempts attempts."
    echo
    exit 1
}

setup_certificate() {
    echo -e "${CYAN}${INFO}${NC} Obtaining SSL certificate..."

    local cert_dir="/etc/letsencrypt/live/$SELFSTEAL_DOMAIN"
    if [ -s "$cert_dir/fullchain.pem" ] && [ -s "$cert_dir/privkey.pem" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Certificate already exists for $SELFSTEAL_DOMAIN"
    else
        echo -e "${GRAY}  ${ARROW}${NC} Validating Cloudflare credentials"
        check_api

        echo -e "${GRAY}  ${ARROW}${NC} Writing Cloudflare credentials"
        mkdir -p ~/.secrets/certbot > /dev/null 2>&1
        printf 'dns_cloudflare_email = %s\ndns_cloudflare_api_key = %s\n' \
            "$CLOUDFLARE_EMAIL" "$CLOUDFLARE_API_KEY" > ~/.secrets/certbot/cloudflare.ini
        chmod 600 ~/.secrets/certbot/cloudflare.ini

        echo -e "${GRAY}  ${ARROW}${NC} Requesting certificate for $SELFSTEAL_DOMAIN"
        if ! certbot certonly \
            --dns-cloudflare \
            --dns-cloudflare-credentials ~/.secrets/certbot/cloudflare.ini \
            --dns-cloudflare-propagation-seconds 30 \
            -d "$SELFSTEAL_DOMAIN" -d "*.$SELFSTEAL_DOMAIN" \
            --email "$CLOUDFLARE_EMAIL" --agree-tos --non-interactive \
            --key-type ecdsa --elliptic-curve secp384r1 > /tmp/.certbot.log 2>&1; then
            cat /tmp/.certbot.log
            echo -e "${RED}${CROSS}${NC} Failed to obtain certificate for $SELFSTEAL_DOMAIN"
            echo
            exit 1
        fi
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Configuring auto-renewal (nginx recreation)"
    local conf="/etc/letsencrypt/renewal/$SELFSTEAL_DOMAIN.conf"
    local hook="renew_hook = sh -c 'if [ -f /opt/remnanode/docker-compose.yml ]; then cd /opt/remnanode && docker compose up -d --force-recreate --no-deps remnawave-nginx; fi'"
    if [ -f "$conf" ]; then
        if ! grep -Fxq "$hook" "$conf"; then
            if grep -Eq '^renew_hook[[:space:]]*=' "$conf"; then
                error "Certificate already has a renewal hook. Review it in $conf before continuing"
            fi
            printf '%s\n' "$hook" >> "$conf"
        fi
    fi
    add_cron_rule "0 5 * * * /usr/bin/certbot renew --quiet"

    echo -e "${GREEN}${CHECK}${NC} Certificate ready"
}

#==================================
# NODE PANEL INTEGRATION FUNCTIONS
#==================================

make_panel_api_request() {
    local method="$1"
    local path="$2"
    local data="${3:-}"
    local missing_code="${4:-}"
    local response status
    local args=(-sS --connect-timeout 10 --max-time 30 -X "$method"
        -H "Authorization: Bearer $PANEL_NODE_TOKEN"
        -H "Content-Type: application/json"
        -H "X-Remnawave-Client-Type: browser")

    if [ -n "$data" ]; then
        args+=(--data-binary @-)
    fi
    response=$(curl "${args[@]}" -w $'\n%{http_code}' "${PANEL_NODE_URL}${path}" <<< "$data") || return 1
    status="${response##*$'\n'}"
    response="${response%$'\n'*}"

    if [[ "$status" == 2?? ]]; then
        if [ "$method" = DELETE ]; then
            if [ "$status" != 204 ] && ! jq -e '.response.isDeleted == true' <<< "$response" > /dev/null 2>&1; then
                echo -e "${RED}${CROSS}${NC} Panel API did not confirm deletion of $path" >&2
                echo >&2
                return 1
            fi
        elif [ -z "$response" ]; then
            echo -e "${RED}${CROSS}${NC} Panel API returned no data for $method $path" >&2
            echo >&2
            return 1
        fi
        printf '%s' "$response"
    elif [ "$status" = 404 ] && [ -n "$missing_code" ] &&
        jq -e --arg code "$missing_code" '.errorCode == $code' <<< "$response" > /dev/null 2>&1; then
        return 0
    else
        echo -e "${RED}${CROSS}${NC} Panel API $method $path failed (HTTP $status)" >&2
        echo >&2
        return 1
    fi
}

check_panel_api() {
    echo -e "${CYAN}${INFO}${NC} Checking panel API..."
    echo -e "${GRAY}  ${ARROW}${NC} Sending request to panel"
    local code
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -X GET "${PANEL_NODE_URL}/api/config-profiles" \
        -H "Authorization: Bearer $PANEL_NODE_TOKEN" \
        -H "X-Remnawave-Client-Type: browser") || true
    if [ "$code" != "200" ]; then
        echo -e "${RED}${CROSS}${NC} Panel API not reachable or unauthorized (HTTP ${code:-000}) — check domain and token"
        echo
        exit 1
    fi
    echo -e "${GREEN}${CHECK}${NC} Panel API reachable"
}

check_panel_prerequisites() {
    echo -e "${CYAN}${INFO}${NC} Checking panel prerequisites..."

    echo -e "${GRAY}  ${ARROW}${NC} Looking for Default-Squad"
    local response
    response=$(make_panel_api_request GET "/api/internal-squads") || error "Failed to read internal squads from panel"
    if ! jq -e '.response.internalSquads | any(.[]; .name == "Default-Squad")' <<< "$response" > /dev/null 2>&1; then
        error "Internal squad 'Default-Squad' not found in panel"
    fi
    echo -e "${GREEN}${CHECK}${NC} Panel prerequisites found"
}

assign_cdn_node_name() {
    echo -e "${CYAN}${INFO}${NC} Selecting the CDN node name..."
    echo -e "${GRAY}  ${ARROW}${NC} Reading existing nodes and inbounds from panel"
    local nodes profiles number
    nodes=$(make_panel_api_request GET "/api/nodes") || error "Failed to read nodes from panel"
    profiles=$(make_panel_api_request GET "/api/config-profiles") || error "Failed to read config profiles from panel"

    if ! number=$(printf '%s\n' "$nodes" "$profiles" | jq -ser --arg name "$CDN_PROFILE_NAME" '
        .[0].response as $nodes
        | .[1].response.configProfiles as $profiles
        | select(($nodes | type) == "array" and ($profiles | type) == "array")
        | [$profiles[] | select(.name == $name) | .inbounds[].port] as $ports
        | ([$nodes[].name, ($profiles[].inbounds[].tag | select(test("^YA-CDN-"; "i")) | .[3:])]
            | map(capture("^CDN-(?<number>[0-9]+)$"; "i") | .number | tonumber)
            | (max // 0) + 1) as $next
        | first(range($next; 55537) | select((9999 + .) as $port | $ports | index($port) == null))
    '); then
        error "Failed to select a free CDN node number and inbound port"
    fi

    NODE_NAME="CDN-$number"
    XHTTP_INBOUND_TAG="YA-$NODE_NAME"
    XHTTP_INBOUND_PORT=$((9999 + number))
    if [ "$number" -eq 1 ]; then
        HOST_REMARK="🇷🇺 Россия | Мобильная сеть"
    else
        HOST_REMARK="🇷🇺 Россия $number | Мобильная сеть"
    fi
    echo -e "${GREEN}${CHECK}${NC} Node name: ${WHITE}$NODE_NAME${NC}"
}

cdn_profile_template() {
    cat << 'EOF'
{
  "log": {
    "loglevel": "warning"
  },
  "dns": {
    "servers": [
      {
        "address": "https://1.1.1.1/dns-query",
        "skipFallback": false
      },
      {
        "address": "https://8.8.8.8/dns-query",
        "skipFallback": false
      }
    ],
    "queryStrategy": "UseIP"
  },
  "inbounds": [
    {
      "tag": "YA-CDN-1",
      "port": 10000,
      "listen": "127.0.0.1",
      "protocol": "vless",
      "settings": {
        "clients": [],
        "decryption": ""
      },
      "sniffing": {
        "enabled": true,
        "routeOnly": true,
        "destOverride": [
          "http",
          "tls",
          "quic"
        ]
      },
      "streamSettings": {
        "network": "xhttp",
        "xhttpSettings": {
          "mode": "packet-up",
          "path": "/api/v1/stream",
          "xPaddingKey": "_q",
          "uplinkDataKey": "X-Data",
          "xPaddingHeader": "X-Cache",
          "xPaddingMethod": "tokenish",
          "uplinkHTTPMethod": "GET",
          "xPaddingObfsMode": true,
          "xPaddingPlacement": "queryInHeader",
          "scMaxEachPostBytes": 65536,
          "uplinkDataPlacement": "auto",
          "serverMaxHeaderBytes": 262144
        }
      }
    }
  ],
  "outbounds": [
    {
      "tag": "DIRECT",
      "protocol": "freedom"
    },
    {
      "tag": "BLOCK",
      "protocol": "blackhole"
    },
    {
      "tag": "IPv4",
      "protocol": "freedom",
      "settings": {
        "domainStrategy": "UseIPv4"
      }
    }
  ],
  "routing": {
    "rules": [
      {
        "ip": [
          "geoip:private"
        ],
        "type": "field",
        "outboundTag": "BLOCK"
      },
      {
        "type": "field",
        "protocol": [
          "bittorrent"
        ],
        "outboundTag": "BLOCK"
      },
      {
        "type": "field",
        "domain": [
          "domain:ipv4-internet.yandex.net",
          "domain:ipv6-internet.yandex.net",
          "domain:ifconfig.me",
          "domain:api.ipify.org",
          "domain:checkip.amazonaws.com",
          "domain:ip.mail.ru",
          "domain:ip.sb",
          "domain:ipify.org",
          "domain:2ip.ru",
          "domain:2ip.io",
          "domain:iplocate.io",
          "domain:ipapi.is",
          "domain:beacondb.net",
          "domain:redirector.googlevideo.com"
        ],
        "outboundTag": "DIRECT"
      },
      {
        "type": "field",
        "domain": [
          "domain:ru",
          "domain:su",
          "domain:xn--p1ai",
          "domain:yandex",
          "domain:1cfresh.com",
          "domain:1internet.tv",
          "domain:2gis.by",
          "domain:2gis.com",
          "domain:2gis.com.cy",
          "domain:2gis.ru",
          "domain:72to.ru",
          "domain:akniga.club",
          "domain:alfa-bank.com",
          "domain:alfabank.com",
          "domain:alfabank.ru",
          "domain:alfafinance.biz",
          "domain:alfafx.com",
          "domain:alfaprivate.com",
          "domain:alltime.ru",
          "domain:apiblink.ru",
          "domain:apiok.ru",
          "domain:appsmail.ru",
          "domain:apptracer.ru",
          "domain:aptekiplus.ru",
          "domain:avito.ru",
          "domain:avito.st",
          "domain:avto.ru",
          "domain:beeline.ru",
          "domain:beta-bank.com",
          "domain:betboom.ru",
          "domain:bookmate.ru",
          "domain:boosty.to",
          "domain:burgerkingrus.ru",
          "domain:bus62.ru",
          "domain:cdn-tinkoff.ru",
          "domain:cdn-vk.ru",
          "domain:cdnrulib.link",
          "domain:cldmail.ru",
          "domain:clients-cdnnow.ru",
          "domain:code-class.ru",
          "domain:cxhub.ru",
          "domain:datacloudmail.ru",
          "domain:detmir.st",
          "domain:dnevnik.ru",
          "domain:dns-shop.ru",
          "domain:dodostatic.net",
          "domain:donatepay.ru",
          "domain:dzen.ru",
          "domain:dzeninfra.ru",
          "domain:emias.info",
          "domain:ertelecom.ru",
          "domain:fmplay.ru",
          "domain:gazprombank.tech",
          "domain:gdemoideti.ru",
          "domain:geobasket.ru",
          "domain:gismeteo.com",
          "domain:go.polect.net",
          "full:go.yandex",
          "domain:goldapple.ru",
          "domain:gosuslugi.ru",
          "domain:gpb.ru",
          "domain:hh.ru",
          "domain:hhcdn.ru",
          "domain:hostingradio.ru",
          "domain:imgsmail.ru",
          "domain:inappstory.ru",
          "domain:indels-a.app",
          "domain:investalfabank.com",
          "domain:ivi.ru",
          "domain:ivicdn.tv",
          "domain:kaspersky.com",
          "domain:kinopoisk.ru",
          "domain:knigavuhe.org",
          "domain:kontur.host",
          "domain:lenta.com",
          "domain:libreview.ru",
          "domain:lmru.tech",
          "domain:mail.ru",
          "domain:max.ru",
          "domain:megamarket.tech",
          "domain:metanit.com",
          "domain:mironline.ru",
          "domain:moex.com",
          "domain:monium.yandex",
          "domain:moosic.io",
          "domain:mradx.net",
          "domain:mrgcdn.ru",
          "domain:mts.ru",
          "domain:mtsdengi.ru",
          "domain:mvideo.ru",
          "domain:mvk.com",
          "domain:my.com",
          "domain:mycdn.me",
          "domain:nloto.ru",
          "domain:nspk.ru",
          "domain:ntv.ru",
          "domain:obr57.ru",
          "domain:odkl.ru",
          "domain:ok.me",
          "domain:ok.ru",
          "domain:okcdn.ru",
          "domain:okko.tv",
          "domain:oneme.ru",
          "domain:otpbank.ru",
          "domain:ozon.com",
          "domain:ozon.ru",
          "domain:ozone.ru",
          "domain:ozonusercontent.com",
          "domain:p-on.ru",
          "domain:paywb.com",
          "domain:petrovich.ru",
          "domain:play-apk.net",
          "domain:premier.one",
          "domain:profi.ru",
          "domain:pushed.ru",
          "domain:radiorecord.ru",
          "domain:restream-media.net",
          "domain:rifelli.ru",
          "domain:rostaxi.org",
          "domain:rtbcdn.ru",
          "domain:russianpost.ru",
          "domain:rustore.ru",
          "domain:rutube.ru",
          "domain:samokat.ru",
          "domain:sber.ru",
          "domain:sberbank.ru",
          "domain:sbis.ru",
          "domain:sbpvtb.ru",
          "domain:servicecdn.ru",
          "domain:serving-sys.ru",
          "domain:sima-land.ru",
          "domain:smartmed.pro",
          "domain:smi2.net",
          "domain:smi2.ru",
          "domain:smotrim.ru",
          "domain:smoutro.com",
          "domain:sparrow.ru",
          "domain:sports.ru",
          "domain:sportsapi.ru",
          "domain:starline.ru",
          "domain:start.film",
          "domain:studilka.ru",
          "domain:t-bank-app.ru",
          "domain:t-bank-app.su",
          "domain:t-static.ru",
          "domain:t2.ru",
          "domain:tamtam.chat",
          "domain:tass.ru",
          "domain:taximaxim.ru",
          "domain:taxsee.ru",
          "domain:tbank-online.com",
          "domain:tbank.ru",
          "domain:tech-mail.ru",
          "domain:tetrika-school.ru",
          "domain:tildaapi.com",
          "domain:tildacdn.com",
          "domain:tinkoff.ru",
          "domain:tmiaf.ru",
          "domain:tochka-tech.com",
          "domain:tochka.com",
          "domain:trace-flow.ru",
          "domain:tradedealer.ru",
          "domain:urentbike.ru",
          "domain:userapi.com",
          "domain:vk-analytics.ru",
          "domain:vk-apps.com",
          "domain:vk-apps.ru",
          "domain:vk-cdn.me",
          "domain:vk-cdn.net",
          "domain:vk-portal.net",
          "domain:vk-stadium.ru",
          "domain:vk.cc",
          "domain:vk.com",
          "domain:vk.company",
          "domain:vk.design",
          "domain:vk.link",
          "domain:vk.me",
          "domain:vk.ru",
          "domain:vk.team",
          "domain:vkcache.com",
          "domain:vkcloud-static.ru",
          "domain:vkgo.app",
          "domain:vklive.app",
          "domain:vkmessenger.app",
          "domain:vkmessenger.com",
          "domain:vkontakte.com",
          "domain:vkontakte.ru",
          "domain:vkpay.app",
          "domain:vkpay.com",
          "domain:vkpay.io",
          "domain:vkplay.ru",
          "domain:vkuser.net",
          "domain:vkuseraudio.com",
          "domain:vkuseraudio.net",
          "domain:vkuseraudio.ru",
          "domain:vkuserlive.net",
          "domain:vkuserphoto.ru",
          "domain:vkuservideo.com",
          "domain:vkuservideo.net",
          "domain:vkusnoitochka.ru",
          "domain:vkvideo.ru",
          "domain:vmailru.net",
          "domain:vtb.com",
          "domain:vtb.digital",
          "domain:vtb.promo",
          "domain:vtb24.com",
          "domain:vtbrussia.com",
          "domain:wb.ru",
          "domain:wbbasket.ru",
          "domain:wbstatic.net",
          "domain:wfolio.ru",
          "domain:wildberries.by",
          "domain:wildberries.ru",
          "domain:winline.ru",
          "domain:x5.ru",
          "domain:x5media.ru",
          "domain:ya.ru",
          "domain:yads.tech",
          "domain:yaklass.ru",
          "domain:yandex-bank.net",
          "domain:yandex.aero",
          "domain:yandex.az",
          "domain:yandex.by",
          "domain:yandex.cloud",
          "domain:yandex.co.il",
          "domain:yandex.com",
          "domain:yandex.com.am",
          "domain:yandex.com.ge",
          "domain:yandex.com.tr",
          "domain:yandex.com.ua",
          "domain:yandex.de",
          "domain:yandex.ee",
          "domain:yandex.eu",
          "domain:yandex.fi",
          "domain:yandex.fr",
          "domain:yandex.jobs",
          "domain:yandex.kg",
          "domain:yandex.kz",
          "domain:yandex.lt",
          "domain:yandex.lv",
          "domain:yandex.md",
          "domain:yandex.net",
          "domain:yandex.org",
          "domain:yandex.pl",
          "domain:yandex.ru",
          "domain:yandex.st",
          "domain:yandex.sx",
          "domain:yandex.tj",
          "domain:yandex.tm",
          "domain:yandex.ua",
          "domain:yandex.uz",
          "domain:yandexadexchange.net",
          "domain:yandexcloud.net",
          "domain:yandexcom.net",
          "domain:yandexmetrica.com",
          "domain:yandexwebcache.net",
          "domain:yandexwebcache.org",
          "domain:yastat.net",
          "domain:yastatic.net",
          "domain:yclients.ru",
          "domain:youla.io",
          "domain:zvuk.com"
        ],
        "outboundTag": "BLOCK"
      },
      {
        "type": "field",
        "domain": [
          "geosite:category-ads-all"
        ],
        "outboundTag": "BLOCK"
      }
    ],
    "domainStrategy": "IPIfNonMatch"
  }
}
EOF
}

create_xhttp_profile() {
    echo -e "${CYAN}${INFO}${NC} Adding XHTTP inbound to $CDN_PROFILE_NAME..."

    echo -e "${GRAY}  ${ARROW}${NC} Generating x25519 key"
    local key_response private_key
    key_response=$(make_panel_api_request GET "/api/system/tools/x25519/generate")
    if ! private_key=$(jq -er '.response.keypairs[0].privateKey | strings | select(test("^[A-Za-z0-9_-]{43}$"))' <<< "$key_response"); then
        error "Failed to generate XHTTP key"
    fi

    local template inbound
    template=$(cdn_profile_template)
    # Generate VLESS decryption for each inbound. The template value is empty.
    inbound=$(jq -ce --arg tag "$XHTTP_INBOUND_TAG" --argjson port "$XHTTP_INBOUND_PORT" \
        --arg dec "mlkem768x25519plus.native.600s.$private_key" \
        '.inbounds[0] | .tag = $tag | .port = $port | .settings.decryption = $dec' <<< "$template")

    echo -e "${GRAY}  ${ARROW}${NC} Looking for $CDN_PROFILE_NAME"
    local profiles profile_uuid profile profile_data method
    profiles=$(make_panel_api_request GET "/api/config-profiles") || error "Failed to read config profiles from panel"
    if ! profile_uuid=$(jq -er --arg name "$CDN_PROFILE_NAME" --arg tag "$XHTTP_INBOUND_TAG" '
        .response.configProfiles
        | select(type == "array" and all(.[]; all(.inbounds[]; .tag != $tag)))
        | map(select(.name == $name))
        | if length == 0 then "" else .[0].uuid | strings | select(length > 0) end
    ' <<< "$profiles"); then
        error "Could not verify the profile or inbound tag $XHTTP_INBOUND_TAG is already in use"
    fi

    local existing_inbounds='[]'
    if [ -n "$profile_uuid" ]; then
        validate_uuid "$profile_uuid" || error "Invalid $CDN_PROFILE_NAME UUID"
        # The panel replaces the entire config. Read it immediately before the update.
        profile=$(make_panel_api_request GET "/api/config-profiles/$profile_uuid") || error "Failed to read $CDN_PROFILE_NAME"
        if ! profile_data=$(jq -ce --arg name "$CDN_PROFILE_NAME" --arg uuid "$profile_uuid" --argjson inbound "$inbound" '
            .response | select(.uuid == $uuid and .name == $name and (.config.inbounds | type == "array"))
            | select(all(.config.inbounds[]; .tag != $inbound.tag and .port != $inbound.port))
            | {uuid, config: (.config | .inbounds += [$inbound])}
        ' <<< "$profile"); then
            error "Could not verify $CDN_PROFILE_NAME or the inbound tag or port is already in use"
        fi
        existing_inbounds=$(jq -ce '.response.inbounds | arrays | map({uuid, tag})' <<< "$profile")
        method=PATCH
    else
        profile_data=$(jq -ce --arg name "$CDN_PROFILE_NAME" --argjson inbound "$inbound" \
            '{name: $name, config: (.inbounds = [$inbound])}' <<< "$template")
        method=POST
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Sending request to panel"
    local response
    response=$(make_panel_api_request "$method" "/api/config-profiles" "$profile_data")
    PROFILE_UUID=$(jq -r '.response.uuid // empty' <<< "$response")
    XHTTP_INBOUND_UUID=$(jq -r --arg tag "$XHTTP_INBOUND_TAG" --argjson port "$XHTTP_INBOUND_PORT" \
        '.response.inbounds[] | select(.tag == $tag and .port == $port) | .uuid' <<< "$response")
    if ! validate_uuid "$PROFILE_UUID" || ! validate_uuid "$XHTTP_INBOUND_UUID" ||
        { [ -n "$profile_uuid" ] && [ "$PROFILE_UUID" != "$profile_uuid" ]; }; then
        error "Panel did not confirm the profile and new inbound UUIDs"
    fi
    if [ "$method" = POST ]; then
        CDN_PROFILE_CREATED=true
    fi
    save_node_credentials

    if ! jq -e --argjson previous "$existing_inbounds" \
        '$previous - [.response.inbounds[] | {uuid, tag}] == []' <<< "$response" > /dev/null; then
        error "Panel did not preserve the previous $CDN_PROFILE_NAME inbound bindings"
    fi
    if [ "$method" = POST ]; then
        profile_data=$(jq -cn --arg uuid "$PROFILE_UUID" --arg owner "$CDN_PROFILE_OWNER_TAG" \
            '{uuid: $uuid, tags: [$owner]}')
        response=$(make_panel_api_request PATCH "/api/config-profiles/tags" "$profile_data") ||
            error "Failed to mark $CDN_PROFILE_NAME as managed by the installer"
        if ! jq -e --arg uuid "$PROFILE_UUID" --arg owner "$CDN_PROFILE_OWNER_TAG" \
            '.response.uuid == $uuid and .response.tags == [$owner]' <<< "$response" > /dev/null; then
            error "Panel did not confirm ownership of $CDN_PROFILE_NAME"
        fi
    fi
    echo -e "${GREEN}${CHECK}${NC} XHTTP inbound added to $CDN_PROFILE_NAME"
}

activate_inbound_in_squad() {
    echo -e "${CYAN}${INFO}${NC} Activating XHTTP inbound in Default-Squad..."

    echo -e "${GRAY}  ${ARROW}${NC} Locating Default-Squad"
    local squads_response squad_uuid
    squads_response=$(make_panel_api_request GET "/api/internal-squads")
    if ! squad_uuid=$(jq -er '.response.internalSquads[] | select(.name == "Default-Squad") | .uuid' <<< "$squads_response") ||
        ! validate_uuid "$squad_uuid"; then
        error "Internal squad 'Default-Squad' not found in panel"
    fi

    local squad_response inbounds_json patch_data
    squad_response=$(make_panel_api_request GET "/api/internal-squads/$squad_uuid")
    if ! inbounds_json=$(jq -ce --arg uuid "$squad_uuid" \
        '.response | select(.uuid == $uuid and (.inbounds | type == "array")) | [.inbounds[].uuid] |
            select(all(.[]; type == "string" and length > 0))' <<< "$squad_response"); then
        error "Failed to read Default-Squad inbound list"
    fi
    if jq -e --arg uuid "$XHTTP_INBOUND_UUID" 'index($uuid) != null' <<< "$inbounds_json" > /dev/null; then
        echo -e "${GRAY}  ${ARROW}${NC} Inbound already active in Default-Squad"
        echo -e "${GREEN}${CHECK}${NC} Inbound active in Default-Squad"
        return 0
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Adding inbound to squad"
    patch_data=$(jq -n --arg uuid "$squad_uuid" --arg inbound "$XHTTP_INBOUND_UUID" \
        --argjson inbounds "$inbounds_json" '{ uuid: $uuid, inbounds: ($inbounds + [$inbound]) }')

    echo -e "${GRAY}  ${ARROW}${NC} Sending request to panel"
    local response
    response=$(make_panel_api_request PATCH "/api/internal-squads" "$patch_data")
    if ! jq -e --arg uuid "$squad_uuid" --arg inbound "$XHTTP_INBOUND_UUID" --argjson previous "$inbounds_json" \
        '.response | .uuid == $uuid and ([.inbounds[].uuid] - ($previous + [$inbound]) | length == 0) and
            (($previous + [$inbound]) - [.inbounds[].uuid] | length == 0)' <<< "$response" > /dev/null 2>&1; then
        error "Panel did not confirm the requested Default-Squad inbound list"
    fi

    echo -e "${GREEN}${CHECK}${NC} Inbound active in Default-Squad"
}

create_node_in_panel() {
    echo -e "${CYAN}${INFO}${NC} Creating node in panel..."

    echo -e "${GRAY}  ${ARROW}${NC} Requesting node Secret Key"
    local key_response
    key_response=$(make_panel_api_request GET "/api/keygen")
    if ! CERTIFICATE=$(jq -er '.response.secretKey | strings | select(length > 0)' <<< "$key_response"); then
        error "Failed to get the node Secret Key from panel"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Sending request to panel"
    local node_data
    node_data=$(jq -n \
        --arg name "$NODE_NAME" \
        --arg address "$SELFSTEAL_DOMAIN" \
        --arg profile_uuid "$PROFILE_UUID" \
        --arg inbound_uuid "$XHTTP_INBOUND_UUID" \
        '{
            name: $name,
            address: $address,
            port: 2222,
            configProfile: {
                activeConfigProfileUuid: $profile_uuid,
                activeInbounds: [$inbound_uuid]
            },
            isTrafficTrackingActive: false,
            trafficLimitBytes: 0,
            notifyPercent: 0,
            trafficResetDay: 1,
            countryCode: "RU",
            consumptionMultiplier: 1.0
        }')

    local node_response
    node_response=$(make_panel_api_request POST "/api/nodes" "$node_data")

    NODE_UUID=$(jq -r '.response.uuid // empty' <<< "$node_response")
    if ! validate_uuid "$NODE_UUID"; then
        error "Panel did not return the new node UUID"
    fi
    save_node_credentials
    echo -e "${GREEN}${CHECK}${NC} Node created"
}

create_cdn_host_in_panel() {
    echo -e "${CYAN}${INFO}${NC} Creating CDN host in panel..."

    echo -e "${GRAY}  ${ARROW}${NC} Waiting for CDN to become reachable"
    local max_attempts=10
    local attempt=1
    local cdn_up=false
    local http_code
    while [ $attempt -le $max_attempts ]; do
        echo -e "${GRAY}  ${ARROW}${NC} Attempt $attempt of $max_attempts"
        if http_code=$(curl -sS --max-time 10 --resolve "$CDN_DOMAIN:443:$CDN_IP" \
            -o /dev/null -w '%{http_code}' "https://$CDN_DOMAIN/"); then
            if [[ "$http_code" =~ ^[23][0-9][0-9]$ ]]; then
                cdn_up=true
                break
            fi
        fi
        if [ "$attempt" -lt "$max_attempts" ]; then
            sleep 15
        fi
        ((attempt++))
    done

    if [ "$cdn_up" != true ]; then
        echo -e "${YELLOW}${WARNING}${NC} CDN did not respond at https://$CDN_DOMAIN ($CDN_IP)"
        echo -e "  Verify the Yandex certificate, CDN resource and CNAME, then select Continue CDN Setup."
        exit 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Building host config"
    local host_data
    host_data=$(jq -n \
        --arg remark "$HOST_REMARK" \
        --arg address "$CDN_IP" \
        --arg sni "$CDN_DOMAIN" \
        --arg reqhost "$CDN_DOMAIN" \
        --arg path "/api/v1/stream" \
        --arg profile_uuid "$PROFILE_UUID" \
        --arg inbound_uuid "$XHTTP_INBOUND_UUID" \
        '{
            remark: $remark,
            address: $address,
            port: 443,
            sni: $sni,
            host: $reqhost,
            path: $path,
            alpn: "h2,http/1.1",
            fingerprint: "random",
            securityLayer: "TLS",
            isDisabled: false,
            pinnedPeerCertSha256: "",
            xhttpExtraParams: {
                mode: "packet-up",
                path: $path,
                xPaddingKey: "_q",
                uplinkDataKey: "X-Data",
                xPaddingHeader: "X-Cache",
                xPaddingMethod: "tokenish",
                uplinkHTTPMethod: "GET",
                xPaddingObfsMode: true,
                xPaddingPlacement: "queryInHeader",
                scMaxEachPostBytes: 65536,
                uplinkDataPlacement: "header",
                scMinPostsIntervalMs: 10
            },
            inbound: {
                configProfileUuid: $profile_uuid,
                configProfileInboundUuid: $inbound_uuid
            }
        }')

    local hosts_response
    hosts_response=$(make_panel_api_request GET "/api/hosts")
    if ! jq -e --arg domain "${CDN_DOMAIN,,}" --arg inbound "$XHTTP_INBOUND_UUID" \
        '.response | type == "array" and all(.[];
            .inbound.configProfileInboundUuid != $inbound and
            ((((.sni // "") | ascii_downcase) != $domain and ((.host // "") | ascii_downcase) != $domain) or
                .path != "/api/v1/stream"))' <<< "$hosts_response" > /dev/null 2>&1; then
        error "A CDN host already exists for this domain and path or the host list could not be verified"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Sending request to panel"
    local host_response
    host_response=$(make_panel_api_request POST "/api/hosts" "$host_data")
    CDN_HOST_UUID=$(jq -r '.response.uuid // empty' <<< "$host_response")
    if ! validate_uuid "$CDN_HOST_UUID"; then
        error "Panel did not return the new CDN host UUID"
    fi
    INSTALL_STAGE=complete
    save_node_credentials
    echo -e "${GREEN}${CHECK}${NC} Host created"
}

#=============================
# NODE INSTALLATION FUNCTIONS
#=============================

create_cdn_node() {
    mkdir -p /opt/remnanode
    cd /opt/remnanode || error "Failed to enter node directory"

    echo -e "${CYAN}${INFO}${NC} Writing node configuration..."

    echo -e "${GRAY}  ${ARROW}${NC} Creating .env-node"
    (
        umask 077
        cat > .env-node <<EOL
### APP ###
NODE_PORT=2222

### XRAY ###
SECRET_KEY=$CERTIFICATE
EOL
    ) || error "Failed to write .env-node"
    chmod 600 .env-node

    echo -e "${GRAY}  ${ARROW}${NC} Creating nginx.conf"
    cat > /opt/remnanode/nginx.conf <<EOF
server {
    server_name $SELFSTEAL_DOMAIN $CDN_DOMAIN;
    listen 443 ssl default_server;
    http2 on;

    ssl_certificate "/etc/nginx/ssl/$SELFSTEAL_DOMAIN/fullchain.pem";
    ssl_certificate_key "/etc/nginx/ssl/$SELFSTEAL_DOMAIN/privkey.pem";
    ssl_protocols TLSv1.2 TLSv1.3;
    server_tokens off;

    access_log off;
    error_log /dev/stderr warn;
    large_client_header_buffers 8 32k;

    location / {
        proxy_pass http://127.0.0.1:8800;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }

    location /api/v1/stream {
        proxy_pass http://127.0.0.1:$XHTTP_INBOUND_PORT;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
EOF

    echo -e "${GRAY}  ${ARROW}${NC} Creating docker-compose.yml"
    cat > /opt/remnanode/docker-compose.yml <<EOF
services:
  remnanode:
    image: remnawave/node:${NODE_VERSION}
    container_name: remnanode
    hostname: remnanode
    restart: always
    cap_add:
      - NET_ADMIN
    network_mode: host
    env_file:
      - path: /opt/remnanode/.env-node
        required: false
    volumes:
      - /dev/shm:/dev/shm:rw
    logging:
      driver: 'json-file'
      options:
        max-size: '30m'
        max-file: '5'

  remnawave-nginx:
    image: nginx:1.30
    container_name: remnawave-nginx
    hostname: remnawave-nginx
    restart: always
    volumes:
      - ./nginx.conf:/etc/nginx/conf.d/default.conf:ro
      - /etc/letsencrypt/live/$SELFSTEAL_DOMAIN/fullchain.pem:/etc/nginx/ssl/$SELFSTEAL_DOMAIN/fullchain.pem:ro
      - /etc/letsencrypt/live/$SELFSTEAL_DOMAIN/privkey.pem:/etc/nginx/ssl/$SELFSTEAL_DOMAIN/privkey.pem:ro
    command: sh -c 'sed -ri "s/worker_connections[[:space:]]+[0-9]+;/worker_connections 8192;/" /etc/nginx/nginx.conf && nginx -g "daemon off;"'
    network_mode: host
    depends_on:
      - remnanode
      - owncloud
    logging:
      driver: 'json-file'
      options:
        max-size: '10m'
        max-file: '3'

  owncloud:
    image: owncloud/server:10.16
    container_name: owncloud
    hostname: owncloud
    restart: always
    env_file:
      - /opt/remnanode/.env-owncloud
    ports:
      - '127.0.0.1:8800:8080'
    volumes:
      - /var/www/owncloud:/mnt/data
    logging:
      driver: 'json-file'
      options:
        max-size: '30m'
        max-file: '5'
EOF

    echo -e "${GRAY}  ${ARROW}${NC} Configuring ownCloud domains, HTTPS and admin account"
    mkdir -p /var/www
    mkdir /var/www/owncloud || error "Cannot create a new ownCloud data directory"
    OWNCLOUD_CREATED=true
    save_node_credentials
    local owncloud_password
    owncloud_password=$(openssl rand -hex 16) || error "Failed to generate the ownCloud admin password"
    (
        umask 077
        cat > .env-owncloud <<EOL
OWNCLOUD_DOMAIN=$SELFSTEAL_DOMAIN
OWNCLOUD_TRUSTED_DOMAINS=$SELFSTEAL_DOMAIN,$CDN_DOMAIN
OWNCLOUD_OVERWRITE_PROTOCOL=https
OWNCLOUD_ADMIN_USERNAME=admin
OWNCLOUD_ADMIN_PASSWORD=$owncloud_password
EOL
    ) || error "Failed to write .env-owncloud"
    chmod 600 .env-owncloud

    echo -e "${GREEN}${CHECK}${NC} Node configuration written"
}

start_cdn_services() {
    echo -e "${CYAN}${INFO}${NC} Starting node services..."

    echo -e "${GRAY}  ${ARROW}${NC} Allowing panel IP to node port"
    add_node_ufw_rule PANEL_UFW_LABEL from "$PANEL_IP" to any port 2222

    echo -e "${GRAY}  ${ARROW}${NC} Launching containers"
    cd /opt/remnanode || error "Failed to enter node directory"
    if ! docker_compose_up; then
        echo -e "${RED}${CROSS}${NC} Failed to start Docker containers:"
        cat /tmp/.compose.log
        echo
        exit 1
    fi
    echo -e "${GREEN}${CHECK}${NC} Docker containers started successfully"
    echo

    echo -e "${CYAN}${INFO}${NC} Checking node connection to panel..."
    local node_response
    local attempt=1
    local max_attempts=5
    while [ "$attempt" -le "$max_attempts" ]; do
        echo -e "${GRAY}  ${ARROW}${NC} Attempt $attempt of $max_attempts"
        if node_response=$(make_panel_api_request GET "/api/nodes/$NODE_UUID"); then
            if echo "$node_response" | jq -e --arg uuid "$NODE_UUID" \
                '.response | .uuid == $uuid and .isConnected == true and (.xrayUptime // 0) > 0' > /dev/null 2>&1; then
                break
            fi
        fi
        if [ "$attempt" -eq "$max_attempts" ]; then
            error "Node did not connect to panel or Xray did not start; check the Secret Key and node logs"
        fi
        sleep 15
        attempt=$((attempt + 1))
    done
    echo -e "${GREEN}${CHECK}${NC} Node connected and Xray running"
    echo

    echo -e "${CYAN}${INFO}${NC} Checking local origin HTTPS..."
    local max_attempts=10
    local attempt=1
    local delay=15
    local http_code

    while [ $attempt -le $max_attempts ]; do
        echo -e "${GRAY}  ${ARROW}${NC} Attempt $attempt of $max_attempts"
        http_code=""
        if ! http_code=$(curl -sS --max-time 10 --resolve "$SELFSTEAL_DOMAIN:443:127.0.0.1" \
            -o /dev/null -w '%{http_code}' "https://$SELFSTEAL_DOMAIN/"); then
            http_code=""
        fi
        if [[ "$http_code" =~ ^[23][0-9][0-9]$ ]]; then
            echo -e "${GREEN}${CHECK}${NC} Local origin HTTPS responded"
            break
        else
            echo -e "${GRAY}  ${ARROW}${NC} Origin unavailable on attempt $attempt"
            if [ $attempt -eq $max_attempts ]; then
                echo -e "${RED}${CROSS}${NC} Origin connection failed"
                echo -e "  Check the remnawave-nginx and owncloud containers and the origin certificate"
                echo
                exit 1
            fi
            sleep $delay
        fi
        ((attempt++))
    done
}

docker_compose_up() {
    local max_attempts=3
    local attempt=1

    if ! docker compose config -q > /tmp/.compose.log 2>&1; then
        return 1
    fi

    while [ $attempt -le $max_attempts ]; do
        docker compose pull >> /tmp/.compose.log 2>&1 || true
        if ! docker compose run --rm --no-deps remnawave-nginx nginx -t >> /tmp/.compose.log 2>&1; then
            return 1
        fi
        if docker compose up -d --pull never >> /tmp/.compose.log 2>&1; then
            return 0
        fi
        if [ $attempt -eq $max_attempts ]; then
            return 1
        fi
        echo -e "${YELLOW}  ${WARNING}${NC} Attempt $attempt failed, retrying in 10s..."
        sleep 10
        ((attempt++))
    done
}

#==============
# MANUAL STEPS
#==============

continue_by_instruction() {
    echo -e "${YELLOW}${WARNING}${NC} Action required"
    echo
    echo -e "${CYAN}Set up Yandex Cloud CDN for ${WHITE}$CDN_DOMAIN${NC}"
    pause_step
}

#=======================
# NODE DELETE FUNCTIONS
#=======================

print_panel_objects() {
    if [ -n "$CDN_HOST_UUID" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Host: $CDN_HOST_UUID"
    fi
    if [ -n "$NODE_UUID" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Node: $NODE_UUID"
    fi
    if [ -n "$PROFILE_UUID" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Config profile: $PROFILE_UUID"
    fi
}

keep_panel_object() {
    echo -e "${YELLOW}${WARNING}${NC} $1"
    PANEL_OBJECTS_KEPT=true
}

delete_node_host_from_panel() {
    echo -e "${CYAN}${INFO}${NC} Removing host from panel..."

    if [ -z "$CDN_HOST_UUID" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} No recorded CDN host UUID, skipping"
        echo -e "${GREEN}${CHECK}${NC} Host step skipped"
        return 0
    fi
    validate_uuid "$CDN_HOST_UUID" || error "Saved CDN host UUID is invalid"

    echo -e "${GRAY}  ${ARROW}${NC} Checking the saved host binding"
    local response
    response=$(make_panel_api_request GET "/api/hosts/$CDN_HOST_UUID" "" A046)
    if [ -n "$response" ]; then
        if ! jq -e --arg uuid "$CDN_HOST_UUID" --arg profile "$PROFILE_UUID" --arg inbound "$XHTTP_INBOUND_UUID" \
            '.response | .uuid == $uuid and .inbound.configProfileUuid == $profile and
                .inbound.configProfileInboundUuid == $inbound' <<< "$response" > /dev/null 2>&1; then
            keep_panel_object "Saved CDN host binding has changed, keeping host $CDN_HOST_UUID in panel"
            return 0
        fi
        make_panel_api_request DELETE "/api/hosts/$CDN_HOST_UUID" "" A046 > /dev/null
    fi
    echo -e "${GREEN}${CHECK}${NC} Host absent from panel"
}

check_node_for_deletion() {
    NODE_PRESENT=false
    if [ -z "$NODE_UUID" ]; then
        if [[ "$INSTALL_STAGE" == cdn || "$INSTALL_STAGE" == complete || -n "$CDN_HOST_UUID" ]]; then
            error "Saved node UUID is missing, refusing deletion"
        fi
        return 0
    fi
    if ! validate_uuid "$NODE_UUID" || ! validate_uuid "$PROFILE_UUID" || ! validate_uuid "$XHTTP_INBOUND_UUID"; then
        error "Saved node, profile or inbound UUID is invalid, refusing deletion"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Checking the saved node binding"
    local response
    response=$(make_panel_api_request GET "/api/nodes/$NODE_UUID" "" A011)
    [ -n "$response" ] || return 0
    if ! jq -e --arg uuid "$NODE_UUID" --arg profile "$PROFILE_UUID" --arg inbound "$XHTTP_INBOUND_UUID" \
        '.response | .uuid == $uuid and .configProfile.activeConfigProfileUuid == $profile and
            [.configProfile.activeInbounds[].uuid] == [$inbound]' <<< "$response" > /dev/null 2>&1; then
        error "Node profile or active inbounds have changed. Resolve the binding in the panel before deleting this node"
    fi
    NODE_PRESENT=true
}

delete_node_from_panel() {
    echo -e "${CYAN}${INFO}${NC} Deleting node from panel..."

    check_node_for_deletion
    if [ "$NODE_PRESENT" = true ]; then
        make_panel_api_request DELETE "/api/nodes/$NODE_UUID" "" A011 > /dev/null

        echo -e "${GRAY}  ${ARROW}${NC} Waiting for the panel to remove the node"
        local attempt
        for ((attempt=1; attempt<=15; attempt++)); do
            response=$(make_panel_api_request GET "/api/nodes/$NODE_UUID" "" A011)
            if [ -z "$response" ]; then
                break
            fi
            sleep 2
        done
        if [ -n "$response" ]; then
            error "Panel has not removed the node yet. Run Delete Node again"
        fi
    fi
    echo -e "${GREEN}${CHECK}${NC} Node absent from panel"
}

delete_shared_xhttp_inbound() {
    echo -e "${CYAN}${INFO}${NC} Removing XHTTP inbound from $CDN_PROFILE_NAME..."

    echo -e "${GRAY}  ${ARROW}${NC} Checking for other hosts and nodes using the inbound"
    local hosts nodes
    hosts=$(make_panel_api_request GET "/api/hosts") || error "Failed to verify host bindings"
    nodes=$(make_panel_api_request GET "/api/nodes") || error "Failed to verify node bindings"
    if ! jq -e --arg inbound "$XHTTP_INBOUND_UUID" '
        .response | type == "array" and all(.[];
            (.inbound | type == "object") and .inbound.configProfileInboundUuid != $inbound)
    ' <<< "$hosts" > /dev/null || ! jq -e --arg inbound "$XHTTP_INBOUND_UUID" '
        .response | type == "array" and all(.[];
            (.configProfile.activeInbounds | type == "array") and
            all(.configProfile.activeInbounds[]; .uuid != $inbound))
    ' <<< "$nodes" > /dev/null; then
        keep_panel_object "The inbound is in use or its bindings could not be verified, keeping $XHTTP_INBOUND_TAG in panel"
        return 0
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Checking the saved profile and inbound"
    local profile
    profile=$(make_panel_api_request GET "/api/config-profiles/$PROFILE_UUID" "" A111) ||
        error "Failed to read $CDN_PROFILE_NAME"
    if [ -z "$profile" ]; then
        echo -e "${GREEN}${CHECK}${NC} XHTTP inbound absent from panel"
        return 0
    fi

    local inbound_state
    if ! inbound_state=$(jq -er --arg profile "$PROFILE_UUID" --arg name "$CDN_PROFILE_NAME" \
        --arg inbound "$XHTTP_INBOUND_UUID" --arg tag "$XHTTP_INBOUND_TAG" --argjson port "$XHTTP_INBOUND_PORT" '
        .response
        | select(.uuid == $profile and .name == $name
            and (.inbounds | type == "array") and (.config.inbounds | type == "array"))
        | [.inbounds[] | select(.uuid == $inbound or .tag == $tag) | {uuid, tag, port}] as $saved
        | [.config.inbounds[] | select(.tag == $tag) | .port] as $ports
        | if $saved == [] and $ports == [] then "absent"
          elif $saved == [{uuid: $inbound, tag: $tag, port: $port}] and $ports == [$port] then "owned"
          else empty end
    ' <<< "$profile"); then
        keep_panel_object "Profile or inbound binding changed, keeping $XHTTP_INBOUND_TAG in panel"
        return 0
    fi
    if [ "$inbound_state" = absent ]; then
        echo -e "${GREEN}${CHECK}${NC} XHTTP inbound absent from panel"
        return 0
    fi

    local patch_data
    patch_data=$(jq -ce --arg tag "$XHTTP_INBOUND_TAG" \
        '.response | {uuid, config: (.config | del(.inbounds[] | select(.tag == $tag)))}' <<< "$profile")
    if jq -e '.config.inbounds == []' <<< "$patch_data" > /dev/null; then
        if ! jq -e --arg owner "$CDN_PROFILE_OWNER_TAG" --arg created "$CDN_PROFILE_CREATED" '
            .response | .nodes == [] and (.inbounds | length == 1) and
                ($created == "true" or (.tags | index($owner) != null))
        ' <<< "$profile" > /dev/null || ! jq -e --arg profile "$PROFILE_UUID" '
            all(.response[]; .inbound.configProfileUuid != $profile)
        ' <<< "$hosts" > /dev/null; then
            keep_panel_object "The last inbound belongs to an unmanaged or in-use profile, keeping $XHTTP_INBOUND_TAG in panel"
            return 0
        fi
        echo -e "${GRAY}  ${ARROW}${NC} Removing the installer-owned profile with its last inbound"
        make_panel_api_request DELETE "/api/config-profiles/$PROFILE_UUID" "" A111 > /dev/null
    else
        local response
        response=$(make_panel_api_request PATCH "/api/config-profiles" "$patch_data")
        if ! printf '%s\n' "$profile" "$response" | jq -se --arg uuid "$PROFILE_UUID" --arg inbound "$XHTTP_INBOUND_UUID" '
            .[0].response.inbounds as $previous
            | .[1].response | .uuid == $uuid and (.inbounds | type == "array") and
                ([.inbounds[] | {uuid, tag}] | sort_by(.uuid)) ==
                    ([$previous[] | select(.uuid != $inbound) | {uuid, tag}] | sort_by(.uuid))
        ' > /dev/null; then
            error "Panel did not confirm removal of only $XHTTP_INBOUND_TAG"
        fi
    fi
    echo -e "${GREEN}${CHECK}${NC} XHTTP inbound absent from panel"
}

delete_xhttp_profile_from_panel() {
    if [[ "$XHTTP_INBOUND_TAG" =~ ^YA-CDN-[1-9][0-9]*$ ]] &&
        validate_uuid "$PROFILE_UUID" && validate_uuid "$XHTTP_INBOUND_UUID"; then
        delete_shared_xhttp_inbound
        return
    fi

    echo -e "${CYAN}${INFO}${NC} Removing XHTTP node profile..."

    if [ -z "$PROFILE_UUID" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} No recorded profile UUID, skipping"
        echo -e "${GREEN}${CHECK}${NC} Profile step skipped"
        return 0
    fi
    if ! validate_uuid "$PROFILE_UUID" || ! validate_uuid "$XHTTP_INBOUND_UUID" || [ -z "$XHTTP_INBOUND_TAG" ]; then
        keep_panel_object "Saved profile or inbound identity is incomplete, keeping profile $PROFILE_UUID in panel"
        return 0
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Checking for other hosts using the profile"
    local hosts_response
    hosts_response=$(make_panel_api_request GET "/api/hosts")
    if ! jq -e --arg profile "$PROFILE_UUID" --arg inbound "$XHTTP_INBOUND_UUID" \
        '.response | type == "array" and all(.[];
            .inbound.configProfileUuid != $profile and .inbound.configProfileInboundUuid != $inbound)' \
        <<< "$hosts_response" > /dev/null 2>&1; then
        keep_panel_object "Another host uses this profile or host bindings could not be verified, keeping profile $PROFILE_UUID in panel"
        return 0
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Checking the saved profile and inbound"
    local response
    response=$(make_panel_api_request GET "/api/config-profiles/$PROFILE_UUID" "" A111)
    if [ -n "$response" ]; then
        if ! jq -e --arg profile "$PROFILE_UUID" --arg inbound "$XHTTP_INBOUND_UUID" --arg tag "$XHTTP_INBOUND_TAG" \
            '.response | .uuid == $profile and .name == $tag and .nodes == [] and
                [.inbounds[] | {uuid, tag}] == [{uuid: $inbound, tag: $tag}] and
                [.config.inbounds[].tag] == [$tag]' <<< "$response" > /dev/null 2>&1; then
            keep_panel_object "The profile has other nodes, additional inbounds or a changed binding, keeping profile $PROFILE_UUID in panel"
            return 0
        fi

        make_panel_api_request DELETE "/api/config-profiles/$PROFILE_UUID" "" A111 > /dev/null
    fi
    echo -e "${GREEN}${CHECK}${NC} XHTTP node profile absent from panel"
}

cleanup_node_server() {
    echo -e "${CYAN}${INFO}${NC} Cleaning up server..."

    if [ -f /opt/remnanode/docker-compose.yml ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Stopping Docker containers"
        if ! (cd /opt/remnanode && docker compose down > /tmp/.compose.log 2>&1); then
            cat /tmp/.compose.log
            error "Failed to stop node containers; files and ownCloud data kept"
        fi
    fi

    if [ "$OWNCLOUD_CREATED" = true ] && [ -d /var/www/owncloud ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Removing ownCloud data"
        rm -rf -- /var/www/owncloud
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Removing recorded firewall rules"
    remove_node_ufw_rule "$HTTPS_UFW_LABEL" 443/tcp
    if validate_ip "$PANEL_IP"; then
        remove_node_ufw_rule "$PANEL_UFW_LABEL" from "$PANEL_IP" to any port 2222
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Removing node directory"
    rm -rf /opt/remnanode

    echo -e "${GREEN}${CHECK}${NC} Server cleanup complete"
}

delete_node() {
    set -e

    echo
    echo -e "${YELLOW}${WARNING}${NC} You are about to delete node: ${WHITE}$NODE_NAME${NC} ${GRAY}($SELFSTEAL_DOMAIN)${NC}"
    echo
    local confirm
    read_confirmation confirm "Are you sure? (y/n): "
    if [[ "$confirm" != y && "$confirm" != Y ]]; then
        echo
        echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
        echo
        exit 0
    fi

    local panel_cleanup=false
    PANEL_OBJECTS_KEPT=false
    if [ -n "$PROFILE_UUID$NODE_UUID$CDN_HOST_UUID" ]; then
        echo
        echo -e "${GREEN}Checking panel${NC}"
        echo -e "${GREEN}==============${NC}"
        echo

        if (check_panel_api); then
            echo
            echo -e "${CYAN}${INFO}${NC} Checking node before deletion..."
            check_node_for_deletion
            echo -e "${GREEN}${CHECK}${NC} Node check complete"
            panel_cleanup=true
        else
            echo
            echo -e "${YELLOW}${WARNING}${NC} Cannot verify active inbounds. Local cleanup will stop all services on this node."
            echo -e "  Panel objects cannot be removed now. Remove them in the panel manually:"
            print_panel_objects
            echo
            read_confirmation confirm "Clean up this server only? (y/n): "
            if [[ "$confirm" != y && "$confirm" != Y ]]; then
                echo
                echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
                echo
                exit 0
            fi
        fi
    fi
    INSTALL_STAGE=deleting
    save_node_credentials

    if [ "$panel_cleanup" = true ]; then
        echo
        echo -e "${GREEN}Removing from panel${NC}"
        echo -e "${GREEN}===================${NC}"
        echo

        delete_node_host_from_panel
        echo
        delete_node_from_panel
        echo
        delete_xhttp_profile_from_panel
    fi

    echo
    echo -e "${GREEN}Cleaning up server${NC}"
    echo -e "${GREEN}==================${NC}"
    echo

    cleanup_node_server

    echo
    echo -e "${PURPLE}=========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Node deletion complete"
    echo -e "${PURPLE}=========================${NC}"
    echo
    if [ "$PANEL_OBJECTS_KEPT" = true ]; then
        echo -e "${YELLOW}${WARNING}${NC} Action required"
        echo
        echo -e "${WHITE}• Some panel objects were kept, review and remove them in the panel manually${NC}"
        echo
    fi
}

#======================
# MAIN ENTRY FUNCTIONS
#======================

install_node() {
    set -e

    INSTALL_DIR="/opt"
    APP_NAME="remnanode"
    APP_DIR="$INSTALL_DIR/$APP_NAME"

    ensure_panel_api_dependencies

    echo
    echo -e "${GREEN}Checking panel${NC}"
    echo -e "${GREEN}==============${NC}"
    echo

    check_panel_api
    echo
    check_panel_prerequisites
    echo
    assign_cdn_node_name

    echo
    echo -e "${GREEN}Environment variables${NC}"
    echo -e "${GREEN}=====================${NC}"
    echo
    save_node_variables_to_file

    echo
    echo -e "${GREEN}Installing packages${NC}"
    echo -e "${GREEN}===================${NC}"
    echo

    install_system_packages

    echo
    echo -e "${GREEN}Configuring TCP optimizations${NC}"
    echo -e "${GREEN}=============================${NC}"
    echo

    configure_tcp_optimizations

    echo
    echo -e "${GREEN}Preparing installation${NC}"
    echo -e "${GREEN}======================${NC}"
    echo

    local domain_status=0
    check_domain "$SELFSTEAL_DOMAIN" true || domain_status=$?
    if [ "$domain_status" -eq 2 ]; then
        echo -e "${YELLOW}${WARNING}${NC} Installation cancelled"
        echo
        exit 1
    elif [ "$domain_status" -ne 0 ]; then
        error "Origin domain check failed"
    fi
    mkdir -m 700 "$APP_DIR" || error "Cannot create a new node directory"
    INSTALL_STAGE=setup
    save_node_credentials
    move_variables_file
    echo
    configure_node_firewall

    echo
    echo -e "${GREEN}Obtaining certificate${NC}"
    echo -e "${GREEN}=====================${NC}"
    echo

    setup_certificate

    echo
    echo -e "${GREEN}Configuring inbound and node${NC}"
    echo -e "${GREEN}============================${NC}"
    echo

    create_xhttp_profile
    echo
    activate_inbound_in_squad
    echo
    create_node_in_panel

    echo
    echo -e "${GREEN}Installing node${NC}"
    echo -e "${GREEN}===============${NC}"
    echo

    create_cdn_node
    echo
    start_cdn_services
    INSTALL_STAGE=cdn
    save_node_credentials

    finish_cdn_setup
}

finish_cdn_setup() {
    set -e

    echo
    echo -e "${GREEN}Yandex Cloud${NC}"
    echo -e "${GREEN}============${NC}"
    echo

    continue_by_instruction

    echo
    echo -e "${GREEN}Creating host${NC}"
    echo -e "${GREEN}=============${NC}"
    echo

    create_cdn_host_in_panel

    echo
    echo -e "${PURPLE}========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Installation complete"
    echo -e "${PURPLE}========================${NC}"
    echo
}

#==================
# MAIN ENTRY POINT
#==================

main() {
    check_root
    check_os
    exec 9>/run/lock/rm-xhttp-ya-cdn-node.lock || error "Cannot open the installer lock"
    flock -n 9 || error "Another XHTTP YA CDN installer is running"
    log_entry
    exec < /dev/tty || error "An interactive terminal is required"

    load_saved_node_credentials
    show_main_menu
    local install_type
    read -r install_type || { echo; error "Input ended"; }

    case "$INSTALL_STAGE:$install_type" in
        new:1)
            if [ -e /var/www/owncloud ] || [ -L /var/www/owncloud ]; then
                error "Existing /var/www/owncloud data found, use a clean node"
            fi
            echo
            echo -e "${PURPLE}==================${NC}"
            echo -e "${WHITE}Node Installation${NC}"
            echo -e "${PURPLE}==================${NC}"
            echo
            input_node_panel_domain
            input_panel_ip
            input_node_api_token
            input_node_selfsteal_domain
            input_cdn_ip
            input_cloudflare_email
            input_cloudflare_api_key

            install_node
            ;;
        cdn:2|setup:1|complete:1|deleting:1)
            echo
            echo -e "${PURPLE}==============${NC}"
            echo -e "${WHITE}Node Deletion${NC}"
            echo -e "${PURPLE}==============${NC}"
            delete_node
            ;;
        cdn:1)
            echo
            check_panel_api
            finish_cdn_setup
            ;;
        cdn:3|*:2)
            echo
            echo -e "${YELLOW}${WARNING}${NC} Exiting..."
            echo
            exit 0
            ;;
        *)
            echo
            error "Invalid option. Please select an option from the menu."
            ;;
    esac
}

main
exit 0
