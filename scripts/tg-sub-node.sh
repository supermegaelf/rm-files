#!/bin/bash

#=============
# TG-SUB NODE
#=============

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

DIR_REMNAWAVE="/usr/local/remnawave_reverse/"

SCRIPT_VERSION="1.0.0"
NODE_VERSION="3.4.6"
TG_TEMPLATE_NAME="tg"
TG_INSTALL_PENDING="/opt/remnanode/.tg-install-pending"
TG_DELETE_STATE="/opt/remnanode/.tg-delete.state"

#======================
# VALIDATION FUNCTIONS
#======================

validate_domain() {
    local domain="$1"
    if [ "${#domain}" -le 253 ] && [[ "$domain" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$ ]]; then
        return 0
    fi
    return 1
}

validate_ip() {
    local ip="$1"
    [[ "$ip" =~ ^((0|[1-9][0-9]{0,2})\.){3}(0|[1-9][0-9]{0,2})$ ]] || return 1

    local octets=() octet
    IFS=. read -r -a octets <<< "$ip"
    for octet in "${octets[@]}"; do
        [ "$octet" -le 255 ] || return 1
    done
    return 0
}

validate_node_name() {
    local LC_ALL=C.UTF-8
    local name="$1"
    [ "${#name}" -ge 3 ] && [ "${#name}" -le 30 ]
}

validate_host_remark() {
    local LC_ALL=C.UTF-8
    local remark="$1"
    [ -n "$remark" ] && [ "${#remark}" -le 100 ]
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
    if ! grep -q "bullseye" /etc/os-release && ! grep -q "bookworm" /etc/os-release && ! grep -q "jammy" /etc/os-release && ! grep -q "noble" /etc/os-release && ! grep -q "trixie" /etc/os-release; then
        error "Supported only Debian 11/12 and Ubuntu 22.04/24.04"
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
    NODE_INSTALLED=false
    [ -d /opt/remnanode ] && NODE_INSTALLED=true

    echo
    echo -e "${PURPLE}============${NC}"
    echo -e "${WHITE}TG-SUB NODE${NC}"
    echo -e "${PURPLE}============${NC}"
    echo
    echo -e "${CYAN}Script version: ${WHITE}${SCRIPT_VERSION}${NC}"
    echo -e "${CYAN}Node version: ${WHITE}${NODE_VERSION}${NC}"
    echo
    echo -e "${CYAN}Please select an option:${NC}"
    echo
    if [ "$NODE_INSTALLED" = true ]; then
        echo -e "${RED}1.${NC} Delete Node"
        echo -e "${YELLOW}2.${NC} Exit"
        if [ -f "$TG_INSTALL_PENDING" ] && [ ! -f "$TG_DELETE_STATE" ]; then
            echo -e "${GREEN}3.${NC} Resume Node Installation"
        fi
    else
        echo -e "${GREEN}1.${NC} Add Node"
        echo -e "${YELLOW}2.${NC} Exit"
    fi
    echo
    echo -ne "${CYAN}Enter your choice: ${NC}"
}

#===================
# UTILITY FUNCTIONS
#===================

log_entry() {
    mkdir -p ${DIR_REMNAWAVE}
    LOGFILE="${DIR_REMNAWAVE}remnawave_reverse.log"
    touch "$LOGFILE"
    chmod 600 "$LOGFILE"
    exec > >(tee -a "$LOGFILE") 2>&1
    LOG_TEE_PID=$!
    trap '
        exec 1>&- 2>&-
        wait "$LOG_TEE_PID" || true
    ' EXIT
}

add_cron_rule() {
    local rule="$1"
    local old_rule="$2"
    local log_suffix=" >> ${DIR_REMNAWAVE}cron_jobs.log 2>&1"
    local current_crontab updated_crontab

    if ! current_crontab=$(LC_ALL=C crontab -u root -l 2>&1); then
        if [ "$current_crontab" != "no crontab for root" ]; then
            error "Failed to read the root crontab: $current_crontab"
        fi
        current_crontab=""
    fi

    updated_crontab=$(printf '%s' "$current_crontab" | awk \
        -v rule="$rule" -v logged_rule="$rule$log_suffix" -v old_rule="$old_rule$log_suffix" '
        $0 == old_rule { next }
        $0 == rule || $0 == logged_rule { found = 1 }
        { print }
        END { if (!found) print logged_rule }
    ') || error "Failed to prepare the root crontab"

    if [ "$updated_crontab" != "$current_crontab" ]; then
        crontab -u root - <<< "$updated_crontab" || error "Failed to update the root crontab"
    fi
}

write_export() {
    local value="${!1}"
    value=${value//\'/\'\\\'\'}
    printf "export %s='%s'\n" "$1" "$value"
}

extract_domain() {
    local SUBDOMAIN=$1
    echo "$SUBDOMAIN" | awk -F'.' '{if (NF > 2) {print $(NF-1)"."$NF} else {print $0}}'
}

input_cloudflare_api_key() {
    while true; do
        echo -ne "${CYAN}Cloudflare API Key: ${NC}"
        read -rs CLOUDFLARE_API_KEY || { echo; error "Input cancelled"; }
        echo
        [ -n "$CLOUDFLARE_API_KEY" ] && return 0

        echo
        echo -e "${RED}${CROSS}${NC} Cloudflare API Key cannot be empty!"
        echo
    done
}

input_cloudflare_email() {
    echo -ne "${CYAN}Cloudflare Email: ${NC}"
    read -r CLOUDFLARE_EMAIL || { echo; error "Input cancelled"; }
    while [[ -z "$CLOUDFLARE_EMAIL" ]]; do
        echo
        echo -e "${RED}${CROSS}${NC} Cloudflare Email cannot be empty!"
        echo
        echo -ne "${CYAN}Cloudflare Email: ${NC}"
        read -r CLOUDFLARE_EMAIL || { echo; error "Input cancelled"; }
    done
}

#======================
# NODE INPUT FUNCTIONS
#======================

input_node_selfsteal_domain() {
    echo -ne "${CYAN}Node self-steal domain (e.g., example.com): ${NC}"
    read -r SELFSTEAL_DOMAIN || { echo; error "Input cancelled"; }
    while [[ -z "$SELFSTEAL_DOMAIN" ]] || ! validate_domain "$SELFSTEAL_DOMAIN"; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
        echo
        echo -ne "${CYAN}Node self-steal domain (e.g., example.com): ${NC}"
        read -r SELFSTEAL_DOMAIN || { echo; error "Input cancelled"; }
    done
}


input_panel_ip() {
    echo -ne "${CYAN}Panel IP address: ${NC}"
    read -r PANEL_IP || { echo; error "Input cancelled"; }
    while [[ -z "$PANEL_IP" ]] || ! validate_ip "$PANEL_IP"; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid IP! Please enter a valid IPv4 address (e.g., 1.2.3.4)."
        echo
        echo -ne "${CYAN}Panel IP address: ${NC}"
        read -r PANEL_IP || { echo; error "Input cancelled"; }
    done
}

input_node_panel_domain() {
    echo -ne "${CYAN}Panel domain (e.g., example.com): ${NC}"
    read -r PANEL_NODE_DOMAIN || { echo; error "Input cancelled"; }
    while [[ -z "$PANEL_NODE_DOMAIN" ]] || ! validate_domain "$PANEL_NODE_DOMAIN"; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
        echo
        echo -ne "${CYAN}Panel domain: ${NC}"
        read -r PANEL_NODE_DOMAIN || { echo; error "Input cancelled"; }
    done
    PANEL_NODE_URL="https://${PANEL_NODE_DOMAIN}"
}

input_node_api_token() {
    echo -ne "${CYAN}API token (e.g., eyJhbGciOi...): ${NC}"
    read -r PANEL_NODE_TOKEN || { echo; error "Input cancelled"; }
    PANEL_NODE_TOKEN=$(printf '%s' "$PANEL_NODE_TOKEN" | tr -d '[:space:]')
    while [[ -z "$PANEL_NODE_TOKEN" ]]; do
        echo
        echo -e "${RED}${CROSS}${NC} API token cannot be empty!"
        echo
        echo -ne "${CYAN}API token (e.g., eyJhbGciOi...): ${NC}"
        read -r PANEL_NODE_TOKEN || { echo; error "Input cancelled"; }
        PANEL_NODE_TOKEN=$(printf '%s' "$PANEL_NODE_TOKEN" | tr -d '[:space:]')
    done
}

input_node_name() {
    echo -ne "${CYAN}Node name (e.g., NL-TG, DE-TG, FI-TG, PL-TG, RU-TG): ${NC}"
    read -r NODE_NAME || { echo; error "Input cancelled"; }
    while ! validate_node_name "$NODE_NAME"; do
        echo
        echo -e "${RED}${CROSS}${NC} Node name must contain 3 to 30 characters!"
        echo
        echo -ne "${CYAN}Node name: ${NC}"
        read -r NODE_NAME || { echo; error "Input cancelled"; }
    done
}

input_node_host_remark() {
    echo -ne "${CYAN}Host flag (e.g., 🇳🇱, 🇩🇪, 🇫🇮, 🇵🇱, 🇷🇺): ${NC}"
    read -r HOST_FLAG || { echo; error "Input cancelled"; }
    HOST_REMARK="${HOST_FLAG} Telegram ☝️"
    while [ -z "$HOST_FLAG" ] || ! validate_host_remark "$HOST_REMARK"; do
        echo
        echo -e "${RED}${CROSS}${NC} Host flag cannot be empty and the host remark must not exceed 100 characters!"
        echo
        echo -ne "${CYAN}Host flag: ${NC}"
        read -r HOST_FLAG || { echo; error "Input cancelled"; }
        HOST_REMARK="${HOST_FLAG} Telegram ☝️"
    done
}


NODE_CREDS_FILE="/opt/remnanode/rm-node-config.env"

save_node_credentials() {
    mkdir -p /opt/remnanode || error "Failed to create node directory"
    local temporary_file name
    temporary_file=$(mktemp "${NODE_CREDS_FILE}.XXXXXX") || error "Failed to prepare node credentials"
    for name in PANEL_NODE_DOMAIN PANEL_NODE_TOKEN PANEL_IP; do
        printf '%s=%q\n' "$name" "${!name}"
    done > "$temporary_file" || error "Failed to save node credentials"
    chmod 600 "$temporary_file" || error "Failed to protect node credentials"
    mv "$temporary_file" "$NODE_CREDS_FILE" || error "Failed to save node credentials"
}

load_saved_node_credentials() {
    local allow_panel_changes="${1:-false}"
    if [ -f /opt/remnanode/remnawave-node-vars.sh ]; then
        source /opt/remnanode/remnawave-node-vars.sh || error "Failed to load local node configuration"
    elif [ -f "$TG_INSTALL_PENDING" ] && [ -f /root/remnawave-node-vars.sh ]; then
        source /root/remnawave-node-vars.sh || error "Failed to load pending node configuration"
    fi
    if [ -f "$NODE_CREDS_FILE" ]; then
        source "$NODE_CREDS_FILE" || error "Failed to load node credentials"
        PANEL_NODE_URL="https://${PANEL_NODE_DOMAIN}"
    elif [ -z "$PANEL_NODE_DOMAIN" ] || [ -z "$PANEL_NODE_TOKEN" ] || [ -z "$PANEL_IP" ]; then
        input_node_panel_domain
        input_panel_ip
        input_node_api_token
    fi
    if [ -f /opt/remnanode/nginx.conf ]; then
        local nginx_domain
        nginx_domain=$(awk '/^[[:space:]]*server_name[[:space:]]+/ && $2 != "_;" { sub(/;$/, "", $2); print $2 }' /opt/remnanode/nginx.conf)
        if [ -z "$SELFSTEAL_DOMAIN" ]; then
            SELFSTEAL_DOMAIN="$nginx_domain"
        elif [ "$SELFSTEAL_DOMAIN" != "$nginx_domain" ]; then
            error "Saved node domain does not match the local nginx configuration"
        fi
    fi
    if [ -f "$TG_DELETE_STATE" ]; then
        source "$TG_DELETE_STATE" || error "Failed to load node deletion state"
        if [ -z "$SELFSTEAL_DOMAIN" ]; then
            SELFSTEAL_DOMAIN="$DELETE_NODE_ADDRESS"
        fi
    fi
    validate_domain "$SELFSTEAL_DOMAIN" || error "Cannot identify the local node domain"
    if [ "$allow_panel_changes" != true ]; then
        validate_domain "$PANEL_NODE_DOMAIN" && validate_ip "$PANEL_IP" && [ -n "$PANEL_NODE_TOKEN" ] || error "Invalid local node credentials"
    fi
    PANEL_NODE_URL="https://${PANEL_NODE_DOMAIN}"
}

write_node_variables_file() {
    local file="$1"
    local temporary_file name
    temporary_file=$(mktemp "${file}.XXXXXX") || error "Failed to prepare configuration variables"
    {
        echo "# User provided node configuration"
        for name in SELFSTEAL_DOMAIN PANEL_IP PANEL_NODE_DOMAIN PANEL_NODE_TOKEN PANEL_NODE_URL NODE_NAME HOST_REMARK; do
            write_export "$name"
        done
    } > "$temporary_file" || error "Failed to save configuration variables"
    chmod 600 "$temporary_file" || error "Failed to protect node configuration"
    mv "$temporary_file" "$file" || error "Failed to save configuration variables"
}

save_node_variables_to_file() {
    echo -e "${CYAN}${INFO}${NC} Saving node configuration variables..."
    echo -e "${GRAY}  ${ARROW}${NC} Creating variables file"
    PANEL_NODE_URL="https://${PANEL_NODE_DOMAIN}"
    write_node_variables_file /root/remnawave-node-vars.sh

    echo -e "${GRAY}  ${ARROW}${NC} Loading environment variables"
    source /root/remnawave-node-vars.sh || error "Failed to load node configuration"
    echo -e "${GREEN}${CHECK}${NC} Variables saved to remnawave-node-vars.sh"
}

move_variables_file() {
    echo -e "${CYAN}${INFO}${NC} Moving configuration files..."
    echo -e "${GRAY}  ${ARROW}${NC} Moving variables file to project directory"
    mkdir -p "$APP_DIR" || error "Failed to create node directory"
    touch "$TG_INSTALL_PENDING" || error "Failed to save pending installation state"
    if [ ! -f "$APP_DIR/remnawave-node-vars.sh" ]; then
        mv /root/remnawave-node-vars.sh "$APP_DIR/" || error "Failed to move node configuration"
    fi
    write_node_variables_file "$APP_DIR/remnawave-node-vars.sh"
    save_node_credentials
    echo -e "${GREEN}${CHECK}${NC} Configuration files moved"
}

#===============================
# SYSTEM INSTALLATION FUNCTIONS
#===============================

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
    if grep -q "Ubuntu" /etc/os-release; then
        install -m 0755 -d /etc/apt/keyrings
        if ! curl -fsSL https://download.docker.com/linux/ubuntu/gpg | tee /etc/apt/keyrings/docker.asc > /dev/null; then
            echo -e "${RED}${CROSS}${NC} Failed to download Docker GPG key"
            echo
            return 1
        fi
        chmod a+r /etc/apt/keyrings/docker.asc
        echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | tee /etc/apt/sources.list.d/docker.list > /dev/null
    elif grep -q "Debian" /etc/os-release; then
        install -m 0755 -d /etc/apt/keyrings
        if ! curl -fsSL https://download.docker.com/linux/debian/gpg | tee /etc/apt/keyrings/docker.asc > /dev/null; then
            echo -e "${RED}${CROSS}${NC} Failed to download Docker GPG key"
            echo
            return 1
        fi
        chmod a+r /etc/apt/keyrings/docker.asc
        echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | tee /etc/apt/sources.list.d/docker.list > /dev/null
    fi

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

    echo -e "${GRAY}  ${ARROW}${NC} Configuring UFW firewall"
    if ! ufw allow 22/tcp comment 'SSH' > /dev/null 2>&1 || ! ufw allow 443/tcp comment 'HTTPS' > /dev/null 2>&1 || ! ufw --force enable > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to configure UFW"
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

    touch ${DIR_REMNAWAVE}install_packages
    echo -e "${GREEN}${CHECK}${NC} System packages configured"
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

# Socket buffers (TLS / gRPC / WS)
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
    sysctl -p /etc/sysctl.d/99-xray.conf >/dev/null
    echo -e "${GREEN}${CHECK}${NC} TCP optimizations configured"
}

#========================
# DOMAIN CHECK FUNCTIONS
#========================

check_domain() {
    local domain="$1"
    local show_warning="${2:-true}"
    local allow_cf_proxy="${3:-true}"

    local domain_ip=$(dig +short A "$domain" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -n 1)
    local server_ip=$(curl -s -4 ifconfig.me || curl -s -4 api.ipify.org || curl -s -4 ipinfo.io/ip)

    if [ -z "$domain_ip" ] || [ -z "$server_ip" ]; then
        if [ "$show_warning" = true ]; then
            echo -e "${YELLOW}${WARNING}${NC} Failed to determine the domain or server IP address."
            printf "  Ensure that the domain %s is correctly configured and points to this server (%s).\n" "$domain" "$server_ip"
            echo
            echo -ne "${YELLOW}Continue? (y/n): ${NC}"
            IFS=$' \t\n' read -r confirm || error "Input cancelled"

            echo
            if [[ "$confirm" == "y" || "$confirm" == "Y" ]]; then
                return 0
            else
                return 2
            fi
        fi
        return 1
    fi

    local cf_ranges=$(curl -s https://www.cloudflare.com/ips-v4)
    local cf_array=()
    if [ -n "$cf_ranges" ]; then
        while IFS= read -r line; do
            [ -n "$line" ] && cf_array+=("$line")
        done <<< "$cf_ranges"
    fi

    local ip_in_cloudflare=false
    local IFS='.'
    read -r a b c d <<<"$domain_ip"
    local domain_ip_int=$(( (a << 24) + (b << 16) + (c << 8) + d ))

    if [ ${#cf_array[@]} -gt 0 ]; then
        for cidr in "${cf_array[@]}"; do
            if [[ -z "$cidr" ]]; then
                continue
            fi
            local network=$(echo "$cidr" | cut -d'/' -f1)
            local mask=$(echo "$cidr" | cut -d'/' -f2)
            read -r a b c d <<<"$network"
            local network_int=$(( (a << 24) + (b << 16) + (c << 8) + d ))
            local mask_bits=$(( 32 - mask ))
            local range_size=$(( 1 << mask_bits ))
            local min_ip_int=$network_int
            local max_ip_int=$(( network_int + range_size - 1 ))

            if [ "$domain_ip_int" -ge "$min_ip_int" ] && [ "$domain_ip_int" -le "$max_ip_int" ]; then
                ip_in_cloudflare=true
                break
            fi
        done
    fi

    if [ "$domain_ip" = "$server_ip" ]; then
        return 0
    elif [ "$ip_in_cloudflare" = true ]; then
        if [ "$allow_cf_proxy" = true ]; then
            return 0
        else
            if [ "$show_warning" = true ]; then
                echo -e "${YELLOW}${WARNING}${NC} The domain $domain points to a Cloudflare IP ($domain_ip)."
                echo -e "  Cloudflare proxying is not allowed for the selfsteal domain. Disable proxying (switch to 'DNS Only')."
                echo
                echo -ne "${YELLOW}Continue? (y/n): ${NC}"
                IFS=$' \t\n' read -r confirm || error "Input cancelled"

                echo
                if [[ "$confirm" == "y" || "$confirm" == "Y" ]]; then
                    return 0
                else
                    return 2
                fi
            fi
            return 1
        fi
    else
        if [ "$show_warning" = true ]; then
            echo -e "${YELLOW}${WARNING}${NC} The domain $domain points to IP address $domain_ip, which differs from this server's IP ($server_ip)."
            echo -e "  For proper operation, the domain must point to the current server."
            echo
            echo -ne "${YELLOW}Continue? (y/n): ${NC}"
            IFS=$' \t\n' read -r confirm || error "Input cancelled"

            echo
            if [[ "$confirm" == "y" || "$confirm" == "Y" ]]; then
                return 0
            else
                return 2
            fi
        fi
        return 1
    fi

    return 0
}

is_wildcard_cert() {
    local domain="$1"
    local cert_path="/etc/letsencrypt/live/$domain/fullchain.pem"

    openssl x509 -noout -ext subjectAltName -in "$cert_path" 2>/dev/null |
        tr -s '[:space:],' '\n' |
        grep -Fxq "DNS:*.$domain"
}

check_certificates() {
    local domain="$1"
    local live_dir="/etc/letsencrypt/live/$domain"
    local files=("cert.pem" "chain.pem" "fullchain.pem" "privkey.pem")
    local file

    for file in "${files[@]}"; do
        if [ ! -f "$live_dir/$file" ]; then
            echo -e "${GRAY}  ${ARROW}${NC} Certificate not found for $domain (missing $file)"
            return 1
        fi
        if [ ! -L "$live_dir/$file" ] && ! fix_letsencrypt_structure "$domain"; then
            echo -e "${GRAY}  ${ARROW}${NC} Certificate not found for $domain (failed to fix structure)"
            return 1
        fi
    done

    if ! is_wildcard_cert "$domain" || ! openssl x509 -in "$live_dir/fullchain.pem" -checkend 0 -noout > /dev/null 2>&1; then
        echo -e "${GRAY}  ${ARROW}${NC} Wildcard certificate not found for $domain"
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Certificates for $domain"
}

get_certificates() {
    local domain="$1"

    if [[ -z "$CLOUDFLARE_EMAIL" || -z "$CLOUDFLARE_API_KEY" ]]; then
        echo -e "${YELLOW}${WARNING}${NC} Cloudflare credentials not provided. Skipping SSL certificate generation."
        echo -e "  You can manually obtain certificates later or use existing ones."
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Generating wildcard certificates for $domain"

    mkdir -p ~/.secrets/certbot > /dev/null 2>&1
    # A Global API Key is 37 hex characters and needs the account email; anything else is an API token.
    if [[ "$CLOUDFLARE_API_KEY" =~ ^[0-9a-f]{37}$ ]]; then
        printf 'dns_cloudflare_email = %s\ndns_cloudflare_api_key = %s\n' \
            "$CLOUDFLARE_EMAIL" "$CLOUDFLARE_API_KEY" > ~/.secrets/certbot/cloudflare.ini
    else
        printf 'dns_cloudflare_api_token = %s\n' "$CLOUDFLARE_API_KEY" > ~/.secrets/certbot/cloudflare.ini
    fi
    chmod 600 ~/.secrets/certbot/cloudflare.ini

    if certbot certonly \
        --dns-cloudflare \
        --dns-cloudflare-credentials ~/.secrets/certbot/cloudflare.ini \
        --dns-cloudflare-propagation-seconds 30 \
        --cert-name "$domain" \
        -d "$domain" \
        -d "*.$domain" \
        --email "$CLOUDFLARE_EMAIL" \
        --agree-tos \
        --non-interactive \
        --key-type ecdsa \
        --elliptic-curve secp384r1 > /tmp/.certbot.log 2>&1; then
        check_certificates "$domain" || return 1
        echo -e "${GRAY}  ${ARROW}${NC} Successfully received certificates for $domain"
    else
        cat /tmp/.certbot.log
        echo -e "${RED}${CROSS}${NC} Failed to generate certificates for $domain"
        echo
        return 1
    fi
}

set_renew_hook() {
    local renewal_conf="/etc/letsencrypt/renewal/$1.conf"
    local target_dir=$2
    local hook="renew_hook = sh -c 'if [ -f $target_dir/docker-compose.yml ]; then cd $target_dir && docker compose up -d --force-recreate --no-deps remnawave-nginx; fi'"

    if [ -f "$renewal_conf" ] && ! grep -Fxq "$hook" "$renewal_conf"; then
        sed -i '/^renew_hook/d' "$renewal_conf"
        echo "$hook" >> "$renewal_conf"
    fi
}

fix_letsencrypt_structure() {
    local domain=$1
    local live_dir="/etc/letsencrypt/live/$domain"
    local archive_dir="/etc/letsencrypt/archive/$domain"
    local renewal_conf="/etc/letsencrypt/renewal/$domain.conf"

    if [ ! -d "$live_dir" ]; then
        echo -e "${RED}${CROSS}${NC} Certificate not found"
        echo
        return 1
    fi
    if [ ! -d "$archive_dir" ]; then
        echo -e "${RED}${CROSS}${NC} Archive directory not found"
        echo
        return 1
    fi
    if [ ! -f "$renewal_conf" ]; then
        echo -e "${RED}${CROSS}${NC} Renewal configuration not found"
        echo
        return 1
    fi

    local conf_archive_dir=$(grep "^archive_dir" "$renewal_conf" | cut -d'=' -f2 | tr -d ' ')
    if [ "$conf_archive_dir" != "$archive_dir" ]; then
        echo -e "${RED}${CROSS}${NC} Archive directory mismatch"
        echo
        return 1
    fi

    local latest_version=$(ls -1 "$archive_dir" | grep -E 'cert[0-9]+.pem' | sort -V | tail -n 1 | sed -E 's/.*cert([0-9]+)\.pem/\1/')
    if [ -z "$latest_version" ]; then
        echo -e "${RED}${CROSS}${NC} Certificate version not found"
        echo
        return 1
    fi

    local files=("cert" "chain" "fullchain" "privkey")
    for file in "${files[@]}"; do
        local archive_file="$archive_dir/$file$latest_version.pem"
        local live_file="$live_dir/$file.pem"
        if [ ! -f "$archive_file" ]; then
            echo -e "${RED}${CROSS}${NC} File not found: $archive_file"
            echo
            return 1
        fi
        if [ -f "$live_file" ] && [ ! -L "$live_file" ]; then
            rm "$live_file"
        fi
        ln -sf "$archive_file" "$live_file"
    done

    local cert_path="$live_dir/cert.pem"
    local chain_path="$live_dir/chain.pem"
    local fullchain_path="$live_dir/fullchain.pem"
    local privkey_path="$live_dir/privkey.pem"
    if ! grep -q "^cert = $cert_path" "$renewal_conf"; then
        sed -i "s|^cert =.*|cert = $cert_path|" "$renewal_conf"
    fi
    if ! grep -q "^chain = $chain_path" "$renewal_conf"; then
        sed -i "s|^chain =.*|chain = $chain_path|" "$renewal_conf"
    fi
    if ! grep -q "^fullchain = $fullchain_path" "$renewal_conf"; then
        sed -i "s|^fullchain =.*|fullchain = $fullchain_path|" "$renewal_conf"
    fi
    if ! grep -q "^privkey = $privkey_path" "$renewal_conf"; then
        sed -i "s|^privkey =.*|privkey = $privkey_path|" "$renewal_conf"
    fi

    local target_dir="/opt/remnawave"
    if [ -d "/opt/remnanode" ]; then
        target_dir="/opt/remnanode"
    fi
    set_renew_hook "$domain" "$target_dir"

    chmod 644 "$live_dir/cert.pem" "$live_dir/chain.pem" "$live_dir/fullchain.pem"
    chmod 600 "$live_dir/privkey.pem"
    return 0
}

handle_certificates() {
    local -n domains_to_check_ref=$1
    local target_dir="${2:-/opt/remnawave}"

    declare -A unique_domains
    local missing_domains=()
    local domain

    echo -e "${CYAN}${INFO}${NC} Checking certificates..."
    sleep 1

    for domain in "${!domains_to_check_ref[@]}"; do
        unique_domains["$(extract_domain "$domain")"]="1"
    done

    for domain in "${!unique_domains[@]}"; do
        if ! check_certificates "$domain"; then
            missing_domains+=("$domain")
        fi
    done

    if [ "${#missing_domains[@]}" -gt 0 ]; then
        for domain in "${missing_domains[@]}"; do
            if ! get_certificates "$domain"; then
                echo -e "${RED}${CROSS}${NC} Certificate generation failed. Please check your input and DNS settings. $domain"
                echo
                return 1
            fi
        done
        echo -e "${GREEN}${CHECK}${NC} Certificates created successfully"
        echo
    else
        echo -e "${GREEN}${CHECK}${NC} All certificates already exist"
        echo
    fi

    # certbot renews only certificates that are due, so a daily run is safe.
    local renew_rule="0 5 * * * /usr/bin/certbot renew --quiet"

    echo -e "${CYAN}${INFO}${NC} Configuring certificate renewal..."
    echo -e "${GRAY}  ${ARROW}${NC} Adding cron job for certificate renewal"
    add_cron_rule "$renew_rule" "0 5 1 */2 * /usr/bin/certbot renew --quiet"

    for domain in "${!unique_domains[@]}"; do
        set_renew_hook "$domain" "$target_dir"
    done
    echo -e "${GREEN}${CHECK}${NC} Certificate renewal configured"
    echo
}

#===============================
# TEMPLATE MANAGEMENT FUNCTIONS
#===============================

randomhtml() {
    local template_source="$1"

    cd /opt/ || { echo -e "${RED}${CROSS}${NC} Failed to unpack archive"; echo; exit 1; }

    rm -f main.zip 2>/dev/null
    rm -rf simple-web-templates-main/ 2>/dev/null

    echo -e "${GRAY}  ${ARROW}${NC} Installing random template for camouflage site"
    echo -e "${GRAY}  ${ARROW}${NC} Downloading and extracting template"

    template_urls=(
        "https://github.com/supermegaelf/simple-web-templates/archive/refs/heads/main.zip"
    )

    selected_url=${template_urls[0]}

    while ! wget -q --timeout=30 --tries=10 --retry-connrefused "$selected_url"; do
        echo -e "${YELLOW}  ${WARNING}${NC} Download failed, retrying..."
        sleep 3
    done

    unzip -o main.zip &>/dev/null || { echo -e "${RED}${CROSS}${NC} Failed to unpack archive"; echo; exit 1; }
    rm -f main.zip

    cd simple-web-templates-main/ || { echo -e "${RED}${CROSS}${NC} Failed to unpack archive"; echo; exit 1; }
    rm -rf assets ".gitattributes" "README.md" "_config.yml" 2>/dev/null

    mapfile -t templates < <(find . -maxdepth 1 -type d -not -path . | sed 's|./||')

    RandomHTML="${templates[$RANDOM % ${#templates[@]}]}"

    local random_meta_id=$(openssl rand -hex 16)
    local random_comment=$(openssl rand -hex 8)
    local random_class_suffix=$(openssl rand -hex 4)
    local random_title_prefix="Page_"
    local random_title_suffix=$(openssl rand -hex 4)
    local random_footer_text="Designed by RandomSite_${random_title_suffix}"
    local random_id_suffix=$(openssl rand -hex 4)

    local meta_names=("viewport-id" "session-id" "track-id" "render-id" "page-id" "config-id")
    local random_meta_name=${meta_names[$RANDOM % ${#meta_names[@]}]}

    local class_prefixes=("style" "data" "ui" "layout" "theme" "view")
    local random_class_prefix=${class_prefixes[$RANDOM % ${#class_prefixes[@]}]}
    local random_class="$random_class_prefix-$random_class_suffix"
    local random_title="${random_title_prefix}${random_title_suffix}"

    find "./$RandomHTML" -type f -name "*.html" -exec sed -i \
        -e "s|<!-- Website template by freewebsitetemplates.com -->||" \
        -e "s|<!-- Theme by: WebThemez.com -->||" \
        -e "s|<a href=\"http://freewebsitetemplates.com\">Free Website Templates</a>|<span>${random_footer_text}</span>|" \
        -e "s|<a href=\"http://webthemez.com\" alt=\"webthemez\">WebThemez.com</a>|<span>${random_footer_text}</span>|" \
        -e "s|id=\"Content\"|id=\"rnd_${random_id_suffix}\"|" \
        -e "s|id=\"subscribe\"|id=\"sub_${random_id_suffix}\"|" \
        -e "s|<title>.*</title>|<title>${random_title}</title>|" \
        -e "s/<\/head>/<meta name=\"$random_meta_name\" content=\"$random_meta_id\">\n<!-- $random_comment -->\n<\/head>/" \
        -e "s/<body/<body class=\"$random_class\"/" \
        {} \;

    find "./$RandomHTML" -type f -name "*.css" -exec sed -i \
        -e "1i\/* $random_comment */" \
        -e "1i.$random_class { display: block; }" \
        {} \;

    echo -e "${GRAY}  ${ARROW}${NC} Selected template: $RandomHTML"

    if [[ -d "${RandomHTML}" ]]; then
        if [[ ! -d "/var/www/html/" ]]; then
            mkdir -p "/var/www/html/" || { echo -e "${RED}${CROSS}${NC} Failed to create /var/www/html/"; echo; exit 1; }
        fi
        rm -rf /var/www/html/*
        cp -a "${RandomHTML}"/. "/var/www/html/"
        echo -e "${GRAY}  ${ARROW}${NC} Template copied to /var/www/html/"
    else
        echo -e "${RED}${CROSS}${NC} Failed to unpack archive"
        echo
        exit 1
    fi

    if ! find "/var/www/html" -type f -name "*.html" -exec grep -q "$random_meta_name" {} \; 2>/dev/null; then
        echo -e "${RED}${CROSS}${NC} Failed to modify HTML files"
        echo
        return 1
    fi

    cd /opt/
    rm -rf simple-web-templates-main/
}

#=====================================
# NODE PANEL INTEGRATION FUNCTIONS
#=====================================

make_panel_api_request() {
    local method="$1"
    local path="$2"
    local data="${3:-}"
    local expected_status="${4:-}"
    local not_found_code="${5:-}"
    local response status
    local args=(-sS --connect-timeout 10 --max-time 30 -X "$method"
        -H "Authorization: Bearer $PANEL_NODE_TOKEN"
        -H "Content-Type: application/json"
        -H "X-Remnawave-Client-Type: browser")
    if [ -n "$data" ]; then
        args+=(-d "$data")
    fi
    if ! response=$(curl "${args[@]}" -w $'\n%{http_code}' "${PANEL_NODE_URL}${path}"); then
        echo -e "${RED}${CROSS}${NC} Panel API is not reachable" >&2
        echo >&2
        return 1
    fi
    status="${response##*$'\n'}"
    response="${response%$'\n'*}"
    if [[ "$status" != 2?? && "$status" != "$expected_status" ]]; then
        echo -e "${RED}${CROSS}${NC} Panel API $method $path failed (HTTP $status)" >&2
        echo >&2
        return 1
    fi
    if [ "$method" = DELETE ]; then
        if [ "$status" = 204 ]; then
            return 0
        fi
        if [ "$status" = 200 ] && jq -e '.response.isDeleted == true' <<< "$response" > /dev/null; then
            return 0
        fi
        if [ "$status" = 404 ] && jq -e --arg code "$not_found_code" '.errorCode == $code' <<< "$response" > /dev/null; then
            return 0
        fi
        echo -e "${RED}${CROSS}${NC} Panel API DELETE $path failed (HTTP $status)" >&2
        echo >&2
        return 1
    fi
    printf '%s' "$response"
}

check_panel_credentials() {
    echo -e "${CYAN}${INFO}${NC} Checking panel credentials..."
    echo -e "${GRAY}  ${ARROW}${NC} Sending request to panel"
    local response
    response=$(make_panel_api_request GET "/api/nodes") || error "Failed to verify panel credentials"
    if ! jq -e '.response | type == "array"' <<< "$response" > /dev/null; then
        error "Failed to verify panel credentials"
    fi
    echo -e "${GREEN}${CHECK}${NC} Panel credentials checked"
}

create_node_in_panel() {
    echo -e "${CYAN}${INFO}${NC} Creating node in panel..."

    echo -e "${GRAY}  ${ARROW}${NC} Checking existing nodes"
    local nodes_response existing_nodes
    nodes_response=$(make_panel_api_request GET "/api/nodes")
    existing_nodes=$(jq -ce --arg name "$NODE_NAME" --arg address "$SELFSTEAL_DOMAIN" '
        .response | if type == "array" then map(select(.name == $name or .address == $address)) else error("invalid node response") end
    ' <<< "$nodes_response") || error "Failed to read the node list from panel"
    if jq -e 'length > 0' <<< "$existing_nodes" > /dev/null; then
        if ! jq -e --arg name "$NODE_NAME" --arg address "$SELFSTEAL_DOMAIN" --arg profile "$NEW_PROFILE_UUID" --arg inbound "$NEW_PROFILE_INBOUND_UUID" '
            length == 1 and .[0].name == $name and .[0].address == $address and .[0].port == 2222 and
            .[0].configProfile.activeConfigProfileUuid == $profile and
            ([.[0].configProfile.activeInbounds[].uuid] == [$inbound])
        ' <<< "$existing_nodes" > /dev/null; then
            error "Node name or address already exists with incompatible settings"
        fi
        NODE_UUID=$(jq -r '.[0].uuid' <<< "$existing_nodes")
    else
        echo -e "${GRAY}  ${ARROW}${NC} Sending request to panel"
        local node_data
        node_data=$(jq -n \
            --arg name "$NODE_NAME" \
            --arg address "$SELFSTEAL_DOMAIN" \
            --arg profile_uuid "$NEW_PROFILE_UUID" \
            --arg inbound_uuid "$NEW_PROFILE_INBOUND_UUID" \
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
                countryCode: "XX",
                consumptionMultiplier: 1.0
            }')

        local node_response
        node_response=$(make_panel_api_request POST "/api/nodes" "$node_data")

        NODE_UUID=$(echo "$node_response" | jq -r '.response.uuid')

        if [ -z "$NODE_UUID" ] || [ "$NODE_UUID" = "null" ]; then
            error "Failed to create node: $node_response"
        fi
    fi
    echo -e "${GREEN}${CHECK}${NC} Node created"
    echo
    echo -e "${CYAN}Enter the node's Secret Key from the panel and press \"Enter\" twice:${NC}"
    CERTIFICATE=""
    while IFS= read -r line; do
        if [ -z "$line" ]; then
            if [ -n "$CERTIFICATE" ]; then
                break
            fi
        else
            CERTIFICATE="$CERTIFICATE$line"
        fi
    done

    echo -ne "${YELLOW}Are you sure the Secret Key is correct? (y/n): ${NC}"
    IFS=$' \t\n' read -r confirm || error "Input cancelled"

    if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
        echo
        echo -e "${YELLOW}${WARNING}${NC} Installation cancelled"
        echo
        exit 1
    fi
}

create_node_host_in_panel() {
    echo -e "${CYAN}${INFO}${NC} Creating host in panel..."

    local tmpl_uuid tmpl_response
    tmpl_response=$(make_panel_api_request GET "/api/subscription-templates")
    tmpl_uuid=$(jq -r --arg name "$TG_TEMPLATE_NAME" '.response.templates | if type == "array" then map(select(.name == $name and .templateType == "XRAY_JSON") | .uuid) | .[0] // empty else error("invalid template response") end' <<< "$tmpl_response") || error "Failed to read subscription templates"
    if [ -n "$tmpl_uuid" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Binding Xray JSON template ${TG_TEMPLATE_NAME}"
    else
        echo -e "${YELLOW}  ${WARNING}${NC} Xray JSON template ${TG_TEMPLATE_NAME} not found, host created without client routing"
    fi

    local hosts_response
    hosts_response=$(make_panel_api_request GET "/api/hosts")
    local existing_hosts existing_uuid
    existing_hosts=$(jq -ce --arg address "$SELFSTEAL_DOMAIN" '
        .response | if type == "array" then map(select(.address == $address)) else error("invalid host response") end
    ' <<< "$hosts_response") || error "Failed to read the host list from panel"
    if jq -e 'length > 0' <<< "$existing_hosts" > /dev/null; then
        if ! jq -e --arg address "$SELFSTEAL_DOMAIN" --arg remark "$HOST_REMARK" --arg profile "$NEW_PROFILE_UUID" --arg inbound "$NEW_PROFILE_INBOUND_UUID" '
            length == 1 and .[0].address == $address and .[0].remark == $remark and .[0].port == 443 and
            .[0].sni == $address and .[0].inbound.configProfileUuid == $profile and
            .[0].inbound.configProfileInboundUuid == $inbound and .[0].isDisabled == false and
            .[0].isHidden == false and
            (.[0].excludeFromSubscriptionTypes | type == "array" and length == 0)
        ' <<< "$existing_hosts" > /dev/null; then
            error "Host address already exists with incompatible settings"
        fi
        existing_uuid=$(jq -r '.[0].uuid' <<< "$existing_hosts")
        if [ -n "$tmpl_uuid" ]; then
            local patch_body patch_response
            patch_body=$(jq -n --arg uuid "$existing_uuid" --arg tmpl "$tmpl_uuid" '{uuid: $uuid, xrayJsonTemplateUuid: $tmpl}')
            patch_response=$(make_panel_api_request PATCH "/api/hosts" "$patch_body")
            if ! jq -e --arg uuid "$existing_uuid" --arg template "$tmpl_uuid" '.response.uuid == $uuid and .response.xrayJsonTemplateUuid == $template' <<< "$patch_response" > /dev/null; then
                error "Failed to update existing Telegram host"
            fi
        fi
        echo -e "${GREEN}${CHECK}${NC} Host created"
        return 0
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Building host config"
    local host_data
    host_data=$(jq -n \
        --arg remark "$HOST_REMARK" \
        --arg address "$SELFSTEAL_DOMAIN" \
        --arg profile_uuid "$NEW_PROFILE_UUID" \
        --arg inbound_uuid "$NEW_PROFILE_INBOUND_UUID" \
        --arg tmpl "$tmpl_uuid" \
        '{
            remark: $remark,
            address: $address,
            port: 443,
            sni: $address,
            fingerprint: "firefox",
            isDisabled: false,
            inbound: {
                configProfileUuid: $profile_uuid,
                configProfileInboundUuid: $inbound_uuid
            }
        } + (if $tmpl != "" then {xrayJsonTemplateUuid: $tmpl} else {} end)')

    echo -e "${GRAY}  ${ARROW}${NC} Sending request to panel"
    local host_response
    host_response=$(make_panel_api_request POST "/api/hosts" "$host_data")

    if ! echo "$host_response" | jq -e '.response.uuid' > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to create host: $host_response"
        echo
        exit 1
    fi

    echo -e "${GREEN}${CHECK}${NC} Host created"
}

create_tg_config_profile() {
    echo -e "${CYAN}${INFO}${NC} Creating TG-Only config profile..."

    local tg_outbounds='[
        {"tag":"DIRECT","protocol":"freedom"},
        {"tag":"BLOCK","protocol":"blackhole"}
    ]'
    local tg_routing='{
        "domainStrategy":"IPIfNonMatch",
        "rules":[
            {"type":"field","ip":["91.108.56.0/22","91.108.4.0/22","91.108.8.0/22","91.108.16.0/22","91.108.12.0/22","149.154.160.0/20","91.105.192.0/23","91.108.20.0/22","185.76.151.0/24","95.161.64.0/20"],"network":"tcp,udp","outboundTag":"DIRECT"},
            {"type":"field","domain":["geosite:telegram"],"outboundTag":"DIRECT"},
            {"type":"field","network":"tcp,udp","outboundTag":"BLOCK"}
        ]
    }'
    local profiles_response
    profiles_response=$(make_panel_api_request GET "/api/config-profiles")
    local existing_profiles
    existing_profiles=$(jq -ce '.response.configProfiles | if type == "array" then map(select(.name == "TG-Only")) else error("invalid config profile response") end' <<< "$profiles_response") || error "Failed to read configuration profiles"
    if jq -e 'length > 0' <<< "$existing_profiles" > /dev/null; then
        local config
        if ! jq -e 'length == 1 and (.[0].inbounds | length == 1 and .[0].tag == "Vless TCP REALITY")' <<< "$existing_profiles" > /dev/null; then
            error "Existing TG-Only profile has incompatible inbounds"
        fi
        NEW_PROFILE_UUID=$(jq -er '.[0].uuid' <<< "$existing_profiles")
        NEW_PROFILE_INBOUND_UUID=$(jq -er '.[0].inbounds[] | select(.tag == "Vless TCP REALITY") | .uuid' <<< "$existing_profiles")
        config=$(jq -ce '.[0].config' <<< "$existing_profiles")
        if ! jq -e --argjson routing "$tg_routing" --argjson outbounds "$tg_outbounds" '
            .routing == $routing and .outbounds == $outbounds and
            (.inbounds | length == 1 and (.[0] | .tag == "Vless TCP REALITY" and .port == 443 and .protocol == "vless" and
            .streamSettings.network == "tcp" and .streamSettings.security == "reality" and
            (.streamSettings.realitySettings | .target == "/dev/shm/nginx.sock" and .xver == 1 and (.serverNames | type == "array"))))
        ' <<< "$config" > /dev/null; then
            error "Existing TG-Only profile has incompatible routing or REALITY settings"
        fi
        echo -e "${GRAY}  ${ARROW}${NC} Profile exists, reusing"
        echo -e "${GREEN}${CHECK}${NC} TG-Only profile reused"
        return 0
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Generating x25519 keys"
    local key_response
    key_response=$(make_panel_api_request GET "/api/system/tools/x25519/generate")
    local private_key
    private_key=$(echo "$key_response" | jq -r '.response.keypairs[0].privateKey')
    if [ -z "$private_key" ] || [ "$private_key" = "null" ]; then
        echo -e "${RED}${CROSS}${NC} Failed to generate keys: $key_response"
        echo
        exit 1
    fi

    local short_id
    short_id=$(openssl rand -hex 8)

    echo -e "${GRAY}  ${ARROW}${NC} Building profile"
    local request_body
    request_body=$(jq -n \
        --arg name "TG-Only" \
        --arg domain "$SELFSTEAL_DOMAIN" \
        --arg private_key "$private_key" \
        --arg short_id "$short_id" \
        --argjson outbounds "$tg_outbounds" \
        --argjson routing "$tg_routing" \
        '{
        name: $name,
        config: {
            log: { loglevel: "warning" },
            dns: {
                queryStrategy: "ForceIPv4",
                servers: [{ address: "https://dns.google/dns-query", skipFallback: false }]
            },
            inbounds: [{
                tag: "Vless TCP REALITY",
                port: 443,
                protocol: "vless",
                settings: { clients: [], decryption: "none" },
                streamSettings: {
                    network: "tcp",
                    security: "reality",
                    realitySettings: {
                        target: "/dev/shm/nginx.sock",
                        show: false,
                        xver: 1,
                        shortIds: [$short_id],
                        privateKey: $private_key,
                        serverNames: [$domain]
                    }
                },
                sniffing: { enabled: true, destOverride: ["http", "tls", "quic"] }
            }],
            outbounds: $outbounds,
            routing: $routing
        }
    }')

    echo -e "${GRAY}  ${ARROW}${NC} Sending request to panel"
    local response
    response=$(make_panel_api_request POST "/api/config-profiles" "$request_body")

    NEW_PROFILE_UUID=$(echo "$response" | jq -r '.response.uuid')
    NEW_PROFILE_INBOUND_UUID=$(echo "$response" | jq -r '.response.inbounds[0].uuid')

    if [ -z "$NEW_PROFILE_UUID" ] || [ "$NEW_PROFILE_UUID" = "null" ] || [ -z "$NEW_PROFILE_INBOUND_UUID" ] || [ "$NEW_PROFILE_INBOUND_UUID" = "null" ]; then
        echo -e "${RED}${CROSS}${NC} Failed to create profile: $response"
        echo
        exit 1
    fi

    echo -e "${GREEN}${CHECK}${NC} TG-Only profile created"
}

sync_tg_server_names() {
    echo -e "${CYAN}${INFO}${NC} Updating TG-Only REALITY server names..."
    local attempt=1 max_attempts=3
    local nodes_response domains profile_response config updated_config patch_body patch_response

    while [ "$attempt" -le "$max_attempts" ]; do
        echo -e "${GRAY}  ${ARROW}${NC} Checking node domains (attempt $attempt of $max_attempts)"
        nodes_response=$(make_panel_api_request GET "/api/nodes")
        domains=$(jq -ce --arg profile "$NEW_PROFILE_UUID" --arg domain "$SELFSTEAL_DOMAIN" '
            .response | if type == "array" then ([.[] | select(.configProfile.activeConfigProfileUuid == $profile) | .address] + [$domain] | unique) else error("invalid node response") end
        ' <<< "$nodes_response") || error "Failed to fetch TG-Only node domains"
        profile_response=$(make_panel_api_request GET "/api/config-profiles/$NEW_PROFILE_UUID")
        config=$(jq -ce --arg profile "$NEW_PROFILE_UUID" 'select(.response.uuid == $profile) | .response.config' <<< "$profile_response") || error "Failed to fetch TG-Only profile"

        if jq -e --argjson domains "$domains" '
            .inbounds[] | select(.tag == "Vless TCP REALITY") | .streamSettings.realitySettings.serverNames as $names |
            all($domains[]; . as $domain | $names | index($domain) != null)
        ' <<< "$config" > /dev/null; then
            echo -e "${GREEN}${CHECK}${NC} TG-Only server names checked"
            return 0
        fi

        if [ "$attempt" -eq "$max_attempts" ]; then
            break
        fi
        updated_config=$(jq -ce --argjson domains "$domains" '
            (.inbounds[] | select(.tag == "Vless TCP REALITY") | .streamSettings.realitySettings.serverNames) |=
            reduce $domains[] as $domain (. ; if index($domain) == null then . + [$domain] else . end)
        ' <<< "$config") || error "Failed to prepare TG-Only server names"
        patch_body=$(jq -n --arg uuid "$NEW_PROFILE_UUID" --argjson config "$updated_config" '{uuid: $uuid, config: $config}')
        patch_response=$(make_panel_api_request PATCH "/api/config-profiles" "$patch_body")
        if ! jq -e --arg uuid "$NEW_PROFILE_UUID" '.response.uuid == $uuid' <<< "$patch_response" > /dev/null; then
            error "Failed to update TG-Only REALITY server names"
        fi
        sleep 1
        ((attempt++))
    done
    error "Failed to verify TG-Only server names; resume installation"
}

create_tg_squad() {
    echo -e "${CYAN}${INFO}${NC} Creating TG-Only squad..."

    echo -e "${GRAY}  ${ARROW}${NC} Looking up squad"
    local squads_response matching_squads body response
    squads_response=$(make_panel_api_request GET "/api/internal-squads")
    matching_squads=$(jq -ce '.response.internalSquads | if type == "array" then map(select(.name == "TG-Only")) else error("invalid squad response") end' <<< "$squads_response") || error "Failed to fetch internal squads"
    if jq -e 'length > 0' <<< "$matching_squads" > /dev/null; then
        if ! jq -e --arg inbound "$NEW_PROFILE_INBOUND_UUID" 'length == 1 and all(.[0].inbounds[]; .uuid == $inbound)' <<< "$matching_squads" > /dev/null; then
            error "Existing TG-Only squad includes other inbounds"
        fi
        TG_SQUAD_UUID=$(jq -er '.[0].uuid' <<< "$matching_squads")
        if jq -e '.[0].inbounds | length == 0' <<< "$matching_squads" > /dev/null; then
            if ! jq -e '.[0].info.membersCount == 0' <<< "$matching_squads" > /dev/null; then
                error "Existing TG-Only squad has members and no matching inbound"
            fi
            echo -e "${GRAY}  ${ARROW}${NC} Binding TG-Only inbound"
            body=$(jq -n --arg uuid "$TG_SQUAD_UUID" --arg inbound "$NEW_PROFILE_INBOUND_UUID" '{uuid: $uuid, inbounds: [$inbound]}')
            response=$(make_panel_api_request PATCH "/api/internal-squads" "$body")
            if ! jq -e --arg uuid "$TG_SQUAD_UUID" '.response.uuid == $uuid' <<< "$response" > /dev/null; then
                error "Failed to bind TG-Only squad"
            fi
        fi
        echo -e "${GREEN}${CHECK}${NC} TG-Only squad reused"
        return 0
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Sending request to panel"
    body=$(jq -n --arg inbound "$NEW_PROFILE_INBOUND_UUID" '{name: "TG-Only", inbounds: [$inbound]}')
    response=$(make_panel_api_request POST "/api/internal-squads" "$body")
    TG_SQUAD_UUID=$(jq -er '.response.uuid' <<< "$response") || error "Failed to create TG-Only squad"
    echo -e "${GREEN}${CHECK}${NC} TG-Only squad created"
}

create_tg_service_user() {
    echo -e "${CYAN}${INFO}${NC} Creating tg-service user..."

    echo -e "${GRAY}  ${ARROW}${NC} Looking up user"
    local body response user_response user_id
    user_response=$(make_panel_api_request GET "/api/users/by-username/tg-service" "" 404)
    body=$(jq -n --arg sq "$TG_SQUAD_UUID" '{
        username: "tg-service",
        status: "ACTIVE",
        trafficLimitBytes: 0,
        trafficLimitStrategy: "NO_RESET",
        expireAt: "2099-01-01T00:00:00.000Z",
        hwidDeviceLimit: 0,
        activeInternalSquads: [$sq]
    }')
    if jq -e '.response.username == "tg-service" and (.response.id | type == "number")' <<< "$user_response" > /dev/null; then
        if ! jq -e --arg squad "$TG_SQUAD_UUID" '.response.activeInternalSquads | type == "array" and length == 1 and .[0].uuid == $squad' <<< "$user_response" > /dev/null; then
            error "Existing tg-service user has other squad membership"
        fi
        user_id=$(jq -er '.response.id' <<< "$user_response")
        echo -e "${GRAY}  ${ARROW}${NC} Reassigning user to TG-Only squad"
        body=$(jq -c --argjson id "$user_id" 'del(.username) + {id: $id}' <<< "$body")
        response=$(make_panel_api_request PATCH "/api/users" "$body")
        TG_SERVICE_SHORT_UUID=$(jq -er --argjson id "$user_id" 'select(.response.id == $id and .response.hwidDeviceLimit == 0) | .response.shortUuid' <<< "$response") || error "Failed to reassign tg-service user"
        echo -e "${GREEN}${CHECK}${NC} tg-service user reused (shortUuid: ${TG_SERVICE_SHORT_UUID})"
        return 0
    elif ! jq -e '.errorCode == "A025" or .errorCode == "A063"' <<< "$user_response" > /dev/null; then
        error "Failed to look up tg-service user"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Sending request to panel"
    response=$(make_panel_api_request POST "/api/users" "$body")
    TG_SERVICE_SHORT_UUID=$(jq -er 'select(.response.hwidDeviceLimit == 0) | .response.shortUuid' <<< "$response") || error "Failed to create tg-service user"
    echo -e "${GREEN}${CHECK}${NC} tg-service user created (shortUuid: ${TG_SERVICE_SHORT_UUID})"
}

#=============================
# NODE INSTALLATION FUNCTIONS
#=============================

create_node() {
    mkdir -p /opt/remnanode && cd /opt/remnanode

    [ -n "$CERTIFICATE" ] || error "Node Secret Key is empty"
    local secret="$CERTIFICATE"
    secret=${secret//\'/\\\'}
    (
        umask 077
        cat > .env-node <<EOL
### APP ###
NODE_PORT=2222

### XRAY ###
SECRET_KEY='$secret'
EOL
    ) || error "Failed to write .env-node"
    chmod 600 .env-node || error "Failed to protect .env-node"

    declare -A domains_to_check
    domains_to_check["$SELFSTEAL_DOMAIN"]=1
    handle_certificates domains_to_check "/opt/remnanode"

    NODE_CERT_DOMAIN=$(extract_domain "$SELFSTEAL_DOMAIN")

    cat > docker-compose.yml <<EOF
services:
  remnawave-nginx:
    image: nginx:1.28
    container_name: remnawave-nginx
    hostname: remnawave-nginx
    restart: always
    volumes:
      - ./nginx.conf:/etc/nginx/conf.d/default.conf:ro
      - /dev/shm:/dev/shm:rw
      - /var/www/html:/var/www/html:ro
      - /etc/letsencrypt/live/${NODE_CERT_DOMAIN}/fullchain.pem:/etc/nginx/ssl/${NODE_CERT_DOMAIN}/fullchain.pem:ro
      - /etc/letsencrypt/live/${NODE_CERT_DOMAIN}/privkey.pem:/etc/nginx/ssl/${NODE_CERT_DOMAIN}/privkey.pem:ro
    command: sh -c 'rm -f /dev/shm/nginx.sock && nginx -g "daemon off;"'
    network_mode: host
    depends_on:
      - remnanode
    logging:
      driver: 'json-file'
      options:
        max-size: '30m'
        max-file: '5'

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
EOF
}

start_node_services() {
    sleep 1

    local NODE_CERT_DOMAIN=$(extract_domain "$SELFSTEAL_DOMAIN")

    echo -e "${CYAN}${INFO}${NC} Configuring Docker Compose..."

    echo -e "${GRAY}  ${ARROW}${NC} Configuring SSL and Unix socket"
    cat > /opt/remnanode/nginx.conf <<EOL
map \$http_upgrade \$connection_upgrade {
    default upgrade;
    ""      close;
}

ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519:prime256v1:secp384r1;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-CHACHA20-POLY1305;
ssl_prefer_server_ciphers on;
ssl_session_timeout 1d;
ssl_session_cache shared:MozSSL:10m;
ssl_session_tickets off;

server {
    server_name $SELFSTEAL_DOMAIN;
    listen unix:/dev/shm/nginx.sock ssl proxy_protocol;
    http2 on;

    ssl_certificate "/etc/nginx/ssl/$NODE_CERT_DOMAIN/fullchain.pem";
    ssl_certificate_key "/etc/nginx/ssl/$NODE_CERT_DOMAIN/privkey.pem";
    ssl_trusted_certificate "/etc/nginx/ssl/$NODE_CERT_DOMAIN/fullchain.pem";

    access_log /dev/null;
    error_log /dev/null;

    root /var/www/html;
    index index.html;
}

server {
    listen unix:/dev/shm/nginx.sock ssl proxy_protocol default_server;
    server_name _;

    access_log /dev/null;
    error_log /dev/null;

    ssl_reject_handshake on;
    return 444;
}
EOL

    echo -e "${GRAY}  ${ARROW}${NC} Allowing panel IP to node port"
    ufw allow from $PANEL_IP to any port 2222 > /dev/null 2>&1
    ufw reload > /dev/null 2>&1

    echo -e "${GRAY}  ${ARROW}${NC} Launching node services"
    sleep 3
    cd /opt/remnanode
    if ! docker_compose_up; then
        echo -e "${RED}${CROSS}${NC} Failed to start Docker containers:"
        cat /tmp/.compose.log
        echo
        exit 1
    fi
    echo -e "${GREEN}${CHECK}${NC} Docker containers started successfully"
    echo
    echo -e "${CYAN}${INFO}${NC} Installing camouflage template..."
    echo -e "${GRAY}  ${ARROW}${NC} Selecting random template"
    randomhtml
    echo -e "${GREEN}${CHECK}${NC} Camouflage template installed successfully"
    echo
    if docker ps --format '{{.Names}}' 2>/dev/null | grep -q "^remnabridge-nginx$"; then
        echo -e "${CYAN}${INFO}${NC} Checking node connection..."
        echo -e "${GRAY}  ${ARROW}${NC} Bridge server detected"
        echo -e "${GREEN}${CHECK}${NC} Node connection check skipped"
    else
        echo -e "${CYAN}${INFO}${NC} Checking node connection..."
        local max_attempts=5
        local attempt=1
        local delay=15

        while [ $attempt -le $max_attempts ]; do
            echo -e "${GRAY}  ${ARROW}${NC} Attempt $attempt of $max_attempts"
            if curl -fsk --noproxy "$SELFSTEAL_DOMAIN" --resolve "$SELFSTEAL_DOMAIN:443:127.0.0.1" --max-time 10 "https://$SELFSTEAL_DOMAIN" | grep -qi "html"; then
                echo -e "${GREEN}${CHECK}${NC} Node connection established successfully"
                break
            else
                echo -e "${GRAY}  ${ARROW}${NC} Node unavailable on attempt $attempt"
                if [ $attempt -eq $max_attempts ]; then
                    echo -e "${RED}${CROSS}${NC} Node connection failed"
                    echo -e "  Check configuration or restart panel"
                    echo
                    exit 1
                fi
                sleep $delay
            fi
            ((attempt++))
        done
    fi
}

docker_compose_up() {
    local max_attempts=3
    local attempt=1

    while [ $attempt -le $max_attempts ]; do
        docker compose pull > /tmp/.compose.log 2>&1 || true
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

#==========================
# NODE DELETE FUNCTIONS
#==========================

list_nodes_from_panel() {
    echo -e "${CYAN}${INFO}${NC} Fetching TG-Only nodes from panel..."

    echo -e "${GRAY}  ${ARROW}${NC} Sending request to panel"
    local nodes_response profiles_response tg_profile_uuids
    nodes_response=$(make_panel_api_request GET "/api/nodes")
    ALL_NODES_JSON=$(jq -ce '.response | if type == "array" then . else error("invalid node response") end' <<< "$nodes_response") || error "Failed to fetch nodes"

    echo -e "${GRAY}  ${ARROW}${NC} Filtering TG-Only nodes"
    profiles_response=$(make_panel_api_request GET "/api/config-profiles")
    tg_profile_uuids=$(jq -ce '.response.configProfiles | if type == "array" then map(select(.name == "TG-Only") | .uuid) else error("invalid config profile response") end' <<< "$profiles_response") || error "Failed to fetch TG-Only profiles"
    NODE_LIST_JSON=$(jq -ce --argjson tg "$tg_profile_uuids" '
        .response | if type == "array" then map(select((.configProfile.activeConfigProfileUuid // "") as $u | ($tg | index($u)) != null)) else error("invalid node response") end
    ' <<< "$nodes_response") || error "Failed to fetch nodes"
    NODE_COUNT=$(jq 'length' <<< "$NODE_LIST_JSON")
    echo -e "${GREEN}${CHECK}${NC} Found $NODE_COUNT TG-Only node(s)"
}

select_node_to_delete() {
    local selected_node
    selected_node=$(jq -ce --arg address "$SELFSTEAL_DOMAIN" --arg name "${NODE_NAME:-}" '
        map(select(.address == $address and ($name == "" or .name == $name))) |
        if length <= 1 then .[0] // {} else error("local node not uniquely matched") end
    ' <<< "$NODE_LIST_JSON") || error "The local node is not a uniquely identified TG-Only node in the panel"
    if [ "$selected_node" = '{}' ]; then
        return 1
    fi
    DELETE_NODE_UUID=$(jq -er '.uuid' <<< "$selected_node") || error "Failed to identify local node UUID"
    DELETE_NODE_NAME=$(jq -er '.name' <<< "$selected_node") || error "Failed to identify local node name"
    DELETE_NODE_ADDRESS=$(jq -er '.address' <<< "$selected_node") || error "Failed to identify local node address"
    DELETE_NODE_PROFILE_UUID=$(jq -er '.configProfile.activeConfigProfileUuid' <<< "$selected_node") || error "Failed to identify local node profile"
    DELETE_NODE_INBOUNDS=$(jq -ce '[.configProfile.activeInbounds[].uuid]' <<< "$selected_node") || error "Failed to identify local node inbounds"
}

save_node_deletion_state() {
    local temporary_file name
    temporary_file=$(mktemp "${TG_DELETE_STATE}.XXXXXX") || error "Failed to prepare node deletion state"
    for name in DELETE_NODE_UUID DELETE_NODE_NAME DELETE_NODE_ADDRESS DELETE_NODE_PROFILE_UUID DELETE_NODE_INBOUNDS DELETE_HOST_UUID; do
        printf '%s=%q\n' "$name" "${!name}"
    done > "$temporary_file" || error "Failed to write node deletion state"
    mv "$temporary_file" "$TG_DELETE_STATE" || error "Failed to save node deletion state"
}

check_node_deletion_state() {
    [ "$DELETE_NODE_ADDRESS" = "$SELFSTEAL_DOMAIN" ] || error "Saved deletion state does not match the local node domain"
    if ! jq -e --arg uuid "$DELETE_NODE_UUID" --arg address "$DELETE_NODE_ADDRESS" --arg name "$DELETE_NODE_NAME" '
        all(.[]; (.address == $address or .name == $name) | not) or
        ([$uuid] == [ .[] | select(.address == $address or .name == $name) | .uuid ])
    ' <<< "$ALL_NODES_JSON" > /dev/null; then
        error "A different panel node now matches this server"
    fi
    if jq -e --arg uuid "$DELETE_NODE_UUID" 'any(.[]; .uuid == $uuid)' <<< "$ALL_NODES_JSON" > /dev/null; then
        if ! jq -e --arg uuid "$DELETE_NODE_UUID" --arg address "$DELETE_NODE_ADDRESS" --arg name "$DELETE_NODE_NAME" \
            --arg profile "$DELETE_NODE_PROFILE_UUID" --argjson inbounds "$DELETE_NODE_INBOUNDS" '
            any(.[]; .uuid == $uuid and .address == $address and .name == $name and .configProfile.activeConfigProfileUuid == $profile and
            ([.configProfile.activeInbounds[].uuid] | sort) == ($inbounds | sort))
        ' <<< "$NODE_LIST_JSON" > /dev/null; then
            error "The panel node no longer matches the saved deletion state"
        fi
    fi
}

select_node_host_to_delete() {
    echo -e "${CYAN}${INFO}${NC} Checking host in panel..."

    if [ -z "$DELETE_NODE_UUID" ]; then
        DELETE_HOST_UUID=""
        echo -e "${GREEN}${CHECK}${NC} Host step skipped"
        return 0
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Fetching hosts list"
    local hosts_response
    hosts_response=$(make_panel_api_request GET "/api/hosts")

    local host_uuid matching_hosts
    matching_hosts=$(jq -ce --arg addr "$DELETE_NODE_ADDRESS" --arg profile "$DELETE_NODE_PROFILE_UUID" --argjson inbounds "$DELETE_NODE_INBOUNDS" '
        .response | if type == "array" then map(select((.address == $addr or .sni == $addr) and .inbound.configProfileUuid == $profile and (.inbound.configProfileInboundUuid as $u | $inbounds | index($u)) != null)) else error("invalid host response") end
    ' <<< "$hosts_response") || error "Failed to fetch hosts"
    if ! jq -e 'length <= 1' <<< "$matching_hosts" > /dev/null; then
        error "Multiple hosts match this node; cannot safely select a host to delete"
    fi
    host_uuid=$(jq -er 'if length == 0 then "" else .[0].uuid | select(type == "string" and length > 0) end' <<< "$matching_hosts") || error "Failed to identify host UUID"
    if [ "${DELETE_HOST_UUID+x}" = x ]; then
        if [ -n "$host_uuid" ] && [ "$DELETE_HOST_UUID" != "$host_uuid" ]; then
            error "A different panel host now matches this node"
        fi
        if [ -z "$host_uuid" ] && [ -n "$DELETE_HOST_UUID" ] &&
            jq -e --arg uuid "$DELETE_HOST_UUID" 'any(.response[]; .uuid == $uuid)' <<< "$hosts_response" > /dev/null; then
            error "The panel host no longer matches the saved deletion state"
        fi
    else
        DELETE_HOST_UUID="$host_uuid"
    fi
    echo -e "${GREEN}${CHECK}${NC} Host checked"
}

delete_node_host_from_panel() {
    echo -e "${CYAN}${INFO}${NC} Removing host from panel..."

    if [ -z "$DELETE_HOST_UUID" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} No host found for this node, skipping"
        echo -e "${GREEN}${CHECK}${NC} Host step skipped"
        return 0
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Deleting host"
    make_panel_api_request DELETE "/api/hosts/$DELETE_HOST_UUID" "" 404 A046
    echo -e "${GREEN}${CHECK}${NC} Host removed"
}

delete_node_from_panel() {
    echo -e "${CYAN}${INFO}${NC} Deleting node from panel..."

    echo -e "${GRAY}  ${ARROW}${NC} Sending delete request"
    make_panel_api_request DELETE "/api/nodes/$DELETE_NODE_UUID" "" 404 A011
    echo -e "${GREEN}${CHECK}${NC} Node deleted from panel"
}

stop_node_server() {
    echo -e "${CYAN}${INFO}${NC} Stopping node services..."
    if [ -f /opt/remnanode/docker-compose.yml ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Stopping Docker containers"
        if ! (cd /opt/remnanode && docker compose down > /tmp/.tg-node-down.log 2>&1); then
            error "Failed to stop Docker containers. See /tmp/.tg-node-down.log"
        fi
    elif ! docker ps -a --format '{{.Names}}' > /tmp/.tg-node-containers.log 2>&1 ||
        grep -Eq '^(remnanode|remnawave-nginx)$' /tmp/.tg-node-containers.log; then
        error "Cannot safely stop services without the node Compose configuration"
    fi
    echo -e "${GREEN}${CHECK}${NC} Node services stopped"
}

cleanup_node_server() {
    echo -e "${CYAN}${INFO}${NC} Cleaning up server..."
    echo -e "${GRAY}  ${ARROW}${NC} Removing UFW rules"
    local ufw_status
    ufw_status=$(ufw status) || error "Failed to check UFW status"
    if grep -Fxq 'Status: active' <<< "$ufw_status"; then
        if awk -v panel_ip="$PANEL_IP" 'index($0, panel_ip) && $0 ~ /(^|[[:space:]])2222(\/tcp|\/udp)?([[:space:]]|$)/ { found = 1 } END { exit !found }' <<< "$ufw_status"; then
            if ! ufw delete allow from "$PANEL_IP" to any port 2222 > /dev/null 2>&1; then
                error "Failed to remove the UFW rule for panel IP $PANEL_IP"
            fi
        else
            echo -e "${GRAY}  ${ARROW}${NC} No panel rule found, skipping"
        fi
        if ! ufw reload > /dev/null 2>&1; then
            error "Failed to reload UFW after removing the panel rule"
        fi
    elif grep -Fxq 'Status: inactive' <<< "$ufw_status"; then
        echo -e "${GRAY}  ${ARROW}${NC} UFW is inactive, skipping"
    else
        error "Failed to determine UFW status"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Removing node directory"
    rm -rf /opt/remnanode || error "Failed to remove node directory"

    echo -e "${GREEN}${CHECK}${NC} Server cleanup complete"
}

delete_node() {
    set -e

    echo
    echo -e "${GREEN}Selecting node${NC}"
    echo -e "${GREEN}===============${NC}"
    echo

    list_nodes_from_panel
    if [ -f "$TG_DELETE_STATE" ]; then
        check_node_deletion_state
    elif ! select_node_to_delete; then
        [ -f "$TG_INSTALL_PENDING" ] || error "The local node is not a uniquely identified TG-Only node in the panel"
        DELETE_NODE_UUID=""
        DELETE_NODE_NAME="$NODE_NAME"
        DELETE_NODE_ADDRESS="$SELFSTEAL_DOMAIN"
        DELETE_NODE_PROFILE_UUID=""
        DELETE_NODE_INBOUNDS='[]'
        check_node_deletion_state
    fi

    echo
    echo -e "${YELLOW}${WARNING}${NC} You are about to delete node: ${WHITE}$DELETE_NODE_NAME${NC} ${GRAY}($DELETE_NODE_ADDRESS)${NC}"
    echo -e "  This will remove the node from the panel and clean up this server."
    echo
    echo -ne "${YELLOW}Are you sure? (y/n): ${NC}"
    IFS=$' \t\n' read -r confirm || confirm=""
    echo
    if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
        echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
        echo
        exit 0
    fi

    echo -e "${GREEN}Removing from panel${NC}"
    echo -e "${GREEN}===================${NC}"
    echo

    list_nodes_from_panel
    check_node_deletion_state
    echo
    select_node_host_to_delete
    save_node_deletion_state
    echo
    stop_node_server
    if [ -n "$DELETE_NODE_UUID" ]; then
        echo
        delete_node_host_from_panel
        echo
        delete_node_from_panel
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
}

#======================
# MAIN ENTRY FUNCTIONS
#======================

install_node() {
    set -e

    INSTALL_DIR="/opt"
    APP_NAME="remnanode"
    APP_DIR="$INSTALL_DIR/$APP_NAME"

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

    if ! check_domain "$SELFSTEAL_DOMAIN" true false; then
        echo -e "${YELLOW}${WARNING}${NC} Installation cancelled"
        echo
        exit 1
    fi

    check_panel_credentials
    echo
    move_variables_file

    echo
    echo -e "${GREEN}Creating profile and node${NC}"
    echo -e "${GREEN}=========================${NC}"
    echo

    create_tg_config_profile
    echo
    create_node_in_panel
    echo
    sync_tg_server_names

    echo
    echo -e "${GREEN}Installing node${NC}"
    echo -e "${GREEN}===============${NC}"
    echo

    create_node

    echo -e "${GREEN}Creating host${NC}"
    echo -e "${GREEN}=============${NC}"
    echo

    create_node_host_in_panel

    echo
    echo -e "${GREEN}Creating squad and user${NC}"
    echo -e "${GREEN}=======================${NC}"
    echo

    create_tg_squad
    echo
    create_tg_service_user

    echo
    echo -e "${GREEN}Starting node${NC}"
    echo -e "${GREEN}=============${NC}"
    echo

    start_node_services
    save_node_credentials
    rm -f "$TG_INSTALL_PENDING" || error "Failed to clear pending installation state"

    echo
    echo -e "${PURPLE}========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Installation complete"
    echo -e "${PURPLE}========================${NC}"
    echo
    echo -e "${CYAN}Panel setup:${NC}"
    echo -e "${WHITE}• tg-service shortUuid: ${TG_SERVICE_SHORT_UUID}${NC}"
    echo
    echo -e "${CYAN}Useful Commands:${NC}"
    echo -e "${WHITE}• Check logs: cd /opt/remnanode && docker compose logs -f${NC}"
    echo -e "${WHITE}• Restart service: cd /opt/remnanode && docker compose restart${NC}"
    echo
}

#==================
# MAIN ENTRY POINT
#==================

main() {
    exec < /dev/tty || error "Interactive terminal required"
    check_root
    check_os
    exec 9> /run/lock/tg-sub-node.lock || error "Failed to prepare node lock"
    flock -n 9 || error "Another TG-SUB NODE operation is running"
    log_entry

    show_main_menu
    read -r INSTALL_TYPE || { echo; error "Input cancelled"; }
    
    if [ "$NODE_INSTALLED" = true ]; then
        case $INSTALL_TYPE in
            1)
                echo
                echo -e "${PURPLE}==============${NC}"
                echo -e "${WHITE}Node Deletion${NC}"
                echo -e "${PURPLE}==============${NC}"
                echo
                load_saved_node_credentials
                delete_node
                ;;
            2)
                echo
                echo -e "${YELLOW}${WARNING}${NC} Exiting..."
                echo
                exit 0
                ;;
            3)
                if [ ! -f "$TG_INSTALL_PENDING" ] || [ -f "$TG_DELETE_STATE" ]; then
                    echo
                    error "Invalid option. Please select an option from the menu."
                fi
                load_saved_node_credentials true
                if validate_domain "$PANEL_NODE_DOMAIN" && validate_ip "$PANEL_IP" && [ -n "$PANEL_NODE_TOKEN" ]; then
                    echo -e "${CYAN}Panel domain: ${WHITE}${PANEL_NODE_DOMAIN}${NC}"
                    echo -e "${CYAN}Panel IP address: ${WHITE}${PANEL_IP}${NC}"
                    echo
                    echo -ne "${YELLOW}Update saved panel API token? (y/n): ${NC}"
                    IFS=$' \t\n' read -r confirm || { echo; error "Input cancelled"; }
                else
                    error "Saved panel connection details are invalid; restore the original panel domain and IP before resuming"
                fi
                if [[ "$confirm" = "y" || "$confirm" = "Y" ]] || ! validate_node_name "$NODE_NAME" || ! validate_host_remark "$HOST_REMARK"; then
                    echo
                fi
                if [[ "$confirm" = "y" || "$confirm" = "Y" ]]; then
                    input_node_api_token
                fi
                if ! validate_node_name "$NODE_NAME"; then
                    input_node_name
                fi
                if ! validate_host_remark "$HOST_REMARK"; then
                    input_node_host_remark
                fi
                input_cloudflare_email
                input_cloudflare_api_key
                install_node
                ;;
            *)
                echo
                echo -e "${RED}${CROSS}${NC} Invalid option. Please select an option from the menu."
                echo
                exit 1
                ;;
        esac
    else
        case $INSTALL_TYPE in
            1)
                echo
                echo -e "${PURPLE}==================${NC}"
                echo -e "${WHITE}Node Installation${NC}"
                echo -e "${PURPLE}==================${NC}"
                echo
                input_node_panel_domain
                input_panel_ip
                input_node_api_token
                input_node_selfsteal_domain
                input_node_name
                input_node_host_remark
                input_cloudflare_email
                input_cloudflare_api_key

                echo
                echo -e "${GREEN}Environment variables${NC}"
                echo -e "${GREEN}=====================${NC}"
                echo
                save_node_variables_to_file
                install_node
                ;;
            2)
                echo
                echo -e "${YELLOW}${WARNING}${NC} Exiting..."
                echo
                exit 0
                ;;
            *)
                echo
                echo -e "${RED}${CROSS}${NC} Invalid option. Please select an option from the menu."
                echo
                exit 1
                ;;
        esac
    fi
}

main
exit 0
