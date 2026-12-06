#!/bin/bash

#=======================
# REMNAWAVE / REMNANODE
#=======================

readonly RED='\033[0;31m'
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[1;33m'
readonly BLUE='\033[0;34m'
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
PANEL_VERSION="3.4.4"
NODE_VERSION="3.2.2"
SUBSCRIPTION_PAGE_VERSION="7.1.8"
POSTGRES_VERSION="17.11"

#======================
# VALIDATION FUNCTIONS
#======================

validate_domain() {
    local domain=$1
    if [[ "$domain" =~ ^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$ ]] && [[ ! "$domain" =~ [[:space:]] ]]; then
        return 0
    fi
    return 1
}

validate_ip() {
    local ip=$1
    if [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        return 0
    fi
    return 1
}

#========================
# SYSTEM CHECK FUNCTIONS
#========================

error() {
    echo -e "${RED}${CROSS}${NC} $1"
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
    echo -e "${PURPLE}======================${NC}"
    echo -e "${WHITE}REMNAWAVE / REMNANODE${NC}"
    echo -e "${PURPLE}======================${NC}"
    echo
    echo -e "${CYAN}Script version: ${WHITE}${SCRIPT_VERSION}${NC}"
    echo -e "${CYAN}Panel version: ${WHITE}${PANEL_VERSION}${NC}"
    echo -e "${CYAN}Node version: ${WHITE}${NODE_VERSION}${NC}"
    echo -e "${CYAN}Subscription page version: ${WHITE}${SUBSCRIPTION_PAGE_VERSION}${NC}"
    echo
    echo -e "${CYAN}Please select installation type:${NC}"
    echo
    if [ "$NODE_INSTALLED" = true ]; then
        echo -e "${GREEN}1.${NC} Install Panel"
        echo -e "${GREEN}2.${NC} Add Node"
        echo -e "${RED}3.${NC} Delete Node"
        echo -e "${YELLOW}4.${NC} Exit"
    else
        echo -e "${GREEN}1.${NC} Install Panel"
        echo -e "${GREEN}2.${NC} Add Node"
        echo -e "${YELLOW}3.${NC} Exit"
    fi
    echo
    echo -ne "${CYAN}Enter your choice: ${NC}"
}

#===================
# UTILITY FUNCTIONS
#===================

generate_user() {
    local length=8
    tr -dc 'a-zA-Z' < /dev/urandom | fold -w $length | head -n 1
}

generate_password() {
    local length=24
    local password=""
    local upper_chars='A-Z'
    local lower_chars='a-z'
    local digit_chars='0-9'
    local special_chars='_+-'
    local all_chars='A-Za-z0-9_+-'

    password+=$(head /dev/urandom | tr -dc "$upper_chars" | head -c 1)
    password+=$(head /dev/urandom | tr -dc "$lower_chars" | head -c 1)
    password+=$(head /dev/urandom | tr -dc "$digit_chars" | head -c 1)
    password+=$(head /dev/urandom | tr -dc "$special_chars" | head -c 3)
    password+=$(head /dev/urandom | tr -dc "$all_chars" | head -c $(($length - 6)))

    password=$(echo "$password" | fold -w1 | shuf | tr -d '\n')

    echo "$password"
}

log_entry() {
    mkdir -p ${DIR_REMNAWAVE}
    LOGFILE="${DIR_REMNAWAVE}remnawave_reverse.log"
    exec > >(tee -a "$LOGFILE") 2>&1
}

add_cron_rule() {
    local rule="$1"
    local logged_rule="${rule} >> ${DIR_REMNAWAVE}cron_jobs.log 2>&1"

    if ! crontab -u root -l > /dev/null 2>&1; then
        crontab -u root -l 2>/dev/null | crontab -u root -
    fi

    if ! crontab -u root -l | grep -Fxq "$logged_rule"; then
        (crontab -u root -l 2>/dev/null; echo "$logged_rule") | crontab -u root -
    fi
}

extract_domain() {
    local SUBDOMAIN=$1
    echo "$SUBDOMAIN" | awk -F'.' '{if (NF > 2) {print $(NF-1)"."$NF} else {print $0}}'
}

#=======================
# PANEL INPUT FUNCTIONS
#=======================

input_panel_domain() {
    echo -ne "${CYAN}Panel domain (e.g., example.com): ${NC}"
    read PANEL_DOMAIN
    while [[ -z "$PANEL_DOMAIN" ]] || ! validate_domain "$PANEL_DOMAIN"; do
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
        echo
        echo -ne "${CYAN}Panel domain: ${NC}"
        read PANEL_DOMAIN
    done
}

input_sub_domain() {
    echo -ne "${CYAN}Sub domain (e.g., example.com): ${NC}"
    read SUB_DOMAIN
    while [[ -z "$SUB_DOMAIN" ]] || ! validate_domain "$SUB_DOMAIN"; do
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
        echo
        echo -ne "${CYAN}Subscription domain: ${NC}"
        read SUB_DOMAIN
    done
}

input_selfsteal_domain() {
    echo -ne "${CYAN}Node self-steal domain (e.g., example.com): ${NC}"
    read SELFSTEAL_DOMAIN
    while [[ -z "$SELFSTEAL_DOMAIN" ]] || ! validate_domain "$SELFSTEAL_DOMAIN"; do
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
        echo
        echo -ne "${CYAN}Node self-steal domain (e.g., example.com): ${NC}"
        read SELFSTEAL_DOMAIN
    done
}

input_cloudflare_api_key() {
    echo -ne "${CYAN}Cloudflare API Key: ${NC}"
    read CLOUDFLARE_API_KEY
    while [[ -z "$CLOUDFLARE_API_KEY" ]]; do
        echo -e "${RED}${CROSS}${NC} Cloudflare API Key cannot be empty!"
        echo
        echo -ne "${CYAN}Cloudflare API Key: ${NC}"
        read CLOUDFLARE_API_KEY
    done
}

input_cloudflare_email() {
    echo -ne "${CYAN}Cloudflare Email: ${NC}"
    read CLOUDFLARE_EMAIL
    while [[ -z "$CLOUDFLARE_EMAIL" ]]; do
        echo -e "${RED}${CROSS}${NC} Cloudflare Email cannot be empty!"
        echo
        echo -ne "${CYAN}Cloudflare Email: ${NC}"
        read CLOUDFLARE_EMAIL
    done
}

#======================
# NODE INPUT FUNCTIONS
#======================

input_node_selfsteal_domain() {
    echo -ne "${CYAN}Node self-steal domain (e.g., example.com): ${NC}"
    read SELFSTEAL_DOMAIN
    while [[ -z "$SELFSTEAL_DOMAIN" ]] || ! validate_domain "$SELFSTEAL_DOMAIN"; do
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
        echo
        echo -ne "${CYAN}Node self-steal domain (e.g., example.com): ${NC}"
        read SELFSTEAL_DOMAIN
    done
}


input_panel_ip() {
    echo -ne "${CYAN}Panel IP address: ${NC}"
    read PANEL_IP
    while [[ -z "$PANEL_IP" ]] || ! validate_ip "$PANEL_IP"; do
        echo -e "${RED}${CROSS}${NC} Invalid IP! Please enter a valid IPv4 address (e.g., 1.2.3.4)."
        echo
        echo -ne "${CYAN}Panel IP address: ${NC}"
        read PANEL_IP
    done
}

input_node_panel_domain() {
    echo -ne "${CYAN}Panel domain (e.g., example.com): ${NC}"
    read PANEL_NODE_DOMAIN
    while [[ -z "$PANEL_NODE_DOMAIN" ]] || ! validate_domain "$PANEL_NODE_DOMAIN"; do
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
        echo
        echo -ne "${CYAN}Panel domain: ${NC}"
        read PANEL_NODE_DOMAIN
    done
    PANEL_NODE_URL="https://${PANEL_NODE_DOMAIN}"
}

input_node_api_token() {
    echo -ne "${CYAN}API token (e.g., eyJhbGciOi...): ${NC}"
    read PANEL_NODE_TOKEN
    while [[ -z "$PANEL_NODE_TOKEN" ]]; do
        echo -e "${RED}${CROSS}${NC} API token cannot be empty!"
        echo
        echo -ne "${CYAN}API token (e.g., eyJhbGciOi...): ${NC}"
        read PANEL_NODE_TOKEN
    done
}

input_node_name() {
    echo -ne "${CYAN}Node name (e.g., NL-1, DE-1, FI-1, PL-1, RU-1): ${NC}"
    read NODE_NAME
    while [[ -z "$NODE_NAME" ]]; do
        echo -e "${RED}${CROSS}${NC} Node name cannot be empty!"
        echo
        echo -ne "${CYAN}Node name: ${NC}"
        read NODE_NAME
    done
}

input_node_host_remark() {
    echo -ne "${CYAN}Host remark (e.g., 🇳🇱 Нидерланды, 🇩🇪 Германия, 🇫🇮 Финляндия, 🇵🇱 Польша, 🇷🇺 Россия): ${NC}"
    read HOST_REMARK
    while [[ -z "$HOST_REMARK" ]]; do
        echo -e "${RED}${CROSS}${NC} Host remark cannot be empty!"
        echo
        echo -ne "${CYAN}Host remark: ${NC}"
        read HOST_REMARK
    done
}


NODE_CREDS_FILE="/opt/remnanode/rm-node-config.env"

save_node_credentials() {
    mkdir -p /opt/remnanode
    printf 'PANEL_NODE_DOMAIN="%s"\nPANEL_NODE_TOKEN="%s"\nPANEL_IP="%s"\n' \
        "$PANEL_NODE_DOMAIN" "$PANEL_NODE_TOKEN" "$PANEL_IP" > "$NODE_CREDS_FILE"
    chmod 600 "$NODE_CREDS_FILE"
}

load_saved_node_credentials() {
    if [ -f "$NODE_CREDS_FILE" ]; then
        source "$NODE_CREDS_FILE"
        PANEL_NODE_URL="https://${PANEL_NODE_DOMAIN}"
    else
        input_panel_ip
        input_node_panel_domain
        input_node_api_token
        save_node_credentials
    fi
}

#====================================
# CONFIGURATION GENERATION FUNCTIONS
#====================================

generate_configuration() {
    echo -e "${CYAN}${INFO}${NC} Generating all configuration variables..."
    
    echo -e "${GRAY}  ${ARROW}${NC} Creating admin credentials"
    SUPERADMIN_USERNAME=$(generate_user)
    SUPERADMIN_PASSWORD=$(generate_password)
    
    echo -e "${GRAY}  ${ARROW}${NC} Creating cookies and metrics credentials"
    cookies_random1=$(generate_user)
    cookies_random2=$(generate_user)
    METRICS_USER=$(generate_user)
    METRICS_PASS=$(generate_user)

    echo -e "${GRAY}  ${ARROW}${NC} Generating database password"
    POSTGRES_PASSWORD=$(generate_password)
    
    echo -e "${GRAY}  ${ARROW}${NC} Generating JWT secrets"
    APP_SECRET=$(openssl rand -base64 48 | tr -dc 'a-zA-Z0-9' | head -c 64)
    JWT_API_TOKENS_SECRET=$(openssl rand -base64 48 | tr -dc 'a-zA-Z0-9' | head -c 64)

    echo -e "${GRAY}  ${ARROW}${NC} Generating webhook secret"
    WEBHOOK_SECRET_HEADER=$(tr -dc 'a-zA-Z0-9' < /dev/urandom | head -c 64)
    
    echo -e "${GREEN}${CHECK}${NC} All configuration variables generated"
}

save_variables_to_file() {
    echo -e "${CYAN}${INFO}${NC} Saving configuration variables..."
    echo -e "${GRAY}  ${ARROW}${NC} Creating variables file"
    cat > remnawave-vars.sh << EOF
# User provided domains and credentials
export PANEL_DOMAIN="$PANEL_DOMAIN"
export SUB_DOMAIN="$SUB_DOMAIN"
export SELFSTEAL_DOMAIN="$SELFSTEAL_DOMAIN"
export CLOUDFLARE_API_KEY="$CLOUDFLARE_API_KEY"
export CLOUDFLARE_EMAIL="$CLOUDFLARE_EMAIL"

# Auto-generated admin credentials
export SUPERADMIN_USERNAME="$SUPERADMIN_USERNAME"
export SUPERADMIN_PASSWORD="$SUPERADMIN_PASSWORD"
export cookies_random1="$cookies_random1"
export cookies_random2="$cookies_random2"
export METRICS_USER="$METRICS_USER"
export METRICS_PASS="$METRICS_PASS"

# JWT secrets
export APP_SECRET="$APP_SECRET"
export JWT_API_TOKENS_SECRET="$JWT_API_TOKENS_SECRET"

# Database password
export POSTGRES_PASSWORD="$POSTGRES_PASSWORD"

# Webhook secret
export WEBHOOK_SECRET_HEADER="$WEBHOOK_SECRET_HEADER"
EOF
    
    echo -e "${GRAY}  ${ARROW}${NC} Loading environment variables"
    source remnawave-vars.sh
    echo -e "${GREEN}${CHECK}${NC} Variables saved to remnawave-vars.sh"
}

save_node_variables_to_file() {
    echo -e "${CYAN}${INFO}${NC} Saving node configuration variables..."
    echo -e "${GRAY}  ${ARROW}${NC} Creating variables file"
    cat > remnawave-node-vars.sh << EOF
# User provided node configuration
export SELFSTEAL_DOMAIN="$SELFSTEAL_DOMAIN"
export PANEL_IP="$PANEL_IP"
export PANEL_NODE_DOMAIN="$PANEL_NODE_DOMAIN"
export PANEL_NODE_TOKEN="$PANEL_NODE_TOKEN"
export PANEL_NODE_URL="https://${PANEL_NODE_DOMAIN}"
export NODE_NAME="$NODE_NAME"
export HOST_REMARK="$HOST_REMARK"
EOF

    echo -e "${GRAY}  ${ARROW}${NC} Loading environment variables"
    source remnawave-node-vars.sh
    echo -e "${GREEN}${CHECK}${NC} Variables saved to remnawave-node-vars.sh"
}

move_variables_file() {
    echo -e "${CYAN}${INFO}${NC} Moving configuration files..."
    echo -e "${GRAY}  ${ARROW}${NC} Moving variables file to project directory"
    mkdir -p "$APP_DIR"
    if [ -f /root/remnawave-vars.sh ]; then
        mv /root/remnawave-vars.sh "$APP_DIR/"
    fi
    if [ -f /root/remnawave-node-vars.sh ]; then
        mv /root/remnawave-node-vars.sh "$APP_DIR/"
    fi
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
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Installing essential packages"
    if ! apt-get install -y ca-certificates curl jq ufw wget gnupg unzip nano dialog git certbot python3-certbot-dns-cloudflare unattended-upgrades locales dnsutils coreutils grep gawk > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to install required packages"
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Installing and configuring cron service"
    if ! dpkg -l cron 2>/dev/null | grep -q '^ii'; then
        if ! apt-get install -y cron > /dev/null 2>&1; then
            echo -e "${RED}${CROSS}${NC} Failed to install cron"
            return 1
        fi
    fi

    if ! systemctl is-active --quiet cron; then
        if ! systemctl start cron > /dev/null 2>&1; then
            echo -e "${RED}${CROSS}${NC} Not able to start cron. Please start it manually."
            return 1
        fi
    fi
    if ! systemctl is-enabled --quiet cron; then
        if ! systemctl enable cron > /dev/null 2>&1; then
            echo -e "${RED}${CROSS}${NC} Not able to start cron. Please start it manually."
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
        echo -e "${RED}${CROSS}${NC} Error: Failed to configure locales"
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Checking Docker DNS connectivity"
    if ! curl -s --max-time 5 https://download.docker.com >/dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Error: Unable to reach download.docker.com. Check your DNS settings."
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Adding Docker repository"
    if grep -q "Ubuntu" /etc/os-release; then
        install -m 0755 -d /etc/apt/keyrings
        if ! curl -fsSL https://download.docker.com/linux/ubuntu/gpg | tee /etc/apt/keyrings/docker.asc > /dev/null; then
            echo -e "${RED}${CROSS}${NC} Failed to download Docker GPG key"
            return 1
        fi
        chmod a+r /etc/apt/keyrings/docker.asc
        echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | tee /etc/apt/sources.list.d/docker.list > /dev/null
    elif grep -q "Debian" /etc/os-release; then
        install -m 0755 -d /etc/apt/keyrings
        if ! curl -fsSL https://download.docker.com/linux/debian/gpg | tee /etc/apt/keyrings/docker.asc > /dev/null; then
            echo -e "${RED}${CROSS}${NC} Failed to download Docker GPG key"
            return 1
        fi
        chmod a+r /etc/apt/keyrings/docker.asc
        echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | tee /etc/apt/sources.list.d/docker.list > /dev/null
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Updating package list after adding Docker repository"
    if ! apt-get update > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to update package list after adding Docker repository"
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Installing Docker packages"
    if ! apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to install Docker"
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Verifying Docker installation"
    if ! command -v docker >/dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Docker is not installed"
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Starting Docker service"
    if ! systemctl is-active --quiet docker; then
        if ! systemctl start docker > /dev/null 2>&1; then
            echo -e "${RED}${CROSS}${NC} Failed to start Docker"
            return 1
        fi
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Enabling Docker auto-start"
    if ! systemctl is-enabled --quiet docker; then
        if ! systemctl enable docker > /dev/null 2>&1; then
            echo -e "${RED}${CROSS}${NC} Failed to enable Docker auto-start"
            return 1
        fi
    fi

    if ! docker info >/dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Docker is not working properly"
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Configuring UFW firewall"
    if ! ufw allow 22/tcp comment 'SSH' > /dev/null 2>&1 || ! ufw allow 443/tcp comment 'HTTPS' > /dev/null 2>&1 || ! ufw --force enable > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to configure UFW"
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Configuring automatic security updates"
    echo 'Unattended-Upgrade::Mail "root";' >> /etc/apt/apt.conf.d/50unattended-upgrades
    echo unattended-upgrades unattended-upgrades/enable_auto_updates boolean true | debconf-set-selections
    if ! dpkg-reconfigure -f noninteractive unattended-upgrades > /dev/null 2>&1 || ! systemctl restart unattended-upgrades > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to configure unattended-upgrades"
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
    local local_ips=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1)

    if [ -z "$domain_ip" ] || [ -z "$server_ip" ]; then
        if [ "$show_warning" = true ]; then
            echo -e "${YELLOW}${WARNING}${NC} ${RED}Failed to determine the domain or server IP address.${NC}"
            printf "${YELLOW}Ensure that the domain %s is correctly configured and points to this server (%s).${NC}\n" "$domain" "$server_ip"
            echo
            echo -ne "${CYAN}Enter 'y' to continue or 'n' to exit (y/n): ${NC}"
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

    if [ "$domain_ip" = "$server_ip" ] || printf '%s\n' $local_ips | grep -qxF "$domain_ip"; then
        return 0
    elif [ "$ip_in_cloudflare" = true ]; then
        if [ "$allow_cf_proxy" = true ]; then
            return 0
        else
            if [ "$show_warning" = true ]; then
                echo -e "${YELLOW}${WARNING}${NC} ${RED}The domain $domain points to a Cloudflare IP ($domain_ip).${NC}"
                echo -e "${YELLOW}Cloudflare proxying is not allowed for the selfsteal domain. Disable proxying (switch to 'DNS Only').${NC}"
                echo
                echo -ne "${CYAN}Enter 'y' to continue or 'n' to exit (y/n): ${NC}"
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
    else
        if [ "$show_warning" = true ]; then
            echo -e "${YELLOW}${WARNING}${NC} ${RED}The domain $domain points to IP address $domain_ip, which differs from this server's IP ($server_ip).${NC}"
            echo -e "${YELLOW}For proper operation, the domain must point to the current server.${NC}"
            echo
            echo -ne "${CYAN}Enter 'y' to continue or 'n' to exit (y/n): ${NC}"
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

    return 0
}

is_wildcard_cert() {
    local domain=$1
    local cert_path="/etc/letsencrypt/live/$domain/fullchain.pem"

    if [ ! -f "$cert_path" ]; then
        return 1
    fi

    if openssl x509 -noout -text -in "$cert_path" | grep -q "\*\.$domain"; then
        return 0
    else
        return 1
    fi
}

check_certificates() {
    local DOMAIN=$1
    local cert_dir="/etc/letsencrypt/live"

    if [ ! -d "$cert_dir" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Certificate not found for $DOMAIN${NC}"
        return 1
    fi

    local live_dir=$(find "$cert_dir" -maxdepth 1 -type d -name "${DOMAIN}*" 2>/dev/null | sort -V | tail -n 1)
    if [ -n "$live_dir" ] && [ -d "$live_dir" ]; then
        local files=("cert.pem" "chain.pem" "fullchain.pem" "privkey.pem")
        for file in "${files[@]}"; do
            local file_path="$live_dir/$file"
            if [ ! -f "$file_path" ]; then
                echo -e "${GRAY}  ${ARROW}${NC} Certificate not found for $DOMAIN (missing $file)${NC}"
                return 1
            fi
            if [ ! -L "$file_path" ]; then
                fix_letsencrypt_structure "$(basename "$live_dir")"
                if [ $? -ne 0 ]; then
                    echo -e "${GRAY}  ${ARROW}${NC} Certificate not found for $DOMAIN (failed to fix structure)${NC}"
                    return 1
                fi
            fi
        done
        echo -e "${GRAY}  ${ARROW}${NC} Certificates for $(basename "$live_dir")"
        return 0
    fi

    local base_domain=$(extract_domain "$DOMAIN")
    if [ "$base_domain" != "$DOMAIN" ]; then
        live_dir=$(find "$cert_dir" -maxdepth 1 -type d -name "${base_domain}*" 2>/dev/null | sort -V | tail -n 1)
        if [ -n "$live_dir" ] && [ -d "$live_dir" ] && is_wildcard_cert "$base_domain"; then
            echo -e "${GRAY}  ${ARROW}${NC} Wildcard certificate found for $DOMAIN"
            return 0
        fi
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Certificate not found for $DOMAIN${NC}"
    return 1
}

check_api() {
    local attempts=3
    local attempt=1

    while [ $attempt -le $attempts ]; do
        if [[ $CLOUDFLARE_API_KEY =~ [A-Z] ]]; then
            api_response=$(curl --silent --request GET --url https://api.cloudflare.com/client/v4/zones --header "Authorization: Bearer ${CLOUDFLARE_API_KEY}" --header "Content-Type: application/json")
        else
            api_response=$(curl --silent --request GET --url https://api.cloudflare.com/client/v4/zones --header "X-Auth-Key: ${CLOUDFLARE_API_KEY}" --header "X-Auth-Email: ${CLOUDFLARE_EMAIL}" --header "Content-Type: application/json")
        fi

        if echo "$api_response" | grep -q '"success":true'; then
            echo -e "${GREEN}Cloudflare API key and email are valid${NC}"
            return 0
        else
            echo -e "${RED}Invalid Cloudflare API key or email. Attempt $attempt of $attempts.${NC}"
            if [ $attempt -lt $attempts ]; then
                echo -ne "${CYAN}Enter your Cloudflare API token or global API key: ${NC}"
                read CLOUDFLARE_API_KEY
                echo -ne "${CYAN}Enter your Cloudflare registered email: ${NC}"
                read CLOUDFLARE_EMAIL
            fi
            attempt=$((attempt + 1))
        fi
    done
    echo -e "${RED}Invalid Cloudflare API token or email after $attempts attempts.${NC}"
    exit 1
}

get_certificates() {
    local DOMAIN=$1
    local BASE_DOMAIN=$(extract_domain "$DOMAIN")
    local WILDCARD_DOMAIN="*.$BASE_DOMAIN"

    if [ -d "/etc/letsencrypt/live/$BASE_DOMAIN" ] && is_wildcard_cert "$BASE_DOMAIN"; then
        echo -e "${GREEN}${CHECK}${NC} Wildcard certificate already exists for $BASE_DOMAIN"
        return 0
    fi

    if [[ -z "$CLOUDFLARE_EMAIL" || -z "$CLOUDFLARE_API_KEY" ]]; then
        echo -e "${YELLOW}${WARNING}${NC} Cloudflare credentials not provided. Skipping SSL certificate generation."
        echo -e "${YELLOW}You can manually obtain certificates later or use existing ones.${NC}"
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Generating wildcard certificates for $BASE_DOMAIN"

    mkdir -p ~/.secrets/certbot > /dev/null 2>&1
    cat > ~/.secrets/certbot/cloudflare.ini <<EOF
dns_cloudflare_email = $CLOUDFLARE_EMAIL
dns_cloudflare_api_key = $CLOUDFLARE_API_KEY
EOF
    chmod 600 ~/.secrets/certbot/cloudflare.ini

    if certbot certonly \
        --dns-cloudflare \
        --dns-cloudflare-credentials ~/.secrets/certbot/cloudflare.ini \
        --dns-cloudflare-propagation-seconds 30 \
        -d "$BASE_DOMAIN" \
        -d "$WILDCARD_DOMAIN" \
        --email "$CLOUDFLARE_EMAIL" \
        --agree-tos \
        --non-interactive \
        --key-type ecdsa \
        --elliptic-curve secp384r1 > /dev/null 2>&1; then
        echo -e "${GRAY}  ${ARROW}${NC} Successfully received certificates for $BASE_DOMAIN"
    else
        echo -e "${RED}  ${CROSS}${NC} Failed to generate certificates for $BASE_DOMAIN"
        return 1
    fi

    if [ ! -d "/etc/letsencrypt/live/$DOMAIN" ]; then
        echo -e "${RED}Certificate generation failed for $DOMAIN${NC}"
        exit 1
    fi
}

check_cert_expiry() {
    local domain="$1"
    local cert_dir="/etc/letsencrypt/live"
    local live_dir=$(find "$cert_dir" -maxdepth 1 -type d -name "${domain}*" | sort -V | tail -n 1)
    if [ -z "$live_dir" ] || [ ! -d "$live_dir" ]; then
        return 1
    fi
    local cert_file="$live_dir/fullchain.pem"
    if [ ! -f "$cert_file" ]; then
        return 1
    fi
    local expiry_date=$(openssl x509 -in "$cert_file" -noout -enddate | sed 's/notAfter=//')
    if [ -z "$expiry_date" ]; then
        echo -e "${RED}Error parsing certificate expiry date.${NC}"
        return 1
    fi
    local expiry_epoch=$(TZ=UTC date -d "$expiry_date" +%s 2>/dev/null)
    if [ $? -ne 0 ]; then
        echo -e "${RED}Error parsing certificate expiry date.${NC}"
        return 1
    fi
    local current_epoch=$(date +%s)
    local days_left=$(( (expiry_epoch - current_epoch) / 86400 ))
    echo "$days_left"
    return 0
}

fix_letsencrypt_structure() {
    local domain=$1
    local live_dir="/etc/letsencrypt/live/$domain"
    local archive_dir="/etc/letsencrypt/archive/$domain"
    local renewal_conf="/etc/letsencrypt/renewal/$domain.conf"

    if [ ! -d "$live_dir" ]; then
        echo -e "${RED}Certificate not found${NC}"
        return 1
    fi
    if [ ! -d "$archive_dir" ]; then
        echo -e "${RED}Archive directory not found${NC}"
        return 1
    fi
    if [ ! -f "$renewal_conf" ]; then
        echo -e "${RED}Renewal configuration not found${NC}"
        return 1
    fi

    local conf_archive_dir=$(grep "^archive_dir" "$renewal_conf" | cut -d'=' -f2 | tr -d ' ')
    if [ "$conf_archive_dir" != "$archive_dir" ]; then
        echo -e "${RED}Archive directory mismatch${NC}"
        return 1
    fi

    local latest_version=$(ls -1 "$archive_dir" | grep -E 'cert[0-9]+.pem' | sort -V | tail -n 1 | sed -E 's/.*cert([0-9]+)\.pem/\1/')
    if [ -z "$latest_version" ]; then
        echo -e "${RED}Certificate version not found${NC}"
        return 1
    fi

    local files=("cert" "chain" "fullchain" "privkey")
    for file in "${files[@]}"; do
        local archive_file="$archive_dir/$file$latest_version.pem"
        local live_file="$live_dir/$file.pem"
        if [ ! -f "$archive_file" ]; then
            echo -e "${RED}File not found: $archive_file${NC}"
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
    local expected_hook="renew_hook = sh -c 'cd $target_dir && docker compose down remnawave-nginx && docker compose up -d remnawave-nginx && docker compose exec remnawave-nginx nginx -s reload'"
    sed -i '/^renew_hook/d' "$renewal_conf"
    echo "$expected_hook" >> "$renewal_conf"

    chmod 644 "$live_dir/cert.pem" "$live_dir/chain.pem" "$live_dir/fullchain.pem"
    chmod 600 "$live_dir/privkey.pem"
    return 0
}

handle_certificates() {
    local -n domains_to_check_ref=$1
    local cert_method="$2"
    local letsencrypt_email="$3"
    local target_dir="${4:-/opt/remnawave}"

    declare -A unique_domains
    local need_certificates=false
    local min_days_left=9999

    echo -e "${CYAN}${INFO}${NC} Checking certificates..."
    sleep 1

    for domain in "${!domains_to_check_ref[@]}"; do
        if ! check_certificates "$domain"; then
            need_certificates=true
        else
            if days_left=$(check_cert_expiry "$domain"); then
                if [ "$days_left" -lt "$min_days_left" ]; then
                    min_days_left=$days_left
                fi
            fi
        fi
    done

    if [ "$need_certificates" = true ]; then
        cert_method="1"
    else
        echo -e "${GREEN}${CHECK}${NC} All certificates already exist"
        echo
        cert_method="1"
    fi

    declare -A cert_domains_added
    if [ "$need_certificates" = true ] && [ "$cert_method" == "1" ]; then
        for domain in "${!domains_to_check_ref[@]}"; do
            local base_domain=$(extract_domain "$domain")
            unique_domains["$base_domain"]="1"
        done

        for domain in "${!unique_domains[@]}"; do
            get_certificates "$domain"
            if [ $? -ne 0 ]; then
                echo -e "${RED}Certificate generation failed. Please check your input and DNS settings. $domain${NC}"
                return 1
            fi
            min_days_left=90
            if [ -z "${cert_domains_added[$domain]}" ]; then
                echo "      - /etc/letsencrypt/live/$domain/fullchain.pem:/etc/nginx/ssl/$domain/fullchain.pem:ro" >> "$target_dir/docker-compose.yml"
                echo "      - /etc/letsencrypt/live/$domain/privkey.pem:/etc/nginx/ssl/$domain/privkey.pem:ro" >> "$target_dir/docker-compose.yml"
                cert_domains_added["$domain"]="1"
            fi
        done
        echo -e "${GREEN}${CHECK}${NC} Certificates created successfully"
        echo
    else
        for domain in "${!domains_to_check_ref[@]}"; do
            local base_domain=$(extract_domain "$domain")
            local cert_domain="$domain"
            if [ -d "/etc/letsencrypt/live/$base_domain" ] && is_wildcard_cert "$base_domain"; then
                cert_domain="$base_domain"
            fi
            if [ -z "${cert_domains_added[$cert_domain]}" ]; then
                echo "      - /etc/letsencrypt/live/$cert_domain/fullchain.pem:/etc/nginx/ssl/$cert_domain/fullchain.pem:ro" >> "$target_dir/docker-compose.yml"
                echo "      - /etc/letsencrypt/live/$cert_domain/privkey.pem:/etc/nginx/ssl/$cert_domain/privkey.pem:ro" >> "$target_dir/docker-compose.yml"
                cert_domains_added["$cert_domain"]="1"
            fi
        done
    fi

    local cron_command="/usr/bin/certbot renew --quiet"

    echo -e "${CYAN}${INFO}${NC} Configuring certificate renewal..."
    if ! crontab -u root -l 2>/dev/null | grep -q "/usr/bin/certbot renew"; then
        echo -e "${GRAY}  ${ARROW}${NC} Adding cron job for certificate renewal"
        if [ "$min_days_left" -le 30 ]; then
            echo -e "${GRAY}  ${ARROW}${NC} Certificates will expire soon in $min_days_left days"
            add_cron_rule "0 5 * * * $cron_command"
        else
            add_cron_rule "0 5 1 */2 * $cron_command"
        fi
        echo -e "${GREEN}${CHECK}${NC} Certificate renewal configured"
        echo
    else
        echo -e "${GRAY}  ${ARROW}${NC} Cron job for certificate renewal already exists"
        echo -e "${GREEN}${CHECK}${NC} Certificate renewal configured"
        echo
    fi

    for domain in "${!unique_domains[@]}"; do
        if [ -f "/etc/letsencrypt/renewal/$domain.conf" ]; then
            desired_hook="renew_hook = sh -c 'cd $target_dir && docker compose down remnawave-nginx && docker compose up -d remnawave-nginx'"
            if ! grep -q "renew_hook" "/etc/letsencrypt/renewal/$domain.conf"; then
                echo "$desired_hook" >> "/etc/letsencrypt/renewal/$domain.conf"
            elif ! grep -Fx "$desired_hook" "/etc/letsencrypt/renewal/$domain.conf"; then
                sed -i "/renew_hook/c\\$desired_hook" "/etc/letsencrypt/renewal/$domain.conf"
                echo -e "${YELLOW}Updating cron job to match certificate expiry.${NC}"
            fi
        fi
    done
}

#=======================
# API REQUEST FUNCTIONS
#=======================

make_api_request() {
    local method=$1
    local url=$2
    local token=$3
    local data=$4

    local headers=(
        -H "Authorization: Bearer $token"
        -H "Content-Type: application/json"
        -H "X-Forwarded-For: ${url#http://}"
        -H "X-Forwarded-Proto: https"
        -H "X-Remnawave-Client-Type: browser"
    )

    if [ -n "$data" ]; then
        curl -s -X "$method" "$url" "${headers[@]}" -d "$data"
    else
        curl -s -X "$method" "$url" "${headers[@]}"
    fi
}

register_remnawave() {
    local domain_url=$1
    local username=$2
    local password=$3
    local token=$4

    local register_data='{"username":"'"$username"'","password":"'"$password"'"}'
    local register_response=$(make_api_request "POST" "http://$domain_url/api/auth/register" "$token" "$register_data")

    if [ -z "$register_response" ]; then
        echo -e "${RED}Registration error - empty server response${NC}"
    elif [[ "$register_response" == *"accessToken"* ]]; then
        echo "$register_response" | jq -r '.response.accessToken'
    else
        echo -e "${RED}Registration error: $register_response${NC}"
    fi
}

get_panel_token() {
    TOKEN_FILE="${DIR_REMNAWAVE}/token"
    ENV_FILE="/opt/remnawave/.env"
    local domain_url="127.0.0.1:3000"
    
    local oauth_enabled=false
    if [ -f "$ENV_FILE" ]; then
        if grep -q "^TELEGRAM_OAUTH_ENABLED=true" "$ENV_FILE" || \
           grep -q "^OAUTH2_GITHUB_ENABLED=true" "$ENV_FILE" || \
           grep -q "^OAUTH2_POCKETID_ENABLED=true" "$ENV_FILE" || \
           grep -q "^OAUTH2_YANDEX_ENABLED=true" "$ENV_FILE"; then
            oauth_enabled=true
        fi
    fi
    
    if [ -f "$TOKEN_FILE" ]; then
        token=$(cat "$TOKEN_FILE")
        echo -e "${YELLOW}Using saved token...${NC}"
        local test_response=$(make_api_request "GET" "${domain_url}/api/config-profiles" "$token")
        
        if [ -z "$test_response" ] || ! echo "$test_response" | jq -e '.response.configProfiles' > /dev/null 2>&1; then
            if echo "$test_response" | grep -q '"statusCode":401' || \
               echo "$test_response" | jq -e '.message | test("Unauthorized")' > /dev/null 2>&1; then
                echo -e "${RED}Saved token is invalid. Requesting a new one...${NC}"
            else
                echo -e "${RED}Saved token is invalid. Requesting a new one...: $test_response${NC}"
            fi
            token=""
        fi
    fi
    
    if [ -z "$token" ]; then
        if [ "$oauth_enabled" = true ]; then
            echo -e "${YELLOW}${WARNING}${NC} ${RED}OAuth is enabled. Manual token creation required.${NC}"
            printf "${YELLOW}Create API token in panel settings at https://%s and paste it below.${NC}\n" "$PANEL_DOMAIN"
            echo
            echo -ne "${CYAN}Enter API token: ${NC}"
            read token
            echo
            if [ -z "$token" ]; then
                echo -e "${RED}API token cannot be empty${NC}"
                return 1
            fi
            
            local test_response=$(make_api_request "GET" "${domain_url}/api/config-profiles" "$token")
            if [ -z "$test_response" ] || ! echo "$test_response" | jq -e '.response.configProfiles' > /dev/null 2>&1; then
                echo -e "${RED}Saved token is invalid. Requesting a new one...: $test_response${NC}"
                return 1
            fi
        else
            echo -ne "${CYAN}Enter panel username: ${NC}"
            read username
            echo -ne "${CYAN}Enter panel password: ${NC}"
            read password
            
            local login_response=$(make_api_request "POST" "${domain_url}/api/auth/login" "" "{\"username\":\"$username\",\"password\":\"$password\"}")
            token=$(echo "$login_response" | jq -r '.response.accessToken // .accessToken // ""')
            if [ -z "$token" ] || [ "$token" == "null" ]; then
                echo -e "${RED}Failed to get token.: $login_response${NC}"
                return 1
            fi
        fi
        
        echo "$token" > "$TOKEN_FILE"
        echo -e "${GREEN}Token successfully received and saved${NC}"
    else
        echo -e "${GREEN}Token successfully used${NC}"
    fi
    
    local final_test_response=$(make_api_request "GET" "${domain_url}/api/config-profiles" "$token")
    if [ -z "$final_test_response" ] || ! echo "$final_test_response" | jq -e '.response.configProfiles' > /dev/null 2>&1; then
        echo -e "${RED}Saved token is invalid. Requesting a new one...: $final_test_response${NC}"
        return 1
    fi
}


generate_xray_keys() {
    local domain_url=$1
    local token=$2

    local api_response=$(make_api_request "GET" "http://$domain_url/api/system/tools/x25519/generate" "$token")

    if [ -z "$api_response" ]; then
        echo -e "${RED}Failed to generate keys.${NC}"
        return 1
    fi

    if echo "$api_response" | jq -e '.errorCode' > /dev/null 2>&1; then
        local error_message=$(echo "$api_response" | jq -r '.message')
        echo -e "${RED}Failed to generate keys.: $error_message${NC}"
    fi

    local private_key=$(echo "$api_response" | jq -r '.response.keypairs[0].privateKey')

    if [ -z "$private_key" ] || [ "$private_key" = "null" ]; then
        echo -e "${RED}Failed to extract private key from response.${NC}"
    fi

    echo "$private_key"
}

create_node_api() {
    local domain_url=$1
    local token=$2
    local config_profile_uuid=$3
    local inbound_uuid=$4
    local node_address="${5:-172.30.0.1}"
    local node_name="${6:-Default}"

    local node_data=$(cat <<EOF
{
    "name": "$node_name",
    "address": "$node_address",
    "port": 2222,
    "configProfile": {
        "activeConfigProfileUuid": "$config_profile_uuid",
        "activeInbounds": ["$inbound_uuid"]
    },
    "isTrafficTrackingActive": false,
    "trafficLimitBytes": 0,
    "notifyPercent": 0,
    "trafficResetDay": 31,
    "excludedInbounds": [],
    "countryCode": "XX",
    "consumptionMultiplier": 1.0
}
EOF
)

    local node_response=$(make_api_request "POST" "http://$domain_url/api/nodes" "$token" "$node_data")

    if [ -z "$node_response" ]; then
        echo -e "${RED}Empty response from server when creating node.${NC}"
    fi

    if ! echo "$node_response" | jq -e '.response.uuid' > /dev/null; then
        echo -e "${RED}Failed to create node.${NC}"
        return 1
    fi
}

get_config_profiles() {
    local domain_url="$1"
    local token="$2"

    local config_response=$(make_api_request "GET" "http://$domain_url/api/config-profiles" "$token")
    if [ -z "$config_response" ] || ! echo "$config_response" | jq -e '.' > /dev/null 2>&1; then
        echo -e "${RED}No config profiles found${NC}"
        return 1
    fi

    local profile_uuid=$(echo "$config_response" | jq -r '.response.configProfiles[] | select(.name == "Default-Profile") | .uuid' 2>/dev/null)
    if [ -z "$profile_uuid" ]; then
        echo -e "${YELLOW}Default-Profile not found${NC}"
        return 0
    fi

    echo "$profile_uuid"
    return 0
}

delete_config_profile() {
    local domain_url="$1"
    local token="$2"
    local profile_uuid="$3"

    if [ -z "$profile_uuid" ]; then
        profile_uuid=$(get_config_profiles "$domain_url" "$token")
        if [ $? -ne 0 ] || [ -z "$profile_uuid" ]; then
            return 0
        fi
    fi

    local delete_response=$(make_api_request "DELETE" "http://$domain_url/api/config-profiles/$profile_uuid" "$token")
    if [ -z "$delete_response" ] || ! echo "$delete_response" | jq -e '.' > /dev/null 2>&1; then
        echo -e "${RED}Failed to delete profile${NC}"
        return 1
    fi

    return 0
}

create_config_profile() {
    local domain_url=$1
    local token=$2
    local name=$3
    local domain=$4
    local private_key=$5
    local inbound_tag="${6:-Vless TCP REALITY}"

    local short_id=$(openssl rand -hex 8)

    local request_body=$(jq -n --arg name "$name" --arg domain "$domain" --arg private_key "$private_key" --arg short_id "$short_id" --arg inbound_tag "$inbound_tag" '{
        name: $name,
        config: {
            log: { loglevel: "warning" },
            dns: {
                servers: [
                    { address: "https://1.1.1.1/dns-query", skipFallback: false },
                    { address: "https://8.8.8.8/dns-query", skipFallback: false }
                ],
                queryStrategy: "UseIPv4"
            },
            inbounds: [{
                tag: $inbound_tag,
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
            outbounds: [
                { tag: "DIRECT", protocol: "freedom" },
                { tag: "BLOCK", protocol: "blackhole" },
                { tag: "IPv4", protocol: "freedom", settings: { domainStrategy: "UseIPv4" } }
            ],
            routing: {
                domainStrategy: "IPIfNonMatch",
                rules: [
                    { ip: ["geoip:private"], type: "field", outboundTag: "BLOCK" },
                    { type: "field", protocol: ["bittorrent"], outboundTag: "BLOCK" },
                    {
                        type: "field",
                        domain: [
                            "domain:ru", "domain:su", "domain:xn--p1ai", "domain:yandex",
                            "domain:1cfresh.com", "domain:1internet.tv", "domain:2gis.by", "domain:2gis.com",
                            "domain:2gis.com.cy", "domain:2gis.ru", "domain:72to.ru", "domain:akniga.club",
                            "domain:alfa-bank.com", "domain:alfabank.com", "domain:alfabank.ru", "domain:alfafinance.biz",
                            "domain:alfafx.com", "domain:alfaprivate.com", "domain:alltime.ru", "domain:apiblink.ru",
                            "domain:apiok.ru", "domain:appsmail.ru", "domain:apptracer.ru", "domain:aptekiplus.ru",
                            "domain:avito.ru", "domain:avito.st", "domain:avto.ru", "domain:beeline.ru",
                            "domain:beta-bank.com", "domain:betboom.ru", "domain:bookmate.ru", "domain:boosty.to",
                            "domain:burgerkingrus.ru", "domain:bus62.ru", "domain:cdn-tinkoff.ru", "domain:cdn-vk.ru",
                            "domain:cdnrulib.link", "domain:cldmail.ru", "domain:clients-cdnnow.ru", "domain:code-class.ru",
                            "domain:cxhub.ru", "domain:datacloudmail.ru", "domain:detmir.st", "domain:dnevnik.ru",
                            "domain:dns-shop.ru", "domain:dodostatic.net", "domain:donatepay.ru", "domain:dzen.ru",
                            "domain:dzeninfra.ru", "domain:emias.info", "domain:ertelecom.ru", "domain:fmplay.ru",
                            "domain:gazprombank.tech", "domain:gdemoideti.ru", "domain:geobasket.ru", "domain:gismeteo.com",
                            "domain:go.polect.net", "full:go.yandex", "domain:goldapple.ru", "domain:gosuslugi.ru",
                            "domain:gpb.ru", "domain:hh.ru", "domain:hhcdn.ru", "domain:hostingradio.ru",
                            "domain:imgsmail.ru", "domain:inappstory.ru", "domain:indels-a.app", "domain:investalfabank.com",
                            "domain:ivi.ru", "domain:ivicdn.tv", "domain:kaspersky.com", "domain:kinopoisk.ru",
                            "domain:knigavuhe.org", "domain:kontur.host", "domain:lenta.com", "domain:libreview.ru",
                            "domain:lmru.tech", "domain:mail.ru", "domain:max.ru", "domain:megamarket.tech",
                            "domain:metanit.com", "domain:mironline.ru", "domain:moex.com", "domain:monium.yandex",
                            "domain:moosic.io", "domain:mradx.net", "domain:mrgcdn.ru", "domain:mts.ru",
                            "domain:mtsdengi.ru", "domain:mvideo.ru", "domain:mvk.com", "domain:my.com",
                            "domain:mycdn.me", "domain:nloto.ru", "domain:nspk.ru", "domain:ntv.ru",
                            "domain:obr57.ru", "domain:odkl.ru", "domain:ok.me", "domain:ok.ru",
                            "domain:okcdn.ru", "domain:okko.tv", "domain:oneme.ru", "domain:otpbank.ru",
                            "domain:ozon.com", "domain:ozon.ru", "domain:ozone.ru", "domain:ozonusercontent.com",
                            "domain:p-on.ru", "domain:paywb.com", "domain:petrovich.ru", "domain:play-apk.net",
                            "domain:premier.one", "domain:profi.ru", "domain:pushed.ru", "domain:radiorecord.ru",
                            "domain:restream-media.net", "domain:rifelli.ru", "domain:rostaxi.org", "domain:rtbcdn.ru",
                            "domain:russianpost.ru", "domain:rustore.ru", "domain:rutube.ru", "domain:samokat.ru",
                            "domain:sber.ru", "domain:sberbank.ru", "domain:sbis.ru", "domain:sbpvtb.ru",
                            "domain:servicecdn.ru", "domain:serving-sys.ru", "domain:sima-land.ru", "domain:smartmed.pro",
                            "domain:smi2.net", "domain:smi2.ru", "domain:smotrim.ru", "domain:smoutro.com",
                            "domain:sparrow.ru", "domain:sports.ru", "domain:sportsapi.ru", "domain:starline.ru",
                            "domain:start.film", "domain:studilka.ru", "domain:t-bank-app.ru", "domain:t-bank-app.su",
                            "domain:t-static.ru", "domain:t2.ru", "domain:tamtam.chat", "domain:tass.ru",
                            "domain:taximaxim.ru", "domain:taxsee.ru", "domain:tbank-online.com", "domain:tbank.ru",
                            "domain:tech-mail.ru", "domain:tetrika-school.ru", "domain:tildaapi.com", "domain:tildacdn.com",
                            "domain:tinkoff.ru", "domain:tmiaf.ru", "domain:tochka-tech.com", "domain:tochka.com",
                            "domain:trace-flow.ru", "domain:tradedealer.ru", "domain:urentbike.ru", "domain:userapi.com",
                            "domain:vk-analytics.ru", "domain:vk-apps.com", "domain:vk-apps.ru", "domain:vk-cdn.me",
                            "domain:vk-cdn.net", "domain:vk-portal.net", "domain:vk-stadium.ru", "domain:vk.cc",
                            "domain:vk.com", "domain:vk.company", "domain:vk.design", "domain:vk.link",
                            "domain:vk.me", "domain:vk.ru", "domain:vk.team", "domain:vkcache.com",
                            "domain:vkcloud-static.ru", "domain:vkgo.app", "domain:vklive.app", "domain:vkmessenger.app",
                            "domain:vkmessenger.com", "domain:vkontakte.com", "domain:vkontakte.ru", "domain:vkpay.app",
                            "domain:vkpay.com", "domain:vkpay.io", "domain:vkplay.ru", "domain:vkuser.net",
                            "domain:vkuseraudio.com", "domain:vkuseraudio.net", "domain:vkuseraudio.ru", "domain:vkuserlive.net",
                            "domain:vkuserphoto.ru", "domain:vkuservideo.com", "domain:vkuservideo.net", "domain:vkusnoitochka.ru",
                            "domain:vkvideo.ru", "domain:vmailru.net", "domain:vtb.com", "domain:vtb.digital",
                            "domain:vtb.promo", "domain:vtb24.com", "domain:vtbrussia.com", "domain:wb.ru",
                            "domain:wbbasket.ru", "domain:wbstatic.net", "domain:wfolio.ru", "domain:wildberries.by",
                            "domain:wildberries.ru", "domain:winline.ru", "domain:x5.ru", "domain:x5media.ru",
                            "domain:ya.ru", "domain:yads.tech", "domain:yaklass.ru", "domain:yandex-bank.net",
                            "domain:yandex.aero", "domain:yandex.az", "domain:yandex.by", "domain:yandex.cloud",
                            "domain:yandex.co.il", "domain:yandex.com", "domain:yandex.com.am", "domain:yandex.com.ge",
                            "domain:yandex.com.tr", "domain:yandex.com.ua", "domain:yandex.de", "domain:yandex.ee",
                            "domain:yandex.eu", "domain:yandex.fi", "domain:yandex.fr", "domain:yandex.jobs",
                            "domain:yandex.kg", "domain:yandex.kz", "domain:yandex.lt", "domain:yandex.lv",
                            "domain:yandex.md", "domain:yandex.net", "domain:yandex.org", "domain:yandex.pl",
                            "domain:yandex.ru", "domain:yandex.st", "domain:yandex.sx", "domain:yandex.tj",
                            "domain:yandex.tm", "domain:yandex.ua", "domain:yandex.uz", "domain:yandexadexchange.net",
                            "domain:yandexcloud.net", "domain:yandexcom.net", "domain:yandexmetrica.com", "domain:yandexwebcache.net",
                            "domain:yandexwebcache.org", "domain:yastat.net", "domain:yastatic.net", "domain:yclients.ru",
                            "domain:youla.io", "domain:zvuk.com"
                        ],
                        outboundTag: "BLOCK"
                    },
                    { type: "field", domain: ["geosite:category-ads-all"], outboundTag: "BLOCK" },
                    { type: "field", domain: ["geosite:google"], outboundTag: "IPv4" }
                ]
            }
        }
    }')

    local response=$(make_api_request "POST" "http://$domain_url/api/config-profiles" "$token" "$request_body")
    if [ -z "$response" ] || ! echo "$response" | jq -e '.response.uuid' > /dev/null; then
        echo -e "${RED}Failed to create config profile: $response${NC}"
    fi

    local config_uuid=$(echo "$response" | jq -r '.response.uuid')
    local inbound_uuid=$(echo "$response" | jq -r '.response.inbounds[0].uuid')
    if [ -z "$config_uuid" ] || [ "$config_uuid" = "null" ] || [ -z "$inbound_uuid" ] || [ "$inbound_uuid" = "null" ]; then
        echo -e "${RED}Failed to create config profile: Invalid UUIDs in response: $response${NC}"
    fi

    echo "$config_uuid $inbound_uuid"
}

create_host() {
    local domain_url=$1
    local token=$2
    local inbound_uuid=$3
    local address=$4
    local config_uuid=$5
    local host_remark="${6:-Default}"

    local request_body=$(jq -n --arg config_uuid "$config_uuid" --arg inbound_uuid "$inbound_uuid" --arg remark "$host_remark" --arg address "$address" '{
        inbound: {
            configProfileUuid: $config_uuid,
            configProfileInboundUuid: $inbound_uuid
        },
        remark: $remark,
        address: $address,
        port: 443,
        path: "",
        sni: $address,
        host: "",
        alpn: null,
        fingerprint: "firefox",
        allowInsecure: false,
        isDisabled: false,
        securityLayer: "DEFAULT"
    }')

    local response=$(make_api_request "POST" "http://$domain_url/api/hosts" "$token" "$request_body")

    if [ -z "$response" ]; then
        echo -e "${RED}Empty response from server when creating host.${NC}"
    fi

    if ! echo "$response" | jq -e '.response.uuid' > /dev/null; then
        echo -e "${RED}Failed to create host.${NC}"
        return 1
    fi
}

create_bot_token() {
    local domain_url=$1
    local token=$2
    
    local token_response=$(curl -s -X POST "http://$domain_url/api/tokens" \
        -H "Host: $PANEL_DOMAIN" \
        -H "Authorization: Bearer $token" \
        -H "Content-Type: application/json" \
        -H "X-Remnawave-Client-Type: browser" \
        -H "X-Forwarded-For: 127.0.0.1" \
        -H "X-Forwarded-Proto: https" \
        -H "X-Forwarded-Host: $PANEL_DOMAIN" \
        -d '{
            "tokenName": "Bot API Token",
            "tokenDescription": "API token for bot integration and webhook notifications"
        }')

    local bot_token=$(echo "$token_response" | jq -r '.response.token // empty')
    
    if [ -n "$bot_token" ] && [ "$bot_token" != "null" ]; then
        echo "$bot_token"
        return 0
    else
        return 1
    fi
}

get_default_squad() {
    local domain_url=$1
    local token=$2

    local response=$(make_api_request "GET" "http://$domain_url/api/internal-squads" "$token")
    if [ -z "$response" ] || ! echo "$response" | jq -e '.response.internalSquads' > /dev/null 2>&1; then
        echo -e "${RED}Failed to get squad: $response${NC}"
        return 1
    fi

    local squad_uuids=$(echo "$response" | jq -r '.response.internalSquads[].uuid' 2>/dev/null)
    if [ -z "$squad_uuids" ]; then
        echo -e "${YELLOW}No squads found${NC}"
        return 0
    fi

    local valid_uuids=""
    while IFS= read -r uuid; do
        if [ -z "$uuid" ]; then
            continue
        fi
        if [[ $uuid =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; then
            valid_uuids+="$uuid\n"
        else
            echo -e "${RED}Invalid UUID format: $uuid${NC}"
        fi
    done <<< "$squad_uuids"

    if [ -z "$valid_uuids" ]; then
        echo -e "${YELLOW}No valid squads found${NC}"
        return 0
    fi

    echo -e "$valid_uuids" | sed '/^$/d'
    return 0
}

update_squad() {
    local domain_url=$1
    local token=$2
    local squad_uuid=$3
    local inbound_uuid=$4

    if [[ ! $squad_uuid =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; then
        echo -e "${RED}Invalid squad UUID: $squad_uuid${NC}"
        return 1
    fi

    if [[ ! $inbound_uuid =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; then
        echo -e "${RED}Invalid inbound UUID: $inbound_uuid${NC}"
        return 1
    fi

    local squad_response=$(make_api_request "GET" "http://$domain_url/api/internal-squads" "$token")
    if [ -z "$squad_response" ] || ! echo "$squad_response" | jq -e '.response.internalSquads' > /dev/null 2>&1; then
        echo -e "${RED}Failed to get squad: $squad_response${NC}"
        return 1
    fi

    local existing_inbounds=$(echo "$squad_response" | jq -r --arg uuid "$squad_uuid" '.response.internalSquads[] | select(.uuid == $uuid) | .inbounds[].uuid' 2>/dev/null)
    if [ -z "$existing_inbounds" ]; then
        existing_inbounds="[]"
    else
        existing_inbounds=$(echo "$existing_inbounds" | jq -R . | jq -s .)
    fi

    local inbounds_array=$(jq -n --argjson existing "$existing_inbounds" --arg new "$inbound_uuid" '$existing + [$new] | unique')

    local request_body=$(jq -n --arg uuid "$squad_uuid" --argjson inbounds "$inbounds_array" '{
        uuid: $uuid,
        inbounds: $inbounds
    }')

    local response=$(make_api_request "PATCH" "http://$domain_url/api/internal-squads" "$token" "$request_body")
    if [ -z "$response" ] || ! echo "$response" | jq -e '.response.uuid' > /dev/null 2>&1; then
        echo -e "${RED}Failed to update squad: $response${NC}"
        return 1
    fi

    return 0
}

#===============================
# TEMPLATE MANAGEMENT FUNCTIONS
#===============================

randomhtml() {
    local template_source="$1"

    cd /opt/ || { echo "Error unpacking archive"; exit 1; }

    rm -f main.zip 2>/dev/null
    rm -rf simple-web-templates-main/ 2>/dev/null

    echo -e "${GRAY}  ${ARROW}${NC} Installing random template for camouflage site"
    echo -e "${GRAY}  ${ARROW}${NC} Downloading and extracting template"

    template_urls=(
        "https://github.com/supermegaelf/simple-web-templates/archive/refs/heads/main.zip"
    )

    selected_url=${template_urls[0]}

    while ! wget -q --timeout=30 --tries=10 --retry-connrefused "$selected_url"; do
        echo "Download failed, retrying..."
        sleep 3
    done

    unzip -o main.zip &>/dev/null || { echo "Error unpacking archive"; exit 1; }
    rm -f main.zip

    cd simple-web-templates-main/ || { echo "Error unpacking archive"; exit 1; }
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
            mkdir -p "/var/www/html/" || { echo "Failed to create /var/www/html/"; exit 1; }
        fi
        rm -rf /var/www/html/*
        cp -a "${RandomHTML}"/. "/var/www/html/"
        echo -e "${GRAY}  ${ARROW}${NC} Template copied to /var/www/html/"
    else
        echo "Error unpacking archive" && exit 1
    fi

    if ! find "/var/www/html" -type f -name "*.html" -exec grep -q "$random_meta_name" {} \; 2>/dev/null; then
        echo -e "${RED}Failed to modify HTML files${NC}"
        return 1
    fi

    cd /opt/
    rm -rf simple-web-templates-main/
}

#==============================
# PANEL INSTALLATION FUNCTIONS
#==============================

create_panel() {
    source /opt/remnawave/remnawave-vars.sh
    
    mkdir -p /opt/remnawave && cd /opt/remnawave

    check_domain "$PANEL_DOMAIN" true true
    local panel_check_result=$?
    if [ $panel_check_result -eq 2 ]; then
        echo -e "${RED}Installation aborted by user${NC}"
        exit 1
    fi

    check_domain "$SUB_DOMAIN" true true
    local sub_check_result=$?
    if [ $sub_check_result -eq 2 ]; then
        echo -e "${RED}Installation aborted by user${NC}"
        exit 1
    fi

    if [ "$PANEL_DOMAIN" = "$SUB_DOMAIN" ] || [ "$PANEL_DOMAIN" = "$SELFSTEAL_DOMAIN" ] || [ "$SUB_DOMAIN" = "$SELFSTEAL_DOMAIN" ]; then
        echo -e "${RED}Error: All domains (panel, subscription, and node) must be unique.${NC}"
        exit 1
    fi

    local PANEL_BASE_DOMAIN=$(extract_domain "$PANEL_DOMAIN")
    local SUB_BASE_DOMAIN=$(extract_domain "$SUB_DOMAIN")

    declare -A unique_domains
    unique_domains["$PANEL_BASE_DOMAIN"]=1
    unique_domains["$SUB_BASE_DOMAIN"]=1

    declare -A domains_to_check
    domains_to_check["$PANEL_DOMAIN"]=1
    domains_to_check["$SUB_DOMAIN"]=1
    handle_certificates domains_to_check "$CERT_METHOD" "$LETSENCRYPT_EMAIL"

    PANEL_CERT_DOMAIN=$(extract_domain "$PANEL_DOMAIN")
    SUB_CERT_DOMAIN=$(extract_domain "$SUB_DOMAIN")

    cat > .env <<EOL
### APP ###
APP_PORT=3000
METRICS_PORT=3001

### API ###
# Possible values: max (start instances on all cores), number (start instances on number of cores), -1 (start instances on all cores - 1)
# !!! Do not set this value more than physical cores count in your machine !!!
# Review documentation: https://remna.st/docs/install/environment-variables#scaling-api
API_INSTANCES=1

### DATABASE ###
# FORMAT: postgresql://{user}:{password}@{host}:{port}/{database}
DATABASE_URL="postgresql://remnawave:$POSTGRES_PASSWORD@remnawave-db:5432/remnawave"

### REDIS ###
REDIS_SOCKET=/var/run/valkey/valkey.sock

### JWT ###
APP_SECRET=$APP_SECRET
JWT_API_TOKENS_SECRET=$JWT_API_TOKENS_SECRET

# Set the session idle timeout in the panel to avoid daily logins.
# Value in hours: 12–168
JWT_AUTH_LIFETIME=168

### TELEGRAM NOTIFICATIONS ###
IS_TELEGRAM_NOTIFICATIONS_ENABLED=false
TELEGRAM_BOT_TOKEN=change_me
TELEGRAM_NOTIFY_USERS=change_me
TELEGRAM_NOTIFY_NODES=change_me
TELEGRAM_NOTIFY_CRM=change_me
TELEGRAM_NOTIFY_SERVICE=change_me
TELEGRAM_NOTIFY_TBLOCKER=change_me

### Telegram Oauth (Login with Telegram)
### Docs https://remna.st/docs/features/telegram-oauth
### true/false
TELEGRAM_OAUTH_ENABLED=false
### Array of Admin Chat Ids. These ids will be allowed to login.
TELEGRAM_OAUTH_ADMIN_IDS=[123, 321]

# Enable Github OAuth2, possible values: true, false
OAUTH2_GITHUB_ENABLED=false
# Github client ID, you can get it from Github application settings
OAUTH2_GITHUB_CLIENT_ID="REPLACE_WITH_YOUR_CLIENT_ID"
# Github client secret, you can get it from Github application settings
OAUTH2_GITHUB_CLIENT_SECRET="REPLACE_WITH_YOUR_CLIENT_SECRET"
# List of allowed emails, separated by commas
OAUTH2_GITHUB_ALLOWED_EMAILS=["admin@example.com", "user@example.com"]

# Enable PocketID OAuth2, possible values: true, false
OAUTH2_POCKETID_ENABLED=false
# PocketID Client ID, you can get it from OIDC Client settings
OAUTH2_POCKETID_CLIENT_ID="REPLACE_WITH_YOUR_CLIENT_ID"
# PocketID Client Secret, you can get it from OIDC Client settings
OAUTH2_POCKETID_CLIENT_SECRET="REPLACE_WITH_YOUR_CLIENT_SECRET"
# Plain domain where PocketID is hosted, do not place any paths here. Just plain domain.
OAUTH2_POCKETID_PLAIN_DOMAIN="pocketid.domain.com"
# List of allowed emails, separated by commas
OAUTH2_POCKETID_ALLOWED_EMAILS=["admin@example.com", "user@example.com"]

# Enable Yandex OAuth2, possible values: true, false
OAUTH2_YANDEX_ENABLED=false
# Yandex Client ID, you can get it from OIDC Client settings
OAUTH2_YANDEX_CLIENT_ID="REPLACE_WITH_YOUR_CLIENT_ID"
# Yandex Client Secret, you can get it from OIDC Client settings
OAUTH2_YANDEX_CLIENT_SECRET="REPLACE_WITH_YOUR_CLIENT_SECRET"
# List of allowed emails, separated by commas
OAUTH2_YANDEX_ALLOWED_EMAILS=["admin@example.com", "user@example.com"]

### FRONT_END ###
# Used by CORS, you can leave it as * or place your domain there
FRONT_END_DOMAIN=$PANEL_DOMAIN
# PANEL_DOMAIN=panel.domain.com

### SUBSCRIPTION PUBLIC DOMAIN ###
### DOMAIN, WITHOUT HTTP/HTTPS, DO NOT ADD / AT THE END ###
### Used in "profile-web-page-url" response header and in UI/API ###
### Review documentation: https://remna.st/docs/install/environment-variables#domains
SUB_PUBLIC_DOMAIN=$SUB_DOMAIN/sub

### If CUSTOM_SUB_PREFIX is set in @remnawave/subscription-page, append the same path to SUB_PUBLIC_DOMAIN. Example: SUB_PUBLIC_DOMAIN=sub-page.example.com/sub ###

### SWAGGER ###
SWAGGER_PATH=/docs
SCALAR_PATH=/scalar
IS_DOCS_ENABLED=true

### PROMETHEUS ###
### Metrics are available at /api/metrics
METRICS_USER=$METRICS_USER
METRICS_PASS=$METRICS_PASS

### WEBHOOK ###
WEBHOOK_ENABLED=true
### Only https:// is allowed
WEBHOOK_URL=http://bot:8777/notify_user
### This secret is used to sign the webhook payload, must be exact 64 characters. Only a-z, 0-9, A-Z are allowed.
WEBHOOK_SECRET_HEADER=$WEBHOOK_SECRET_HEADER

### HWID DEVICE DETECTION AND LIMITATION ###
# Don't enable this if you don't know what you are doing.
# Review documentation before enabling this feature.
# https://remna.st/docs/features/hwid-device-limit/
HWID_DEVICE_LIMIT_ENABLED=false
HWID_FALLBACK_DEVICE_LIMIT=5
HWID_MAX_DEVICES_ANNOUNCE="You have reached the maximum number of devices for your subscription."

### Bandwidth usage reached notifications
BANDWIDTH_USAGE_NOTIFICATIONS_ENABLED=true
# Only in ASC order (example: [60, 80]), must be valid array of integer(min: 25, max: 95) numbers. No more than 5 values.
BANDWIDTH_USAGE_NOTIFICATIONS_THRESHOLD=[50, 75]

### Expiration notifications
EXPIRATION_NOTIFICATIONS_ENABLED=true
EXPIRATION_NOTIFICATIONS=[-72,-48,-24]

### Not connected users notifications
NOT_CONNECTED_USERS_NOTIFICATIONS_ENABLED=true
NOT_CONNECTED_USERS_NOTIFICATIONS_AFTER_HOURS=[1]

### CLOUDFLARE ###
# USED ONLY FOR docker-compose-prod-with-cf.yml
# NOT USED BY THE APP ITSELF
CLOUDFLARE_TOKEN=ey...

### Database ###
### For Postgres Docker container ###
# NOT USED BY THE APP ITSELF
POSTGRES_USER=remnawave
POSTGRES_PASSWORD=$POSTGRES_PASSWORD
POSTGRES_DB=remnawave

### SUBSCRIPTION PAGE ###
### For remnawave-subscription-page container ###
# NOT USED BY THE APP ITSELF
SUBSCRIPTION_APP_PORT=3010
SUBSCRIPTION_REMNAWAVE_PANEL_URL=http://remnawave:3000
SUBSCRIPTION_META_TITLE=Remnawave Subscription
SUBSCRIPTION_META_DESCRIPTION=Subscription page description
SUBSCRIPTION_MARZBAN_LEGACY_LINK_ENABLED=false
SUBSCRIPTION_MARZBAN_LEGACY_SECRET_KEY=
SUBSCRIPTION_REMNAWAVE_API_TOKEN=
SUBSCRIPTION_CUSTOM_SUB_PREFIX=sub
EOL

    cat > docker-compose.yml <<EOF
services:
  remnawave-db:
    image: postgres:${POSTGRES_VERSION}
    container_name: 'remnawave-db'
    hostname: remnawave-db
    restart: always
    env_file:
      - .env
    environment:
      - POSTGRES_USER=\${POSTGRES_USER}
      - POSTGRES_PASSWORD=\${POSTGRES_PASSWORD}
      - POSTGRES_DB=\${POSTGRES_DB}
      - TZ=UTC
    ports:
      - '127.0.0.1:6767:5432'
    volumes:
      - remnawave-db-data:/var/lib/postgresql/data
    networks:
      - remnawave-network
    healthcheck:
      test: ['CMD-SHELL', 'pg_isready -U \$\${POSTGRES_USER} -d \$\${POSTGRES_DB}']
      interval: 3s
      timeout: 10s
      retries: 3
    logging:
      driver: 'json-file'
      options:
        max-size: '30m'
        max-file: '5'

  remnawave:
    image: remnawave/backend:${PANEL_VERSION}
    container_name: remnawave
    hostname: remnawave
    restart: always
    env_file:
      - .env
    ports:
      - '127.0.0.1:3000:3000'
    volumes:
      - valkey-socket:/var/run/valkey
    networks:
      - remnawave-network
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:3001/health"]
      interval: 10s
      timeout: 5s
      retries: 20
      start_period: 20s
    depends_on:
      remnawave-db:
        condition: service_healthy
      remnawave-redis:
        condition: service_healthy
    logging:
      driver: 'json-file'
      options:
        max-size: '30m'
        max-file: '5'

  remnawave-redis:
    image: valkey/valkey:9
    container_name: remnawave-redis
    hostname: remnawave-redis
    restart: always
    command: ['--save', '', '--appendonly', 'no', '--unixsocket', '/var/run/valkey/valkey.sock', '--unixsocketperm', '777']
    networks:
      - remnawave-network
    volumes:
      - valkey-socket:/var/run/valkey
    healthcheck:
      test: ['CMD', 'valkey-cli', '-s', '/var/run/valkey/valkey.sock', 'ping']
      interval: 3s
      timeout: 10s
      retries: 3
    logging:
      driver: 'json-file'
      options:
        max-size: '30m'
        max-file: '5'

  remnawave-nginx:
    image: nginx:1.28
    container_name: remnawave-nginx
    hostname: remnawave-nginx
    restart: always
    volumes:
      - ./nginx.conf:/etc/nginx/conf.d/default.conf:ro
      - /etc/letsencrypt/live/${PANEL_CERT_DOMAIN}/fullchain.pem:/etc/nginx/ssl/${PANEL_CERT_DOMAIN}/fullchain.pem:ro
      - /etc/letsencrypt/live/${PANEL_CERT_DOMAIN}/privkey.pem:/etc/nginx/ssl/${PANEL_CERT_DOMAIN}/privkey.pem:ro
      - /etc/letsencrypt/live/${SUB_CERT_DOMAIN}/fullchain.pem:/etc/nginx/ssl/${SUB_CERT_DOMAIN}/fullchain.pem:ro
      - /etc/letsencrypt/live/${SUB_CERT_DOMAIN}/privkey.pem:/etc/nginx/ssl/${SUB_CERT_DOMAIN}/privkey.pem:ro
      - ./media:/var/www/media:ro
    network_mode: host
    depends_on:
      - remnawave
      - remnawave-subscription-page
    logging:
      driver: 'json-file'
      options:
        max-size: '30m'
        max-file: '5'

  remnawave-subscription-page:
    image: remnawave/subscription-page:${SUBSCRIPTION_PAGE_VERSION}
    container_name: remnawave-subscription-page
    hostname: remnawave-subscription-page
    restart: always
    environment:
      - APP_PORT=\${SUBSCRIPTION_APP_PORT}
      - REMNAWAVE_PANEL_URL=\${SUBSCRIPTION_REMNAWAVE_PANEL_URL}
      - META_TITLE=\${SUBSCRIPTION_META_TITLE}
      - META_DESCRIPTION=\${SUBSCRIPTION_META_DESCRIPTION}
      - MARZBAN_LEGACY_LINK_ENABLED=\${SUBSCRIPTION_MARZBAN_LEGACY_LINK_ENABLED}
      - MARZBAN_LEGACY_SECRET_KEY=\${SUBSCRIPTION_MARZBAN_LEGACY_SECRET_KEY}
      - REMNAWAVE_API_TOKEN=\${SUBSCRIPTION_REMNAWAVE_API_TOKEN}
      - CUSTOM_SUB_PREFIX=\${SUBSCRIPTION_CUSTOM_SUB_PREFIX}
    ports:
      - '127.0.0.1:3010:3010'
    networks:
      - remnawave-network
    volumes:
      - ./index.html:/opt/app/frontend/index.html
      - ./assets:/opt/app/frontend/assets
    depends_on:
      remnawave:
        condition: service_healthy
    logging:
      driver: 'json-file'
      options:
        max-size: '30m'
        max-file: '5'

networks:
  remnawave-network:
    name: remnawave-network
    driver: bridge
    external: false

volumes:
  remnawave-db-data:
    driver: local
    external: false
    name: remnawave-db-data
  valkey-socket:
EOF
}

start_panel_services() {
    sleep 1

    echo -e "${CYAN}${INFO}${NC} Setting up Remnawave infrastructure..."

echo -e "${GRAY}  ${ARROW}${NC} Downloading custom sub page"
wget -O /opt/remnawave/index.html https://raw.githubusercontent.com/supermegaelf/rm-files/main/pages/sub/index.html > /dev/null 2>&1 \
    || echo -e "${YELLOW}${WARNING}${NC} Failed to download index.html"

echo -e "${GRAY}  ${ARROW}${NC} Downloading sub page media"
mkdir -p /opt/remnawave/media
for f in 01-appstore-profile.png 02-account.png 03-country-row.png 04-kazakhstan.png 05-continue.png 06-terms.png 07-payment-none.png happ-instrukciya-720x1280-web.mp4; do
    wget -O "/opt/remnawave/media/$f" "https://raw.githubusercontent.com/supermegaelf/rm-files/main/pages/sub/media/$f" > /dev/null 2>&1 \
        || echo -e "${YELLOW}${WARNING}${NC} Failed to download $f"
done

    echo -e "${GRAY}  ${ARROW}${NC} Configuring SSL and proxy settings"
    cat > /opt/remnawave/nginx.conf <<EOL
upstream remnawave {
    server 127.0.0.1:3000;
}

upstream json {
    server 127.0.0.1:3010;
}

map \$http_upgrade \$connection_upgrade {
    default upgrade;
    ""      close;
}

map \$http_cookie \$auth_cookie {
    default 0;
    "~*${cookies_random1}=${cookies_random2}" 1;
}

map \$arg_${cookies_random1} \$auth_query {
    default 0;
    "${cookies_random2}" 1;
}

map "\$auth_cookie\$auth_query" \$authorized {
    "~1" 1;
    default 0;
}

map \$arg_${cookies_random1} \$set_cookie_header {
    "${cookies_random2}" "${cookies_random1}=${cookies_random2}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=31536000";
    default "";
}

ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519:prime256v1:secp384r1;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-CHACHA20-POLY1305;
ssl_prefer_server_ciphers on;
ssl_session_timeout 1d;
ssl_session_cache shared:MozSSL:10m;
ssl_session_tickets off;

resolver 1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 208.67.222.222 208.67.220.220 valid=60s;
resolver_timeout 2s;

server {
    server_name $PANEL_DOMAIN;
    listen 443 ssl;
    http2 on;

    ssl_certificate "/etc/nginx/ssl/$PANEL_CERT_DOMAIN/fullchain.pem";
    ssl_certificate_key "/etc/nginx/ssl/$PANEL_CERT_DOMAIN/privkey.pem";
    ssl_trusted_certificate "/etc/nginx/ssl/$PANEL_CERT_DOMAIN/fullchain.pem";

    gzip on;
    gzip_vary on;
    gzip_proxied any;
    gzip_comp_level 6;
    gzip_buffers 16 8k;
    gzip_http_version 1.1;
    gzip_min_length 256;
    gzip_types
        application/atom+xml
        application/geo+json
        application/javascript
        application/x-javascript
        application/json
        application/ld+json
        application/manifest+json
        application/rdf+xml
        application/rss+xml
        application/xhtml+xml
        application/xml
        font/eot
        font/otf
        font/ttf
        image/svg+xml
        text/css
        text/javascript
        text/plain
        text/xml;

    add_header Set-Cookie \$set_cookie_header;

    location /api/ {
        proxy_http_version 1.1;
        proxy_pass http://remnawave;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header X-Forwarded-Host \$host;
        proxy_set_header X-Forwarded-Port \$server_port;
        proxy_connect_timeout 60s;
        proxy_send_timeout 60s;
        proxy_read_timeout 60s;
        proxy_buffering on;
        proxy_buffer_size 16k;
        proxy_buffers 4 32k;
        proxy_busy_buffers_size 64k;
    }

    location / {
        if (\$authorized = 0) {
            return 444;
        }
        proxy_http_version 1.1;
        proxy_pass http://remnawave;
        proxy_set_header Host \$host;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header X-Forwarded-Host \$host;
        proxy_set_header X-Forwarded-Port \$server_port;
        proxy_connect_timeout 60s;
        proxy_send_timeout 60s;
        proxy_read_timeout 60s;
        proxy_buffering on;
        proxy_buffer_size 16k;
        proxy_buffers 4 32k;
        proxy_busy_buffers_size 64k;
    }
}

server {
    server_name $SUB_DOMAIN;
    listen 443 ssl;
    http2 on;

    ssl_certificate "/etc/nginx/ssl/$SUB_CERT_DOMAIN/fullchain.pem";
    ssl_certificate_key "/etc/nginx/ssl/$SUB_CERT_DOMAIN/privkey.pem";
    ssl_trusted_certificate "/etc/nginx/ssl/$SUB_CERT_DOMAIN/fullchain.pem";

    gzip on;
    gzip_vary on;
    gzip_proxied any;
    gzip_comp_level 6;
    gzip_buffers 16 8k;
    gzip_http_version 1.1;
    gzip_min_length 256;
    gzip_types
        application/atom+xml
        application/geo+json
        application/javascript
        application/x-javascript
        application/json
        application/ld+json
        application/manifest+json
        application/rdf+xml
        application/rss+xml
        application/xhtml+xml
        application/xml
        font/eot
        font/otf
        font/ttf
        image/svg+xml
        text/css
        text/javascript
        text/plain
        text/xml;

    location /sub {
        proxy_hide_header X-Frame-Options;
        proxy_http_version 1.1;
        proxy_pass http://127.0.0.1:3010;
        proxy_set_header Host \$host;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-Ssl on;
        proxy_set_header X-Forwarded-Host \$host;
        proxy_set_header X-Forwarded-Port \$server_port;
        proxy_set_header X-Forwarded-Scheme https;
        proxy_connect_timeout 60s;
        proxy_send_timeout 60s;
        proxy_read_timeout 60s;
        proxy_buffering on;
        proxy_buffer_size 16k;
        proxy_buffers 4 32k;
        proxy_busy_buffers_size 64k;
        proxy_intercept_errors on;
        error_page 400 404 500 502 @redirect;
    }

    location /media/ {
        alias /var/www/media/;
    }

    location @redirect {
        return 404;
    }
}

server {
    listen 443 ssl default_server;
    server_name _;
    ssl_reject_handshake on;
}
EOL

    echo -e "${GRAY}  ${ARROW}${NC} Starting Docker containers"
    cd /opt/remnawave
    if ! docker_compose_up; then
        echo -e "${RED}${CROSS}${NC} Failed to start Docker containers:"
        cat /tmp/.compose.log
        exit 1
    fi
    echo -e "${GREEN}${CHECK}${NC} Infrastructure set up successfully"
    echo
    echo -e "${CYAN}${INFO}${NC} Setting up Remnawave panel..."
    echo -e "${GRAY}  ${ARROW}${NC} Waiting for containers to start"
    sleep 20

    local domain_url="127.0.0.1:3000"
    echo -e "${GRAY}  ${ARROW}${NC} Checking containers availability"
    until curl -s "http://$domain_url/api/auth/register" \
        --header 'X-Forwarded-For: 127.0.0.1' \
        --header 'X-Forwarded-Proto: https' \
        > /dev/null; do
        echo -e "${GRAY}  ${ARROW}${NC} Containers are not ready, waiting..."
        sleep 5
    done

    echo -e "${GRAY}  ${ARROW}${NC} Registering admin user"
    local token=$(register_remnawave "$domain_url" "$SUPERADMIN_USERNAME" "$SUPERADMIN_PASSWORD")

    echo -e "${GRAY}  ${ARROW}${NC} Generating x25519 keys"
    local private_key=$(generate_xray_keys "$domain_url" "$token")

    delete_config_profile "$domain_url" "$token"

    echo -e "${GRAY}  ${ARROW}${NC} Creating config profile"
    read config_profile_uuid inbound_uuid <<< $(create_config_profile "$domain_url" "$token" "StealConfig" "$SELFSTEAL_DOMAIN" "$private_key")

    echo -e "${GRAY}  ${ARROW}${NC} Creating node configuration"
    create_node_api "$domain_url" "$token" "$config_profile_uuid" "$inbound_uuid" "$SELFSTEAL_DOMAIN" "$NODE_NAME"

    echo -e "${GRAY}  ${ARROW}${NC} Setting up host configuration"
    create_host "$domain_url" "$token" "$inbound_uuid" "$SELFSTEAL_DOMAIN" "$config_profile_uuid" "$HOST_REMARK"

    echo -e "${GRAY}  ${ARROW}${NC} Configuring default squad"
    local squad_uuid=$(get_default_squad "$domain_url" "$token")
    update_squad "$domain_url" "$token" "$squad_uuid" "$inbound_uuid"
    
    echo -e "${GRAY}  ${ARROW}${NC} Creating bot API token"
    local bot_token=$(create_bot_token "$domain_url" "$token")
    if [ -n "$bot_token" ]; then
        echo "" >> /opt/remnawave/remnawave-vars.sh
        echo "# API Token for Bot" >> /opt/remnawave/remnawave-vars.sh
        echo "export REMNAWAVE_TOKEN=\"$bot_token\"" >> /opt/remnawave/remnawave-vars.sh
        
        echo -e "${GRAY}  ${ARROW}${NC} Adding API token to .env file"
        local escaped_token=$(printf '%s\n' "$bot_token" | sed -e 's/[\/&]/\\&/g')
        sed -i "s|^SUBSCRIPTION_REMNAWAVE_API_TOKEN=.*|SUBSCRIPTION_REMNAWAVE_API_TOKEN=$escaped_token|" /opt/remnawave/.env
        
        echo -e "${GRAY}  ${ARROW}${NC} Recreating subscription page container"
        cd /opt/remnawave
        if ! docker compose up -d --force-recreate remnawave-subscription-page > /tmp/.compose.log 2>&1; then
            echo -e "${RED}${CROSS}${NC} Failed to recreate subscription page container:"
            cat /tmp/.compose.log
            exit 1
        fi

        
        echo -e "${GREEN}${CHECK}${NC} Remnawave panel configured successfully"
    else
        echo -e "${RED}${CROSS}${NC} Remnawave panel configuration failed"
    fi
}

#=====================================
# NODE PANEL INTEGRATION FUNCTIONS
#=====================================

make_panel_api_request() {
    local method=$1
    local path=$2
    local data=${3:-}

    if [ -n "$data" ]; then
        curl -s -X "$method" "${PANEL_NODE_URL}${path}" \
            -H "Authorization: Bearer $PANEL_NODE_TOKEN" \
            -H "Content-Type: application/json" \
            -H "X-Remnawave-Client-Type: browser" \
            -d "$data"
    else
        curl -s -X "$method" "${PANEL_NODE_URL}${path}" \
            -H "Authorization: Bearer $PANEL_NODE_TOKEN" \
            -H "Content-Type: application/json" \
            -H "X-Remnawave-Client-Type: browser"
    fi
}

fetch_stealconfig_from_panel() {
    echo -e "${CYAN}${INFO}${NC} Fetching StealConfig profile from panel..."

    echo -e "${GRAY}  ${ARROW}${NC} Fetching config profiles"
    local profiles_response
    profiles_response=$(make_panel_api_request GET "/api/config-profiles")

    if [ -z "$profiles_response" ] || ! echo "$profiles_response" | jq -e '.' > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} No response from panel API — check domain and token"
        exit 1
    fi

    local api_error
    api_error=$(echo "$profiles_response" | jq -r '.message // empty')
    if [ -n "$api_error" ]; then
        echo -e "${RED}${CROSS}${NC} Panel API error: $api_error"
        exit 1
    fi

    STEALCONFIG_UUID=$(echo "$profiles_response" | jq -r '(.response.configProfiles // [])[] | select(.name == "StealConfig") | .uuid')
    STEALCONFIG_CONFIG=$(echo "$profiles_response" | jq -c '(.response.configProfiles // [])[] | select(.name == "StealConfig") | .config')
    STEALCONFIG_INBOUND_UUID=$(echo "$profiles_response" | jq -r '(.response.configProfiles // [])[] | select(.name == "StealConfig") | .inbounds[0].uuid')

    if [ -z "$STEALCONFIG_UUID" ] || [ "$STEALCONFIG_UUID" = "null" ]; then
        echo -e "${RED}${CROSS}${NC} StealConfig profile not found in panel"
        exit 1
    fi

    echo -e "${GREEN}${CHECK}${NC} StealConfig profile fetched"
}

create_node_in_panel() {
    echo -e "${CYAN}${INFO}${NC} Creating node in panel..."

    echo -e "${GRAY}  ${ARROW}${NC} Sending request to panel"
    local node_data
    node_data=$(jq -n \
        --arg name "$NODE_NAME" \
        --arg address "$SELFSTEAL_DOMAIN" \
        --arg profile_uuid "$STEALCONFIG_UUID" \
        --arg inbound_uuid "$STEALCONFIG_INBOUND_UUID" \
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
            excludedInbounds: [],
            countryCode: "XX",
            consumptionMultiplier: 1.0
        }')

    local node_response
    node_response=$(make_panel_api_request POST "/api/nodes" "$node_data")

    NODE_UUID=$(echo "$node_response" | jq -r '.response.uuid')

    if [ -z "$NODE_UUID" ] || [ "$NODE_UUID" = "null" ]; then
        local error_code
        error_code=$(echo "$node_response" | jq -r '.errorCode // empty')
        if [ "$error_code" = "A033" ]; then
            local nodes_response
            nodes_response=$(make_panel_api_request GET "/api/nodes")
            NODE_UUID=$(echo "$nodes_response" | jq -r --arg name "$NODE_NAME" '.response[] | select(.name == $name) | .uuid')
            if [ -z "$NODE_UUID" ] || [ "$NODE_UUID" = "null" ]; then
                echo -e "${RED}${CROSS}${NC} Failed to find existing node '$NODE_NAME'"
                exit 1
            fi
            echo -e "${GREEN}${CHECK}${NC} Node created"
        else
            echo -e "${RED}${CROSS}${NC} Failed to create node: $node_response"
            exit 1
        fi
    else
        echo -e "${GREEN}${CHECK}${NC} Node created"
    fi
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
    read confirm
    confirm=$(printf '%s' "$confirm" | tr -cd 'a-zA-Z')

    if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
        echo -e "${RED}${CROSS}${NC} Installation aborted by user"
        exit 1
    fi
}

create_node_host_in_panel() {
    echo -e "${CYAN}${INFO}${NC} Creating host in panel..."

    local hosts_response
    hosts_response=$(make_panel_api_request GET "/api/hosts")
    local existing_uuid
    existing_uuid=$(echo "$hosts_response" | jq -r --arg addr "$SELFSTEAL_DOMAIN" '(.response // [])[] | select(.address == $addr) | .uuid' | head -n 1)
    if [ -n "$existing_uuid" ] && [ "$existing_uuid" != "null" ]; then
        echo -e "${GREEN}${CHECK}${NC} Host created"
        return 0
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Building host config"
    local host_data
    host_data=$(jq -n \
        --arg remark "$HOST_REMARK" \
        --arg address "$SELFSTEAL_DOMAIN" \
        --arg profile_uuid "$STEALCONFIG_UUID" \
        --arg inbound_uuid "$STEALCONFIG_INBOUND_UUID" \
        '{
            remark: $remark,
            address: $address,
            port: 443,
            sni: $address,
            fingerprint: "firefox",
            allowInsecure: false,
            isDisabled: false,
            inbound: {
                configProfileUuid: $profile_uuid,
                configProfileInboundUuid: $inbound_uuid
            }
        }')

    echo -e "${GRAY}  ${ARROW}${NC} Sending request to panel"
    local host_response
    host_response=$(make_panel_api_request POST "/api/hosts" "$host_data")

    if ! echo "$host_response" | jq -e '.response.uuid' > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to create host: $host_response"
        exit 1
    fi

    echo -e "${GREEN}${CHECK}${NC} Host created"
}

update_stealconfig_servernames_for_node() {
    echo -e "${CYAN}${INFO}${NC} Updating StealConfig server names..."

    if echo "$STEALCONFIG_CONFIG" | jq -e \
        --arg domain "$SELFSTEAL_DOMAIN" \
        '.inbounds[0].streamSettings.realitySettings.serverNames | contains([$domain])' > /dev/null 2>&1; then
        echo -e "${GRAY}  ${ARROW}${NC} Domain already present in StealConfig"
        echo -e "${GREEN}${CHECK}${NC} StealConfig unchanged"
        return 0
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Adding domain to server names"
    local updated_config
    updated_config=$(echo "$STEALCONFIG_CONFIG" | jq -c \
        --arg domain "$SELFSTEAL_DOMAIN" \
        '.inbounds[0].streamSettings.realitySettings.serverNames += [$domain]')

    local patch_data
    patch_data=$(jq -n \
        --arg uuid "$STEALCONFIG_UUID" \
        --argjson config "$updated_config" \
        '{ uuid: $uuid, config: $config }')

    echo -e "${GRAY}  ${ARROW}${NC} Sending request to panel"
    local patch_response
    patch_response=$(make_panel_api_request PATCH "/api/config-profiles" "$patch_data")

    if ! echo "$patch_response" | jq -e '.response.uuid' > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to update StealConfig: $patch_response"
        exit 1
    fi

    echo -e "${GREEN}${CHECK}${NC} StealConfig updated"
}

#=============================
# NODE INSTALLATION FUNCTIONS
#=============================

create_node() {
    mkdir -p /opt/remnanode && cd /opt/remnanode

    check_domain "$SELFSTEAL_DOMAIN" true false
    local domain_check_result=$?
    if [ $domain_check_result -eq 2 ]; then
        echo -e "${RED}Installation aborted by user${NC}"
        exit 1
    fi

    cat > .env-node <<EOL
### APP ###
NODE_PORT=2222

### XRAY ###
SECRET_KEY=$(echo -e "$CERTIFICATE" | sed 's/\\n$//')
EOL

    local SELFSTEAL_BASE_DOMAIN=$(extract_domain "$SELFSTEAL_DOMAIN")
    declare -A unique_domains
    unique_domains["$SELFSTEAL_BASE_DOMAIN"]=1

    declare -A domains_to_check
    domains_to_check["$SELFSTEAL_DOMAIN"]=1
    handle_certificates domains_to_check "$CERT_METHOD" "$LETSENCRYPT_EMAIL" "/opt/remnanode"

    NODE_CERT_DOMAIN=$(extract_domain "$SELFSTEAL_DOMAIN")

    cat > docker-compose.yml <<EOF
services:
  remnawave-nginx:
    image: nginx:1.28
    container_name: remnawave-nginx
    hostname: remnawave-nginx
    restart: always
    ulimits:
      nofile:
        soft: 65535
        hard: 65535
    volumes:
      - ./nginx.conf:/etc/nginx/conf.d/default.conf:ro
      - /dev/shm:/dev/shm:rw
      - /var/www/html:/var/www/html:ro
      - /etc/letsencrypt/live/${NODE_CERT_DOMAIN}/fullchain.pem:/etc/nginx/ssl/${NODE_CERT_DOMAIN}/fullchain.pem:ro
      - /etc/letsencrypt/live/${NODE_CERT_DOMAIN}/privkey.pem:/etc/nginx/ssl/${NODE_CERT_DOMAIN}/privkey.pem:ro
    command: sh -c 'rm -f /dev/shm/nginx.sock && sed -ri "s/worker_connections[[:space:]]+[0-9]+;/worker_connections 16384;/" /etc/nginx/nginx.conf && nginx -g "daemon off;"'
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
    ulimits:
      nofile:
        soft: 1048576
        hard: 1048576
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
        echo -e "${CYAN}${INFO}${NC} Bridge server detected, skipping connection check"
    else
        echo -e "${CYAN}${INFO}${NC} Checking node connection..."
        local max_attempts=5
        local attempt=1
        local delay=15

        while [ $attempt -le $max_attempts ]; do
            echo -e "${GRAY}  ${ARROW}${NC} Attempt $attempt of $max_attempts"
            if curl -sk --max-time 10 "https://$SELFSTEAL_DOMAIN" | grep -qi "html"; then
                echo -e "${GREEN}${CHECK}${NC} Node connection established successfully"
                break
            else
                echo -e "${GRAY}  ${ARROW}${NC} Node unavailable on attempt $attempt"
                if [ $attempt -eq $max_attempts ]; then
                    echo -e "${RED}${CROSS}${NC} Node connection failed"
                    echo -e "${YELLOW}${WARNING}${NC} Check configuration or restart panel"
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
        echo -e "${YELLOW}${WARNING}${NC} Attempt $attempt failed, retrying in 10s..."
        sleep 10
        ((attempt++))
    done
}

#==========================
# NODE DELETE FUNCTIONS
#==========================

list_nodes_from_panel() {
    echo -e "${CYAN}${INFO}${NC} Fetching nodes from panel..."

    echo -e "${GRAY}  ${ARROW}${NC} Sending request to panel"
    local nodes_response
    nodes_response=$(make_panel_api_request GET "/api/nodes")

    NODE_COUNT=$(echo "$nodes_response" | jq '.response | length')

    if [ -z "$NODE_COUNT" ] || [ "$NODE_COUNT" = "null" ] || [ "$NODE_COUNT" -eq 0 ]; then
        echo -e "${RED}${CROSS}${NC} No nodes found in panel"
        exit 1
    fi

    NODE_LIST_JSON=$(echo "$nodes_response" | jq -c '.response')
    echo -e "${GREEN}${CHECK}${NC} Found $NODE_COUNT node(s)"
}

select_node_to_delete() {
    echo
    echo -e "${CYAN}Available nodes:${NC}"
    echo

    local i=1
    while IFS= read -r node; do
        local name
        name=$(echo "$node" | jq -r '.name')
        local address
        address=$(echo "$node" | jq -r '.address')
        echo -e "${GREEN}$i.${NC} $name ${GRAY}($address)${NC}"
        ((i++))
    done < <(echo "$NODE_LIST_JSON" | jq -c '.[]')

    echo
    echo -ne "${CYAN}Select node to delete (1-$NODE_COUNT): ${NC}"
    read NODE_SELECTION

    while ! [[ "$NODE_SELECTION" =~ ^[0-9]+$ ]] || [ "$NODE_SELECTION" -lt 1 ] || [ "$NODE_SELECTION" -gt "$NODE_COUNT" ]; do
        echo -e "${RED}${CROSS}${NC} Invalid selection. Enter a number between 1 and $NODE_COUNT."
        echo
        echo -ne "${CYAN}Select node to delete (1-$NODE_COUNT): ${NC}"
        read NODE_SELECTION
    done

    local selected_node
    selected_node=$(echo "$NODE_LIST_JSON" | jq -c ".[$(( NODE_SELECTION - 1 ))]")

    DELETE_NODE_UUID=$(echo "$selected_node" | jq -r '.uuid')
    DELETE_NODE_NAME=$(echo "$selected_node" | jq -r '.name')
    DELETE_NODE_ADDRESS=$(echo "$selected_node" | jq -r '.address')
}

delete_node_host_from_panel() {
    echo -e "${CYAN}${INFO}${NC} Removing host from panel..."

    echo -e "${GRAY}  ${ARROW}${NC} Fetching hosts list"
    local hosts_response
    hosts_response=$(make_panel_api_request GET "/api/hosts")

    local host_uuid
    host_uuid=$(echo "$hosts_response" | jq -r \
        --arg addr "$DELETE_NODE_ADDRESS" \
        '.response[] | select(.address == $addr) | .uuid' | head -n 1)

    if [ -z "$host_uuid" ] || [ "$host_uuid" = "null" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} No host found for this node, skipping"
        echo -e "${GREEN}${CHECK}${NC} Host step skipped"
        return 0
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Deleting host"
    local delete_response
    delete_response=$(make_panel_api_request DELETE "/api/hosts/$host_uuid")

    if echo "$delete_response" | jq -e '.response.isDeleted' > /dev/null 2>&1; then
        echo -e "${GREEN}${CHECK}${NC} Host removed"
    else
        echo -e "${YELLOW}${WARNING}${NC} Host delete response unexpected: $delete_response"
    fi
}

remove_domain_from_stealconfig() {
    echo -e "${CYAN}${INFO}${NC} Removing domain from StealConfig..."

    echo -e "${GRAY}  ${ARROW}${NC} Fetching config profiles"
    local profiles_response
    profiles_response=$(make_panel_api_request GET "/api/config-profiles")

    local sc_uuid
    sc_uuid=$(echo "$profiles_response" | jq -r '.response.configProfiles[] | select(.name == "StealConfig") | .uuid')
    local sc_config
    sc_config=$(echo "$profiles_response" | jq -c '.response.configProfiles[] | select(.name == "StealConfig") | .config')

    if [ -z "$sc_uuid" ] || [ "$sc_uuid" = "null" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} StealConfig profile not found, skipping"
        echo -e "${GREEN}${CHECK}${NC} StealConfig step skipped"
        return 0
    fi

    if ! echo "$sc_config" | jq -e \
        --arg domain "$DELETE_NODE_ADDRESS" \
        '.inbounds[0].streamSettings.realitySettings.serverNames | contains([$domain])' > /dev/null 2>&1; then
        echo -e "${GRAY}  ${ARROW}${NC} Domain not present in StealConfig, skipping"
        echo -e "${GREEN}${CHECK}${NC} StealConfig unchanged"
        return 0
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Removing domain from server names"
    local updated_config
    updated_config=$(echo "$sc_config" | jq -c \
        --arg domain "$DELETE_NODE_ADDRESS" \
        '.inbounds[0].streamSettings.realitySettings.serverNames -= [$domain]')

    local patch_data
    patch_data=$(jq -n \
        --arg uuid "$sc_uuid" \
        --argjson config "$updated_config" \
        '{ uuid: $uuid, config: $config }')

    echo -e "${GRAY}  ${ARROW}${NC} Sending request to panel"
    local patch_response
    patch_response=$(make_panel_api_request PATCH "/api/config-profiles" "$patch_data")

    if ! echo "$patch_response" | jq -e '.response.uuid' > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to update StealConfig: $patch_response"
        exit 1
    fi

    echo -e "${GREEN}${CHECK}${NC} StealConfig updated"
}

delete_node_from_panel() {
    echo -e "${CYAN}${INFO}${NC} Deleting node from panel..."

    echo -e "${GRAY}  ${ARROW}${NC} Sending delete request"
    local delete_response
    delete_response=$(make_panel_api_request DELETE "/api/nodes/$DELETE_NODE_UUID")

    if echo "$delete_response" | jq -e '.response.isDeleted' > /dev/null 2>&1; then
        echo -e "${GREEN}${CHECK}${NC} Node deleted from panel"
    else
        echo -e "${RED}${CROSS}${NC} Failed to delete node: $delete_response"
        exit 1
    fi
}

cleanup_node_server() {
    echo -e "${CYAN}${INFO}${NC} Cleaning up server..."

    if [ -f /opt/remnanode/docker-compose.yml ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Stopping Docker containers"
        (cd /opt/remnanode && docker compose down > /dev/null 2>&1 || true)
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Removing node directory"
    rm -rf /opt/remnanode

    echo -e "${GRAY}  ${ARROW}${NC} Removing UFW rules"
    ufw delete allow from "$PANEL_IP" to any port 2222 > /dev/null 2>&1 || true
    ufw delete allow 443/tcp > /dev/null 2>&1 || true
    ufw reload > /dev/null 2>&1 || true

    echo -e "${GREEN}${CHECK}${NC} Server cleanup complete"
}

delete_node() {
    set -e

    echo
    echo -e "${GREEN}Selecting node${NC}"
    echo -e "${GREEN}===============${NC}"
    echo

    list_nodes_from_panel
    select_node_to_delete

    echo
    echo -e "${YELLOW}${WARNING}${NC} You are about to delete node: ${WHITE}$DELETE_NODE_NAME${NC} ${GRAY}($DELETE_NODE_ADDRESS)${NC}"
    echo -e "${RED}This will remove the node from the panel and clean up this server.${NC}"
    echo
    echo -ne "${YELLOW}Are you sure? (y/n): ${NC}"
    read -r confirm
    confirm=$(printf '%s' "$confirm" | tr -cd 'a-zA-Z')
    if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
        echo -e "${YELLOW}${WARNING}${NC} Deletion cancelled"
        echo
        exit 0
    fi

    echo
    echo -e "${GREEN}Removing from panel${NC}"
    echo -e "${GREEN}===================${NC}"
    echo

    delete_node_host_from_panel
    echo
    remove_domain_from_stealconfig
    echo
    delete_node_from_panel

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

install_panel() {
    set -e

    INSTALL_DIR="/opt"
    APP_NAME="remnawave"
    APP_DIR="$INSTALL_DIR/$APP_NAME"
    ENV_FILE="$APP_DIR/.env"

    echo
    echo -e "${GREEN}Installing packages${NC}"
    echo -e "${GREEN}===================${NC}"
    echo

    install_system_packages

    echo
    echo -e "${GREEN}Preparing installation${NC}"
    echo -e "${GREEN}======================${NC}"
    echo

    move_variables_file

    echo
    echo -e "${GREEN}Installing panel${NC}"
    echo -e "${GREEN}================${NC}"
    echo

    create_panel
    start_panel_services

    echo
    echo -e "${PURPLE}========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Installation complete"
    echo -e "${PURPLE}========================${NC}"
    echo
    echo -e "${CYAN}Panel URL:${NC}"
    echo -e "${WHITE}https://${PANEL_DOMAIN}/auth/login?${cookies_random1}=${cookies_random2}${NC}"
    echo
    echo -e "${CYAN}Admin Credentials (${YELLOW}SAVE THESE${CYAN}):${NC}"
    echo -e "${WHITE}Username: $SUPERADMIN_USERNAME${NC}"
    echo -e "${WHITE}Password: $SUPERADMIN_PASSWORD${NC}"
    echo
    echo -e "${CYAN}Configuration File:${NC}"
    echo -e "${WHITE}Variables saved to: $APP_DIR/remnawave-vars.sh${NC}"
    echo
    echo -e "${CYAN}Useful Commands:${NC}"
    echo -e "${WHITE}• Check logs: cd /opt/remnawave && docker compose logs -f${NC}"
    echo -e "${WHITE}• Restart service: cd /opt/remnawave && docker compose restart${NC}"
    echo
}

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

    move_variables_file

    echo
    echo -e "${GREEN}Configuring panel${NC}"
    echo -e "${GREEN}=================${NC}"
    echo

    fetch_stealconfig_from_panel
    echo
    create_node_in_panel

    echo
    echo -e "${GREEN}Installing node${NC}"
    echo -e "${GREEN}===============${NC}"
    echo

    create_node

    echo
    echo -e "${GREEN}Configuring panel${NC}"
    echo -e "${GREEN}=================${NC}"
    echo

    create_node_host_in_panel
    echo
    update_stealconfig_servernames_for_node

    echo
    echo -e "${GREEN}Starting node${NC}"
    echo -e "${GREEN}=============${NC}"
    echo

    start_node_services
    save_node_credentials

    echo
    echo -e "${PURPLE}========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Installation complete"
    echo -e "${PURPLE}========================${NC}"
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
    log_entry
    check_root
    check_os

    show_main_menu
    read INSTALL_TYPE
    
    case $INSTALL_TYPE in
        1)
            echo
            echo -e "${PURPLE}===================${NC}"
            echo -e "${WHITE}Panel Installation${NC}"
            echo -e "${PURPLE}===================${NC}"
            echo
            input_panel_domain
            input_sub_domain
            input_selfsteal_domain
            input_node_name
            input_node_host_remark
            input_cloudflare_email
            input_cloudflare_api_key

            echo
            echo -e "${GREEN}Environment variables${NC}"
            echo -e "${GREEN}=====================${NC}"
            echo
            generate_configuration
            echo
            save_variables_to_file
            ;;
        2)
            echo
            echo -e "${PURPLE}==================${NC}"
            echo -e "${WHITE}Node Installation${NC}"
            echo -e "${PURPLE}==================${NC}"
            echo
            input_panel_ip
            input_node_panel_domain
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
            ;;
        3)
            if [ "$NODE_INSTALLED" = false ]; then
                echo
                echo -e "${YELLOW}${WARNING}${NC} Exiting installation..."
                exit 0
            fi

            echo
            echo -e "${PURPLE}==============${NC}"
            echo -e "${WHITE}Node Deletion${NC}"
            echo -e "${PURPLE}==============${NC}"
            echo
            load_saved_node_credentials
            ;;
        4)
            if [ "$NODE_INSTALLED" = false ]; then
                echo
                echo -e "${RED}${CROSS}${NC} Invalid option. Please enter 1-3."
                exit 1
            fi

            echo
            echo -e "${YELLOW}${WARNING}${NC} Exiting installation..."
            exit 0
            ;;
        *)
            local max_option=4
            [ "$NODE_INSTALLED" = false ] && max_option=3
            echo
            echo -e "${RED}${CROSS}${NC} Invalid choice. Please select 1-${max_option}."
            exit 1
            ;;
    esac

    case $INSTALL_TYPE in
        1)
            install_panel
            ;;
        2)
            install_node
            ;;
        3)
            delete_node
            ;;
    esac
}

main
exit 0
