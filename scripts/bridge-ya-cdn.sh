#!/bin/bash

#===================
# BRIDGE YANDEX CDN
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

DIR_BRIDGE="/usr/local/bridge_ya_cdn/"
NODES_FILE="${DIR_BRIDGE}nodes.conf"
SETUP_FILE="${DIR_BRIDGE}setup"
SYSCTL_FILE="/etc/sysctl.d/99-bridge-ya-cdn.conf"
HAPROXY_CONFIG="/etc/haproxy/haproxy.cfg"

#======================
# VALIDATION FUNCTIONS
#======================

validate_domain() {
    local domain="$1"
    local label='[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?'
    [ "${#domain}" -le 253 ] && [[ "$domain" =~ ^($label\.)+[a-zA-Z]{2,63}$ ]]
}

validate_ip() {
    local ip=$1
    local octet
    local octets

    [[ "$ip" =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || return 1
    IFS=. read -r -a octets <<< "$ip"
    for octet in "${octets[@]}"; do
        [ "$octet" -le 255 ] || return 1
    done
}

#========================
# SYSTEM CHECK FUNCTIONS
#========================

error() {
    echo -e "${RED}${CROSS}${NC} $1"
    exit 1
}

log_entry() {
    mkdir -p ${DIR_BRIDGE}
    LOGFILE="${DIR_BRIDGE}rm-bridge-ya-cdn-setup.log"
    exec > >(tee -a "$LOGFILE") 2>&1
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

ensure_dns() {
    echo -e "${CYAN}${INFO}${NC} Checking DNS resolution..."

    local probe="one.one.one.one"

    echo -e "${GRAY}  ${ARROW}${NC} Resolving ${probe}"
    if getent hosts "$probe" > /dev/null 2>&1; then
        echo -e "${GREEN}${CHECK}${NC} DNS working"
        return 0
    fi

    echo -e "${YELLOW}  ${WARNING}${NC} DNS resolution failed, fixing resolvers"

    if [ -L /etc/resolv.conf ]; then
        error "DNS broken and /etc/resolv.conf is managed (systemd-resolved). Fix DNS manually."
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Writing public resolvers"
    if ! printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > /etc/resolv.conf; then
        error "DNS broken and /etc/resolv.conf is not writable."
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Re-checking resolution"
    if getent hosts "$probe" > /dev/null 2>&1; then
        echo -e "${GREEN}${CHECK}${NC} DNS working"
        return 0
    fi

    error "DNS resolution still failing. Check /etc/resolv.conf on the server."
}

install_system_packages() {
    echo -e "${CYAN}${INFO}${NC} Installing system packages..."

    echo -e "${GRAY}  ${ARROW}${NC} Updating package lists"
    if ! apt-get update -y > /dev/null 2>&1; then
        error "Failed to update package list"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Installing essential packages"
    if ! apt-get install -y ca-certificates curl ufw haproxy unattended-upgrades > /dev/null 2>&1; then
        error "Failed to install required packages"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Configuring TCP optimizations (BBR)"
    cat > "$SYSCTL_FILE" <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.somaxconn = 8192
net.ipv4.tcp_max_syn_backlog = 8192
EOF
    if ! sysctl -p "$SYSCTL_FILE" > /dev/null 2>&1; then
        echo -e "${YELLOW}  ${WARNING}${NC} Some TCP optimizations are not supported on this server, skipping them"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Configuring UFW firewall"
    local ssh_port="${SSH_CONNECTION##* }"
    if [ -z "$ssh_port" ]; then
        ssh_port=$(sshd -T 2>/dev/null | awk '$1 == "port" { print $2; exit }')
    fi
    if ! [[ "$ssh_port" =~ ^[0-9]{1,5}$ ]] || [ "$ssh_port" -lt 1 ] || [ "$ssh_port" -gt 65535 ]; then
        error "Failed to determine the SSH port; firewall unchanged"
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Allowing SSH on port $ssh_port"
    if ! ufw allow "$ssh_port/tcp" comment 'SSH' > /dev/null 2>&1 ||
        ! ufw allow 443/tcp comment 'HTTPS' > /dev/null 2>&1 ||
        ! ufw --force enable > /dev/null 2>&1; then
        error "Failed to configure UFW"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Configuring automatic security updates"
    if ! grep -Fxq 'Unattended-Upgrade::Mail "root";' /etc/apt/apt.conf.d/50unattended-upgrades 2>/dev/null; then
        echo 'Unattended-Upgrade::Mail "root";' >> /etc/apt/apt.conf.d/50unattended-upgrades
    fi
    echo unattended-upgrades unattended-upgrades/enable_auto_updates boolean true | debconf-set-selections
    dpkg-reconfigure -f noninteractive unattended-upgrades > /dev/null 2>&1
    systemctl restart unattended-upgrades > /dev/null 2>&1

    echo -e "${GREEN}${CHECK}${NC} System packages configured"
}

#=====================
# MAIN MENU FUNCTIONS
#=====================

show_main_menu() {
    BRIDGE_STATE=new
    if [ -f "$SETUP_FILE" ]; then
        BRIDGE_STATE=setup
    elif command -v haproxy > /dev/null 2>&1; then
        if [ ! -s "$NODES_FILE" ]; then
            error "HAProxy is already installed outside this Yandex CDN bridge. Use a separate server."
        fi
        BRIDGE_STATE=ready
    fi

    echo
    echo -e "${PURPLE}==================${NC}"
    echo -e "${WHITE}BRIDGE YANDEX CDN${NC}"
    echo -e "${PURPLE}==================${NC}"
    echo
    echo -e "${CYAN}Please select an option:${NC}"
    echo
    case "$BRIDGE_STATE" in
        ready)
            echo -e "${GREEN}1.${NC} Add origin"
            echo -e "${RED}2.${NC} Remove origin"
            echo -e "${RED}3.${NC} Remove bridge"
            echo -e "${YELLOW}4.${NC} Exit"
            ;;
        setup)
            echo -e "${GREEN}1.${NC} Continue bridge setup"
            echo -e "${RED}2.${NC} Remove bridge"
            echo -e "${YELLOW}3.${NC} Exit"
            ;;
        *)
            echo -e "${GREEN}1.${NC} Setup bridge"
            echo -e "${YELLOW}2.${NC} Exit"
            ;;
    esac
    echo
    echo -ne "${CYAN}Enter your choice: ${NC}"
}

#=================
# INPUT FUNCTIONS
#=================

input_node_domain() {
    echo -ne "${CYAN}Origin SNI/Host (e.g., origin.example.com): ${NC}"
    read -r NODE_DOMAIN
    while [[ -z "$NODE_DOMAIN" ]] || ! validate_domain "$NODE_DOMAIN"; do
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
        echo
        echo -ne "${CYAN}Origin SNI/Host: ${NC}"
        read -r NODE_DOMAIN
    done
    NODE_DOMAIN=${NODE_DOMAIN,,}
}

get_bridge_ip() {
    if ! BRIDGE_IP=$(curl -fs4 --max-time 10 https://api.ipify.org 2>/dev/null) ||
        ! validate_ip "$BRIDGE_IP"; then
        error "Failed to detect bridge server IP"
    fi
    echo -e "${CYAN}Bridge IP: ${WHITE}${BRIDGE_IP}${NC}"
}

input_node_ip() {
    echo -ne "${CYAN}Origin server IP address: ${NC}"
    read -r NODE_IP
    while [[ -z "$NODE_IP" ]] || ! validate_ip "$NODE_IP"; do
        echo -e "${RED}${CROSS}${NC} Invalid IP! Please enter a valid IPv4 address (e.g., 1.2.3.4)."
        echo
        echo -ne "${CYAN}Origin server IP address: ${NC}"
        read -r NODE_IP
    done
}

#==================
# HAPROXY FUNCTIONS
#==================

generate_haproxy_config() {
    local nodes_file=$1
    local node_domain node_ip bridge_ip

    cat <<'EOF'
global
    log /dev/log local0
    maxconn 50000

defaults
    log global
    mode tcp
    timeout connect 5s
    timeout client 1h
    timeout server 1h

frontend main_front
    bind *:443
    tcp-request inspect-delay 5s
    tcp-request content accept if { req_ssl_hello_type 1 }
EOF

    while IFS=: read -r node_domain node_ip bridge_ip; do
        echo "    use_backend ${node_domain} if { req.ssl_sni -i ${node_domain} }"
    done < "$nodes_file"

    while IFS=: read -r node_domain node_ip bridge_ip; do
        printf '\nbackend %s\n    server node %s:443\n' "$node_domain" "$node_ip"
    done < "$nodes_file"
}

restore_bridge_config() {
    local backup="$1"
    local was_active="$2"
    local file
    local restored=true

    for file in "$HAPROXY_CONFIG" "$NODES_FILE"; do
        if [ -f "$backup/${file##*/}" ]; then
            cp -p -- "$backup/${file##*/}" "$file" || restored=false
        else
            rm -f -- "$file" || restored=false
        fi
    done
    [ "$restored" = true ] || return 1

    if [ "$was_active" = true ]; then
        if systemctl is-active --quiet haproxy; then
            systemctl reload haproxy > /dev/null 2>&1 || return 1
        else
            systemctl start haproxy > /dev/null 2>&1 || return 1
        fi
        systemctl is-active --quiet haproxy || return 1
    elif systemctl is-active --quiet haproxy; then
        systemctl stop haproxy > /dev/null 2>&1 || return 1
    fi
}

apply_nodes_file() {
    local new_nodes="$1"
    local action="${2:-reload}"
    local new_config backup file
    local was_active=false

    if ! new_config=$(mktemp "${HAPROXY_CONFIG}.XXXXXX"); then
        rm -f "$new_nodes"
        error "Failed to prepare HAProxy configuration"
    fi
    if ! generate_haproxy_config "$new_nodes" > "$new_config" ||
        ! haproxy -c -f "$new_config" > /dev/null 2>&1 ||
        ! chmod 644 "$new_config"; then
        rm -f "$new_config" "$new_nodes"
        error "HAProxy configuration validation failed, nothing changed"
    fi
    if ! backup=$(mktemp -d "${DIR_BRIDGE}rollback.XXXXXX"); then
        rm -f "$new_config" "$new_nodes"
        error "Failed to prepare configuration backup"
    fi
    for file in "$HAPROXY_CONFIG" "$NODES_FILE"; do
        if [ -f "$file" ] && ! cp -p -- "$file" "$backup/"; then
            rm -f "$new_config" "$new_nodes"
            rm -rf -- "$backup"
            error "Failed to back up $file"
        fi
    done
    if systemctl is-active --quiet haproxy; then
        was_active=true
    elif [ "$action" = reload ]; then
        action=start
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Applying HAProxy configuration"
    if ! mv -fT "$new_config" "$HAPROXY_CONFIG" || ! mv -fT "$new_nodes" "$NODES_FILE" ||
        ! systemctl "$action" haproxy > /dev/null 2>&1 || ! systemctl is-active --quiet haproxy; then
        rm -f "$new_config" "$new_nodes"
        if ! restore_bridge_config "$backup" "$was_active"; then
            error "Failed to restore HAProxy. Check the service and backup in $backup"
        fi
        rm -rf -- "$backup"
        error "Failed to apply HAProxy configuration. Previous configuration restored"
    fi
    rm -rf -- "$backup"
}

#========================
# CDN SETTINGS FUNCTIONS
#========================

print_cdn_settings() {
    local node_domain=$1
    local node_ip=$2
    local bridge_ip=$3

    echo -e "${CYAN}In Yandex Cloud CDN, configure the origin for ${node_domain}:${NC}"
    echo -e "${WHITE}Origin address: ${bridge_ip}${NC}"
    echo -e "${WHITE}Origin protocol: HTTPS${NC}"
    echo -e "${WHITE}Origin port: 443${NC}"
    echo -e "${WHITE}Origin Host: ${node_domain}${NC}"
    echo -e "${WHITE}Origin SNI: ${node_domain}${NC}"
    echo
    echo -e "${GRAY}  ${ARROW}${NC} Keep Remnawave client Host settings unchanged"
    echo -e "${GRAY}  ${ARROW}${NC} Keep ${node_domain} DNS pointing to ${node_ip}"
    echo -e "${GRAY}  ${ARROW}${NC} Keep origin port 443 open until the CDN path is verified"
    echo
    echo -e "${CYAN}Once the CDN path is verified, restrict port 443 to the bridge on the origin server:${NC}"
    echo -e "${WHITE}ufw allow from ${bridge_ip} to any port 443 proto tcp${NC}"
    echo -e "${WHITE}ufw delete allow 443/tcp${NC}"
}

print_restore_cdn_settings() {
    local node_domain="$1"
    local node_ip="$2"

    echo -e "${CYAN}If you restricted port 443 to the bridge, restore direct CDN access on $node_ip first:${NC}"
    echo -e "${WHITE}ufw allow 443/tcp${NC}"
    echo
    echo -e "${CYAN}In Yandex Cloud CDN, restore the direct origin for ${node_domain}:${NC}"
    echo -e "${WHITE}Origin address: ${node_ip}${NC}"
    echo -e "${WHITE}Origin protocol: HTTPS${NC}"
    echo -e "${WHITE}Origin port: 443${NC}"
    echo -e "${WHITE}Origin Host: ${node_domain}${NC}"
    echo -e "${WHITE}Origin SNI: ${node_domain}${NC}"
    echo
    echo -e "${GRAY}  ${ARROW}${NC} Wait for the CDN change and verify a new XHTTP connection through this direct origin"
}

confirm_removal() {
    local confirm
    echo
    echo -ne "${YELLOW}Are you sure? (y/n): ${NC}"
    read -r confirm || error "Input ended"
    if [[ "$confirm" != y && "$confirm" != Y ]]; then
        echo -e "${YELLOW}${WARNING}${NC} Cancelled"
        exit 0
    fi
    echo
}

#======================
# MAIN ENTRY FUNCTIONS
#======================

install_bridge() {
    set -e

    echo
    echo -e "${GREEN}Installing packages${NC}"
    echo -e "${GREEN}===================${NC}"
    echo

    touch "$SETUP_FILE"
    ensure_dns
    echo
    install_system_packages
    echo
    get_bridge_ip

    echo
    echo -e "${GREEN}Configuring bridge${NC}"
    echo -e "${GREEN}==================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Configuring HAProxy..."

    echo -e "${GRAY}  ${ARROW}${NC} Writing and validating configuration"
    echo "${NODE_DOMAIN}:${NODE_IP}:${BRIDGE_IP}" > "${NODES_FILE}.new"
    echo -e "${GRAY}  ${ARROW}${NC} Enabling HAProxy"
    systemctl enable haproxy > /dev/null 2>&1 || error "Failed to enable HAProxy"
    apply_nodes_file "${NODES_FILE}.new" restart
    rm -f "$SETUP_FILE"

    echo -e "${GREEN}${CHECK}${NC} HAProxy configured"

    echo
    echo -e "${PURPLE}========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Installation complete"
    echo -e "${PURPLE}========================${NC}"
    echo
    echo -e "${YELLOW}${WARNING} Action required${NC}"
    print_cdn_settings "$NODE_DOMAIN" "$NODE_IP" "$BRIDGE_IP"
    echo
}

add_node() {
    echo
    echo -e "${PURPLE}===========${NC}"
    echo -e "${WHITE}Add Origin${NC}"
    echo -e "${PURPLE}===========${NC}"
    echo

    input_node_domain
    input_node_ip
    get_bridge_ip

    local escaped_domain
    escaped_domain=$(printf '%s' "$NODE_DOMAIN" | sed 's/[.[\*^$]/\\&/g')
    if grep -qi "^${escaped_domain}:" "$NODES_FILE" 2>/dev/null; then
        error "Origin SNI ${NODE_DOMAIN} is already configured"
    fi

    echo
    echo -e "${CYAN}${INFO}${NC} Adding origin..."

    echo -e "${GRAY}  ${ARROW}${NC} Updating configuration"
    if ! cp "$NODES_FILE" "${NODES_FILE}.new" ||
        ! echo "${NODE_DOMAIN}:${NODE_IP}:${BRIDGE_IP}" >> "${NODES_FILE}.new"; then
        error "Failed to prepare the origin list"
    fi
    apply_nodes_file "${NODES_FILE}.new"

    echo -e "${GREEN}${CHECK}${NC} Origin added"

    echo
    echo -e "${PURPLE}===============${NC}"
    echo -e "${GREEN}${CHECK}${NC} Origin added"
    echo -e "${PURPLE}===============${NC}"
    echo
    echo -e "${YELLOW}${WARNING} Action required${NC}"
    print_cdn_settings "$NODE_DOMAIN" "$NODE_IP" "$BRIDGE_IP"
    echo
}

remove_node() {
    if [ ! -f "$NODES_FILE" ] || [ ! -s "$NODES_FILE" ]; then
        error "No origins configured"
    fi

    echo
    echo -e "${PURPLE}==============${NC}"
    echo -e "${WHITE}Remove Origin${NC}"
    echo -e "${PURPLE}==============${NC}"
    echo

    echo -e "${CYAN}Configured origins:${NC}"
    echo
    local i=1
    local node_domains=()
    local node_domain node_ip bridge_ip selection
    while IFS=: read -r node_domain node_ip bridge_ip; do
        echo -e "${WHITE}${i}.${NC} ${node_domain} → ${node_ip} (bridge IP: ${bridge_ip})"
        node_domains+=("$node_domain")
        i=$((i + 1))
    done < "$NODES_FILE"
    echo
    echo -ne "${CYAN}Select origin to remove (1-${#node_domains[@]}): ${NC}"
    read -r selection
    echo

    if ! [[ "$selection" =~ ^[1-9][0-9]*$ ]] || [ "$selection" -gt "${#node_domains[@]}" ]; then
        error "Invalid selection"
    fi

    local selected_node="${node_domains[$((selection - 1))]}"

    local escaped_domain
    escaped_domain=$(printf '%s' "$selected_node" | sed 's/[.[\*^$]/\\&/g')

    IFS=: read -r _ node_ip bridge_ip < <(grep "^${escaped_domain}:" "$NODES_FILE") ||
        error "Failed to read the selected origin"

    if [ "${#node_domains[@]}" -eq 1 ]; then
        echo -e "${YELLOW}${WARNING}${NC} ${selected_node} is the last origin. This will remove HAProxy. Restore the CDN origin before proceeding."
    else
        echo -e "${YELLOW}${WARNING}${NC} This will remove ${selected_node} from HAProxy"
    fi
    echo
    print_restore_cdn_settings "$selected_node" "$node_ip"
    confirm_removal

    if [ "${#node_domains[@]}" -eq 1 ]; then
        _remove_bridge_services
        return
    fi

    echo -e "${CYAN}${INFO}${NC} Removing origin ${selected_node}..."

    echo -e "${GRAY}  ${ARROW}${NC} Updating configuration"
    if ! sed "/^${escaped_domain}:/d" "$NODES_FILE" > "${NODES_FILE}.new"; then
        error "Failed to prepare the origin list"
    fi
    apply_nodes_file "${NODES_FILE}.new"

    echo -e "${GREEN}${CHECK}${NC} HAProxy updated"
    echo
    echo -e "${PURPLE}=================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Origin removed"
    echo -e "${PURPLE}=================${NC}"
    echo
}

_remove_bridge_services() {
    echo -e "${CYAN}${INFO}${NC} Stopping HAProxy..."
    echo -e "${GRAY}  ${ARROW}${NC} Stopping service"
    systemctl stop haproxy > /dev/null 2>&1 || true
    systemctl disable haproxy > /dev/null 2>&1 || true
    echo -e "${GREEN}${CHECK}${NC} HAProxy stopped"

    echo
    echo -e "${CYAN}${INFO}${NC} Removing HAProxy..."
    echo -e "${GRAY}  ${ARROW}${NC} Uninstalling package"
    if ! apt-get purge -y haproxy > /dev/null 2>&1; then
        error "Failed to uninstall HAProxy. Fix the package manager and run Remove bridge again"
    fi
    echo -e "${GREEN}${CHECK}${NC} HAProxy removed"

    echo
    echo -e "${CYAN}${INFO}${NC} Cleaning up files..."
    echo -e "${GRAY}  ${ARROW}${NC} Removing ${DIR_BRIDGE}"
    rm -rf "${DIR_BRIDGE}"
    rm -f "$SYSCTL_FILE"
    echo -e "${GREEN}${CHECK}${NC} Files removed"

    echo
    echo -e "${PURPLE}=================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Bridge removed"
    echo -e "${PURPLE}=================${NC}"
    echo
}

remove_bridge() {
    echo
    echo -e "${YELLOW}${WARNING}${NC} This will remove HAProxy."
    local node_domain node_ip bridge_ip

    if [ -s "$NODES_FILE" ]; then
        echo
        echo -e "${GREEN}CDN origin settings${NC}"
        echo -e "${GREEN}===================${NC}"
        while IFS=: read -r node_domain node_ip bridge_ip; do
            echo
            print_restore_cdn_settings "$node_domain" "$node_ip"
        done < "$NODES_FILE" || error "Failed to read the origin list"
    fi

    confirm_removal
    _remove_bridge_services
}

#==================
# MAIN ENTRY POINT
#==================

main() {
    check_root
    exec 9>/run/lock/rm-bridge-ya-cdn.lock || error "Cannot open the bridge lock"
    flock -n 9 || error "Another Yandex CDN bridge operation is running"
    exec < /dev/tty || error "An interactive terminal is required"
    log_entry

    show_main_menu
    read -r SETUP_TYPE

    case "$BRIDGE_STATE:$SETUP_TYPE" in
        ready:1) add_node ;;
        ready:2) remove_node ;;
        ready:3|setup:2)
            remove_bridge
            ;;
        new:1|setup:1)
            check_os
            echo
            echo -e "${PURPLE}=============${NC}"
            echo -e "${WHITE}Bridge Setup${NC}"
            echo -e "${PURPLE}=============${NC}"
            echo

            input_node_domain
            input_node_ip

            install_bridge
            ;;
        ready:4|setup:3|new:2)
            echo
            echo -e "${YELLOW}${WARNING}${NC} Exiting..."
            exit 0
            ;;
        *)
            echo
            echo -e "${RED}${CROSS}${NC} Invalid option. Please select one of the displayed options."
            exit 1
            ;;
    esac
}

main
exec 1>&- 2>&-
wait
exit 0
