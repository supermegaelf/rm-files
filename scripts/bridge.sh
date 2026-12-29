#!/bin/bash

#==================
# REMNAWAVE BRIDGE
#==================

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

DIR_BRIDGE="/usr/local/remnawave_bridge/"
NODES_FILE="${DIR_BRIDGE}nodes.conf"
CREDS_FILE="${DIR_BRIDGE}rm-bridge-config.env"
HAPROXY_CONFIG=/etc/haproxy/haproxy.cfg
STATE_FILE="${DIR_BRIDGE}bridge.state"
PENDING_NODES="${NODES_FILE}.pending"
FULL_BRIDGE_REMOVAL_FILE="${DIR_BRIDGE}bridge-removing-all"
CDN_RELAY_HTTPS_RULE_FILE="${DIR_BRIDGE}cdn-relay-https.owned"
CDN_RELAY_PHASE_DIR="${DIR_BRIDGE}cdn-relay-phases"
readonly CDN_RELAY_HTTPS_RULE_COMMENT="Remnawave TCP Bridge"
CDN_BRIDGE_DIR="/usr/local/remnawave_xhttp_ya_cdn_bridge"
CDN_BRIDGE_CONFIG="$CDN_BRIDGE_DIR/bridge.conf"
CDN_BRIDGE_REMOVAL_FILE="$CDN_BRIDGE_DIR/bridge-removing"
CDN_SHARED_FRONTEND_FILE="$CDN_BRIDGE_DIR/shared-frontend"
CDN_LOCAL_HTTPS_PORT=8443
CDN_RENEWAL_HOOK=/etc/letsencrypt/renewal-hooks/deploy/20-remnawave-xhttp-ya-cdn-bridge
readonly CDN_BRIDGE_STAGING_PATTERN='(backend-vless|name-suffix|ssh-ufw\.owned|(bridge-node|bridge-profile|backend-user|backend-squad)(\.request)?)\.tmp'

#======================
# VALIDATION FUNCTIONS
#======================

validate_domain() {
    local domain="$1"
    local label
    local labels=()
    [[ "$domain" = *.* && "$domain" != .* && "$domain" != *. && "$domain" != *..* && ${#domain} -le 253 ]] || return 1
    IFS=. read -r -a labels <<< "$domain"
    for label in "${labels[@]}"; do
        [[ "$label" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$ ]] || return 1
    done
}

validate_ip() {
    local ip="$1"
    local octet
    local octets=()
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    IFS=. read -r -a octets <<< "$ip"
    for octet in "${octets[@]}"; do
        [[ "$octet" =~ ^(0|[1-9][0-9]{0,2})$ ]] && [ "$octet" -le 255 ] || return 1
    done
    [[ "$ip" != 0.* && "$ip" != 127.* && ${octets[0]} -lt 224 ]]
}

validate_nodes() {
    local file="$1"
    local domain node_ip bridge_ip original_host
    local -A domains=()
    [ -f "$file" ] && [ ! -L "$file" ] || return 1
    [ -s "$file" ] || { is_shared_cdn_frontend; return; }
    while IFS=: read -r domain node_ip bridge_ip original_host || [ -n "$domain$node_ip$bridge_ip$original_host" ]; do
        if [[ "$domain" = @* ]]; then
            [[ "$domain" = @cdn.* && -z "$original_host" ]] || return 1
            domain=${domain#@}
        fi
        validate_domain "$domain" && validate_ip "$node_ip" && validate_ip "$bridge_ip" || return 1
        [ "$node_ip" != "$bridge_ip" ] && [ -z "${domains[${domain,,}]}" ] || return 1
        domains[${domain,,}]=1
    done < "$file"
}

has_bridge_nodes() {
    local type="$1"
    [ -s "$NODES_FILE" ] &&
        awk -F: -v type="$type" '($1 ~ /^@cdn\./ ? "cdn" : "standard") == type { found=1 } END { exit !found }' "$NODES_FILE"
}

#========================
# SYSTEM CHECK FUNCTIONS
#========================

error() {
    echo -e "${RED}${CROSS}${NC} $1"
    echo
    exit 1
}

log_entry() {
    [ ! -L "${DIR_BRIDGE%/}" ] || error "Invalid bridge directory"
    mkdir -p "$DIR_BRIDGE" || error "Failed to create $DIR_BRIDGE"
    LOGFILE="${DIR_BRIDGE}rm-bridge-setup.log"
    [ ! -L "$LOGFILE" ] || error "Invalid log file"
    touch "$LOGFILE" && chmod 600 "$LOGFILE" || error "Failed to open $LOGFILE"
    exec > >(tee -a "$LOGFILE") 2>&1
    LOG_TEE_PID=$!
    trap '
        exec 1>&- 2>&-
        wait "$LOG_TEE_PID" || true
    ' EXIT
}

check_root() {
    if [[ $EUID -ne 0 ]]; then
        error "Script must be run as root"
    fi
}

check_os() {
    [ -f /etc/os-release ] || error "Could not determine operating system"
    source /etc/os-release
    case "$ID" in
        ubuntu|debian) ;;
        *) error "Unsupported operating system. Use Ubuntu or Debian." ;;
    esac
}

check_bridge_https_port() {
    local listeners
    listeners=$(ss -H -ltn 'sport = :443') || error "Failed to check bridge port 443"
    [ -z "$listeners" ] || error "Bridge port 443 is already in use"
}

ensure_dns() {
    echo -e "${CYAN}${INFO}${NC} Checking DNS resolution..."

    local probe="one.one.one.one"

    echo -e "${GRAY}  ${ARROW}${NC} Resolving ${probe}"
    if getent hosts "$probe" > /dev/null 2>&1; then
        echo -e "${GREEN}${CHECK}${NC} DNS working"
        return 0
    fi

    error "DNS resolution failed. Check the DNS configuration on the server."
}

read_ssh_ports() {
    local ssh_port config
    read -r _ _ _ ssh_port <<< "${SSH_CONNECTION:-}"
    if [ -z "$ssh_port" ]; then
        read -r _ _ ssh_port <<< "${SSH_CLIENT:-}"
    fi
    if [ -n "$ssh_port" ]; then
        [[ "$ssh_port" =~ ^[0-9]{1,5}$ ]] && (( 10#$ssh_port >= 1 && 10#$ssh_port <= 65535 )) || return 1
        printf '%s\n' "$((10#$ssh_port))"
    fi

    if systemctl is-active --quiet ssh.socket; then
        config=$(systemctl show -p Listen --value ssh.socket) || return 1
        awk '{ for (i = 1; i < NF; i++) if ($i ~ /(^|:)[0-9]+$/ && $(i+1) == "(Stream)") {
            sub(/^.*:/, "", $i)
            print $i
            found = 1
        } } END { exit !found }' <<< "$config"
        return
    fi

    config=$(ss -H -ltnp) || return 1
    awk '
        /"sshd",/ && $4 ~ /:[0-9]+$/ {
            sub(/^.*:/, "", $4)
            print $4
            found = 1
        }
        END { exit !found }
    ' <<< "$config"
}

can_configure_ufw() {
    local ssh_ports="$1"
    local rules file name
    rules=$(LC_ALL=C ufw show added) || return 1
    if ! awk -v ssh_ports="$ssh_ports" '
        BEGIN {
            split(ssh_ports, ports, "\n")
            for (i in ports) allowed[ports[i] "/tcp"] = 1
            allowed["443/tcp"] = 1
        }
        NR == 1 && /^Added user rules / { header = 1; next }
        !NF || $0 == "(None)" { next }
        /^ufw allow [0-9]+\/tcp( comment .+)?$/ && $3 in allowed { next }
        { exit 1 }
        END { if (!header) exit 1 }
    ' <<< "$rules"; then
        return 1
    fi
    for file in /etc/ufw/{before,before6,after,after6}.rules; do
        name="${file##*/}"
        cmp -s "$file" "/usr/share/ufw/$name" || cmp -s "$file" "/usr/share/ufw/iptables/$name" || return 1
    done
    [ ! -x /etc/ufw/before.init ] && [ ! -x /etc/ufw/after.init ] &&
        is_packaged_conffile ufw /etc/default/ufw
}

can_enable_ufw() {
    local ssh_ports="$1"
    local listeners rules save_command ssh_socket=false
    local interfaces interface all_rp_filter interface_rp_filter
    listeners=$(ss -H -ltnup) || return 1
    if systemctl is-active --quiet ssh.socket; then
        ssh_socket=true
    fi
    if ! awk -v ssh_ports="$ssh_ports" -v ssh_socket="$ssh_socket" '
        BEGIN {
            split(ssh_ports, ports, "\n")
            for (i in ports) ssh[ports[i]] = 1
        }
        NF {
            endpoint = $5
            if (endpoint !~ /:[0-9]+$/) exit 1
            port = endpoint
            sub(/^.*:/, "", port)
            sub(/:[0-9]+$/, "", endpoint)
            sub(/%[^]]+/, "", endpoint)
            if (endpoint ~ /^127\./ || endpoint == "[::1]") next
            if ($1 == "tcp" && (port in ssh) &&
                ($0 ~ /"sshd",/ || (ssh_socket == "true" && $0 ~ /"systemd",pid=1,/))) {
                found_ssh = 1
                next
            }
            if ($1 == "tcp" && endpoint == "0.0.0.0" && port == 443 && $0 ~ /"haproxy",/) next
            if ($1 == "udp" && (port == 68 || port == 546) &&
                $0 ~ /"(dhclient|systemd-networkd?|NetworkManager)",/) next
            exit 1
        }
        END { if (!found_ssh) exit 1 }
    ' <<< "$listeners"; then
        return 1
    fi

    is_packaged_conffile ufw /etc/ufw/sysctl.conf || return 1
    interfaces=$(ip -o -4 address show up) || return 1
    interfaces=$(awk '$2 != "lo" && !seen[$2]++ { print $2 }' <<< "$interfaces") || return 1
    if [[ "$interfaces" = *$'\n'* ]]; then
        all_rp_filter=$(sysctl -n net.ipv4.conf.all.rp_filter) || return 1
        while IFS= read -r interface; do
            interface_rp_filter=$(sysctl -n "net/ipv4/conf/$interface/rp_filter") || return 1
            case "$all_rp_filter:$interface_rp_filter" in
                0:[12]|1:[012]|2:2) ;;
                *) return 1 ;;
            esac
        done <<< "$interfaces"
    fi

    if [ "$(sysctl -n net.ipv4.ip_forward)" != 0 ] ||
        { [ -e /proc/sys/net/ipv6/conf/all/forwarding ] && [ "$(sysctl -n net.ipv6.conf.all.forwarding)" != 0 ]; }; then
        return 1
    fi
    for save_command in iptables-save ip6tables-save iptables-legacy-save ip6tables-legacy-save; do
        if [[ "$save_command" = *-legacy-save ]] && ! command -v "$save_command" >/dev/null 2>&1; then
            continue
        fi
        rules=$("$save_command") || return 1
        if grep -Eq '^(-|:[^ ]+ (DROP|REJECT|-))' <<< "$rules"; then
            return 1
        fi
    done
    if command -v nft >/dev/null 2>&1; then
        rules=$(nft list ruleset) || return 1
        if grep -Evq '^[[:space:]]*(table ip6? filter \{|chain (INPUT|OUTPUT|FORWARD) \{|type filter hook (input|output|forward) priority filter; policy accept;|\})?[[:space:]]*$' <<< "$rules"; then
            return 1
        fi
    fi
    return 0
}

configure_firewall() {
    local cdn_relay="${1:-false}"
    local status ssh_port
    local ssh_ports rules
    echo -e "${GRAY}  ${ARROW}${NC} Checking firewall rules"
    status=$(LC_ALL=C ufw status) || error "Failed to check UFW"
    ssh_ports=$(read_ssh_ports) || ssh_ports=
    case "$status" in
        'Status: active'*)
            if ! can_configure_ufw "$ssh_ports"; then
                echo -e "${YELLOW}  ${WARNING}${NC} Existing UFW rules or settings require review. HTTPS rule skipped."
                return 0
            fi
            ;;
        'Status: inactive'*)
            if [ "$cdn_relay" = true ]; then
                echo -e "${GRAY}  ${ARROW}${NC} UFW is inactive, skipping the HTTPS rule"
                return 0
            fi
            if ! can_configure_ufw "$ssh_ports"; then
                echo -e "${YELLOW}  ${WARNING}${NC} Existing UFW rules or settings require review. UFW remains inactive."
                return 0
            fi
            if [ -z "$ssh_ports" ] || ! can_enable_ufw "$ssh_ports"; then
                echo -e "${YELLOW}  ${WARNING}${NC} Existing services, network settings or ingress rules require review. UFW remains inactive."
                return 0
            fi
            while IFS= read -r ssh_port; do
                if ! ufw allow "$ssh_port/tcp" comment 'SSH' > /dev/null 2>&1; then
                    error "Failed to allow SSH on port $ssh_port"
                fi
            done < <(awk '!ports[$0]++' <<< "$ssh_ports")
            ;;
        *)
            error "Could not determine whether UFW is active"
            ;;
    esac

    rules=$(LC_ALL=C ufw show added) || error "Failed to read UFW rules"
    if grep -Eq '^ufw allow 443/tcp([[:space:]]|$)' <<< "$rules"; then
        echo -e "${GRAY}  ${ARROW}${NC} HTTPS rule already present"
    else
        touch "$CDN_RELAY_HTTPS_RULE_FILE" || error "Failed to record HTTPS firewall rule ownership"
        echo -e "${GRAY}  ${ARROW}${NC} Allowing inbound IPv4 HTTPS"
        if ! ufw allow 443/tcp comment "$CDN_RELAY_HTTPS_RULE_COMMENT" > /dev/null 2>&1; then
            error "Failed to allow HTTPS in UFW"
        fi
    fi

    if [[ "$status" = 'Status: inactive'* ]] && ! ufw --force enable > /dev/null 2>&1; then
        error "Failed to enable UFW"
    fi
}

install_system_packages() {
    local origin_sni="${1:-}"
    local cdn_relay=false needs_curl=false
    echo -e "${CYAN}${INFO}${NC} Installing system packages..."

    if [ -n "$origin_sni" ]; then
        cdn_relay=true
        if command -v curl >/dev/null 2>&1 && [ -s /etc/ssl/certs/ca-certificates.crt ]; then
            check_cdn_relay_exit_path "$origin_sni"
        else
            needs_curl=true
        fi
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Updating package lists"
    if ! apt-get update -y > /dev/null 2>&1; then
        error "Failed to update package list"
    fi

    if [ "$needs_curl" = true ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Installing HTTPS check dependencies"
        apt-get install -y --no-upgrade --no-remove ca-certificates curl > /dev/null ||
            error "Failed to install HTTPS check dependencies"
        check_cdn_relay_exit_path "$origin_sni"
    fi
    if [ "$cdn_relay" = true ]; then
        save_bridge_state installing-cdn
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Installing essential packages"
    if ! apt-get install -y --no-upgrade --no-remove ca-certificates curl jq ufw haproxy unattended-upgrades > /dev/null; then
        error "Failed to install required packages. Select Continue bridge setup to retry."
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Configuring TCP optimizations (BBR)"
    if ! grep -qE '^\s*net\.core\.default_qdisc\s*=\s*fq' /etc/sysctl.conf; then
        echo "net.core.default_qdisc = fq" >> /etc/sysctl.conf || error "Failed to write TCP optimizations"
    fi
    if ! grep -qE '^\s*net\.ipv4\.tcp_congestion_control\s*=\s*bbr' /etc/sysctl.conf; then
        echo "net.ipv4.tcp_congestion_control = bbr" >> /etc/sysctl.conf || error "Failed to write TCP optimizations"
    fi
    if ! grep -qE '^\s*net\.core\.somaxconn\s*=' /etc/sysctl.conf; then
        echo "net.core.somaxconn = 8192" >> /etc/sysctl.conf || error "Failed to write TCP optimizations"
    fi
    if ! grep -qE '^\s*net\.ipv4\.tcp_max_syn_backlog\s*=' /etc/sysctl.conf; then
        echo "net.ipv4.tcp_max_syn_backlog = 8192" >> /etc/sysctl.conf || error "Failed to write TCP optimizations"
    fi
    sysctl -p >/dev/null || error "Failed to apply TCP optimizations"

    echo -e "${GRAY}  ${ARROW}${NC} Configuring UFW firewall"
    configure_firewall "$cdn_relay"

    echo -e "${GRAY}  ${ARROW}${NC} Configuring automatic security updates"
    if ! grep -Fxq 'Unattended-Upgrade::Mail "root";' /etc/apt/apt.conf.d/50unattended-upgrades; then
        echo 'Unattended-Upgrade::Mail "root";' >> /etc/apt/apt.conf.d/50unattended-upgrades ||
            error "Failed to write automatic security update configuration"
    fi
    if ! debconf-set-selections <<< 'unattended-upgrades unattended-upgrades/enable_auto_updates boolean true' ||
        ! dpkg-reconfigure -f noninteractive unattended-upgrades > /dev/null 2>&1 ||
        ! systemctl restart unattended-upgrades > /dev/null 2>&1; then
        error "Failed to configure automatic security updates"
    fi

    echo -e "${GREEN}${CHECK}${NC} System packages configured"
}

#=====================
# MAIN MENU FUNCTIONS
#=====================

is_packaged_conffile() {
    local package="$1"
    local file="$2"
    local expected actual
    expected=$(dpkg-query -W -f='${Conffiles}\n' "$package" 2>/dev/null |
        awk -v file="$file" '$1 == file { print $2; exit }')
    [ -n "$expected" ] || return 1
    actual=$(md5sum "$file") || return 1
    [ "${actual%% *}" = "$expected" ]
}

is_packaged_haproxy_unit() {
    local unit="$1"
    local defaults=/etc/default/haproxy
    local fragment expected actual
    if [ -e "$defaults" ] || [ -L "$defaults" ]; then
        [ -f "$defaults" ] && [ ! -L "$defaults" ] && is_packaged_conffile haproxy "$defaults" || return 1
    fi
    grep -Fxq 'DropInPaths=' <<< "$unit" || return 1
    grep -Fxq 'LoadState=not-found' <<< "$unit" && return 0
    grep -Fxq 'LoadState=loaded' <<< "$unit" && grep -Fxq 'NeedDaemonReload=no' <<< "$unit" || return 1

    fragment=$(sed -n 's/^FragmentPath=//p' <<< "$unit")
    case "$fragment" in
        /lib/systemd/system/haproxy.service|/usr/lib/systemd/system/haproxy.service) ;;
        *) return 1 ;;
    esac
    expected=$(dpkg-query --control-show haproxy md5sums 2>/dev/null |
        awk '$2 == "lib/systemd/system/haproxy.service" || $2 == "usr/lib/systemd/system/haproxy.service" { print $1; exit }')
    [ -n "$expected" ] && [ ! -L "$fragment" ] || return 1
    actual=$(md5sum "$fragment") || return 1
    [ "${actual%% *}" = "$expected" ]
}

detect_bridge_state() {
    local state unit package
    BRIDGE_STATE=foreign
    if [ -e "$STATE_FILE" ]; then
        read -r state < "$STATE_FILE" || error "Failed to read bridge setup state"
        [[ "$state" = installing || "$state" = installing-cdn || "$state" = removing ]] || error "Invalid bridge setup state"
    fi
    unit=$(systemctl show --all -p LoadState -p FragmentPath -p DropInPaths -p NeedDaemonReload haproxy) ||
        error "Failed to check HAProxy service"
    package=$(dpkg-query -W -f='${db:Status-Status}' haproxy 2>/dev/null) || package=
    [ ! -L "$HAPROXY_CONFIG" ] && is_packaged_haproxy_unit "$unit" || return 0

    if [ -e "$NODES_FILE" ] && ! validate_nodes "$NODES_FILE"; then
        error "Invalid or empty node records in $NODES_FILE"
    fi
    if [ -e "$PENDING_NODES" ] && ! validate_nodes "$PENDING_NODES"; then
        error "Invalid pending node records in $PENDING_NODES"
    fi
    if [ -f "$HAPROXY_CONFIG" ] &&
        { is_bridge_configuration "$NODES_FILE" || is_bridge_configuration "$PENDING_NODES"; }; then
        if [ "$state" = removing ] || { [ "$state" = installing-cdn ] && [ ! -e "$NODES_FILE" ]; }; then
            BRIDGE_STATE="$state"
        elif [ "$package" = installed ]; then
            BRIDGE_STATE=installed
        fi
        return 0
    fi
    if [[ "$state" = installing || "$state" = installing-cdn || "$state" = removing ]] && [ ! -e "$NODES_FILE" ] &&
        { [ ! -e "$HAPROXY_CONFIG" ] || is_packaged_conffile haproxy "$HAPROXY_CONFIG"; }; then
        BRIDGE_STATE="$state"
        return 0
    fi
    if [ ! -e "$HAPROXY_CONFIG" ] && ! command -v haproxy >/dev/null 2>&1 &&
        grep -Fxq 'LoadState=not-found' <<< "$unit"; then
        if [ "$state" = removing ] && [[ -z "$package" || "$package" = config-files || "$package" = not-installed ]]; then
            BRIDGE_STATE=removing
        elif [ ! -e "$NODES_FILE" ] && [ ! -e "$PENDING_NODES" ] && [[ -z "$package" || "$package" = not-installed ]]; then
            BRIDGE_STATE=absent
        fi
    fi
}

save_bridge_state() {
    local state="$1"
    if ! printf '%s\n' "$state" > "${STATE_FILE}.new" || ! mv -fT -- "${STATE_FILE}.new" "$STATE_FILE"; then
        error "Failed to save bridge setup state"
    fi
}

show_bridge_title() {
    echo
    echo -e "${PURPLE}=================${NC}"
    echo -e "${WHITE}REMNAWAVE BRIDGE${NC}"
    echo -e "${PURPLE}=================${NC}"
    echo
}

show_bridge_type_menu() {
    show_bridge_title
    echo -e "${CYAN}Select bridge type:${NC}"
    echo
    echo -e "${GREEN}1.${NC} Standard bridge"
    echo -e "${GREEN}2.${NC} Yandex CDN bridge"
    echo -e "${YELLOW}3.${NC} Exit"
    echo
}

show_main_menu() {
    show_bridge_title
    echo -e "${CYAN}Please select an option:${NC}"
    echo
    case "$BRIDGE_STATE" in
        installed)
            echo -e "${GREEN}1.${NC} Add node"
            echo -e "${RED}2.${NC} Remove node"
            echo -e "${RED}3.${NC} Remove bridge"
            echo -e "${YELLOW}4.${NC} Exit"
            ;;
        installing)
            echo -e "${GREEN}1.${NC} Continue bridge setup"
            echo -e "${YELLOW}2.${NC} Exit"
            ;;
        installing-cdn)
            echo -e "${GREEN}1.${NC} Continue bridge setup"
            echo -e "${RED}2.${NC} Remove incomplete bridge"
            echo -e "${YELLOW}3.${NC} Exit"
            ;;
        removing)
            echo -e "${RED}3.${NC} Resume bridge removal"
            echo -e "${YELLOW}4.${NC} Exit"
            ;;
        foreign)
            echo -e "${YELLOW}${WARNING}${NC} Existing HAProxy configuration or service ownership could not be verified."
            echo
            echo -e "${YELLOW}2.${NC} Exit"
            ;;
    esac
    echo
}

#=================
# INPUT FUNCTIONS
#=================

read_input() {
    local variable_name="$1"
    local prompt="$2"
    local prompt_color="${3:-$CYAN}"
    local input_value
    local LC_ALL=C.UTF-8

    printf -v prompt '\001%b\002%s\001%b\002' "$prompt_color" "$prompt" "$NC"
    if ! IFS= read -r -e -p "$prompt" input_value; then
        echo
        echo -e "${RED}${CROSS}${NC} Failed to read input"
        echo
        exit 1
    fi

    input_value="${input_value#"${input_value%%[![:space:]]*}"}"
    input_value="${input_value%"${input_value##*[![:space:]]}"}"
    printf -v "$variable_name" '%s' "$input_value"
}

input_panel_url() {
    read_input PANEL_DOMAIN "Panel domain (e.g., example.com): "
    while [[ -z "$PANEL_DOMAIN" ]] || ! validate_domain "$PANEL_DOMAIN"; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
        echo
        read_input PANEL_DOMAIN "Panel domain: "
    done
    PANEL_URL="https://${PANEL_DOMAIN}"
}

input_api_token() {
    while true; do
        echo -ne "${CYAN}API token (e.g., eyJhbGciOi...): ${NC}"
        IFS= read -r -s API_TOKEN || error "Failed to read API token"
        echo
        if [[ "$API_TOKEN" =~ ^[a-zA-Z0-9._~+/-]+=*$ ]]; then
            return 0
        fi
        echo
        echo -e "${RED}${CROSS}${NC} Invalid API token"
        echo
    done
}

input_node_domain() {
    read_input NODE_DOMAIN "Node self-steal domain (e.g., example.com): "
    while [[ -z "$NODE_DOMAIN" ]] || ! validate_domain "$NODE_DOMAIN"; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
        echo
        read_input NODE_DOMAIN "Node selfsteal domain: "
    done
}

get_bridge_ip() {
    local show_as_step="${1:-false}"
    if ! BRIDGE_IP=$(curl -q -fsS --noproxy '*' -4 --connect-timeout 5 --max-time 10 https://api.ipify.org) ||
        ! validate_ip "$BRIDGE_IP"; then
        error "Failed to detect bridge server IP"
    fi
    if [ "$BRIDGE_IP" = "$NODE_IP" ]; then
        error "Node IP points back to the bridge server"
    fi
    if [ "$show_as_step" = true ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Bridge IP: ${BRIDGE_IP}"
    else
        echo -e "${CYAN}Bridge IP: ${WHITE}${BRIDGE_IP}${NC}"
    fi
}

input_node_ip() {
    local route
    while true; do
        read_input NODE_IP "Node IP address: "
        if validate_ip "$NODE_IP" && route=$(ip -4 route get "$NODE_IP" 2>/dev/null) && [[ "$route" != local\ * ]]; then
            return 0
        fi
        echo
        echo -e "${RED}${CROSS}${NC} Invalid IP! Please enter a valid IPv4 address (e.g., 1.2.3.4)."
        echo
    done
}

#=============
# CREDENTIALS
#=============

save_credentials() {
    local candidate
    candidate=$(mktemp "${CREDS_FILE}.XXXXXX") || error "Failed to create credentials file"
    if ! printf 'PANEL_DOMAIN="%s"\nAPI_TOKEN="%s"\n' "$PANEL_DOMAIN" "$API_TOKEN" > "$candidate" ||
        ! chmod 600 "$candidate" || ! mv -fT -- "$candidate" "$CREDS_FILE"; then
        rm -f -- "$candidate"
        error "Failed to save credentials"
    fi
}

load_credentials() {
    local line domain token
    if [ ! -e "$CREDS_FILE" ]; then
        input_panel_url
        input_api_token
        return 0
    fi
    [ -f "$CREDS_FILE" ] && [ ! -L "$CREDS_FILE" ] && chmod 600 "$CREDS_FILE" || error "Invalid credentials file"
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            PANEL_DOMAIN=\"*\") domain=${line#PANEL_DOMAIN=\"}; domain=${domain%\"} ;;
            API_TOKEN=\"*\") token=${line#API_TOKEN=\"}; token=${token%\"} ;;
            *) error "Invalid credentials file" ;;
        esac
    done < "$CREDS_FILE"
    validate_domain "$domain" || error "Invalid saved panel domain"
    PANEL_DOMAIN="$domain"
    PANEL_URL="https://${PANEL_DOMAIN}"
    API_TOKEN="$token"
    if ! [[ "$API_TOKEN" =~ ^[a-zA-Z0-9._~+/-]+=*$ ]]; then
        input_api_token
    fi
}

#===============
# API FUNCTIONS
#===============

make_api_request() {
    local method="$1"
    local path="$2"
    local data="${3:-}"
    local response status
    local args=(-q -sS --noproxy '*' --connect-timeout 10 --max-time 30 -X "$method"
        -H @- -H "Content-Type: application/json" -H "X-Remnawave-Client-Type: browser")
    if [ -n "$data" ]; then
        args+=(-d "$data")
    fi
    if ! response=$(printf 'Authorization: Bearer %s\n' "$API_TOKEN" |
        curl "${args[@]}" -w $'\n%{http_code}' "${PANEL_URL}${path}"); then
        echo -e "${RED}${CROSS}${NC} Panel API is not reachable" >&2
        echo >&2
        return 1
    fi
    status="${response##*$'\n'}"
    response="${response%$'\n'*}"
    if [[ "$status" = 401 || "$status" = 403 ]]; then
        echo -e "${RED}${CROSS}${NC} Panel API rejected the token (HTTP $status)" >&2
        echo >&2
        return 2
    fi
    if [[ "$status" != 2?? ]]; then
        echo -e "${RED}${CROSS}${NC} Panel API $method $path failed (HTTP $status)" >&2
        echo >&2
        return 1
    fi
    printf '%s' "$response"
}

fetch_panel_hosts() {
    local status
    command -v jq >/dev/null 2>&1 || error "jq is required to access the panel API"
    if HOSTS_RESPONSE=$(make_api_request GET "/api/hosts"); then
        :
    else
        status=$?
        if [ "$status" -ne 2 ]; then
            error "Failed to fetch hosts from the panel"
        fi
        echo
        input_api_token
        HOSTS_RESPONSE=$(make_api_request GET "/api/hosts") || error "Failed to fetch hosts from the panel"
    fi
    if ! jq -e '.response | type == "array" and all(.[];
        type == "object" and (.uuid | type == "string" and length > 0) and
        (.address | type == "string" and length > 0) and
        (.port | type == "number") and
        has("sni") and (.sni == null or (.sni | type == "string")))' <<< "$HOSTS_RESPONSE" > /dev/null; then
        error "Invalid host list returned by the panel"
    fi
    INBOUNDS_RESPONSE=$(make_api_request GET "/api/config-profiles/inbounds") ||
        error "Failed to fetch inbounds from the panel"
    if ! jq -e '.response.inbounds | type == "array" and all(.[];
        type == "object" and (.uuid | type == "string" and length > 0) and
        (.profileUuid | type == "string" and length > 0) and (.type | type == "string") and
        has("network") and (.network == null or (.network | type == "string")) and
        has("security") and (.security == null or (.security | type == "string")) and
        has("port") and (.port == null or (.port | type == "number")))' <<< "$INBOUNDS_RESPONSE" > /dev/null; then
        error "Invalid inbound list returned by the panel"
    fi
}

filter_virtual_bridge_hosts() {
    local bridge_ip="$1"
    local candidates host_uuid template_uuid template
    candidates=$(jq -r --arg ip "$bridge_ip" '
        .response[] | select(.address == $ip and .port == 443 and
            (.sni // "") == "" and (.isHidden // false) == false and
            ((.excludeFromSubscriptionTypes // []) | index("XRAY_JSON")) == null) |
        select(.xrayJsonTemplateUuid | type == "string") |
        [.uuid, .xrayJsonTemplateUuid] | @tsv' <<< "$HOSTS_RESPONSE") ||
        error "Failed to read the host list"

    while IFS=$'\t' read -r host_uuid template_uuid; do
        [[ "$template_uuid" =~ ^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$ ]] || continue
        if template=$(make_api_request GET "/api/subscription-templates/$template_uuid" 2>/dev/null) &&
            jq -e --arg uuid "$template_uuid" --arg host "$host_uuid" '
                .response | .uuid == $uuid and .templateType == "XRAY_JSON" and
                (.templateJson.remnawave |
                    (.injectHosts | type == "array" and length > 0 and all(.[];
                        (.selector | type == "object") and
                        ((.selectFrom // "HIDDEN") == "HIDDEN" or
                            (.selector.type == "uuids" and
                                (.selector.values | type == "array" and index($host) == null))))) and
                    (.addVirtualHostAsOutbound == null or .addVirtualHostAsOutbound == false))' <<< "$template" >/dev/null 2>&1; then
            HOSTS_RESPONSE=$(jq -c --arg uuid "$host_uuid" '.response |= map(select(.uuid != $uuid))' <<< "$HOSTS_RESPONSE") ||
                error "Failed to filter the host list"
        fi
    done <<< "$candidates"
}

find_panel_host() {
    local domain="$1"
    local bridge_ip="$2"
    local allow_bridge="$3"
    local allow_missing="${4:-false}"
    local matches
    filter_virtual_bridge_hosts "$bridge_ip"
    matches=$(jq -cs --arg domain "${domain,,}" --arg ip "$bridge_ip" '
        .[1].response.inbounds as $inbounds |
        [.[0].response[] | select((.address | ascii_downcase) == $domain or
            ((.sni // "") | ascii_downcase) == $domain or
            (.address == $ip and .port == 443 and (.sni // "") == "")) |
            . as $host |
            [$inbounds[] | select(.uuid == $host.inbound.configProfileInboundUuid and
                .profileUuid == $host.inbound.configProfileUuid)] as $linked |
            {host: $host, inbound: (if ($linked | length) == 1 then $linked[0] else null end)} |
            select(.inbound.type != "hysteria" or .inbound.network != "hysteria" or
                .host.address == $ip)] |
        map(select((.host.address | ascii_downcase) == $domain or
            ((.host.sni // "") | ascii_downcase) == $domain)) as $domain_matches |
        if ($domain_matches | length) > 0 then $domain_matches else . end' <<< "$HOSTS_RESPONSE"$'\n'"$INBOUNDS_RESPONSE") ||
        error "Failed to read the host list"
    if [ "$allow_missing" = true ] && [ "$matches" = "[]" ]; then
        HOST_JSON=
        HOST_UUID=
        HOST_REMARK=
        HOST_ADDRESS=
        return 0
    fi
    if ! HOST_JSON=$(jq -ce --arg domain "$domain" --arg ip "$bridge_ip" --argjson allow_bridge "$allow_bridge" '
        select(length == 1) | .[0] |
        select(.inbound.type == "vless" and .inbound.security == "reality" and
            (.inbound.network == "tcp" or .inbound.network == "raw") and .inbound.port == 443) | .host |
        select((.uuid | type == "string" and length > 0) and
            .sni == $domain and .port == 443 and (.overrideSniFromAddress // false) == false and (.keepSniBlank // false) == false and
            (.address == $domain or ($allow_bridge and .address == $ip)))' <<< "$matches"); then
        error "No unique compatible Reality host for ${domain}. Check its inbound, address, port and SNI in the panel."
    fi
    HOST_UUID=$(jq -r '.uuid' <<< "$HOST_JSON") || error "Invalid host UUID"
    HOST_REMARK=$(jq -r '.remark // ""' <<< "$HOST_JSON") || error "Invalid host remark"
    HOST_ADDRESS=$(jq -r '.address' <<< "$HOST_JSON") || error "Invalid host address"
}

patch_panel_host() {
    local address="$1"
    local data response
    if [ "$HOST_ADDRESS" = "$address" ]; then
        return 0
    fi
    data=$(jq -n --arg uuid "$HOST_UUID" --arg address "$address" '{uuid: $uuid, address: $address}') ||
        error "Failed to build host update"
    response=$(make_api_request PATCH "/api/hosts" "$data") ||
        error "Host update could not be confirmed. Bridge routing and node records retained. Retry the operation."
    if ! jq -e --arg uuid "$HOST_UUID" --arg address "$address" '
        .response | .uuid == $uuid and .address == $address' <<< "$response" > /dev/null; then
        error "Host update could not be confirmed. Bridge routing and node records retained. Retry the operation."
    fi
}

update_panel_host() {
    local node_domain="$1"
    local bridge_ip="$2"
    local expected_uuid="$HOST_UUID"
    echo -e "${CYAN}${INFO}${NC} Updating host in panel..."
    echo -e "${GRAY}  ${ARROW}${NC} Fetching hosts"
    fetch_panel_hosts
    find_panel_host "$node_domain" "$bridge_ip" true
    [ "$HOST_UUID" = "$expected_uuid" ] || error "Panel host changed during setup. Bridge routing retained."
    save_credentials

    echo -e "${GRAY}  ${ARROW}${NC} Setting address=${bridge_ip}, sni=${node_domain}"
    patch_panel_host "$bridge_ip"
    echo -e "${GREEN}${CHECK}${NC} Host updated"
}

restore_panel_host() {
    local node_domain="$1"
    local bridge_ip="$2"
    local expected_uuid="$HOST_UUID"
    echo -e "${CYAN}${INFO}${NC} Restoring host in panel..."
    echo -e "${GRAY}  ${ARROW}${NC} Fetching hosts"
    fetch_panel_hosts
    find_panel_host "$node_domain" "$bridge_ip" true
    [ "$HOST_UUID" = "$expected_uuid" ] || error "Panel host changed during removal. Bridge routing retained."
    save_credentials

    echo -e "${GRAY}  ${ARROW}${NC} Restoring address=${node_domain}, sni=${node_domain}"
    patch_panel_host "$node_domain"
    echo -e "${GREEN}${CHECK}${NC} Host restored"
}

verify_restored_hosts() {
    local selected_domain="${1:-}"
    local domain node_ip bridge_ip
    echo -e "${CYAN}${INFO}${NC} Verifying restored hosts..."
    echo -e "${GRAY}  ${ARROW}${NC} Fetching hosts"
    fetch_panel_hosts
    while IFS=: read -r domain node_ip bridge_ip _ || [ -n "$domain" ]; do
        [[ "$domain" != @cdn.* ]] || continue
        if [ -n "$selected_domain" ] && [ "$domain" != "$selected_domain" ]; then
            continue
        fi
        find_panel_host "$domain" "$bridge_ip" true true
        if [ -n "$HOST_UUID" ] && [ "$HOST_ADDRESS" != "$domain" ]; then
            error "Host for $domain still points to the bridge. Node records retained. Retry removal."
        fi
        if [ -z "$selected_domain" ] &&
            ! jq -e --arg ip "$bridge_ip" 'all(.response[]; .address != $ip or .port != 443)' <<< "$HOSTS_RESPONSE" > /dev/null; then
            error "A panel host still uses ${bridge_ip}:443. Node records retained. Check the panel before retrying removal."
        fi
    done < "$NODES_FILE" || error "Failed to read node records"
    save_credentials
    echo -e "${GREEN}${CHECK}${NC} Host restoration verified"
    echo
}

#===================
# HAPROXY FUNCTIONS
#===================

generate_haproxy_config() {
    local nodes_file="$1"
    local legacy="${2:-false}"
    local shared="${3:-false}"
    local origin_aliases="${4:-true}"
    local node_domain node_ip backend_name origin_alias
    local -A explicit_sni=()
    cat <<'EOF' || return 1
global
    log /dev/log local0
    maxconn 50000

defaults
    log global
    mode tcp
    timeout connect 5s
    timeout client 30s
    timeout server 30s

frontend main_front
    bind *:443
    tcp-request inspect-delay 5s
    tcp-request content set-var(sess.ssl_sni) req.ssl_sni
    tcp-request content accept if { req_ssl_hello_type 1 }
EOF

    while IFS=: read -r node_domain _ || [ -n "$node_domain" ]; do
        node_domain=${node_domain#@}
        explicit_sni[${node_domain,,}]=1
        backend_name="$node_domain"
        if [ "$legacy" = true ]; then
            backend_name=$(echo "$node_domain" | sed 's/[.-]/_/g')
        fi
        echo "    use_backend ${backend_name}_backend if { req.ssl_sni -i ${node_domain} }" || return 1
    done < "$nodes_file"
    if [[ "$origin_aliases" = true && "$legacy" = false && "$shared" = false ]]; then
        while IFS=: read -r node_domain _ || [ -n "$node_domain" ]; do
            [[ "$node_domain" = @cdn.* ]] || continue
            origin_alias=${node_domain#@cdn.}
            validate_domain "$origin_alias" && [ -z "${explicit_sni[${origin_alias,,}]}" ] || continue
            echo "    use_backend ${node_domain#@}_backend if { req.ssl_sni -i ${origin_alias} }" || return 1
        done < "$nodes_file"
    fi
    if [ "$shared" = true ]; then
        echo "    default_backend yandex_cdn_backend" || return 1
    fi

    while IFS=: read -r node_domain node_ip _ || [ -n "$node_domain" ]; do
        backend_name="${node_domain#@}"
        if [ "$legacy" = true ]; then
            backend_name=$(echo "$backend_name" | sed 's/[.-]/_/g')
        fi
        printf '\nbackend %s_backend\n' "$backend_name" || return 1
        if [[ "$node_domain" = @cdn.* ]]; then
            echo '    timeout tunnel 1h' || return 1
        fi
        printf '    server node %s:443\n' "$node_ip" || return 1
    done < "$nodes_file"

    if [ "$shared" = true ]; then
        printf '\nbackend yandex_cdn_backend\n    timeout tunnel 1h\n    server nginx 127.0.0.1:%s send-proxy-v2\n' \
            "$CDN_LOCAL_HTTPS_PORT" || return 1
    fi
}

is_bridge_configuration() {
    local file="$1"
    validate_nodes "$file" || return 1
    if is_shared_cdn_frontend &&
        cmp -s "$HAPROXY_CONFIG" <(generate_haproxy_config "$file" false true); then
        return 0
    fi
    [ -s "$file" ] || return 1
    cmp -s "$HAPROXY_CONFIG" <(generate_haproxy_config "$file") ||
        cmp -s "$HAPROXY_CONFIG" <(generate_haproxy_config "$file" false false false) ||
        cmp -s "$HAPROXY_CONFIG" <(generate_haproxy_config "$file" true)
}

reload_haproxy() {
    if systemctl is-active --quiet haproxy; then
        systemctl reload haproxy > /dev/null 2>&1 || return 1
    else
        systemctl start haproxy > /dev/null 2>&1 || return 1
    fi
    systemctl is-active --quiet haproxy
}

stage_nodes() {
    local records="$1"
    local candidate
    candidate=$(mktemp "${NODES_FILE}.XXXXXX") || error "Failed to create node records"
    if { [ -n "$records" ] && ! printf '%s\n' "$records" > "$candidate"; } ||
        ! validate_nodes "$candidate" || ! mv -fT -- "$candidate" "$PENDING_NODES"; then
        rm -f -- "$candidate"
        error "Failed to prepare pending node records"
    fi
}

publish_nodes() {
    local setup="${1:-false}"
    local records_file="${2:-$PENDING_NODES}"
    local shared="${3:-false}"
    local candidate backup validation_output
    if [ "$#" -lt 3 ] && is_shared_cdn_frontend; then
        shared=true
    fi
    validate_nodes "$records_file" || error "Invalid node configuration"
    detect_bridge_state
    [[ "$BRIDGE_STATE" = installed || "$BRIDGE_STATE" = installing || "$BRIDGE_STATE" = installing-cdn ]] ||
        error "Cannot verify ownership of HAProxy configuration"

    if [ "$setup" = true ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Writing configuration"
    else
        echo -e "${GRAY}  ${ARROW}${NC} Updating configuration"
    fi
    candidate=$(mktemp "${HAPROXY_CONFIG}.XXXXXX") || error "Failed to create HAProxy configuration"
    if ! generate_haproxy_config "$records_file" false "$shared" > "$candidate"; then
        rm -f -- "$candidate"
        error "Failed to write HAProxy configuration"
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Validating configuration"
    if ! validation_output=$(haproxy -c -f "$candidate" 2>&1); then
        rm -f -- "$candidate"
        printf '%s\n' "$validation_output"
        if [ "$records_file" = "$PENDING_NODES" ] && ! is_bridge_configuration "$PENDING_NODES"; then
            rm -f -- "$PENDING_NODES" || error "Failed to discard invalid pending configuration"
        fi
        error "HAProxy configuration validation failed. Existing configuration retained."
    fi
    backup=$(mktemp "${HAPROXY_CONFIG}.backup.XXXXXX") || error "Failed to create HAProxy configuration backup"
    if ! cp -p "$HAPROXY_CONFIG" "$backup" ||
        ! chmod 644 "$candidate" || ! mv -fT -- "$candidate" "$HAPROXY_CONFIG"; then
        rm -f -- "$candidate" "$backup"
        error "Failed to publish HAProxy configuration"
    fi
    if [ "$setup" = true ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Enabling and starting HAProxy"
    else
        echo -e "${GRAY}  ${ARROW}${NC} Reloading HAProxy"
    fi
    if ! systemctl enable haproxy > /dev/null 2>&1 || ! reload_haproxy; then
        if ! mv -fT -- "$backup" "$HAPROXY_CONFIG" || ! reload_haproxy; then
            error "Failed to reload HAProxy and recover its previous configuration. Node records retained."
        fi
        error "Failed to reload HAProxy. Previous configuration restored. Retry the operation."
    fi
    if [ "$records_file" = "$PENDING_NODES" ] && ! mv -fT -- "$PENDING_NODES" "$NODES_FILE"; then
        error "Failed to save node records. Run the bridge script again to recover pending configuration."
    fi
    rm -f -- "$backup" || error "Failed to remove HAProxy configuration backup"
}

recover_pending_nodes() {
    if [ -e "$PENDING_NODES" ]; then
        local domain
        local removed_domains=()
        if [ -f "$NODES_FILE" ]; then
            while IFS=: read -r domain _ || [ -n "$domain" ]; do
                if ! awk -F: -v domain="$domain" '$1 == domain { found = 1 } END { exit !found }' "$PENDING_NODES"; then
                    if [[ "$domain" = @cdn.* ]]; then
                        echo -e "${CYAN}${INFO}${NC} Restoring routes after interrupted Yandex CDN removal..."
                        publish_nodes false "$NODES_FILE"
                        rm -f -- "$PENDING_NODES" || error "Failed to clear the pending Yandex CDN removal"
                        echo -e "${GREEN}${CHECK}${NC} Routes restored. Select Remove node to retry the Yandex CDN removal."
                        echo
                        return 0
                    fi
                    removed_domains+=("$domain")
                fi
            done < "$NODES_FILE" || error "Failed to read node records"
        fi
        if [ "${#removed_domains[@]}" -gt 0 ]; then
            if is_bridge_configuration "$PENDING_NODES"; then
                echo -e "${CYAN}${INFO}${NC} Restoring previous routes before recovery..."
                publish_nodes false "$NODES_FILE"
                echo -e "${GREEN}${CHECK}${NC} Previous routes restored"
                echo
            fi
            load_credentials
            for domain in "${removed_domains[@]}"; do
                verify_restored_hosts "$domain"
            done
        fi
        echo -e "${CYAN}${INFO}${NC} Recovering pending configuration..."
        publish_nodes
        echo -e "${GREEN}${CHECK}${NC} Configuration recovered"
        echo
    fi
}

check_node_https() {
    local domain="$1"
    local ip="$2"
    if ! curl -q -sS --noproxy '*' --connect-timeout 5 --max-time 10 \
        --resolve "$domain:443:$ip" -o /dev/null "https://$domain/"; then
        error "Failed to reach $domain through $ip:443. Check node IP, firewall and TLS."
    fi
}

#=========================
# NODE FIREWALL FUNCTIONS
#=========================

print_restrict_commands() {
    local remark=$1
    local node_ip=$2
    local bridge_ip=$3

    echo -e "${CYAN}After refreshing the subscription and checking the connection through the bridge,${NC}"
    echo -e "${CYAN}on \"${remark}\" node (${node_ip}), allow port 443 only from this bridge:${NC}"
    echo
    echo -e "${WHITE}ufw allow from ${bridge_ip} to any port 443 proto tcp comment 'Bridge' &&${NC}"
    echo -e "${WHITE}ufw delete allow 443/tcp${NC}"
}

print_reopen_commands() {
    local remark=$1
    local node_ip=$2
    local bridge_ip=$3

    echo -e "${CYAN}On \"${remark}\" node (${node_ip}), reopen port 443 for direct access:${NC}"
    echo
    echo -e "${WHITE}ufw allow 443/tcp comment 'HTTPS' &&${NC}"
    echo -e "${WHITE}ufw delete allow from ${bridge_ip} to any port 443 proto tcp${NC}"
}

#======================
# MAIN ENTRY FUNCTIONS
#======================

setup_standard_bridge() {
    echo
    echo -e "${PURPLE}=============${NC}"
    echo -e "${WHITE}Bridge Setup${NC}"
    echo -e "${PURPLE}=============${NC}"
    echo

    input_panel_url
    input_api_token
    input_node_domain
    input_node_ip
    BRIDGE_IP=
    if command -v curl >/dev/null 2>&1 && [ -s /etc/ssl/certs/ca-certificates.crt ]; then
        get_bridge_ip
    fi

    install_bridge
}

install_bridge() {
    set -e
    detect_bridge_state
    [[ "$BRIDGE_STATE" = absent || "$BRIDGE_STATE" = installing ]] || error "Bridge setup state changed"
    if [ "$BRIDGE_STATE" = absent ]; then
        check_bridge_https_port
    fi
    save_bridge_state installing

    echo
    echo -e "${GREEN}Installing packages${NC}"
    echo -e "${GREEN}===================${NC}"
    echo
    ensure_dns
    echo
    install_system_packages

    echo
    echo -e "${GREEN}Configuring bridge${NC}"
    echo -e "${GREEN}==================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Configuring HAProxy..."
    if [ -z "$BRIDGE_IP" ]; then
        get_bridge_ip true
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Checking node and panel host"
    fetch_panel_hosts
    find_panel_host "$NODE_DOMAIN" "$BRIDGE_IP" false
    check_node_https "$NODE_DOMAIN" "$NODE_IP"
    save_credentials

    if [ -e "$PENDING_NODES" ]; then
        local pending_domain pending_ip pending_bridge
        IFS=: read -r pending_domain pending_ip pending_bridge _ < "$PENDING_NODES"
        [ "$pending_domain:$pending_ip:$pending_bridge" = "$NODE_DOMAIN:$NODE_IP:$BRIDGE_IP" ] ||
            error "Retry setup with the pending node: $pending_domain ($pending_ip)"
    else
        stage_nodes "$NODE_DOMAIN:$NODE_IP:$BRIDGE_IP"
    fi

    publish_nodes true
    echo -e "${GRAY}  ${ARROW}${NC} Checking HTTPS through HAProxy"
    check_node_https "$NODE_DOMAIN" 127.0.0.1
    echo -e "${GREEN}${CHECK}${NC} HAProxy configured"

    echo
    echo -e "${GREEN}Updating panel${NC}"
    echo -e "${GREEN}==============${NC}"
    echo

    update_panel_host "$NODE_DOMAIN" "$BRIDGE_IP"
    rm -f -- "$STATE_FILE" || error "Failed to clear bridge setup state"

    echo
    echo -e "${PURPLE}========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Installation complete"
    echo -e "${PURPLE}========================${NC}"
    echo
    echo -e "${YELLOW}${WARNING}${NC} Action required"
    echo
    print_restrict_commands "${HOST_REMARK:-$NODE_DOMAIN}" "$NODE_IP" "$BRIDGE_IP"
    echo
}

add_node() {
    echo
    echo -e "${PURPLE}=========${NC}"
    echo -e "${WHITE}Add Node${NC}"
    echo -e "${PURPLE}=========${NC}"
    echo

    recover_pending_nodes
    load_credentials

    input_node_domain
    input_node_ip
    get_bridge_ip
    local cdn_domain="${NODE_DOMAIN,,}"
    if [[ "$cdn_domain" = cdn.* ]] && is_shared_cdn_frontend &&
        [ -f "$CDN_BRIDGE_DIR/nodes/${cdn_domain#cdn.}/route.json" ]; then
        echo
        error "The SNI $NODE_DOMAIN is already used by the Yandex CDN bridge"
    fi

    local domain node_ip bridge_ip existing=false conflicting_sni=
    while IFS=: read -r domain node_ip bridge_ip _ || [ -n "$domain" ]; do
        if [[ "$domain" = @cdn.* ]]; then
            if [[ "${domain,,}" = "@${NODE_DOMAIN,,}" ||
                ( "${domain,,}" = "@cdn.${NODE_DOMAIN,,}" && "$node_ip" != "$NODE_IP" ) ]]; then
                echo
                error "The SNI $NODE_DOMAIN is already used by a Yandex CDN node"
            fi
            if [ "$node_ip" = "$NODE_IP" ]; then
                conflicting_sni=${domain#@}
            fi
            continue
        fi
        if [ "${domain,,}" = "${NODE_DOMAIN,,}" ]; then
            if [ "$domain:$node_ip:$bridge_ip" != "$NODE_DOMAIN:$NODE_IP:$BRIDGE_IP" ]; then
                error "Node domain $NODE_DOMAIN is already configured with different addresses"
            fi
            existing=true
        elif [ "$node_ip" = "$NODE_IP" ]; then
            error "Node IP $NODE_IP is already configured for $domain"
        fi
    done < "$NODES_FILE"
    if [[ "$existing" = false && -n "$conflicting_sni" ]]; then
        echo
        error "Node IP $NODE_IP is already configured for $conflicting_sni"
    fi

    echo
    echo -e "${GREEN}Configuring bridge${NC}"
    echo -e "${GREEN}==================${NC}"
    echo
    echo -e "${CYAN}${INFO}${NC} Adding node..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking node and panel host"
    fetch_panel_hosts
    find_panel_host "$NODE_DOMAIN" "$BRIDGE_IP" "$existing"
    check_node_https "$NODE_DOMAIN" "$NODE_IP"
    save_credentials

    if [ "$existing" = false ]; then
        local records
        records=$(cat "$NODES_FILE") || error "Failed to read node records"
        stage_nodes "${records:+$records$'\n'}$NODE_DOMAIN:$NODE_IP:$BRIDGE_IP"
        publish_nodes
    else
        echo -e "${GRAY}  ${ARROW}${NC} Node route already configured"
        reload_haproxy || error "Failed to reload HAProxy"
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Checking HTTPS through HAProxy"
    check_node_https "$NODE_DOMAIN" 127.0.0.1
    echo -e "${GREEN}${CHECK}${NC} Node added"

    echo
    echo -e "${GREEN}Updating panel${NC}"
    echo -e "${GREEN}==============${NC}"
    echo

    update_panel_host "$NODE_DOMAIN" "$BRIDGE_IP"
    rm -f -- "$STATE_FILE" || error "Failed to clear bridge setup state"

    echo
    echo -e "${PURPLE}=============${NC}"
    echo -e "${GREEN}${CHECK}${NC} Node added"
    echo -e "${PURPLE}=============${NC}"
    echo
    echo -e "${YELLOW}${WARNING}${NC} Action required"
    echo
    print_restrict_commands "${HOST_REMARK:-$NODE_DOMAIN}" "$NODE_IP" "$BRIDGE_IP"
    echo
}

confirm_reopen() {
    local remark="$1"
    local node_ip="$2"
    local bridge_ip="$3"
    local confirm
    echo -e "${YELLOW}${WARNING}${NC} Action required"
    echo
    print_reopen_commands "$remark" "$node_ip" "$bridge_ip"
    echo
    read_input confirm "Is direct access to the node verified? (y/n): " "$YELLOW"
    echo
    if [[ "$confirm" != y && "$confirm" != Y ]]; then
        echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
        echo
        exit 0
    fi
}

prepare_host_removal() {
    local node_domain="$1"
    local node_ip="$2"
    local bridge_ip="$3"
    local confirm
    echo -e "${GRAY}  ${ARROW}${NC} Fetching hosts"
    fetch_panel_hosts
    find_panel_host "$node_domain" "$bridge_ip" true true
    save_credentials
    if [ -z "$HOST_UUID" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} No matching host found"
        echo -e "${GREEN}${CHECK}${NC} Host step skipped"
        echo
        echo -e "${YELLOW}${WARNING}${NC} No panel host for $node_domain. Its bridge route will be removed."
        echo
        read_input confirm "Remove stale bridge route? (y/n): " "$YELLOW"
        echo
        if [[ "$confirm" != y && "$confirm" != Y ]]; then
            echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
            echo
            exit 0
        fi
        return 0
    fi
    if [ "$BRIDGE_STATE" = removing ] && [ "$HOST_ADDRESS" = "$node_domain" ]; then
        echo -e "${GREEN}${CHECK}${NC} Host already restored"
        echo
        return 0
    fi

    echo -e "${GREEN}${CHECK}${NC} Host checked"
    echo
    confirm_reopen "${HOST_REMARK:-$node_domain}" "$node_ip" "$bridge_ip"
    restore_panel_host "$node_domain" "$bridge_ip"
    echo
}

remove_node() {
    if [ ! -f "$NODES_FILE" ] && [ ! -f "$PENDING_NODES" ]; then
        error "No nodes configured"
    fi

    echo
    echo -e "${PURPLE}============${NC}"
    echo -e "${WHITE}Remove Node${NC}"
    echo -e "${PURPLE}============${NC}"
    echo

    recover_pending_nodes
    has_bridge_nodes standard || error "No Standard nodes configured"
    load_credentials

    echo -e "${CYAN}Configured nodes:${NC}"
    echo
    local i=1
    local node_domains=()
    local domain node_ip bridge_ip
    while IFS=: read -r domain node_ip bridge_ip _ || [ -n "$domain" ]; do
        [[ "$domain" != @cdn.* ]] || continue
        echo -e "${WHITE}${i}.${NC} ${domain} ${ARROW} ${node_ip} ${GRAY}(bridge IP: ${bridge_ip})${NC}"
        node_domains+=("$domain")
        i=$((i + 1))
    done < "$NODES_FILE"
    echo
    read_input selection "Select node to remove (1-${#node_domains[@]}): "
    echo

    if ! [[ "$selection" =~ ^[1-9][0-9]*$ ]] || [ "${#selection}" -gt "${#i}" ] ||
        [ "$selection" -gt "${#node_domains[@]}" ]; then
        error "Invalid selection"
    fi
    local selected_node="${node_domains[$((selection - 1))]}"
    local selected_ip selected_bridge
    while IFS=: read -r domain node_ip bridge_ip _ || [ -n "$domain" ]; do
        if [ "$domain" = "$selected_node" ]; then
            selected_ip="$node_ip"
            selected_bridge="$bridge_ip"
        fi
    done < "$NODES_FILE"
    while IFS=: read -r domain node_ip bridge_ip _ || [ -n "$domain" ]; do
        if [[ "$domain" != @cdn.* && "$domain" != "$selected_node" && "$node_ip" = "$selected_ip" ]]; then
            error "Another route uses the same node IP. Remove the bridge to restore both hosts safely."
        fi
    done < "$NODES_FILE"

    local removal_target="its bridge route" remove_services=false
    if [ "${#node_domains[@]}" -eq 1 ] && ! is_shared_cdn_frontend && ! has_bridge_nodes cdn; then
        removal_target="the bridge"
        remove_services=true
    fi
    echo -e "${YELLOW}${WARNING}${NC} This will restore $selected_node ($selected_ip) for direct access and remove $removal_target."
    echo
    local confirm
    read_input confirm "Are you sure? (y/n): " "$YELLOW"
    echo
    if [[ "$confirm" != y && "$confirm" != Y ]]; then
        echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
        echo
        return 0
    fi

    echo -e "${CYAN}${INFO}${NC} Preparing node removal..."
    prepare_host_removal "$selected_node" "$selected_ip" "$selected_bridge"

    if [ "$remove_services" = true ]; then
        _remove_bridge_services
        return
    fi

    verify_restored_hosts "$selected_node"
    echo -e "${CYAN}${INFO}${NC} Removing node ${selected_node}..."
    local records
    records=$(awk -F: -v domain="$selected_node" '$1 != domain' "$NODES_FILE") || error "Failed to prepare node removal"
    stage_nodes "$records"
    publish_nodes

    echo -e "${GREEN}${CHECK}${NC} HAProxy updated"
    echo
    echo -e "${PURPLE}===============${NC}"
    echo -e "${GREEN}${CHECK}${NC} Node removed"
    echo -e "${PURPLE}===============${NC}"
    echo
}

_remove_bridge_services() {
    local show_completion="${1:-true}"
    detect_bridge_state
    [[ "$BRIDGE_STATE" = installed || "$BRIDGE_STATE" = removing || "$BRIDGE_STATE" = installing-cdn ]] ||
        error "Cannot verify ownership of HAProxy"
    if has_bridge_nodes standard; then
        verify_restored_hosts
    fi
    save_bridge_state removing

    echo -e "${CYAN}${INFO}${NC} Stopping HAProxy..."
    echo -e "${GRAY}  ${ARROW}${NC} Stopping service"
    if command -v haproxy >/dev/null 2>&1; then
        if ! systemctl stop haproxy > /dev/null 2>&1 || ! systemctl disable haproxy > /dev/null 2>&1; then
            error "Failed to stop or disable HAProxy. Retry removal."
        fi
    fi
    echo -e "${GREEN}${CHECK}${NC} HAProxy stopped"

    echo
    echo -e "${CYAN}${INFO}${NC} Removing HAProxy..."
    echo -e "${GRAY}  ${ARROW}${NC} Uninstalling package"
    if ! apt-get purge -y haproxy > /dev/null 2>&1; then
        error "Failed to uninstall HAProxy. Retry removal."
    fi
    echo -e "${GREEN}${CHECK}${NC} HAProxy removed"

    echo
    echo -e "${CYAN}${INFO}${NC} Cleaning up files..."
    if [ -f "$CDN_RELAY_HTTPS_RULE_FILE" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Removing the bridge HTTPS firewall rule"
        remove_owned_ufw_rule "$CDN_RELAY_HTTPS_RULE_FILE" \
            "$CDN_RELAY_HTTPS_RULE_COMMENT" allow 443/tcp ||
            error "Failed to remove the bridge HTTPS firewall rule"
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Removing ${DIR_BRIDGE}"
    rm -rf -- "$DIR_BRIDGE" || error "Failed to remove bridge files"
    echo -e "${GREEN}${CHECK}${NC} Files removed"

    if [ "$show_completion" = true ]; then
        echo
        echo -e "${PURPLE}=================${NC}"
        echo -e "${GREEN}${CHECK}${NC} Bridge removed"
        echo -e "${PURPLE}=================${NC}"
    fi
    echo
}

remove_bridge() {
    if [ "$BRIDGE_STATE" = removing ]; then
        if [ ! -f "$NODES_FILE" ]; then
            _remove_bridge_services
            return
        fi
    else
        recover_pending_nodes
    fi
    if has_bridge_nodes standard; then
        load_credentials
    fi

    echo -e "${GREEN}Restoring hosts${NC}"
    echo -e "${GREEN}===============${NC}"
    echo

    local node_domain node_ip bridge_ip
    while IFS=: read -r -u 3 node_domain node_ip bridge_ip _ || [ -n "$node_domain" ]; do
        if [[ "$node_domain" = @cdn.* ]]; then
            confirm_cdn_relay_removal "${node_domain#@}" "$node_ip" || return 0
        else
            echo -e "${CYAN}${INFO}${NC} Preparing host restoration..."
            prepare_host_removal "$node_domain" "$node_ip" "$bridge_ip"
        fi
    done 3< "$NODES_FILE" || error "Failed to read node records"

    _remove_bridge_services
}

lock_cdn_bridge() {
    local lock_file="$CDN_BRIDGE_DIR/lock"
    local owner permissions legacy_lock_fd

    [ ! -L "$CDN_BRIDGE_DIR" ] || error "Invalid Yandex CDN bridge directory"
    mkdir -p -- "$CDN_BRIDGE_DIR" || error "Failed to create Yandex CDN bridge lock directory"
    read -r owner permissions < <(stat -c '%u %a' -- "$CDN_BRIDGE_DIR") &&
        [ "$owner" = "$EUID" ] && (( (8#$permissions & 022) == 0 )) ||
        error "Invalid Yandex CDN bridge directory"
    [ ! -L "$lock_file" ] && { [ ! -e "$lock_file" ] || [ -f "$lock_file" ]; } ||
        error "Invalid Yandex CDN bridge lock file"

    exec {legacy_lock_fd}>> "$lock_file" || error "Failed to open Yandex CDN bridge lock file"
    flock -n "$legacy_lock_fd" || error "Another bridge operation is running"
}

has_cdn_bridge_state() {
    [ -s "$CDN_BRIDGE_CONFIG" ] || [ -e "$CDN_BRIDGE_REMOVAL_FILE" ] ||
        [ -L "$CDN_BRIDGE_REMOVAL_FILE" ]
}

is_shared_cdn_frontend() {
    [ -f "$CDN_SHARED_FRONTEND_FILE" ] && [ ! -L "$CDN_SHARED_FRONTEND_FILE" ] &&
        has_cdn_bridge_state
}

lock_standard_bridge() {
    lock_cdn_bridge
    if ! is_shared_cdn_frontend; then
        check_cdn_bridge_state
    fi
}

select_bridge_type() {
    local choice
    check_bridge_https_port
    show_bridge_type_menu
    read_input choice "Enter your choice: "

    case "$choice" in
        1)
            lock_standard_bridge
            log_entry
            setup_standard_bridge
            ;;
        2)
            lock_standard_bridge
            log_entry
            setup_cdn_relay true
            ;;
        3)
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

#========================
# CDN VALIDATION FUNCTIONS
#========================

validate_cdn_domain() {
    local domain=$1
    if [[ "$domain" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}$ ]]; then
        return 0
    fi
    return 1
}

validate_cdn_ip() {
    local ip="$1"
    local octet
    local -a octets

    [[ "$ip" =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || return 1
    IFS=. read -r -a octets <<< "$ip"
    for octet in "${octets[@]}"; do
        ((octet <= 255)) || return 1
    done
    return 0
}

#==========================
# CDN SYSTEM CHECK FUNCTIONS
#==========================

cdn_error() {
    local message="$1"
    if [ "$BASHPID" != "${CDN_RUN_PID:-$$}" ]; then
        printf '%s\n' "$message" >&2
        exit 1
    fi
    if [ -n "${COMMAND_LOG:-}" ] &&
        { printf '%s\n' "$message"; cat "$COMMAND_LOG"; } > "$CDN_BRIDGE_DIR/errors.log"; then
        message="$message. See $CDN_BRIDGE_DIR/errors.log"
    fi
    printf '%b %s\n\n' "${RED}${CROSS}${NC}" "$message"
    exit 1
}

prepare_error_log() {
    COMMAND_LOG=$(mktemp "$CDN_BRIDGE_DIR/.command-output.XXXXXX" 2>/dev/null) ||
        cdn_error "Failed to create the command log"
    trap 'rm -f -- "$COMMAND_LOG"' EXIT
    exec 2>"$COMMAND_LOG"
}

#==================
# CDN MENU FUNCTIONS
#==================

show_cdn_menu() {
    echo
    echo -e "${PURPLE}==============================${NC}"
    echo -e "${WHITE}REMNAWAVE XHTTP YA CDN BRIDGE${NC}"
    echo -e "${PURPLE}==============================${NC}"
    echo
    echo -e "${CYAN}Please select an option:${NC}"
    echo
    if [ ! -f "$CDN_BRIDGE_REMOVAL_FILE" ]; then
        echo -e "${RED}2.${NC} Remove node"
    fi
    echo -e "${RED}3.${NC} Remove bridge"
    echo -e "${YELLOW}4.${NC} Exit"
    echo
}

#===================
# CDN INPUT FUNCTIONS
#===================

read_cdn_input() {
    local variable_name="$1"
    local prompt="$2"
    local prompt_color="${3:-$CYAN}"
    local input_value
    local LC_ALL=C.UTF-8

    printf -v prompt '\001%b\002%s\001%b\002' "$prompt_color" "$prompt" "$NC"
    if ! IFS= read -r -e -p "$prompt" input_value 2>&1; then
        echo
        cdn_error "Failed to read input"
    fi

    input_value="${input_value#"${input_value%%[![:space:]]*}"}"
    input_value="${input_value%"${input_value##*[![:space:]]}"}"
    printf -v "$variable_name" '%s' "$input_value"
}


load_cdn_credentials() {
    [ -f "$CDN_BRIDGE_CONFIG" ] && [ ! -L "$CDN_BRIDGE_CONFIG" ] && [ -s "$CDN_BRIDGE_CONFIG" ] ||
        cdn_error "Invalid bridge credentials file. Restore $CDN_BRIDGE_CONFIG"
    unset PANEL_DOMAIN API_TOKEN PANEL_IP BRIDGE_IP
    source "$CDN_BRIDGE_CONFIG" || cdn_error "Failed to read bridge credentials. Restore $CDN_BRIDGE_CONFIG"
    validate_cdn_domain "${PANEL_DOMAIN:-}" && validate_cdn_ip "${PANEL_IP:-}" && validate_cdn_ip "${BRIDGE_IP:-}" &&
        [[ "${API_TOKEN:-}" = *[![:space:]]* && "$API_TOKEN" != *[[:cntrl:]]* ]] ||
        cdn_error "Invalid saved bridge credentials. Restore $CDN_BRIDGE_CONFIG"
    PANEL_URL="https://$PANEL_DOMAIN"
}


#========================
# CDN BRIDGE CONFIGURATION
#========================

BRIDGE_NGINX_IMAGE="nginx:1.30"
BRIDGE_NGINX_CONF="/opt/remnanode/nginx.conf"
readonly LEGACY_BRIDGE_COMPOSE_SHA256="be0510b9ecbab0f435ec46364e7709ddc2e2e39ad114fb29a992085b0cd5467c"

read_state() {
    if [ -f "$1" ]; then
        cat -- "$1"
    fi
}

api_request() {
    local method="$1"
    local path="$2"
    local body="${3:-}"
    local include_status="${4:-false}"
    local args=(-q -sS --connect-timeout 5 --max-time 25 -X "$method"
        -H 'Content-Type: application/json'
        -H 'X-Remnawave-Client-Type: browser')
    if [ "$include_status" = true ]; then
        args+=(-w '\n%{http_code}')
    else
        args+=(-f)
    fi
    if [ -n "$body" ]; then
        args+=(--data-binary @-)
    fi
    curl "${args[@]}" -H @<(printf 'Authorization: Bearer %s\n' "$API_TOKEN") "$PANEL_URL$path" <<< "$body"
}

api_read() {
    local path="$1"
    local max_attempts=1
    local attempt response status

    [ "$path" = /api/hosts ] && max_attempts=3
    for ((attempt=1; attempt<=max_attempts; attempt++)); do
        if response=$(api_request GET "$path"); then
            break
        else
            status=$?
        fi
        if [ "$attempt" -eq "$max_attempts" ] || [[ "$status" != 6 && "$status" != 28 ]]; then
            return "$status"
        fi
        printf 'Retrying GET %s in 1s (attempt %s of %s)\n' "$path" "$((attempt + 1))" "$max_attempts" >&2
        sleep 1
    done

    if [ "$path" = /api/hosts ]; then
        jq -ce '
            def nullable_id: . == null or (type == "string" and length > 0);
            .response | arrays |
            select(all(.[]; type == "object" and (.uuid | type == "string" and length > 0) and
                (.inbound | type == "object" and has("configProfileUuid") and has("configProfileInboundUuid") and
                    (.configProfileUuid | nullable_id) and (.configProfileInboundUuid | nullable_id))))
        ' <<< "$response" || {
            printf 'The panel returned an invalid host list\n' >&2
            return 1
        }
    else
        jq -ce '.response | select(. != null)' <<< "$response"
    fi
}

api_write() {
    local response
    response=$(api_request "$1" "$2" "$3") && jq -ce '.response | select(. != null and . != false)' <<< "$response"
}

find_panel_objects() {
    local path="$1"
    local request="$2"
    local name response
    name=$(jq -er '.name // .username' <<< "$request") || return 1
    if [ "$path" = /api/users ]; then
        response=$(api_request GET "$path/by-username/$name" '' true) || return 1
        case "${response##*$'\n'}" in
            404) printf '[]\n' ;;
            200) jq -ce --arg name "$name" '.response | select(.username == $name) | [.]' <<< "${response%$'\n'*}" ;;
            *) printf 'User lookup returned HTTP %s\n' "${response##*$'\n'}" >&2; return 1 ;;
        esac
        return $?
    fi

    response=$(api_read "$path") || return 1
    jq -ce --arg path "$path" --arg name "$name" '
        if $path == "/api/config-profiles" then .configProfiles
        elif $path == "/api/internal-squads" then .internalSquads
        else . end |
        select(type == "array") | map(select(.name == $name))
    ' <<< "$response"
}

report_unconfirmed_panel_object() {
    local path="$1"
    local file="$2"
    printf 'A panel object matches the name in %s, but ownership was not confirmed for %s. Verify the object in the panel before continuing.\n' \
        "$file.request" "$path" >&2
    return 1
}

read_panel_object_id() {
    local path="$1"
    local file="$2"
    local intent="$file.request"
    local uuid request objects
    uuid=$(read_state "$file") || return 1
    if [ -z "$uuid" ] && [ -s "$intent" ]; then
        request=$(cat "$intent") && objects=$(find_panel_objects "$path" "$request") || return 1
        [ "$objects" = '[]' ] || report_unconfirmed_panel_object "$path" "$file" || return 1
    fi
    printf '%s\n' "$uuid"
}

delete_object() {
    local path="$1"
    local file="$2"
    local uuid response status
    uuid=$(read_panel_object_id "$path" "$file") || return 1
    if [ -z "$uuid" ]; then
        rm -f -- "$file.request"
        return $?
    fi
    response=$(api_request DELETE "$path/$uuid" '' true) || return 1
    status=${response##*$'\n'}
    if [[ ! "$status" =~ ^2[0-9][0-9]$ && "$status" != 404 ]]; then
        printf 'DELETE %s returned HTTP %s\n' "$path" "$status" >&2
        return 1
    fi
    rm -f -- "$file" "$file.request"
}

assign_profile() {
    local node_uuid="$1"
    local profile_uuid="$2"
    local inbounds="$3"
    local node body attempt
    local previous_status=null
    local max_attempts=30
    local deadline=$((SECONDS + 60))

    body=$(jq -cn \
        --arg uuid "$node_uuid" --arg profile "$profile_uuid" --argjson inbounds "$inbounds" \
        '{uuid:$uuid, configProfile:{activeConfigProfileUuid:$profile,activeInbounds:$inbounds}}') ||
        return 1

    for ((attempt=1; attempt<=max_attempts && SECONDS<deadline; attempt++)); do
        [ "$attempt" -eq 1 ] || sleep 2
        [ "$SECONDS" -lt "$deadline" ] || break
        node=$(api_read "/api/nodes/$node_uuid") || continue

        if jq -e --argjson expected "$body" --argjson previous "$previous_status" '
            .uuid == $expected.uuid and .isConnected == true and .isConnecting == false and .lastStatusMessage == null and
            .configProfile.activeConfigProfileUuid == $expected.configProfile.activeConfigProfileUuid and
            (.configProfile.activeInbounds | map(.uuid) | sort) == ($expected.configProfile.activeInbounds | sort) and
            ($previous == null or (.lastStatusChange != null and .lastStatusChange != $previous.lastStatusChange))
        ' <<< "$node" > /dev/null; then
            return 0
        fi

        if [ "$previous_status" = null ] && [ "$SECONDS" -lt "$deadline" ] && jq -e --arg uuid "$node_uuid" '
            .uuid == $uuid and .isConnecting == false
        ' <<< "$node" > /dev/null; then
            previous_status=$(jq -c '{lastStatusChange}' <<< "$node") || return 1
            api_write PATCH /api/nodes "$body" > /dev/null || return 1
            deadline=$((SECONDS + 60))
            attempt=0
        fi
    done
    printf 'Node %s did not become ready with the requested profile\n' "$node_uuid" >&2
    return 1
}

wait_for_inbound() {
    local node_uuid="$1"
    local inbound_uuid="$2"
    local attempt node=""
    for ((attempt=1; attempt<=30; attempt++)); do
        if node=$(api_read "/api/nodes/$node_uuid") && jq -e --arg inbound "$inbound_uuid" '
            .isConnected and (.isConnecting | not) and .lastStatusMessage == null and
            any(.configProfile.activeInbounds[]; .uuid == $inbound)
        ' <<< "$node" > /dev/null; then
            return 0
        fi
        sleep 2
    done
    jq -r '"Node \(.name // .uuid) status: \(.lastStatusMessage // "not connected")"' <<< "$node" >&2
    return 1
}

read_squad_inbounds() {
    local squad_uuid="$1"
    local squad
    squad=$(api_read "/api/internal-squads/$squad_uuid") || return 1
    jq -ce --arg uuid "$squad_uuid" '
        select(.uuid == $uuid) | .inbounds | arrays |
        map(.uuid) | select(all(.[]; type == "string" and length > 0)) | sort
    ' <<< "$squad"
}

update_squad() {
    local squad_uuid="$1"
    local inbound_uuid="$2"
    local action="$3"
    local current observed requested body attempt
    local max_attempts=3

    current=$(read_squad_inbounds "$squad_uuid") || return 1
    for ((attempt=1; attempt<=max_attempts; attempt++)); do
        requested=$(jq -ce --arg id "$inbound_uuid" --arg action "$action" '
            if $action == "add" then if index($id) then . else (. + [$id] | sort) end
            else map(select(. != $id)) end
        ' <<< "$current") || return 1
        [ "$requested" != "$current" ] || return 0
        body=$(jq -cn --arg uuid "$squad_uuid" --argjson inbounds "$requested" '{uuid:$uuid,inbounds:$inbounds}') ||
            return 1

        observed=$(read_squad_inbounds "$squad_uuid") || return 1
        if [ "$observed" = "$current" ]; then
            api_write PATCH /api/internal-squads "$body" > /dev/null || true
            observed=$(read_squad_inbounds "$squad_uuid") || return 1
            if [ "$observed" = "$requested" ]; then
                return 0
            fi
            printf 'Could not confirm the inbound update for squad %s\n' "$squad_uuid" >&2
            return 1
        fi
        current="$observed"
    done

    printf 'Squad %s kept changing before the inbound update\n' "$squad_uuid" >&2
    return 1
}

generate_bridge_config() {
    local routes="$1"
    local profile
    profile=$(jq -er '.[0].profile' <<< "$routes") || return 1
    api_read "/api/config-profiles/$profile" | jq -ce --argjson routes "$routes" \
        --rawfile user "$CDN_BRIDGE_DIR/backend-vless" '
        select(.name == "YaCDNConfig" and .uuid == $routes[0].profile) as $source |
        ($user | rtrimstr("\n")) as $id | select($id != "") |
        [$routes[] as $r |
            select($r.profile == $source.uuid) |
            $source.config.inbounds[] | select(.tag == $r.tag and .port == $r.exitPort) |
            select(.listen == "127.0.0.1" and .protocol == "vless" and
                (.settings.decryption | startswith("mlkem768x25519plus.")) and
                .streamSettings.network == "xhttp" and
                .streamSettings.xhttpSettings.path == "/api/v1/stream" and
                .streamSettings.xhttpSettings.mode == "packet-up") |
            .tag = $r.inbound | .port = $r.port | .settings.clients = []
        ] as $inbounds | select(($inbounds | length) == ($routes | length)) |
        {log:{loglevel:"warning"},inbounds:$inbounds,
         outbounds:([{tag:"BLOCK",protocol:"blackhole"}] + [$routes[] | {
            tag:.outbound,protocol:"vless",
            settings:{vnext:[{address:.ip,port:443,users:[{id:$id,encryption:"none"}]}]},
            streamSettings:{network:"xhttp",security:"tls",tlsSettings:{serverName:.domain,alpn:["h2"]},
                xhttpSettings:{host:.domain,mode:"packet-up",path:"/api/v1/stream/"}}}]),
         routing:{domainStrategy:"IPIfNonMatch",rules:([
            {type:"field",ip:[
                "10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8","169.254.0.0/16",
                "100.64.0.0/10","0.0.0.0/8","224.0.0.0/4","::/128","::1/128","fc00::/7",
                "fe80::/10","ff00::/8"
            ],outboundTag:"BLOCK"}
         ] + [$routes[] | {type:"field",inboundTag:[.inbound],outboundTag:.outbound}])}}
    '
}

list_routes() (
    set -o pipefail
    local include="${1:-}"
    local file dir
    for file in "$CDN_BRIDGE_DIR"/nodes/*/route.json; do
        [ -f "$file" ] || continue
        dir="${file%/*}"
        if [ "$include" != all ]; then
            [ ! -f "$dir/removal-pending" ] || continue
            [ -f "$dir/active" ] || [ "$include" = configured ] || [ "$dir" = "$include" ] || continue
        fi
        cat "$file" || return 1
    done | jq -sc '.'
)

generate_bridge_nginx() {
    local routes="$1"
    local route_rows domain port
    local listen="443 ssl"
    if is_shared_cdn_frontend; then
        listen="127.0.0.1:$CDN_LOCAL_HTTPS_PORT ssl proxy_protocol"
        cat <<'EOF' || return 1
set_real_ip_from 127.0.0.1;
real_ip_header proxy_protocol;

EOF
    fi
    route_rows=$(jq -er 'select(type == "array" and length > 0) | .[] | [.domain,.port] | @tsv' <<< "$routes") ||
        return 1

    cat <<'EOF' || return 1
map $remote_addr $bridge_probe_upstream {
    default "";
    127.0.0.1 $upstream_addr;
}
EOF

    while IFS=$'\t' read -r domain port; do
        cat <<EOF || return 1
server {
    listen $listen;
    http2 on;
    server_name cdn.$domain;

    ssl_certificate /etc/letsencrypt/live/cdn.$domain/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/cdn.$domain/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    server_tokens off;
    access_log off;
    large_client_header_buffers 8 32k;

    root /usr/share/nginx/html;

    location ^~ /api/v1/stream {
        proxy_pass http://127.0.0.1:$port;
        add_header X-Bridge-Upstream \$bridge_probe_upstream;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header Connection "";
        proxy_request_buffering off;
        proxy_buffering off;
        client_max_body_size 16m;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }

    location / {
        try_files \$uri \$uri/ =404;
    }
}
EOF
    done <<< "$route_rows"
}

validate_bridge_nginx() {
    local config="$1"

    docker run --rm --network none --entrypoint nginx \
        --mount "type=bind,src=$config,dst=/etc/nginx/conf.d/default.conf,readonly" \
        --mount type=bind,src=/etc/letsencrypt/live,dst=/etc/letsencrypt/live,readonly \
        --mount type=bind,src=/etc/letsencrypt/archive,dst=/etc/letsencrypt/archive,readonly \
        "$BRIDGE_NGINX_IMAGE" -t >&2
}

write_bridge_nginx() {
    local routes="$1"
    local candidate="$CDN_BRIDGE_DIR/nginx.next"

    generate_bridge_nginx "$routes" > "$candidate" && validate_bridge_nginx "$candidate" || return 1
    install -d -m 755 "${BRIDGE_NGINX_CONF%/*}" || return 1

    if [ ! -e "$BRIDGE_NGINX_CONF" ]; then
        [ ! -f "$CDN_BRIDGE_DIR/containers" ] &&
            cp -- "$candidate" "$BRIDGE_NGINX_CONF.tmp" &&
            mv -fT -- "$BRIDGE_NGINX_CONF.tmp" "$BRIDGE_NGINX_CONF"
        return $?
    fi

    if cmp -s "$candidate" "$BRIDGE_NGINX_CONF"; then
        return 0
    fi

    cp -- "$BRIDGE_NGINX_CONF" "$CDN_BRIDGE_DIR/nginx.before" &&
        touch "$CDN_BRIDGE_DIR/nginx.pending" || return 1
    cat -- "$candidate" > "$BRIDGE_NGINX_CONF"
}

reload_cdn_nginx() {
    local app_dir="${1:-/opt/remnanode}"
    (cd "$app_dir" && docker compose exec -T remnawave-nginx nginx -t &&
        docker compose exec -T remnawave-nginx nginx -s reload) >&2
}

is_interrupted_bridge_nginx_write() {
    local backup="$CDN_BRIDGE_DIR/nginx.before"
    local candidate="$CDN_BRIDGE_DIR/nginx.next"
    local path size

    for path in "$CDN_BRIDGE_DIR/nginx.pending" "$backup" "$candidate" "$BRIDGE_NGINX_CONF"; do
        [ -f "$path" ] && [ ! -L "$path" ] && [ -O "$path" ] &&
            [[ "$(stat -c '%a %h' -- "$path")" =~ ^[0-7][0145][0145]\ 1$ ]] || return 1
    done
    [ -s "$backup" ] && [ -s "$candidate" ] || return 1
    size=$(stat -c '%s' -- "$BRIDGE_NGINX_CONF") || return 1
    cmp -s -n "$size" -- "$BRIDGE_NGINX_CONF" "$candidate" ||
        cmp -s -n "$size" -- "$BRIDGE_NGINX_CONF" "$backup" || return 1
    validate_bridge_nginx "$backup"
}

verify_legacy_bridge_services() {
    local dir="${BRIDGE_NGINX_CONF%/*}"
    local compose="$dir/docker-compose.yml"
    local path digest services service

    if [ -f "$CDN_BRIDGE_DIR/renewal.owned" ] && { [ -e "$CDN_RENEWAL_HOOK" ] || [ -L "$CDN_RENEWAL_HOOK" ]; }; then
        [ -f "$CDN_RENEWAL_HOOK" ] && [ ! -L "$CDN_RENEWAL_HOOK" ] &&
            cmp -s -- "$CDN_RENEWAL_HOOK" - <<EOF || return 1
#!/bin/bash

domain=\${RENEWED_LINEAGE##*/}
[[ "\$domain" == cdn.* ]] && [ -f "$CDN_BRIDGE_DIR/nodes/\${domain#cdn.}/route.json" ] || exit 0
cd /opt/remnanode &&
    docker compose exec -T remnawave-nginx nginx -t &&
    docker compose exec -T remnawave-nginx nginx -s reload
EOF
    fi

    [ ! -L "$dir" ] && [ ! -L "$CDN_BRIDGE_DIR/containers.owned" ] || return 1
    if [ ! -f "$CDN_BRIDGE_DIR/containers.owned" ]; then
        [ ! -f "$CDN_BRIDGE_DIR/nginx.pending" ] && [ ! -f "$CDN_BRIDGE_DIR/containers" ]
        return
    fi
    for path in "$compose" "$dir/.env-node" "$BRIDGE_NGINX_CONF" "$BRIDGE_NGINX_CONF.tmp"; do
        [ ! -L "$path" ] && { [ ! -e "$path" ] || [ -f "$path" ]; } || return 1
    done
    for path in "$CDN_BRIDGE_DIR"/nginx.{before,next,pending}; do
        [ ! -L "$path" ] && { [ ! -e "$path" ] || [ -f "$path" ]; } || return 1
    done
    for path in "$BRIDGE_NGINX_CONF" "$BRIDGE_NGINX_CONF.tmp"; do
        [ -f "$path" ] || continue
        cmp -s -- "$path" "$CDN_BRIDGE_DIR/nginx.next" ||
            cmp -s -- "$path" "$CDN_BRIDGE_DIR/nginx.before" ||
            { [ "$path" = "$BRIDGE_NGINX_CONF" ] && is_interrupted_bridge_nginx_write; } || return 1
    done
    if [ -f "$dir/.env-node" ]; then
        awk 'NR == 1 && $0 == "### APP ###" { next }
            NR == 2 && $0 == "NODE_PORT=2222" { next }
            NR == 3 && !NF { next }
            NR == 4 && $0 == "### XRAY ###" { next }
            NR == 5 && /^SECRET_KEY=.+$/ { next }
            { exit 1 }
            END { if (NR != 5) exit 1 }' "$dir/.env-node" || return 1
    fi
    if [ -f "$compose" ]; then
        digest=$(sha256sum < "$compose") || return 1
        [ "${digest%% *}" = "$LEGACY_BRIDGE_COMPOSE_SHA256" ] || return 1
    fi
    if [ ! -f "$compose" ] && [ ! -f "$CDN_BRIDGE_DIR/containers" ]; then
        return 0
    fi
    services=$(docker ps -a --filter label=com.docker.compose.project=remnanode \
        --format '{{.Names}}|{{.Image}}|{{.Label "com.docker.compose.service"}}|{{.Label "com.docker.compose.project.config_files"}}') || return 1
    while IFS= read -r service; do
        case "$service" in
            "") continue ;;
            "remnawave-nginx|$BRIDGE_NGINX_IMAGE|remnawave-nginx|$compose"|"remnanode|remnawave/node:3.4.6|remnanode|$compose")
                [ -f "$compose" ] && [ -f "$dir/.env-node" ] || return 1
                ;;
            *) return 1 ;;
        esac
    done <<< "$services"
}

restore_bridge_nginx() {
    [ -f "$CDN_BRIDGE_DIR/nginx.pending" ] || return 0

    echo -e "${CYAN}${INFO}${NC} Restoring the previous Nginx configuration..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking the saved configuration"
    local backup="$CDN_BRIDGE_DIR/nginx.before"
    [ -s "$backup" ] && [ -f "$BRIDGE_NGINX_CONF" ] || return 1
    if ! cmp -s "$backup" "$BRIDGE_NGINX_CONF"; then
        echo -e "${GRAY}  ${ARROW}${NC} Writing the saved configuration"
        cat -- "$backup" > "$BRIDGE_NGINX_CONF" || return 1
    fi

    local running
    running=$(cd /opt/remnanode && docker compose ps --status running --services remnawave-nginx) || return 1
    if [ "$running" = remnawave-nginx ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Reloading Nginx"
        reload_cdn_nginx || return 1
    elif [ -f "$CDN_BRIDGE_DIR/containers" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Starting Nginx"
        (cd /opt/remnanode && docker compose up -d --no-deps remnawave-nginx &&
            docker compose exec -T remnawave-nginx nginx -t) >&2 || return 1
    fi

    rm -f -- "$CDN_BRIDGE_DIR/nginx.pending" || return 1
    echo -e "${GREEN}${CHECK}${NC} Nginx configuration restored"
    echo
}

finish_bridge_run() {
    local status="$1"

    if ! restore_bridge_nginx; then
        cat "$COMMAND_LOG" >> "$CDN_BRIDGE_DIR/errors.log"
        echo -e "${RED}${CROSS}${NC} Failed to restore Nginx. Run this script again to retry. See $CDN_BRIDGE_DIR/errors.log"
        echo
        status=1
    fi
    rm -f -- "$COMMAND_LOG"
    exit "$status"
}

verify_bridge_profile_hosts() {
    local profile="$1"
    local routes="$2"
    local hosts uuids uuid file dir host

    hosts=$(api_read /api/hosts) || cdn_error "Failed to fetch hosts from the panel"
    uuids=$(jq -er --arg profile "$profile" '
        [.[] | select(.inbound.configProfileUuid == $profile) | .uuid] | join("\n")
    ' <<< "$hosts") || return 1
    while IFS= read -r uuid; do
        [ -n "$uuid" ] || continue
        dir=""
        for file in "$CDN_BRIDGE_DIR"/nodes/*/host.json; do
            [ -f "$file" ] && [ "$(jq -r '.uuid' "$file")" = "$uuid" ] || continue
            dir="${file%/*}"
            break
        done
        if [ -z "$dir" ] || ! jq -e --arg domain "${dir##*/}" \
            'any(.[]; .domain == $domain)' <<< "$routes" > /dev/null; then
            host=$(jq -ce --arg uuid "$uuid" 'first(.[] | select(.uuid == $uuid))' <<< "$hosts") || return 1
            error_bound_host "$host" "bridge profile"
        fi
        verify_saved_host "$dir" bridge || return 1
    done <<< "$uuids"

    for file in "$CDN_BRIDGE_DIR"/nodes/*/route.json; do
        dir="${file%/*}"
        [ -f "$file" ] && [ -f "$dir/active" ] && [ ! -f "$dir/removing" ] &&
            [ ! -f "$dir/direct-restored" ] && [ ! -f "$dir/removal-pending" ] || continue
        uuid=$(jq -er '.uuid' "$dir/host.json") && grep -Fxq -- "$uuid" <<< "$uuids" || return 1
    done
}

update_bridge_profile() {
    local routes="$1"
    local config body profile current
    config=$(generate_bridge_config "$routes") || return 1
    profile=$(read_state "$CDN_BRIDGE_DIR/bridge-profile")
    [ -n "$profile" ] || return 1
    verify_bridge_profile_hosts "$profile" "$routes" || cdn_error "The hosts linked to the bridge profile have changed"
    current=$(api_read "/api/config-profiles/$profile") || return 1
    if printf '%s\n' "$current" "$config" | jq -se '.[0].config == .[1]' > /dev/null; then
        printf '%s\n' "$current"
        return 0
    fi
    body=$(jq -c --arg uuid "$profile" '{uuid:$uuid,config:.}' <<< "$config") || return 1
    api_write PATCH /api/config-profiles "$body"
}

activate_bridge_inbounds() {
    local profile="$1"
    local uuid inbounds node_uuid
    uuid=$(jq -er '.uuid' <<< "$profile") && inbounds=$(jq -ce '[.inbounds[].uuid] | select(length > 0)' <<< "$profile") || return 1
    node_uuid=$(read_state "$CDN_BRIDGE_DIR/bridge-node") && [ -n "$node_uuid" ] || return 1
    assign_profile "$node_uuid" "$uuid" "$inbounds"
}

build_bridge_host() {
    local dir="$1"
    local inbound_uuid="$2"
    local profile
    profile=$(read_state "$CDN_BRIDGE_DIR/bridge-profile") && [ -n "$profile" ] || return 1
    jq -ce --arg profile "$profile" --arg inbound "$inbound_uuid" '
        {uuid,inbound:{configProfileUuid:$profile,configProfileInboundUuid:$inbound}}
    ' "$dir/host.json"
}

check_cdn_dependencies() {
    local hosts="$1"
    local nodes="$2"
    local host_uuid="$3"
    local inbound_uuid="$4"
    local node_uuid="$5"

    jq -e --arg host "$host_uuid" --arg inbound "$inbound_uuid" '
        all(.[]; .uuid == $host or .inbound.configProfileInboundUuid != $inbound)
    ' <<< "$hosts" > /dev/null &&
        jq -e --arg node "$node_uuid" --arg inbound "$inbound_uuid" '
            arrays | all(.[]; .uuid == $node or all(.configProfile.activeInbounds[]?; .uuid != $inbound))
        ' <<< "$nodes" > /dev/null
}

verify_original_inbound() {
    local dir="$1"
    local original_inbound host_uuid node_uuid hosts nodes

    original_inbound=$(jq -er '.inbounds[0]' "$dir/node.json") &&
        host_uuid=$(jq -er '.uuid' "$dir/host.json") &&
        node_uuid=$(jq -er '.uuid' "$dir/node.json") || cdn_error "Failed to read the saved CDN node and host"
    hosts=$(api_read /api/hosts) && nodes=$(api_read /api/nodes) || cdn_error "Failed to fetch nodes and hosts from the panel"
    check_cdn_dependencies "$hosts" "$nodes" "$host_uuid" "$original_inbound" "$node_uuid" ||
        cdn_error "Another host or node may depend on the original CDN inbound"
}

verify_saved_host() {
    local dir="$1"
    local expected="${2:-either}"
    local original current bridge='null' uuid inbound_uuid

    original=$(jq -ce --slurpfile route "$dir/route.json" --slurpfile node "$dir/node.json" '
        select(.sni == ("cdn." + $route[0].domain) and .host == .sni and .port == 443) |
        select(.path == "/api/v1/stream" and .securityLayer == "TLS" and .xhttpExtraParams.mode == "packet-up") |
        select(.inbound.configProfileUuid == $node[0].profile and
               .inbound.configProfileInboundUuid == $node[0].inbounds[0])
    ' "$dir/host.json") || cdn_error "The saved host is not a Yandex CDN host"
    uuid=$(jq -er '.uuid | select(type == "string" and length > 0)' <<< "$original") ||
        cdn_error "Saved host UUID not found"
    current=$(api_read "/api/hosts/$uuid") || cdn_error "Failed to verify the current host in the panel"
    inbound_uuid=$(read_state "$dir/bridge-inbound") || return 1
    if [ -n "$inbound_uuid" ] && [ -s "$CDN_BRIDGE_DIR/bridge-profile" ]; then
        bridge=$(build_bridge_host "$dir" "$inbound_uuid" | jq -ce --slurpfile original "$dir/host.json" '$original[0] + .') || return 1
    fi

    jq -e --arg expected "$expected" --argjson original "$original" --argjson bridge "$bridge" '
        def settings:
            {uuid, address, port, inbound: (.inbound | {configProfileUuid, configProfileInboundUuid}),
             sni: (.sni // ""), host: (.host // ""), path: (.path // ""), alpn: (.alpn // ""),
             securityLayer, xhttpExtraParams, overrideSniFromAddress: (.overrideSniFromAddress // false),
             keepSniBlank: (.keepSniBlank // false)};
        select(.mapper == null or .mapper == {}) |
        settings as $current |
        ($expected != "bridge" and $current == ($original | settings)) or
        ($expected != "original" and $bridge != null and $current == ($bridge | settings))
    ' <<< "$current" > /dev/null || cdn_error "The saved CDN host has changed"
}

error_bound_host() {
    local host="$1"
    local context="$2"
    local description

    description=$(jq -er '
        "Host \((.remark // "Unnamed host") | @json) (\(.uuid)) is using inbound \(.inbound.configProfileInboundUuid // "unknown")"
    ' <<< "$host") || cdn_error "Failed to read the conflicting host"
    cdn_error "$description ($context)"
}

check_inbound_hosts() {
    local hosts="$1"
    local inbound="$2"
    local context="$3"
    local allowed_host="${4:-}"
    local conflict

    [ -n "$inbound" ] || return 0
    conflict=$(jq -c --arg inbound "$inbound" --arg allowed "$allowed_host" '
        first(.[] | select(.inbound.configProfileInboundUuid == $inbound and .uuid != $allowed))
    ' <<< "$hosts") || cdn_error "Failed to check hosts for inbound $inbound"
    if [ -n "$conflict" ]; then
        error_bound_host "$conflict" "$context"
    fi
}

verify_exit_profile() {
    local dir="$1"
    local saved current node_uuid domain exit_profile exit_inbound
    saved=$(cat "$dir/node.json") || return 1
    node_uuid=$(jq -er '.uuid' <<< "$saved") || return 1
    domain=$(jq -er '.domain' "$dir/route.json") || return 1
    current=$(api_read "/api/nodes/$node_uuid") || return 1
    exit_profile=$(read_state "$dir/exit-profile") && exit_inbound=$(read_state "$dir/exit-inbound") || return 1
    jq -e --argjson saved "$saved" --arg domain "$domain" --arg profile "$exit_profile" --arg inbound "$exit_inbound" '
        select(.uuid == $saved.uuid and
            (if $saved.address then .address == $saved.address
             else .address == $saved.ip or .address == $domain end)) |
        .configProfile | (.activeInbounds | map(.uuid)) as $inbounds |
        (.activeConfigProfileUuid == $saved.profile and $inbounds == $saved.inbounds) or
        ($profile != "" and $inbound != "" and .activeConfigProfileUuid == $profile and $inbounds == [$inbound])
    ' <<< "$current" > /dev/null
}

verify_original_access() {
    local dir="$1"
    local profile inbounds current squads bridge_inbound=""
    profile=$(jq -er '.profile' "$dir/node.json") &&
        inbounds=$(jq -ce '.inbounds | select(type == "array" and length > 0)' "$dir/node.json") &&
        current=$(api_read "/api/config-profiles/$profile") || return 1
    jq -e --slurpfile node "$dir/node.json" '
        $node[0] as $n |
        .uuid == $n.profile and .name == "YaCDNConfig" and
        any(.inbounds[]; .uuid == $n.inbounds[0] and .tag == $n.tag and .port == $n.port and
            .type == "vless" and .network == "xhttp") and
        any(.config.inbounds[]; .tag == $n.tag and .port == $n.port and
            .streamSettings.xhttpSettings.path == "/api/v1/stream" and
            .streamSettings.xhttpSettings.mode == "packet-up")
    ' <<< "$current" > /dev/null || return 1

    if [ -f "$dir/active" ] && [ ! -f "$dir/removing" ] && [ ! -f "$dir/direct-restored" ]; then
        bridge_inbound=$(read_state "$dir/bridge-inbound") && [ -n "$bridge_inbound" ] || return 1
    fi
    squads=$(api_read /api/internal-squads) || return 1
    jq -e --argjson inbounds "$inbounds" --arg bridge "$bridge_inbound" --slurpfile saved "$dir/squads.json" '
        def squad_ids($inbound):
            [.internalSquads[] | select(any(.inbounds[]; .uuid == $inbound)) | .uuid] | sort;
        ($saved[0] | sort) as $expected |
        squad_ids($inbounds[0]) == $expected and
        ($bridge == "" or squad_ids($bridge) == $expected)
    ' <<< "$squads" > /dev/null
}

restore_cdn_panel_host() {
    local dir="$1"
    local host
    verify_saved_host "$dir" || return 1
    host=$(jq -ce '{uuid,inbound:(.inbound | {configProfileUuid,configProfileInboundUuid})}' "$dir/host.json") ||
        return 1
    echo -e "${GRAY}  ${ARROW}${NC} Restoring the original inbound for cdn.${dir##*/}"
    api_write PATCH /api/hosts "$host" > /dev/null && verify_saved_host "$dir" original
}

#=====================
# CDN BRIDGE OPERATIONS
#=====================

print_node_command() {
    local domain="$1"
    local ip="$2"
    local bridge_ip="${3:-}"
    local arguments=" restore"

    if [ -n "$bridge_ip" ]; then
        arguments=" configure $domain $bridge_ip"
    fi
    echo -e "${CYAN}On $ip node ($domain), run:${NC}"
    echo
    echo -e "${WHITE}bash <(curl -fsSL https://raw.githubusercontent.com/supermegaelf/rm-files/main/scripts/bridge.sh)${arguments}${NC}"
}

check_exit_https() {
    local domain="$1"
    local ip="$2"
    local wait_for_listener="${3:-false}"
    local version
    local retry_options=()

    if [ "$wait_for_listener" = true ]; then
        retry_options=(--retry 15 --retry-connrefused --retry-delay 2 --retry-max-time 30)
    fi
    version=$(curl -4 --noproxy '*' -fsS --http2 --connect-timeout 5 --max-time 12 \
        "${retry_options[@]}" \
        --resolve "$domain:443:$ip" -o /dev/null -w '%{http_version}' "https://$domain/") || return 1
    if [ "$version" != 2 ]; then
        printf 'Expected HTTP/2 from %s (%s), got HTTP/%s\n' "$domain" "$ip" "$version" >&2
        return 1
    fi
}

probe_cdn_xhttp() {
    local domain="$1"
    local ip="$2"
    local port="${3:-}"
    local path="/api/v1/stream/"
    local session padding response status=0

    read -r session < /proc/sys/kernel/random/uuid || return 1
    printf -v padding '%0256d' 0
    response=$(curl -4 --noproxy '*' -s --http2 --connect-timeout 2 --max-time 3 \
        --resolve "$domain:443:$ip" --header "X-Cache: https://$domain${path}?_q=$padding" \
        --dump-header - -o /dev/null "https://$domain$path$session") || status=$?
    [[ "$status" = 0 || "$status" = 28 ]] &&
        grep -Eq '^HTTP/2 200[[:space:]]*$' <<< "$response" &&
        grep -Eiq '^cache-control:[[:space:]]*no-store[[:space:]]*$' <<< "$response" || return 1
    [ -z "$port" ] || grep -Eiq "^x-bridge-upstream:[[:space:]]*127\.0\.0\.1:$port[[:space:]]*$" <<< "$response"
}

check_bridge_routes() {
    local routes="$1"
    local rows domain port listeners attempt
    rows=$(jq -er '.[] | [.domain,.port] | @tsv' <<< "$routes") || return 1
    while IFS=$'\t' read -r domain port; do
        [[ "$port" =~ ^[0-9]+$ ]] || return 1
        for ((attempt=1; attempt<=5; attempt++)); do
            listeners=$(ss -H -ltn "sport = :$port") || return 1
            if [[ "$listeners" == *"127.0.0.1:$port "* ]] && probe_cdn_xhttp "cdn.$domain" 127.0.0.1 "$port"; then
                break
            fi
            if [ "$attempt" -lt 5 ]; then
                echo -e "${GRAY}  ${ARROW}${NC} Retrying XHTTP check for $domain in 2 seconds"
                sleep 2
            fi
        done
        if [ "$attempt" -gt 5 ]; then
            printf 'XHTTP check failed for cdn.%s on local port %s\n' "$domain" "$port" >&2
            return 1
        fi
    done <<< "$rows"
}

confirm_cdn_origin() {
    local dir="$1"
    local origin_ip="$2"
    local domain="${dir##*/}"
    local cdn_ip confirm

    cdn_ip=$(jq -er '.address' "$dir/host.json") || return 1
    echo -e "${YELLOW}${WARNING}${NC} Action required"
    echo
    echo -e "${CYAN}Change the Yandex CDN origin IP for cdn.$domain to $origin_ip${NC}"
    echo
    read_cdn_input confirm "Does XHTTP work through the new origin? (y/n): " "$YELLOW"
    echo
    [[ "$confirm" = y || "$confirm" = Y ]] || return 1
    curl -4 --noproxy '*' -fsS --connect-timeout 5 --max-time 12 --resolve "cdn.$domain:443:$cdn_ip" \
        -o /dev/null "https://cdn.$domain/" || return 1
}

check_pending_node_changes() {
    local selected="$1"
    local file dir
    for file in "$CDN_BRIDGE_DIR"/nodes/*/route.json; do
        [ -f "$file" ] || continue
        dir="${file%/*}"
        [ "$dir" != "$selected" ] || continue
        if [ ! -f "$dir/active" ] || [ -f "$dir/removing" ] ||
            [ -f "$dir/direct-restored" ] || [ -f "$dir/removal-pending" ]; then
            cdn_error "Finish the pending operation for ${dir##*/} first, or select Remove bridge"
        fi
    done
}

verify_exit_restoration() {
    local dir="$1"
    local exit_inbound bridge_inbound host_uuid hosts bridge_tag
    [ ! -f "$dir/removal-pending" ] || return 0
    exit_inbound=$(read_state "$dir/exit-inbound") && bridge_inbound=$(read_state "$dir/bridge-inbound") &&
        host_uuid=$(jq -er '.uuid' "$dir/host.json") || return 1
    verify_saved_host "$dir" && verify_exit_profile "$dir" ||
        cdn_error "The exit node or profile has changed since setup"
    verify_original_inbound "$dir"
    verify_original_access "$dir" ||
        cdn_error "The original CDN profile or user squad access has changed for ${dir##*/}"
    if [ -n "$exit_inbound" ] || [ -n "$bridge_inbound" ]; then
        hosts=$(api_read /api/hosts) || cdn_error "Failed to fetch hosts from the panel"
        bridge_tag=$(jq -r '.inbound // empty' "$dir/route.json") || return 1
        check_inbound_hosts "$hosts" "$exit_inbound" "exit inbound"
        check_inbound_hosts "$hosts" "$bridge_inbound" "bridge inbound${bridge_tag:+ $bridge_tag}" "$host_uuid"
    fi
}

restore_exit() {
    local dir="$1"
    local full_removal="${2:-false}"
    local can_cancel=false
    local route domain ip confirm node_uuid profile_uuid inbounds bridge_inbound exit_inbound squad
    [ ! -f "$dir/removal-pending" ] || return 0
    route=$(cat "$dir/route.json") || return 1
    domain=$(jq -er '.domain' <<< "$route") && ip=$(jq -er '.ip' <<< "$route") || return 1
    exit_inbound=$(read_state "$dir/exit-inbound") && bridge_inbound=$(read_state "$dir/bridge-inbound") || return 1
    if [ ! -f "$dir/removing" ] &&
        [ ! -f "$dir/direct-restored" ] && [ ! -f "$CDN_BRIDGE_REMOVAL_FILE" ]; then
        can_cancel=true
    fi
    verify_exit_restoration "$dir" || return 1
    if [ "$full_removal" = true ]; then
        touch "$CDN_BRIDGE_REMOVAL_FILE" || cdn_error "Failed to save the bridge removal state"
    fi
    touch "$dir/removing" || cdn_error "Failed to save the node removal state"
    if [ -f "$dir/switching" ] && [ ! -f "$dir/direct-restored" ]; then
        echo -e "${YELLOW}${WARNING}${NC} Schedule downtime for this cutover. CDN traffic may be interrupted until the original origin is restored and the change propagates."
        echo
        echo -e "${YELLOW}${WARNING}${NC} Action required"
        echo
        print_node_command "$domain" "$ip"
        echo
        read_cdn_input confirm "Is the previous node configuration restored? (y/n): " "$YELLOW"
        echo
        if [ "$can_cancel" = true ] && [[ "$confirm" = n || "$confirm" = N ]]; then
            rm -f -- "$dir/removing" || cdn_error "Failed to cancel node removal"
            if [ "$full_removal" = true ]; then
                rm -f -- "$CDN_BRIDGE_REMOVAL_FILE" || cdn_error "Failed to cancel bridge removal"
            fi
            echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
            echo
            exit 0
        fi
        [[ "$confirm" = y || "$confirm" = Y ]] || return 1
    fi
    verify_exit_restoration "$dir" || return 1
    node_uuid=$(jq -er '.uuid' "$dir/node.json") &&
        profile_uuid=$(jq -er '.profile' "$dir/node.json") &&
        inbounds=$(jq -ce '.inbounds | select(type == "array" and length > 0)' "$dir/node.json") ||
        cdn_error "Failed to read the original node profile"

    echo -e "${CYAN}${INFO}${NC} Restoring node in panel..."
    echo -e "${GRAY}  ${ARROW}${NC} Restoring the original node profile"
    assign_profile "$node_uuid" "$profile_uuid" "$inbounds" ||
        cdn_error "Failed to restore the original node profile in the panel"
    wait_for_inbound "$node_uuid" "$(jq -r '.[0]' <<< "$inbounds")" ||
        cdn_error "The original node inbound did not become ready. Check that the node configuration is restored and run the removal again"
    check_exit_https "$domain" "$ip" true ||
        cdn_error "The restored node did not respond over direct HTTPS with HTTP/2"
    touch "$dir/direct-restored" || cdn_error "Failed to save the verified node restoration"
    if [ -f "$dir/switching" ]; then
        restore_cdn_panel_host "$dir" || return 1
    fi
    echo -e "${GREEN}${CHECK}${NC} Node restored in panel"
    echo

    if [ -f "$dir/switching" ]; then
        confirm_cdn_origin "$dir" "$ip" || cdn_error "Direct CDN access is unconfirmed. Restore the origin and retry removal"
    fi

    if [ -n "$bridge_inbound" ]; then
        for squad in $(jq -r '.[]' "$dir/squads.json"); do
            update_squad "$squad" "$bridge_inbound" remove || return 1
        done
    fi
    if [ -s "$dir/exit-profile" ] || [ -s "$dir/exit-profile.request" ]; then
        local backend_squad
        backend_squad=$(read_state "$CDN_BRIDGE_DIR/backend-squad")
        if [ -n "$exit_inbound" ] && [ -n "$backend_squad" ]; then
            update_squad "$backend_squad" "$exit_inbound" remove || return 1
        fi
        delete_object /api/config-profiles "$dir/exit-profile" || return 1
    fi
    touch "$dir/removal-pending"
}

clear_exit_state() {
    local dir="$1"
    rm -f -- "$dir"/{active,switching,node.json,host.json,squads.json,bridge-inbound,exit-inbound,direct-restored,removing,exit-profile,exit-profile.request} &&
        rm -f -- "$dir"/{node.json,host.json,squads.json,bridge-inbound,exit-inbound,exit-profile,exit-profile.request,route.json}.tmp &&
        rm -f -- "$dir/route.json" "$dir/removal-pending" &&
        rmdir -- "$dir"
}

clear_unrouted_exit_state() {
    local dir="$1"
    local unexpected

    [ ! -L "$dir" ] || return 1
    unexpected=$(find "$dir" -mindepth 1 -maxdepth 1 \
        \( ! -type f -o ! \( -name node.json -o -name host.json -o -name squads.json \
        -o -name switching \
        -o -name node.json.tmp -o -name host.json.tmp -o -name squads.json.tmp -o -name route.json.tmp \) \) \
        -print -quit) || return 1
    [ -z "$unexpected" ] || return 1
    rm -f -- "$dir"/{node.json,host.json,squads.json,switching,node.json.tmp,host.json.tmp,squads.json.tmp,route.json.tmp} &&
        rmdir -- "$dir"
}

show_node_removed() {
    echo
    echo -e "${PURPLE}===============${NC}"
    echo -e "${GREEN}${CHECK}${NC} Node removed"
    echo -e "${PURPLE}===============${NC}"
    echo
}

remove_cdn_node() {
    local file dir selection i=1
    local directories=()
    echo
    echo -e "${PURPLE}============${NC}"
    echo -e "${WHITE}Remove Node${NC}"
    echo -e "${PURPLE}============${NC}"
    echo
    load_cdn_credentials
    echo -e "${CYAN}Configured nodes:${NC}"
    echo
    for file in "$CDN_BRIDGE_DIR"/nodes/*/route.json; do
        [ -f "$file" ] || continue
        echo -e "${WHITE}${i}.${NC} $(jq -r '.domain + " → " + .ip' "$file") ${GRAY}(bridge IP: ${BRIDGE_IP})${NC}"
        directories+=("$(dirname "$file")")
        i=$((i + 1))
    done
    [ "${#directories[@]}" -gt 0 ] || cdn_error "No nodes configured"
    echo
    read_cdn_input selection "Select node to remove (1-${#directories[@]}): "
    echo
    [[ "$selection" =~ ^[1-9][0-9]{0,2}$ ]] && [ "$selection" -lt "$i" ] || cdn_error "Invalid selection"
    dir="${directories[$((selection - 1))]}"
    if [ "${#directories[@]}" -eq 1 ] && { ! is_shared_cdn_frontend || [ ! -s "$NODES_FILE" ]; }; then
        echo -e "${YELLOW}${WARNING}${NC} This will restore direct CDN access for ${dir##*/} and remove the bridge"
    else
        echo -e "${YELLOW}${WARNING}${NC} This will restore direct CDN access for ${dir##*/} and remove its bridge route"
    fi
    echo
    local confirm
    read_cdn_input confirm "Are you sure? (y/n): " "$YELLOW"
    echo
    if [[ "$confirm" != y && "$confirm" != Y ]]; then
        echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
        echo
        return 0
    fi
    echo -e "${GREEN}Removing node${NC}"
    echo -e "${GREEN}=============${NC}"
    echo
    if [ "${#directories[@]}" -gt 1 ] && [ ! -f "$dir/active" ] &&
        [ ! -f "$dir/removing" ] && [ ! -f "$dir/removal-pending" ] &&
        [ ! -s "$dir/exit-inbound" ] && [ ! -s "$dir/bridge-inbound" ]; then
        local exit_profile
        exit_profile=$(read_panel_object_id /api/config-profiles "$dir/exit-profile") ||
            cdn_error "Failed to verify the pending exit profile"
        if [ -z "$exit_profile" ]; then
            verify_saved_host "$dir" && verify_exit_profile "$dir" ||
                cdn_error "The pending node or host has changed since setup"
            echo -e "${CYAN}${INFO}${NC} Removing pending node..."
            echo -e "${GRAY}  ${ARROW}${NC} Removing saved state for ${dir##*/}"
            rm -f -- "$CDN_BRIDGE_DIR/errors.log" ||
                cdn_error "Failed to remove the bridge error log"
            clear_exit_state "$dir" || cdn_error "Failed to remove pending node state"
            echo -e "${GREEN}${CHECK}${NC} Saved state removed"
            show_node_removed
            return
        fi
    fi
    check_pending_node_changes "$dir"
    verify_configured_bridge_hosts
    local routes profile
    restore_exit "$dir" || cdn_error "Node restoration did not complete"
    local removed_inbound hosts bridge_tag
    removed_inbound=$(read_state "$dir/bridge-inbound") || cdn_error "Failed to read the saved bridge inbound"
    if [ -n "$removed_inbound" ]; then
        hosts=$(api_read /api/hosts) || cdn_error "Failed to fetch hosts from the panel"
        bridge_tag=$(jq -r '.inbound // empty' "$dir/route.json") || cdn_error "Failed to read the bridge route"
        check_inbound_hosts "$hosts" "$removed_inbound" "bridge inbound${bridge_tag:+ $bridge_tag}"
    fi
    routes=$(list_routes) || cdn_error "Failed to read the remaining routes"
    if [ "$routes" = '[]' ]; then
        remove_bridge_services
        return
    fi

    echo -e "${CYAN}${INFO}${NC} Updating bridge..."
    echo -e "${GRAY}  ${ARROW}${NC} Updating configuration"
    profile=$(update_bridge_profile "$routes") && activate_bridge_inbounds "$profile" &&
        write_bridge_nginx "$routes" ||
        cdn_error "Failed to update the remaining routes"
    echo -e "${GRAY}  ${ARROW}${NC} Reloading Nginx"
    reload_cdn_nginx || cdn_error "Failed to reload Nginx"
    echo -e "${GRAY}  ${ARROW}${NC} Checking remaining HTTPS and XHTTP listeners"
    check_bridge_routes "$routes" || cdn_error "A remaining bridge XHTTP route did not respond"
    rm -f -- "$CDN_BRIDGE_DIR/nginx.pending" || cdn_error "Failed to confirm the Nginx update"
    rm -f -- "$CDN_BRIDGE_DIR/errors.log" ||
        cdn_error "Failed to remove the bridge error log"
    clear_exit_state "$dir" || cdn_error "Failed to remove the restored node state"
    echo -e "${GREEN}${CHECK}${NC} Bridge configuration updated"

    show_node_removed
}

remove_ufw_rule() {
    local comment="$1"
    shift
    local rule="ufw $* comment '$comment'"
    local rules
    rules=$(LC_ALL=C ufw show added) || return 1
    if grep -Fxq "$rule" <<< "$rules"; then
        ufw --force delete "$@" comment "$comment" >&2 || return 1
        rules=$(LC_ALL=C ufw show added) || return 1
        ! grep -Fxq "$rule" <<< "$rules" || return 1
    fi
}

remove_owned_ufw_rule() {
    local marker="$1"
    shift
    [ -f "$marker" ] || return 0
    remove_ufw_rule "$@" && rm -f -- "$marker"
}

restore_bridge_firewall() {
    local ssh_ports ssh_port rules
    if [ -f "$CDN_BRIDGE_DIR/ssh-ufw.owned" ]; then
        ssh_ports=$(read_state "$CDN_BRIDGE_DIR/ssh-ufw.owned") || cdn_error "Failed to read the bridge SSH firewall state"
        while IFS= read -r ssh_port; do
            [[ "$ssh_port" =~ ^[0-9]+$ ]] || cdn_error "Invalid port in the bridge SSH firewall state"
            remove_ufw_rule 'Bridge XHTTP YA CDN SSH' allow "$ssh_port/tcp" ||
                cdn_error "Failed to remove the bridge SSH firewall rule"
        done <<< "$ssh_ports"
        rm -f -- "$CDN_BRIDGE_DIR/ssh-ufw.owned" || cdn_error "Failed to clear the bridge SSH firewall state"
    fi
    remove_owned_ufw_rule "$CDN_BRIDGE_DIR/panel-ufw.owned" \
        'Bridge XHTTP YA CDN panel' \
        allow from "$PANEL_IP" to any port 2222 proto tcp ||
        cdn_error "Failed to remove the bridge management firewall rule"
    remove_owned_ufw_rule "$CDN_BRIDGE_DIR/https-ufw.owned" \
        'HTTPS' allow 443/tcp ||
        cdn_error "Failed to remove the HTTPS firewall rule"
    if [ -f "$CDN_BRIDGE_DIR/ufw.was-inactive" ]; then
        rules=$(LC_ALL=C ufw show added) || cdn_error "Failed to check the remaining UFW rules"
        if grep -q '^ufw ' <<< "$rules" || ! can_configure_ufw ''; then
            echo -e "${YELLOW}  ${WARNING}${NC} Existing UFW rules or settings kept in effect"
        else
            ufw disable >&2 || cdn_error "Failed to restore the previous UFW status"
        fi
        rm -f -- "$CDN_BRIDGE_DIR/ufw.was-inactive" || cdn_error "Failed to clear the saved UFW status"
    fi
}

verify_configured_bridge_hosts() {
    local profile routes
    profile=$(read_panel_object_id /api/config-profiles "$CDN_BRIDGE_DIR/bridge-profile") ||
        cdn_error "Failed to read the bridge profile"
    if [ -n "$profile" ]; then
        routes=$(list_routes configured) || cdn_error "Failed to read the bridge routes"
        verify_bridge_profile_hosts "$profile" "$routes" ||
            cdn_error "The hosts linked to the bridge profile have changed"
    fi
}

remove_staged_bridge_state() {
    find "$CDN_BRIDGE_DIR" -regextype posix-extended -maxdepth 1 -type f \
        \( -regex "$CDN_BRIDGE_DIR/$CDN_BRIDGE_STAGING_PATTERN" -o -name '.bridge.conf.??????' \) -delete
}

remove_shared_cdn_frontend() {
    detect_bridge_state
    if [ "$BRIDGE_STATE" = absent ]; then
        return 0
    fi
    if [ ! -s "$NODES_FILE" ]; then
        _remove_bridge_services false
        return
    fi

    echo -e "${CYAN}${INFO}${NC} Updating HAProxy..."
    publish_nodes false "$NODES_FILE" false
    echo -e "${GREEN}${CHECK}${NC} HAProxy updated"
    echo
}

remove_bridge_services() {
    local show_completion="${1:-true}"
    local profile hosts file dir conflict
    local title="Removing bridge"
    local result="Bridge removed"
    if is_shared_cdn_frontend && [ -s "$NODES_FILE" ]; then
        title="Removing Yandex CDN"
        result="Yandex CDN removed"
    fi
    profile=$(read_panel_object_id /api/config-profiles "$CDN_BRIDGE_DIR/bridge-profile") ||
        cdn_error "Failed to read the bridge profile"
    if [ -n "$profile" ]; then
        hosts=$(api_read /api/hosts) || cdn_error "Failed to fetch hosts from the panel"
        conflict=$(jq -c --arg profile "$profile" '
            first(.[] | select(.inbound.configProfileUuid == $profile))
        ' <<< "$hosts") || cdn_error "Failed to check hosts for the bridge profile"
        if [ -n "$conflict" ]; then
            error_bound_host "$conflict" "bridge profile"
        fi
    fi
    echo -e "${GREEN}$title${NC}"
    local separator
    printf -v separator '%*s' "${#title}" ''
    echo -e "${GREEN}${separator// /=}${NC}"
    echo
    touch "$CDN_BRIDGE_REMOVAL_FILE" || cdn_error "Failed to save the bridge removal state"
    for dir in "$CDN_BRIDGE_DIR"/nodes/*; do
        [ -d "$dir" ] && [ ! -e "$dir/route.json" ] && [ ! -f "$dir/removal-pending" ] || continue
        clear_unrouted_exit_state "$dir" || cdn_error "Failed to clear the incomplete snapshot for ${dir##*/}"
    done
    delete_object /api/nodes "$CDN_BRIDGE_DIR/bridge-node" &&
        delete_object /api/config-profiles "$CDN_BRIDGE_DIR/bridge-profile" &&
        delete_object /api/users "$CDN_BRIDGE_DIR/backend-user" &&
        delete_object /api/internal-squads "$CDN_BRIDGE_DIR/backend-squad" ||
        cdn_error "Failed to remove objects created by the bridge"

    if is_shared_cdn_frontend; then
        remove_shared_cdn_frontend
    fi
    echo -e "${CYAN}${INFO}${NC} Cleaning up files..."
    echo -e "${GRAY}  ${ARROW}${NC} Removing bridge files"
    verify_legacy_bridge_services || cdn_error "Legacy bridge services or configuration changed during removal. Check /opt/remnanode"
    if [ -f "$CDN_BRIDGE_DIR/containers.owned" ]; then
        if [ -f /opt/remnanode/docker-compose.yml ]; then
            (cd /opt/remnanode && docker compose -p remnanode -f docker-compose.yml down) >&2 ||
                cdn_error "Failed to remove bridge containers"
        fi
        rm -f -- /opt/remnanode/docker-compose.yml "$BRIDGE_NGINX_CONF" "$BRIDGE_NGINX_CONF.tmp" /opt/remnanode/.env-node ||
            cdn_error "Failed to remove bridge files"
    elif [ -f "$CDN_BRIDGE_DIR/nginx.next" ] && [ ! -L /opt/remnanode/nginx.conf ] &&
        cmp -s "$CDN_BRIDGE_DIR/nginx.next" /opt/remnanode/nginx.conf; then
        rm -f -- /opt/remnanode/nginx.conf || cdn_error "Failed to remove the incomplete bridge Nginx configuration"
    fi
    if [ -f "$CDN_BRIDGE_DIR/renewal.owned" ]; then
        rm -f -- "$CDN_RENEWAL_HOOK" ||
            cdn_error "Failed to remove the renewal hook"
    fi
    restore_bridge_firewall
    for file in "$CDN_BRIDGE_DIR"/nodes/*/removal-pending; do
        [ -f "$file" ] || continue
        clear_exit_state "${file%/*}" || cdn_error "Failed to remove the restored node state"
    done
    rm -f -- "$CDN_BRIDGE_DIR/backend-vless" "$CDN_BRIDGE_DIR/name-suffix" "$CDN_BRIDGE_DIR/containers" "$CDN_BRIDGE_DIR/containers.owned" \
        "$CDN_BRIDGE_DIR/bridge.ready" "$CDN_BRIDGE_DIR"/nginx.{before,next,pending} \
        "$CDN_BRIDGE_DIR/renewal.owned" "$CDN_BRIDGE_DIR/errors.log" ||
        cdn_error "Failed to remove bridge state"
    remove_staged_bridge_state || cdn_error "Failed to remove staged bridge state"
    rm -f -- "$CDN_BRIDGE_CONFIG" "$CDN_BRIDGE_REMOVAL_FILE" "$CDN_SHARED_FRONTEND_FILE" ||
        cdn_error "Failed to clear the bridge removal state"
    echo -e "${GREEN}${CHECK}${NC} Files removed"
    echo
    if [ "$show_completion" = true ]; then
        echo -e "${PURPLE}=================${NC}"
        echo -e "${GREEN}${CHECK}${NC} $result"
        echo -e "${PURPLE}=================${NC}"
        echo
    fi
}

remove_cdn_bridge() {
    local show_completion="${1:-true}"
    local file dir
    local directories=()
    verify_configured_bridge_hosts
    for file in "$CDN_BRIDGE_DIR"/nodes/*/route.json; do
        [ -f "$file" ] || continue
        dir="${file%/*}"
        verify_exit_restoration "$dir" || cdn_error "Failed to verify a node before bridge removal"
        directories+=("$dir")
    done

    if [ "${#directories[@]}" -gt 0 ]; then
        echo -e "${GREEN}Restoring hosts${NC}"
        echo -e "${GREEN}===============${NC}"
        echo
    fi
    for dir in "${directories[@]}"; do
        if [ -f "$dir/removal-pending" ]; then
            echo -e "${CYAN}${INFO}${NC} Checking node restoration..."
            echo -e "${GRAY}  ${ARROW}${NC} Reading saved state for ${dir##*/}"
            echo -e "${GREEN}${CHECK}${NC} Node already restored"
            echo
        else
            restore_exit "$dir" true || cdn_error "Node restoration did not complete. Run Remove bridge to continue"
        fi
    done
    remove_bridge_services "$show_completion"
}

find_cdn_bridge_state() {
    if [ -e "$CDN_RENEWAL_HOOK" ] || [ -L "$CDN_RENEWAL_HOOK" ]; then
        printf '%s\n' "$CDN_RENEWAL_HOOK"
        return
    fi
    [ -d "$CDN_BRIDGE_DIR" ] || return 0

    find "$CDN_BRIDGE_DIR" -regextype posix-extended -mindepth 1 ! \( \
        -type d -path "$CDN_BRIDGE_DIR/nodes" -o \
        -type f \( -path "$CDN_BRIDGE_REMOVAL_FILE" -o -path "$CDN_BRIDGE_DIR/lock" -o \
        -path "$CDN_SHARED_FRONTEND_FILE" -o \
        -path "$CDN_BRIDGE_DIR/.command-output.??????" -o -path "$CDN_BRIDGE_DIR/errors.log" -o \
        -regex "$CDN_BRIDGE_DIR/$CDN_BRIDGE_STAGING_PATTERN" -o \
        -path "$CDN_BRIDGE_DIR/.bridge.conf.??????" -o \( -path "$CDN_BRIDGE_CONFIG" -size 0 \) \) \
        \) -print -quit
}

finish_interrupted_bridge_removal() {
    local remaining_state file
    echo
    echo -e "${CYAN}${INFO}${NC} Finishing bridge removal..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking remaining bridge files"
    remaining_state=$(find_cdn_bridge_state) || cdn_error "Failed to check bridge removal state"
    for file in /opt/remnanode/{docker-compose.yml,.env-node} "$BRIDGE_NGINX_CONF" "$BRIDGE_NGINX_CONF.tmp"; do
        if [ -e "$file" ] || [ -L "$file" ]; then
            remaining_state="$file"
            break
        fi
    done
    [ -z "$remaining_state" ] || cdn_error "Bridge credentials are missing. Restore $CDN_BRIDGE_CONFIG before retrying removal"
    echo -e "${GRAY}  ${ARROW}${NC} Clearing saved removal state"
    remove_staged_bridge_state || cdn_error "Failed to remove staged bridge state"
    rm -f -- "$CDN_BRIDGE_REMOVAL_FILE" "$CDN_SHARED_FRONTEND_FILE" ||
        cdn_error "Failed to clear the bridge removal state"
    echo -e "${GREEN}${CHECK}${NC} Bridge removal completed"
    echo
}

check_cdn_bridge_state() {
    local remaining_state

    if [ -L "$CDN_BRIDGE_DIR" ] || { [ -e "$CDN_BRIDGE_DIR" ] && [ ! -d "$CDN_BRIDGE_DIR" ]; }; then
        error "Invalid Yandex CDN bridge directory"
    fi
    remaining_state=$(find_cdn_bridge_state) || error "Failed to check Yandex CDN bridge state"
    if [ -n "$remaining_state" ] || [ -e "$CDN_BRIDGE_REMOVAL_FILE" ] || [ -L "$CDN_BRIDGE_REMOVAL_FILE" ]; then
        error "Yandex CDN bridge state remains. Restore $CDN_BRIDGE_CONFIG to manage it"
    fi
}

run_cdn_bridge() {
    local mode="$1"
    local CDN_RUN_PID="$BASHPID"
    if ! is_shared_cdn_frontend &&
        { [ -e "$STATE_FILE" ] || [ -e "$NODES_FILE" ] || [ -e "$PENDING_NODES" ]; }; then
        error "Standalone Yandex CDN and HAProxy state both exist. Check the bridge setup"
    fi

    mkdir -p "$CDN_BRIDGE_DIR/nodes" 2>/dev/null || cdn_error "Failed to create bridge directory"

    if [ -L "$CDN_BRIDGE_CONFIG" ] || { [ -e "$CDN_BRIDGE_CONFIG" ] && [ ! -f "$CDN_BRIDGE_CONFIG" ]; }; then
        cdn_error "Invalid bridge credentials file. Restore $CDN_BRIDGE_CONFIG"
    fi
    if [ -L "$CDN_BRIDGE_REMOVAL_FILE" ] ||
        { [ -e "$CDN_BRIDGE_REMOVAL_FILE" ] && [ ! -f "$CDN_BRIDGE_REMOVAL_FILE" ]; }; then
        cdn_error "Invalid bridge removal state"
    fi

    if [ ! -s "$CDN_BRIDGE_CONFIG" ]; then
        if [ -f "$CDN_BRIDGE_REMOVAL_FILE" ]; then
            finish_interrupted_bridge_removal
            return
        fi
        cdn_error "Bridge configuration not found"
    fi

    prepare_error_log
    verify_legacy_bridge_services || cdn_error "Cannot verify ownership of the legacy bridge services or configuration. Check /opt/remnanode"
    restore_bridge_nginx || cdn_error "Failed to restore the previous Nginx configuration"
    trap 'finish_bridge_run "$?"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    case "$mode" in
        remove-node)
            remove_cdn_node
            return
            ;;
        remove-bridge)
            load_cdn_credentials
            if [ -s "$NODES_FILE" ]; then
                remove_cdn_bridge false
            else
                remove_cdn_bridge
            fi
            return
            ;;
    esac

    local choice confirm
    show_cdn_menu
    read_cdn_input choice "Enter your choice: "

    if [ -f "$CDN_BRIDGE_REMOVAL_FILE" ] && [[ "$choice" != 3 && "$choice" != 4 ]]; then
        echo
        cdn_error "Bridge removal is pending. Please enter 3 or 4"
    fi
    case "$choice" in
        2) remove_cdn_node ;;
        3)
            load_cdn_credentials
            echo
            echo -e "${YELLOW}${WARNING}${NC} This will restore all node hosts in the panel and remove the XHTTP bridge"
            echo
            read_cdn_input confirm "Are you sure? (y/n): " "$YELLOW"
            echo
            if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
                echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
                echo
                exit 0
            fi
            remove_cdn_bridge
            ;;
        4)
            echo
            echo -e "${YELLOW}${WARNING}${NC} Exiting..."
            echo
            exit 0
            ;;
        *)
            echo
            cdn_error "Invalid option. Please select an option from the menu."
            ;;
    esac
}

#=======================
# YANDEX CDN TCP ROUTES
#=======================

check_cdn_relay_exit_path() {
    local origin_sni="$1"
    if [ -z "$BRIDGE_IP" ]; then
        get_bridge_ip true
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Checking the XHTTP path to the exit node"
    probe_cdn_xhttp "$origin_sni" "$NODE_IP" || error "The exit node did not respond to the XHTTP path check"
}

read_cdn_relay_phase() {
    local origin_sni="$1"
    local file="$CDN_RELAY_PHASE_DIR/${origin_sni,,}"
    local phase

    [ ! -L "$CDN_RELAY_PHASE_DIR" ] || return 1
    if [ ! -e "$file" ] && [ ! -L "$file" ]; then
        printf '%s\n' switching
        return
    fi
    [ -f "$file" ] && [ ! -L "$file" ] && read -r phase < "$file" || return 1
    case "$phase" in
        prepared|switching|origin-ready|active|restoring) printf '%s\n' "$phase" ;;
        *) return 1 ;;
    esac
}

save_cdn_relay_phase() {
    local origin_sni="$1"
    local phase="$2"
    local file="$CDN_RELAY_PHASE_DIR/${origin_sni,,}"
    local candidate

    [ ! -L "$CDN_RELAY_PHASE_DIR" ] && mkdir -p -- "$CDN_RELAY_PHASE_DIR" || error "Invalid Yandex CDN route state directory"
    candidate=$(mktemp "$CDN_RELAY_PHASE_DIR/.phase.XXXXXX") || error "Failed to create Yandex CDN route state"
    if ! printf '%s\n' "$phase" > "$candidate" || ! mv -fT -- "$candidate" "$file"; then
        rm -f -- "$candidate"
        error "Failed to save Yandex CDN route state"
    fi
}

confirm_cdn_relay_origin() {
    local origin_sni="$1"
    local origin_ip="$2"
    local confirm

    echo -e "${YELLOW}${WARNING}${NC} Action required"
    echo
    echo -e "${CYAN}Change the Yandex CDN origin IP for $origin_sni to $origin_ip${NC}"
    echo
    read_input confirm "Does XHTTP work through the new origin? (y/n): " "$YELLOW"
    echo
    [[ "$confirm" = y || "$confirm" = Y ]]
}

setup_cdn_relay() {
    local setup="${1:-false}"
    local origin_sni domain node_ip bridge_ip route_sni existing=false conflicting_sni= conflicting_origin_sni=
    local record records="" phase confirm

    echo
    echo -e "${PURPLE}===================${NC}"
    echo -e "${WHITE}Add Yandex CDN Node${NC}"
    echo -e "${PURPLE}===================${NC}"
    echo

    if [ "$setup" = false ]; then
        recover_pending_nodes
    fi
    input_node_domain
    input_node_ip
    origin_sni="cdn.$NODE_DOMAIN"
    validate_domain "$origin_sni" || { echo; error "Invalid Yandex CDN origin domain"; }
    BRIDGE_IP=
    if [ "$setup" = false ] || { command -v curl >/dev/null 2>&1 && [ -s /etc/ssl/certs/ca-certificates.crt ]; }; then
        get_bridge_ip
    fi

    if [ -f "$NODES_FILE" ]; then
        records=$(cat "$NODES_FILE") || error "Failed to read node records"
        while IFS=: read -r domain node_ip bridge_ip _ || [ -n "$domain" ]; do
            if [[ "$domain" != @cdn.* && "$node_ip" = "$NODE_IP" ]]; then
                conflicting_sni=$domain
            fi
            route_sni=${domain#@}
            route_sni=${route_sni,,}
            if [ "$route_sni" = "${origin_sni,,}" ]; then
                if [[ "$domain" != @cdn.* || "$node_ip" != "$NODE_IP" || "$bridge_ip" != "$BRIDGE_IP" ]]; then
                    conflicting_origin_sni=$origin_sni
                    break
                fi
                existing=true
            elif [ "$node_ip" != "$NODE_IP" ]; then
                if [ "$route_sni" = "${NODE_DOMAIN,,}" ]; then
                    conflicting_origin_sni=$NODE_DOMAIN
                    break
                elif [[ "$domain" = @cdn.* && "${route_sni#cdn.}" = "${origin_sni,,}" ]]; then
                    conflicting_origin_sni=$origin_sni
                    break
                fi
            fi
        done < "$NODES_FILE"
        if [ -n "$conflicting_origin_sni" ]; then
            echo
            error "The SNI $conflicting_origin_sni is already used by another bridge route"
        fi
        if [[ "$existing" = false && -n "$conflicting_sni" ]]; then
            echo
            error "Node IP $NODE_IP is already configured for $conflicting_sni"
        fi
    fi

    if [ "$setup" = true ]; then
        detect_bridge_state
        [[ "$BRIDGE_STATE" = absent || "$BRIDGE_STATE" = installing-cdn ]] || error "Bridge setup state changed"
        if [ "$BRIDGE_STATE" = absent ]; then
            check_bridge_https_port
        fi
        echo
        echo -e "${GREEN}Installing packages${NC}"
        echo -e "${GREEN}===================${NC}"
        echo
        ensure_dns
        echo
        install_system_packages "$origin_sni"
    fi

    echo
    echo -e "${GREEN}Configuring bridge${NC}"
    echo -e "${GREEN}==================${NC}"
    echo
    echo -e "${CYAN}${INFO}${NC} Adding Yandex CDN route..."
    if [ "$setup" = false ]; then
        check_cdn_relay_exit_path "$origin_sni"
    fi
    record="@$origin_sni:$NODE_IP:$BRIDGE_IP"
    if [ "$existing" = true ]; then
        publish_nodes false "$NODES_FILE"
    else
        if [ -e "$PENDING_NODES" ]; then
            [ "$(cat "$PENDING_NODES")" = "$record" ] || error "Retry setup with the pending Yandex CDN node"
        else
            save_cdn_relay_phase "$origin_sni" prepared
            stage_nodes "${records:+$records$'\n'}$record"
        fi
        publish_nodes "$setup"
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Checking the XHTTP path through HAProxy"
    probe_cdn_xhttp "$origin_sni" 127.0.0.1 || error "The HAProxy route did not respond to the XHTTP path check"
    rm -f -- "$STATE_FILE" || error "Failed to clear bridge setup state"
    echo -e "${GREEN}${CHECK}${NC} HAProxy route ready"
    echo

    phase=$(read_cdn_relay_phase "$origin_sni") || error "Invalid Yandex CDN route state"
    if [ "$phase" = restoring ]; then
        echo -e "${YELLOW}${WARNING}${NC} Removal was interrupted. Verify the bridge origin before restricting node access again."
        echo
    fi
    if [[ "$phase" = prepared || "$phase" = switching || "$phase" = restoring ]]; then
        save_cdn_relay_phase "$origin_sni" switching
        confirm_cdn_relay_origin "$origin_sni" "$BRIDGE_IP" ||
            error "CDN origin verification is pending. Run Add node to continue"
        save_cdn_relay_phase "$origin_sni" origin-ready
        phase=origin-ready
    fi

    if [ "$phase" = origin-ready ]; then
        echo -e "${YELLOW}${WARNING}${NC} Action required"
        echo
        print_node_command "$NODE_DOMAIN" "$NODE_IP" "$BRIDGE_IP"
        echo
        read_input confirm "Is the node configured, and does the authenticated CDN client work? (y/n): " "$YELLOW"
        echo
        [[ "$confirm" = y || "$confirm" = Y ]] || error "CDN setup is pending. Run Add node to continue"

        echo -e "${CYAN}${INFO}${NC} Checking the configured route..."
        echo -e "${GRAY}  ${ARROW}${NC} Checking the XHTTP path through HAProxy"
        probe_cdn_xhttp "$origin_sni" 127.0.0.1 || error "The configured exit did not respond through HAProxy"
        save_cdn_relay_phase "$origin_sni" active
        echo -e "${GREEN}${CHECK}${NC} HAProxy path verified"
        echo
    fi

    echo -e "${PURPLE}=====================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Yandex CDN node added"
    echo -e "${PURPLE}=====================${NC}"
    echo
}

confirm_cdn_relay_removal() {
    local origin_sni="$1"
    local node_ip="$2"
    local phase confirm

    phase=$(read_cdn_relay_phase "$origin_sni") || error "Invalid Yandex CDN route state"
    [ "$phase" != prepared ] || return 0

    save_cdn_relay_phase "$origin_sni" restoring
    echo -e "${YELLOW}${WARNING}${NC} Action required"
    echo
    print_node_command "${origin_sni#cdn.}" "$node_ip"
    echo
    read_input confirm "Is the original node configuration restored? (y/n): " "$YELLOW"
    echo
    if [[ "$confirm" != y && "$confirm" != Y ]]; then
        echo -e "${YELLOW}${WARNING}${NC} Node restoration is pending. The HAProxy route is still configured."
        echo
        return 1
    fi

    echo -e "${CYAN}${INFO}${NC} Checking the direct XHTTP path..."
    echo -e "${GRAY}  ${ARROW}${NC} Connecting to $origin_sni at $node_ip"
    probe_cdn_xhttp "$origin_sni" "$node_ip" || error "The direct origin did not respond to the XHTTP path check"
    echo -e "${GREEN}${CHECK}${NC} Direct XHTTP path verified"
    echo

    if ! confirm_cdn_relay_origin "$origin_sni" "$node_ip"; then
        echo -e "${YELLOW}${WARNING}${NC} Direct origin verification is pending. The HAProxy route is still configured."
        echo
        return 1
    fi
}

remove_cdn_relay_node() {
    local domain node_ip selection count
    local records confirm removal_message
    local -a nodes=()

    echo
    echo -e "${PURPLE}======================${NC}"
    echo -e "${WHITE}Remove Yandex CDN Node${NC}"
    echo -e "${PURPLE}======================${NC}"
    echo
    recover_pending_nodes
    has_bridge_nodes cdn || error "No Yandex CDN nodes configured"

    echo -e "${CYAN}Configured nodes:${NC}"
    echo
    while IFS=: read -r domain node_ip _ || [ -n "$domain" ]; do
        [[ "$domain" = @cdn.* ]] || continue
        domain=${domain#@}
        nodes+=("$domain:$node_ip")
        echo -e "${WHITE}${#nodes[@]}.${NC} $domain ${ARROW} $node_ip"
    done < "$NODES_FILE"
    echo
    count="${#nodes[@]}"
    read_input selection "Select node to remove (1-$count): "
    echo
    [[ "$selection" =~ ^[1-9][0-9]*$ ]] && [ "${#selection}" -le "${#count}" ] &&
        [ "$selection" -le "$count" ] || error "Invalid selection"
    IFS=: read -r domain node_ip <<< "${nodes[$((selection - 1))]}"
    records=$(awk -F: -v domain="@$domain" '$1 != domain' "$NODES_FILE") || error "Failed to prepare node removal"
    removal_message="This will remove the bridge route for $domain ($node_ip)."
    if [ -z "$records" ]; then
        removal_message="Removing $domain ($node_ip) will remove the bridge and purge HAProxy."
    fi
    echo -e "${YELLOW}${WARNING}${NC} $removal_message"
    echo
    read_input confirm "Are you sure? (y/n): " "$YELLOW"
    echo
    if [[ "$confirm" != y && "$confirm" != Y ]]; then
        echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
        echo
        return 0
    fi
    confirm_cdn_relay_removal "$domain" "$node_ip" || return 0

    if [ -z "$records" ]; then
        _remove_bridge_services
        return
    fi

    echo -e "${CYAN}${INFO}${NC} Removing Yandex CDN route..."
    echo -e "${GRAY}  ${ARROW}${NC} Preparing the remaining routes"
    stage_nodes "$records"
    publish_nodes
    rm -f -- "$CDN_RELAY_PHASE_DIR/${domain,,}" || error "Failed to clear Yandex CDN route state"
    echo -e "${GREEN}${CHECK}${NC} Yandex CDN node removed"
    echo
}

#==========================
# BRIDGE MANAGEMENT MENU
#==========================

select_bridge_node_type() {
    local choice
    echo
    echo -e "${CYAN}Select node type:${NC}"
    echo
    echo -e "${GREEN}1.${NC} Standard node"
    echo -e "${GREEN}2.${NC} Yandex CDN node"
    echo -e "${YELLOW}3.${NC} Exit"
    echo
    read_input choice "Enter your choice: "

    case "$choice" in
        1)
            BRIDGE_NODE_TYPE=standard
            ;;
        2)
            BRIDGE_NODE_TYPE=cdn
            ;;
        3)
            echo
            echo -e "${YELLOW}${WARNING}${NC} Exiting..."
            echo
            return 1
            ;;
        *)
            echo
            error "Invalid option. Please select an option from the menu."
            ;;
    esac
}

remove_all_bridge_nodes() {
    if is_shared_cdn_frontend; then
        recover_pending_nodes
        touch "$FULL_BRIDGE_REMOVAL_FILE" || error "Failed to save the full bridge removal state"
        (run_cdn_bridge remove-bridge) || return "$?"
        if has_cdn_bridge_state; then
            rm -f -- "$FULL_BRIDGE_REMOVAL_FILE" || error "Failed to clear the cancelled bridge removal state"
            return 0
        fi
    fi
    detect_bridge_state
    [ "$BRIDGE_STATE" != absent ] || return 0
    remove_bridge
}

#=========================
# CDN EXIT NODE FUNCTIONS
#=========================

CDN_EXIT_DIR="/opt/remnanode"
CDN_EXIT_STATE_DIR="$CDN_EXIT_DIR/.bridge-xhttp-ya-cdn-edit"
CDN_EXIT_NGINX_CONF="$CDN_EXIT_DIR/nginx.conf"
CDN_EXIT_ERROR_LOG="$CDN_EXIT_DIR/bridge-xhttp-ya-cdn-errors.log"

cdn_exit_error() {
    local message="$1"
    if [ -n "${CDN_EXIT_COMMAND_LOG:-}" ] &&
        { printf '%s\n' "$message"; cat "$CDN_EXIT_COMMAND_LOG"; } > "$CDN_EXIT_ERROR_LOG"; then
        message="$message. See $CDN_EXIT_ERROR_LOG"
    fi
    echo -e "${RED}${CROSS}${NC} $message"
    echo
    exit 1
}

check_cdn_exit_node() {
    cd "$CDN_EXIT_DIR" 2>/dev/null || cdn_exit_error "Remnawave node directory not found"
    local node_file="$CDN_EXIT_DIR/rm-node-config.env"
    [ -s "$node_file" ] && [ ! -L "$node_file" ] && source "$node_file" ||
        cdn_exit_error "Expected a node installed by xhttp-ya-cdn-node.sh"
    [ "$INSTALL_STAGE" = complete ] && validate_cdn_domain "$SELFSTEAL_DOMAIN" &&
        [ "$CDN_DOMAIN" = "cdn.$SELFSTEAL_DOMAIN" ] &&
        [[ "$XHTTP_INBOUND_PORT" =~ ^[1-9][0-9]{4}$ ]] && [ "$XHTTP_INBOUND_PORT" -le 65535 ] ||
        cdn_exit_error "Complete Yandex CDN setup on this node first"

    CDN_EXIT_COMMAND_LOG=$(mktemp "$CDN_EXIT_DIR/.bridge-xhttp-ya-cdn-command-output.XXXXXX" 2>/dev/null) ||
        cdn_exit_error "Failed to create the command log"
    trap 'rm -f -- "$CDN_EXIT_COMMAND_LOG"' EXIT
    exec 2>"$CDN_EXIT_COMMAND_LOG"

    exec 9>"$CDN_EXIT_DIR/.bridge-xhttp-ya-cdn-edit.lock" || cdn_exit_error "Failed to open the node lock file"
    flock -n 9 || cdn_exit_error "Another node operation is running"
}

is_cdn_exit_nginx_running() {
    local running_services
    running_services=$(docker compose ps --status running --services) || cdn_exit_error "Failed to check the Nginx service"
    grep -Fxq remnawave-nginx <<< "$running_services"
}

generate_cdn_exit_nginx() {
    local bridge_ip="$1"
    awk -v ip="$bridge_ip" -v port="$XHTTP_INBOUND_PORT" '
        { print }
        $0 == "    location /api/v1/stream {" {
            locations++
            in_location=1
            if (ip != "") {
                print "        allow " ip ";"
                print "        deny all;"
                print ""
            }
            next
        }
        $0 == "    }" { in_location=0 }
        in_location && $0 == "        proxy_pass http://127.0.0.1:" port ";" { upstream++ }
        /^[[:space:]]*(allow|deny)[[:space:]]/ { conflict=1 }
        END { if (locations != 1 || upstream != 1 || conflict) exit 1 }
    ' "$CDN_EXIT_NGINX_CONF"
}

remove_cdn_exit_saved_state() {
    local dir="$1"
    rm -f -- "$dir/configured" "$dir/domain" "$dir/bridge-ip" "$dir/nginx-write-pending" \
        "$dir/nginx.before" "$dir/nginx.after" "$dir/ufw.before" "$dir/ufw.status.before" \
        "$dir/ufw-unchanged" "$dir/errors.log" &&
        rmdir -- "$dir"
}

remove_cdn_exit_restored_state() {
    local cleanup_dir
    cleanup_dir=$(mktemp -d "$CDN_EXIT_STATE_DIR.restored.XXXXXX") || return 1

    if ! mv -T -- "$CDN_EXIT_STATE_DIR" "$cleanup_dir/state"; then
        rmdir -- "$cleanup_dir"
        return 1
    fi

    if ! remove_cdn_exit_saved_state "$cleanup_dir/state" || ! rmdir -- "$cleanup_dir"; then
        printf 'Restored state cleanup remains in %s\n' "$cleanup_dir" >&2
        return 1
    fi
}

save_cdn_exit_backup() {
    local domain="$1"
    local bridge_ip="$2"
    local rules="$3"
    local ufw_status="$4"
    local staging_dir

    staging_dir=$(mktemp -d "$CDN_EXIT_STATE_DIR.tmp.XXXXXX") || cdn_exit_error "Failed to create a temporary backup directory"
    if cp -p "$CDN_EXIT_NGINX_CONF" "$staging_dir/nginx.before" &&
        printf '%s\n' "$domain" > "$staging_dir/domain" &&
        printf '%s\n' "$bridge_ip" > "$staging_dir/bridge-ip" &&
        generate_cdn_exit_nginx "$bridge_ip" > "$staging_dir/nginx.after"; then
        if [ -n "$ufw_status" ]; then
            printf '%s\n' "$rules" > "$staging_dir/ufw.before" &&
                printf '%s\n' "$ufw_status" > "$staging_dir/ufw.status.before" &&
                mv -T -- "$staging_dir" "$CDN_EXIT_STATE_DIR" && return 0
        elif touch "$staging_dir/ufw-unchanged" && mv -T -- "$staging_dir" "$CDN_EXIT_STATE_DIR"; then
            return 0
        fi
    fi
    remove_cdn_exit_saved_state "$staging_dir" || cdn_exit_error "Failed to clean up the temporary backup directory"
    cdn_exit_error "Failed to save node configuration"
}

write_cdn_exit_nginx() {
    local config="$1"
    touch "$CDN_EXIT_STATE_DIR/nginx-write-pending" && cat "$config" > "$CDN_EXIT_NGINX_CONF"
}

wait_for_cdn_exit_https() {
    local attempt listening

    for ((attempt=1; attempt<=10; attempt++)); do
        listening=$(ss -H -ltnp 'sport = :443') || return 1
        if [[ "$listening" == *'"nginx"'* ]]; then
            return 0
        fi
        sleep 1
    done
    return 1
}

check_cdn_exit_listener() {
    local listeners
    listeners=$(ss -H -ltn "sport = :$XHTTP_INBOUND_PORT") || cdn_exit_error "Failed to check the XHTTP port"
    [[ "$listeners" == *"127.0.0.1:$XHTTP_INBOUND_PORT "* ]] || cdn_exit_error "Xray must listen on 127.0.0.1:$XHTTP_INBOUND_PORT"
}

verify_original_cdn_exit_nginx() {
    [ -s "$CDN_EXIT_NGINX_CONF" ] && [ -r "$CDN_EXIT_NGINX_CONF" ] &&
        grep -Fxq "    server_name $SELFSTEAL_DOMAIN $CDN_DOMAIN;" "$CDN_EXIT_NGINX_CONF" &&
        grep -Fxq '    listen 443 ssl default_server;' "$CDN_EXIT_NGINX_CONF" &&
        generate_cdn_exit_nginx '' > /dev/null
}

can_manage_cdn_exit_ufw() {
    local rules="$1"
    local status="$2"
    local https_rule="ufw allow 443/tcp comment '$HTTPS_UFW_LABEL'"
    local ipv6 legacy=false

    [[ "$HTTPS_UFW_LABEL" =~ ^XHTTP-YA-[0-9a-f]{16}$ ]] || return 1
    [ -n "$status" ] || legacy=true
    awk -v https_rule="$https_rule" -v panel_ip="$PANEL_IP" -v legacy="$legacy" '
        $0 == "ufw allow from " panel_ip " to any port 2222" ||
            index($0, "ufw allow from " panel_ip " to any port 2222 comment ") == 1 { next }
        legacy == "true" && /^ufw allow (proto (tcp|udp) )?from [0-9.]+(\/[0-9]+)? to any port [1-9][0-9]*( proto (tcp|udp))?( comment .+)?$/ {
            source_ip = ($3 == "proto" ? $6 : $4)
            port = ($3 == "proto" ? $10 : $8)
            if ($3 == "proto" && $11 == "proto") exit 1
            if (split(source_ip, address, "/") == 2 && address[2]+0 > 32) exit 1
            if (split(address[1], octets, "[.]") != 4) exit 1
            for (i=1; i<=4; i++) {
                if (octets[i] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || octets[i]+0 > 255) exit 1
            }
            if (port+0 == 443 || port+0 > 65535) exit 1
            next
        }
        legacy == "true" && /^ufw allow [1-9][0-9]*(\/tcp)?( comment .+)?$/ {
            if ($3+0 > 65535 || seen[$3+0]++) exit 1
            if ($3+0 == 443) last=$0
            next
        }
        legacy == "false" && /^ufw allow [0-9]+\/tcp( comment .+)?$/ { if (seen[$3]++) exit 1; last=$0; next }
        /^ufw / { exit 1 }
        END { if (last != https_rule) exit 1 }
    ' <<< "$rules" || return 1
    [ -n "$status" ] || return 0
    [[ "$status" = 'Status: active'* ]] || return 1
    ipv6=$(sed -n 's/^IPV6=\(yes\|no\)$/\1/p' /etc/default/ufw) || return 1
    [[ "$ipv6" = yes || "$ipv6" = no ]] || return 1
    awk -v ipv6="$ipv6" -v label="$HTTPS_UFW_LABEL" -v panel_ip="$PANEL_IP" '
        /^\[[[:space:]]*[0-9]+\]/ {
            sub(/^\[[[:space:]]*[0-9]+\][[:space:]]*/, "")
            gsub(/[[:space:]]+/, " ")
            if ($1 == "2222" && $2 == "ALLOW" && $3 == "IN" && $4 == panel_ip) next
            if ($2 == "(v6)" || $0 ~ /Anywhere \(v6\)( |$)/) last6=$0
            else last4=$0
        }
        END {
            exit !(last4 == "443/tcp ALLOW IN Anywhere # " label &&
                (ipv6 == "no" ? last6 == "" : last6 == "443/tcp (v6) ALLOW IN Anywhere (v6) # " label))
        }
    ' <<< "$status"
}

#==========================
# CDN EXIT NODE OPERATIONS
#==========================

configure_cdn_exit_node() {
    local domain="$1"
    local bridge_ip="$2"
    local rules listeners ufw_status=

    [ -s "$CDN_EXIT_NGINX_CONF" ] || cdn_exit_error "Nginx configuration not found"
    is_cdn_exit_nginx_running || cdn_exit_error "The remnawave-nginx service must be running"
    [ ! -L "$CDN_EXIT_STATE_DIR" ] || cdn_exit_error "Invalid node backup directory"

    echo
    echo -e "${PURPLE}================${NC}"
    echo -e "${WHITE}Configure XHTTP${NC}"
    echo -e "${PURPLE}================${NC}"
    echo

    validate_cdn_domain "$domain" || cdn_exit_error "Invalid node domain"
    validate_cdn_ip "$bridge_ip" || cdn_exit_error "Invalid bridge IP"
    [ "$domain" = "$SELFSTEAL_DOMAIN" ] || cdn_exit_error "The domain does not match this CDN node"
    echo -e "${GREEN}Configuring node${NC}"
    echo -e "${GREEN}================${NC}"
    echo

    if [ -f "$CDN_EXIT_STATE_DIR/configured" ]; then
        echo -e "${CYAN}${INFO}${NC} Checking XHTTP configuration..."
        echo -e "${GRAY}  ${ARROW}${NC} Comparing the saved node configuration"
        [ "$(cat "$CDN_EXIT_STATE_DIR/domain")" = "$domain" ] &&
            [ "$(cat "$CDN_EXIT_STATE_DIR/bridge-ip")" = "$bridge_ip" ] &&
            cmp -s "$CDN_EXIT_NGINX_CONF" "$CDN_EXIT_STATE_DIR/nginx.after" ||
            cdn_exit_error "Existing XHTTP configuration differs. Restore it first."
        echo -e "${GRAY}  ${ARROW}${NC} Checking the firewall and port 443"
        if [ ! -f "$CDN_EXIT_STATE_DIR/ufw-unchanged" ]; then
            rules=$(LC_ALL=C ufw show added) || cdn_exit_error "Failed to read UFW rules"
            grep -Fxq "ufw allow from $bridge_ip to any port 443 proto tcp comment 'Bridge XHTTP YA CDN'" <<< "$rules" ||
                cdn_exit_error "The bridge firewall rule is missing"
            if grep -Fxq "ufw allow 443/tcp comment '$HTTPS_UFW_LABEL'" <<< "$rules"; then
                cdn_exit_error "The original HTTPS firewall rule is still present"
            fi
        fi
        listeners=$(ss -H -ltnp 'sport = :443') || cdn_exit_error "Failed to check port 443"
        [[ "$listeners" == *'"nginx"'* ]] || cdn_exit_error "Nginx is not listening on port 443"
        check_cdn_exit_listener
        echo -e "${GREEN}${CHECK}${NC} XHTTP configuration already applied"
        echo
        return 0
    fi
    [ ! -e "$CDN_EXIT_STATE_DIR" ] && [ ! -L "$CDN_EXIT_STATE_DIR" ] ||
        cdn_exit_error "An unfinished configuration exists. Run bridge.sh restore first."

    check_cdn_exit_listener
    wait_for_cdn_exit_https || cdn_exit_error "Nginx must listen on port 443"
    verify_original_cdn_exit_nginx && docker compose exec -T remnawave-nginx nginx -t >&2 ||
        cdn_exit_error "Cannot verify the original Nginx configuration"
    if ! rules=$(LC_ALL=C ufw show added) || ! ufw_status=$(LC_ALL=C ufw status numbered) ||
        ! can_manage_cdn_exit_ufw "$rules" "$ufw_status"; then
        ufw_status=
    fi

    echo -e "${CYAN}${INFO}${NC} Configuring XHTTP on the node..."
    echo -e "${GRAY}  ${ARROW}${NC} Saving node configuration"
    save_cdn_exit_backup "$domain" "$bridge_ip" "$rules" "$ufw_status"

    if [ -n "$ufw_status" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Restricting port 443 to the bridge"
        [ "$(LC_ALL=C ufw show added)" = "$rules" ] &&
            [ "$(LC_ALL=C ufw status numbered)" = "$ufw_status" ] &&
            ufw allow from "$bridge_ip" to any port 443 proto tcp comment 'Bridge XHTTP YA CDN' >&2 &&
            rules=$(LC_ALL=C ufw show added) &&
            grep -Fxq "ufw allow from $bridge_ip to any port 443 proto tcp comment 'Bridge XHTTP YA CDN'" <<< "$rules" &&
            remove_ufw_rule "$HTTPS_UFW_LABEL" allow 443/tcp ||
            cdn_exit_error "Failed to update UFW. Run bridge.sh restore to return to the previous configuration"
    else
        echo -e "${YELLOW}  ${WARNING}${NC} Existing firewall policy kept. Nginx will restrict the XHTTP path to the bridge."
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Applying Nginx configuration"
    write_cdn_exit_nginx "$CDN_EXIT_STATE_DIR/nginx.after" &&
        reload_cdn_nginx "$CDN_EXIT_DIR" &&
        wait_for_cdn_exit_https ||
        cdn_exit_error "Failed to activate XHTTP. Run bridge.sh restore to return to the previous configuration"
    rm -f -- "$CDN_EXIT_STATE_DIR/nginx-write-pending" && touch "$CDN_EXIT_STATE_DIR/configured" ||
        cdn_exit_error "Failed to record node configuration"
    echo -e "${GREEN}${CHECK}${NC} XHTTP configured"

    echo
    echo -e "${PURPLE}=========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Configuration complete"
    echo -e "${PURPLE}=========================${NC}"
    echo
}

restore_cdn_exit_node() {
    local https_rule="ufw allow 443/tcp comment '$HTTPS_UFW_LABEL'"
    local confirm bridge_ip bridge_rule rules
    local saved_rules saved_status ufw_status saved_other_rules other_rules
    local restore_ufw=false
    local interrupted_write=false
    local recovery_file

    echo
    echo -e "${PURPLE}===========================${NC}"
    echo -e "${WHITE}Restore Node Configuration${NC}"
    echo -e "${PURPLE}===========================${NC}"
    echo

    if [ -L "$CDN_EXIT_STATE_DIR" ] || { [ -e "$CDN_EXIT_STATE_DIR" ] && [ ! -d "$CDN_EXIT_STATE_DIR" ]; }; then
        cdn_exit_error "Invalid node backup directory. Review $CDN_EXIT_STATE_DIR"
    fi

    if [ ! -e "$CDN_EXIT_STATE_DIR" ]; then
        echo -e "${CYAN}${INFO}${NC} Checking node configuration..."
        echo -e "${GRAY}  ${ARROW}${NC} Checking direct HTTPS and the original Nginx configuration"
        rules=$(LC_ALL=C ufw show added) || cdn_exit_error "Failed to read UFW rules"
        ! grep -Eq '^ufw allow from [0-9.]+ to any port 443 proto tcp comment '\''Bridge XHTTP YA CDN'\''$' <<< "$rules" &&
            verify_original_cdn_exit_nginx && is_cdn_exit_nginx_running && wait_for_cdn_exit_https &&
            docker compose exec -T remnawave-nginx nginx -t >&2 || cdn_exit_error "Cannot verify the original node configuration"
        echo -e "${GREEN}${CHECK}${NC} Node configuration is already restored"
        echo
        return 0
    fi
    [ -s "$CDN_EXIT_STATE_DIR/nginx.before" ] && [ -s "$CDN_EXIT_STATE_DIR/nginx.after" ] &&
        [ "$(cat "$CDN_EXIT_STATE_DIR/domain")" = "$SELFSTEAL_DOMAIN" ] ||
        cdn_exit_error "Cannot verify the node backup in $CDN_EXIT_STATE_DIR"
    if [ ! -f "$CDN_EXIT_STATE_DIR/ufw-unchanged" ]; then
        [[ "$HTTPS_UFW_LABEL" =~ ^XHTTP-YA-[0-9a-f]{16}$ ]] &&
            saved_rules=$(cat "$CDN_EXIT_STATE_DIR/ufw.before") &&
            grep -Fxq "$https_rule" <<< "$saved_rules" &&
            saved_status=$(read_state "$CDN_EXIT_STATE_DIR/ufw.status.before") &&
            { [ -n "$saved_status" ] || [ ! -e "$CDN_EXIT_STATE_DIR/ufw.status.before" ]; } ||
            cdn_exit_error "Cannot verify the saved UFW rules in $CDN_EXIT_STATE_DIR"
    fi
    [ -f "$CDN_EXIT_NGINX_CONF" ] || cdn_exit_error "Nginx configuration file is missing"
    bridge_ip=$(cat "$CDN_EXIT_STATE_DIR/bridge-ip")
    validate_cdn_ip "$bridge_ip" || cdn_exit_error "Invalid bridge IP in the backup"
    bridge_rule="ufw allow from $bridge_ip to any port 443 proto tcp comment 'Bridge XHTTP YA CDN'"
    if ! cmp -s "$CDN_EXIT_NGINX_CONF" "$CDN_EXIT_STATE_DIR/nginx.after" &&
        ! cmp -s "$CDN_EXIT_NGINX_CONF" "$CDN_EXIT_STATE_DIR/nginx.before"; then
        if [ -s "$CDN_EXIT_NGINX_CONF" ] && [ ! -f "$CDN_EXIT_STATE_DIR/nginx-write-pending" ]; then
            cdn_exit_error "Nginx configuration changed since setup. Review the backup in $CDN_EXIT_STATE_DIR."
        fi
        interrupted_write=true
    fi

    if [ -f "$CDN_EXIT_STATE_DIR/ufw-unchanged" ]; then
        echo -e "${YELLOW}${WARNING}${NC} Restoring the previous Nginx configuration"
    else
        echo -e "${YELLOW}${WARNING}${NC} Restoring the previous Nginx configuration and direct HTTPS access"
    fi
    if [ "$interrupted_write" = true ]; then
        echo
        echo -e "${CYAN}The current Nginx file will be saved separately before restoring the backup${NC}"
    fi
    echo
    echo -ne "${YELLOW}Are you sure? (y/n): ${NC}"
    read -r confirm || confirm=""
    echo
    if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
        echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
        echo
        return 0
    fi

    if [ ! -f "$CDN_EXIT_STATE_DIR/ufw-unchanged" ]; then
        rules=$(LC_ALL=C ufw show added) && ufw_status=$(LC_ALL=C ufw status numbered) ||
            cdn_exit_error "Failed to read UFW rules"
        if [ "$rules" != "$saved_rules" ] || { [ -n "$saved_status" ] && [ "$ufw_status" != "$saved_status" ]; }; then
            saved_other_rules=$(awk -v https_rule="$https_rule" '/^ufw / && $0 != https_rule' <<< "$saved_rules")
            other_rules=$(awk -v https_rule="$https_rule" -v bridge_rule="$bridge_rule" '
                /^ufw / && $0 != https_rule && $0 != bridge_rule' <<< "$rules")
            if [[ "$ufw_status" != 'Status: active'* ]] || [ "$saved_other_rules" != "$other_rules" ] ||
                ! can_manage_cdn_exit_ufw "$saved_rules" "$saved_status"; then
                cdn_exit_error "Cannot safely restore UFW rule order. Review $CDN_EXIT_STATE_DIR/ufw.before before retrying"
            fi
            restore_ufw=true
        fi
    fi

    echo -e "${GREEN}Restoring node${NC}"
    echo -e "${GREEN}==============${NC}"
    echo
    echo -e "${CYAN}${INFO}${NC} Restoring node configuration..."
    if [ "$interrupted_write" = true ]; then
        recovery_file=$(mktemp "$CDN_EXIT_DIR/nginx.conf.interrupted.XXXXXX") || cdn_exit_error "Failed to create a copy of the current Nginx file"
        echo -e "${GRAY}  ${ARROW}${NC} Saving the current Nginx configuration to $recovery_file"
        cp -- "$CDN_EXIT_NGINX_CONF" "$recovery_file" || cdn_exit_error "Failed to save the current Nginx configuration"
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Restoring and validating Nginx configuration"
    write_cdn_exit_nginx "$CDN_EXIT_STATE_DIR/nginx.before" || cdn_exit_error "Failed to restore the Nginx configuration file"
    if is_cdn_exit_nginx_running; then
        reload_cdn_nginx "$CDN_EXIT_DIR" || cdn_exit_error "Failed to reload Nginx"
    else
        echo -e "${GRAY}  ${ARROW}${NC} Starting Nginx"
        docker compose start remnawave-nginx >&2 &&
            docker compose exec -T remnawave-nginx nginx -t >&2 ||
            cdn_exit_error "Failed to start Nginx"
    fi
    wait_for_cdn_exit_https || cdn_exit_error "Nginx is not listening on port 443"

    if [ "$restore_ufw" = true ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Restoring direct HTTPS access"
        [ "$(LC_ALL=C ufw show added)" = "$rules" ] && [ "$(LC_ALL=C ufw status numbered)" = "$ufw_status" ] ||
            cdn_exit_error "The UFW rules changed during restoration. Run bridge.sh restore again"
        ufw allow 443/tcp comment "$HTTPS_UFW_LABEL" >&2 &&
            remove_ufw_rule 'Bridge XHTTP YA CDN' allow from "$bridge_ip" to any port 443 proto tcp ||
            cdn_exit_error "Failed to restore direct HTTPS access"
        local restored_rules restored_status
        restored_rules=$(LC_ALL=C ufw show added) && restored_status=$(LC_ALL=C ufw status numbered) &&
            [[ "$restored_status" = 'Status: active'* ]] &&
            ! grep -Fxq "$bridge_rule" <<< "$restored_rules" &&
            [ "$(awk -v https_rule="$https_rule" '/^ufw / && $0 != https_rule' <<< "$restored_rules")" = "$saved_other_rules" ] &&
            can_manage_cdn_exit_ufw "$restored_rules" "${saved_status:+$restored_status}" ||
            cdn_exit_error "Failed to verify restored UFW rule order. Review $CDN_EXIT_STATE_DIR/ufw.before"
    fi
    remove_cdn_exit_restored_state || cdn_exit_error "Failed to remove saved setup state"
    rm -f -- "$CDN_EXIT_ERROR_LOG" || cdn_exit_error "Failed to remove the node error log"
    echo -e "${GREEN}${CHECK}${NC} Node configuration restored"

    echo
    echo -e "${PURPLE}=======================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Restoration complete"
    echo -e "${PURPLE}=======================${NC}"
    echo
}

run_cdn_exit_node() {
    local operation="$1"
    case "$operation:$#" in
        configure:3)
            check_cdn_exit_node
            configure_cdn_exit_node "$2" "$3"
            ;;
        restore:1)
            check_cdn_exit_node
            restore_cdn_exit_node
            ;;
        *)
            error "Usage: bridge.sh [configure NODE_DOMAIN BRIDGE_IPV4 | restore]"
            ;;
    esac
}

#==================
# MAIN ENTRY POINT
#==================

main() {
    check_root
    umask 077
    if [ "$#" -gt 0 ]; then
        run_cdn_exit_node "$@"
        return
    fi

    local lock_fd
    exec {lock_fd}> /run/rm-files-bridge.lock || error "Failed to open bridge lock file"
    flock -n "$lock_fd" || error "Another bridge operation is running"
    exec < /dev/tty || error "No interactive terminal available"

    if has_cdn_bridge_state; then
        if [ ! -f "$FULL_BRIDGE_REMOVAL_FILE" ] &&
            { ! is_shared_cdn_frontend || [ -e "$CDN_BRIDGE_REMOVAL_FILE" ] || [ -L "$CDN_BRIDGE_REMOVAL_FILE" ]; }; then
            lock_cdn_bridge
            run_cdn_bridge manage
            exit $?
        fi
    else
        check_cdn_bridge_state
    fi

    check_os
    detect_bridge_state
    if [ -f "$FULL_BRIDGE_REMOVAL_FILE" ]; then
        [[ "$BRIDGE_STATE" = installed || "$BRIDGE_STATE" = removing ]] ||
            error "Cannot verify ownership of HAProxy for bridge removal"
        BRIDGE_STATE=removing
    elif is_shared_cdn_frontend && [ "$BRIDGE_STATE" != installed ]; then
        error "Cannot verify ownership of the shared HAProxy configuration"
    fi
    if [ "$BRIDGE_STATE" = absent ]; then
        select_bridge_type
        return
    fi

    log_entry
    show_main_menu
    read_input SETUP_TYPE "Enter your choice: "

    if [[ "$BRIDGE_STATE" = installed || "$BRIDGE_STATE" = removing ]]; then
        case "$BRIDGE_STATE:$SETUP_TYPE" in
            installed:1)
                lock_standard_bridge
                select_bridge_node_type || return 0
                if [ "$BRIDGE_NODE_TYPE" = standard ]; then
                    add_node
                elif is_shared_cdn_frontend; then
                    echo
                    error "Remove the existing Yandex CDN nodes before adding a TCP route"
                else
                    setup_cdn_relay
                fi
                return "$?"
                ;;
            installed:2)
                lock_standard_bridge
                recover_pending_nodes
                if is_shared_cdn_frontend || has_bridge_nodes cdn; then
                    if has_bridge_nodes standard; then
                        select_bridge_node_type || return 0
                    else
                        BRIDGE_NODE_TYPE=cdn
                    fi
                else
                    BRIDGE_NODE_TYPE=standard
                fi
                if [ "$BRIDGE_NODE_TYPE" = standard ]; then
                    remove_node
                elif is_shared_cdn_frontend; then
                    (run_cdn_bridge remove-node)
                else
                    remove_cdn_relay_node
                fi
                return "$?"
                ;;
            installed:3|removing:3)
                echo
                if [ ! -f "$FULL_BRIDGE_REMOVAL_FILE" ]; then
                    local removal_message="This will restore all node hosts in the panel and remove HAProxy."
                    if is_shared_cdn_frontend || has_bridge_nodes cdn; then
                        removal_message="This will restore direct access to all nodes and remove the bridge."
                    fi
                    echo -e "${YELLOW}${WARNING}${NC} $removal_message"
                    echo
                    read_input confirm "Are you sure? (y/n): " "$YELLOW"
                    echo
                    if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
                        echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
                        echo
                        exit 0
                    fi
                fi
                lock_standard_bridge
                remove_all_bridge_nodes
                return "$?"
                ;;
            installed:4|removing:4)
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
    else
        case "$BRIDGE_STATE:$SETUP_TYPE" in
            installing:1)
                lock_standard_bridge
                setup_standard_bridge
                ;;
            installing-cdn:1)
                lock_standard_bridge
                setup_cdn_relay true
                ;;
            installing-cdn:2)
                echo
                echo -e "${YELLOW}${WARNING}${NC} This will remove the incomplete Yandex CDN bridge and purge HAProxy."
                echo
                read_input confirm "Are you sure? (y/n): " "$YELLOW"
                echo
                if [[ "$confirm" != y && "$confirm" != Y ]]; then
                    echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
                    echo
                    return 0
                fi
                lock_standard_bridge
                _remove_bridge_services
                ;;
            installing:2|installing-cdn:3|foreign:2)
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

main "$@"
exit "$?"
