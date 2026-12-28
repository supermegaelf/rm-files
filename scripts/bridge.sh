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
CDN_BRIDGE_DIR="/usr/local/remnawave_xhttp_ya_cdn_bridge"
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
    [ -f "$file" ] && [ ! -L "$file" ] && [ -s "$file" ] || return 1
    while IFS=: read -r domain node_ip bridge_ip original_host || [ -n "$domain$node_ip$bridge_ip$original_host" ]; do
        validate_domain "$domain" && validate_ip "$node_ip" && validate_ip "$bridge_ip" || return 1
        [ "$node_ip" != "$bridge_ip" ] && [ -z "${domains[${domain,,}]}" ] || return 1
        domains[${domain,,}]=1
    done < "$file"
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
    local status ssh_port
    local ssh_ports
    UFW_HTTPS_CONFIGURED=false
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

    echo -e "${GRAY}  ${ARROW}${NC} Allowing inbound IPv4 HTTPS"
    if ! ufw allow 443/tcp comment 'HTTPS' > /dev/null 2>&1; then
        error "Failed to allow HTTPS in UFW"
    fi
    if [[ "$status" = 'Status: inactive'* ]] && ! ufw --force enable > /dev/null 2>&1; then
        error "Failed to enable UFW"
    fi
    UFW_HTTPS_CONFIGURED=true
}

install_system_packages() {
    echo -e "${CYAN}${INFO}${NC} Installing system packages..."

    echo -e "${GRAY}  ${ARROW}${NC} Updating package lists"
    if ! apt-get update -y > /dev/null 2>&1; then
        error "Failed to update package list"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Installing essential packages"
    if ! apt-get install -y --no-upgrade --no-remove ca-certificates curl jq ufw haproxy unattended-upgrades > /dev/null; then
        error "Failed to install required packages. Retry Setup bridge."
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
    configure_firewall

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
    if [ "$UFW_HTTPS_CONFIGURED" = false ]; then
        local confirm
        echo
        echo -e "${YELLOW}${WARNING}${NC} Action required"
        echo
        echo -e "${CYAN}Ensure this bridge accepts incoming TCP connections on port 443.${NC}"
        echo
        read_input confirm "Is the bridge firewall configured? (y/n): " "$YELLOW"
        if [[ "$confirm" != y && "$confirm" != Y ]]; then
            echo
            error "Bridge firewall verification pending. Retry Setup bridge."
        fi
    fi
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
        [[ "$state" = installing || "$state" = removing ]] || error "Invalid bridge setup state"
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
        if [ "$state" = removing ]; then
            BRIDGE_STATE=removing
        elif [ "$package" = installed ]; then
            BRIDGE_STATE=installed
        fi
        return 0
    fi
    if [ "$state" = installing ] && [ ! -e "$NODES_FILE" ] &&
        { [ ! -e "$HAPROXY_CONFIG" ] || is_packaged_conffile haproxy "$HAPROXY_CONFIG"; }; then
        BRIDGE_STATE=installing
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
            echo -e "${GREEN}1.${NC} Setup bridge"
            echo -e "${YELLOW}2.${NC} Exit"
            ;;
        removing)
            echo -e "${RED}3.${NC} Resume bridge removal"
            echo -e "${YELLOW}4.${NC} Exit"
            ;;
        foreign)
            echo -e "${YELLOW}${WARNING}${NC} Existing HAProxy configuration or service ownership could not be verified."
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
    local node_domain node_ip bridge_ip original_host backend_name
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

    while IFS=: read -r node_domain node_ip bridge_ip original_host || [ -n "$node_domain" ]; do
        backend_name="$node_domain"
        if [ "$legacy" = true ]; then
            backend_name=$(echo "$node_domain" | sed 's/[.-]/_/g')
        fi
        echo "    use_backend ${backend_name}_backend if { req.ssl_sni -i ${node_domain} }" || return 1
    done < "$nodes_file"

    while IFS=: read -r node_domain node_ip bridge_ip original_host || [ -n "$node_domain" ]; do
        backend_name="$node_domain"
        if [ "$legacy" = true ]; then
            backend_name=$(echo "$node_domain" | sed 's/[.-]/_/g')
        fi
        printf '\nbackend %s_backend\n    server node %s:443\n' "$backend_name" "$node_ip" || return 1
    done < "$nodes_file"
}

is_bridge_configuration() {
    local file="$1"
    validate_nodes "$file" || return 1
    cmp -s "$HAPROXY_CONFIG" <(generate_haproxy_config "$file") ||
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
    if ! printf '%s\n' "$records" > "$candidate" || ! validate_nodes "$candidate" ||
        ! mv -fT -- "$candidate" "$PENDING_NODES"; then
        rm -f -- "$candidate"
        error "Failed to prepare pending node records"
    fi
}

publish_nodes() {
    local setup="${1:-false}"
    local records_file="${2:-$PENDING_NODES}"
    local candidate backup validation_output
    validate_nodes "$records_file" || error "Invalid node configuration"
    detect_bridge_state
    [[ "$BRIDGE_STATE" = installed || "$BRIDGE_STATE" = installing ]] ||
        error "Cannot verify ownership of HAProxy configuration"

    if [ "$setup" = true ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Writing configuration"
    else
        echo -e "${GRAY}  ${ARROW}${NC} Updating configuration"
    fi
    candidate=$(mktemp "${HAPROXY_CONFIG}.XXXXXX") || error "Failed to create HAProxy configuration"
    if ! generate_haproxy_config "$records_file" > "$candidate"; then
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
        local domain node_ip bridge_ip
        local removed_domains=()
        if [ -f "$NODES_FILE" ]; then
            while IFS=: read -r domain node_ip bridge_ip _ || [ -n "$domain" ]; do
                if ! awk -F: -v domain="$domain" '$1 == domain { found = 1 } END { exit !found }' "$PENDING_NODES"; then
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

    local domain node_ip bridge_ip existing=false
    while IFS=: read -r domain node_ip bridge_ip _ || [ -n "$domain" ]; do
        if [ "${domain,,}" = "${NODE_DOMAIN,,}" ]; then
            if [ "$domain:$node_ip:$bridge_ip" != "$NODE_DOMAIN:$NODE_IP:$BRIDGE_IP" ]; then
                error "Node domain $NODE_DOMAIN is already configured with different addresses"
            fi
            existing=true
        elif [ "$node_ip" = "$NODE_IP" ]; then
            error "Node IP $NODE_IP is already configured for $domain"
        fi
    done < "$NODES_FILE"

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
        stage_nodes "$records"$'\n'"$NODE_DOMAIN:$NODE_IP:$BRIDGE_IP"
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
    load_credentials

    echo -e "${CYAN}Configured nodes:${NC}"
    echo
    local i=1
    local node_domains=()
    local domain node_ip bridge_ip original_host
    while IFS=: read -r domain node_ip bridge_ip original_host || [ -n "$domain" ]; do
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
    while IFS=: read -r domain node_ip bridge_ip original_host || [ -n "$domain" ]; do
        if [ "$domain" = "$selected_node" ]; then
            selected_ip="$node_ip"
            selected_bridge="$bridge_ip"
        fi
    done < "$NODES_FILE"
    while IFS=: read -r domain node_ip bridge_ip original_host || [ -n "$domain" ]; do
        if [ "$domain" != "$selected_node" ] && [ "$node_ip" = "$selected_ip" ]; then
            error "Another route uses the same node IP. Remove the bridge to restore both hosts safely."
        fi
    done < "$NODES_FILE"

    echo -e "${YELLOW}${WARNING}${NC} This will restore $selected_node ($selected_ip) for direct access and remove its bridge route."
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

    if [ "${#node_domains[@]}" -eq 1 ]; then
        echo -e "${YELLOW}${WARNING}${NC} No nodes remaining, removing bridge"
        echo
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
    detect_bridge_state
    [[ "$BRIDGE_STATE" = installed || "$BRIDGE_STATE" = removing ]] || error "Cannot verify ownership of HAProxy"
    if [ -f "$NODES_FILE" ]; then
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
    echo -e "${GRAY}  ${ARROW}${NC} Removing ${DIR_BRIDGE}"
    rm -rf -- "$DIR_BRIDGE" || error "Failed to remove bridge files"
    echo -e "${GREEN}${CHECK}${NC} Files removed"

    echo
    echo -e "${PURPLE}=================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Bridge removed"
    echo -e "${PURPLE}=================${NC}"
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
    load_credentials

    echo -e "${GREEN}Restoring hosts${NC}"
    echo -e "${GREEN}===============${NC}"
    echo

    local node_domain node_ip bridge_ip original_host
    while IFS=: read -r -u 3 node_domain node_ip bridge_ip original_host || [ -n "$node_domain" ]; do
        echo -e "${CYAN}${INFO}${NC} Preparing host restoration..."
        prepare_host_removal "$node_domain" "$node_ip" "$bridge_ip"
    done 3< "$NODES_FILE" || error "Failed to read node records"

    _remove_bridge_services
}

check_cdn_bridge_state() {
    local remaining_state=
    local renewal_hook=/etc/letsencrypt/renewal-hooks/deploy/20-remnawave-xhttp-ya-cdn-bridge
    if [ -e "$renewal_hook" ] || [ -L "$renewal_hook" ]; then
        remaining_state="$renewal_hook"
    elif [ -e "$CDN_BRIDGE_DIR" ] || [ -L "$CDN_BRIDGE_DIR" ]; then
        [ -d "$CDN_BRIDGE_DIR" ] && [ ! -L "$CDN_BRIDGE_DIR" ] || error "Invalid Yandex CDN bridge directory"
        remaining_state=$(find "$CDN_BRIDGE_DIR" -regextype posix-extended -mindepth 1 ! \( \
            -type d -path "$CDN_BRIDGE_DIR/nodes" -o \
            -type f \( -path "$CDN_BRIDGE_DIR/lock" -o -path "$CDN_BRIDGE_DIR/errors.log" -o \
            -path "$CDN_BRIDGE_DIR/.command-output.??????" -o -path "$CDN_BRIDGE_DIR/.bridge.conf.??????" -o \
            -regex "$CDN_BRIDGE_DIR/$CDN_BRIDGE_STAGING_PATTERN" -o \
            \( -path "$CDN_BRIDGE_DIR/bridge.conf" -size 0 \) \) \
            \) -print -quit) || error "Failed to check Yandex CDN bridge state"
    fi
    [ -z "$remaining_state" ] ||
        error "Yandex CDN bridge state remains. Restore $CDN_BRIDGE_DIR/bridge.conf to manage it"
}

lock_legacy_cdn_bridge() {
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
    check_cdn_bridge_state
}

read_local_cdn_bridge() (
    local launcher_source="${BASH_SOURCE[0]}"
    local launcher_fd="/proc/$$/fd/255"
    local script=bridge-xhttp-ya-cdn.sh
    local launcher_owner directory owner permissions script_fd

    [ -f "$launcher_fd" ] && [ "$launcher_source" -ef "$launcher_fd" ] || return 1
    launcher_owner=$(stat -Lc '%u' -- "$launcher_fd") || return 1
    directory=$(dirname -- "$launcher_source") || return 1
    CDPATH= cd -- "$directory" || return 1
    read -r owner permissions < <(stat -c '%u %a' -- .) || return 1
    [ "$owner" = "$launcher_owner" ] && (( (8#$permissions & 022) == 0 )) || return 1

    [ -f "$script" ] && [ ! -L "$script" ] || return 1
    exec {script_fd}< "$script" || return 1
    [ -f "/dev/fd/$script_fd" ] || return 1
    read -r owner permissions < <(stat -Lc '%u %a' -- "/dev/fd/$script_fd") || return 1
    [ "$owner" = "$launcher_owner" ] && (( (8#$permissions & 022) == 0 )) || return 1
    cat <&"$script_fd"
)

run_cdn_bridge() {
    local lock_fd="$1"
    local mode="$2"
    local ref="$3"
    local launcher_version=1
    local script_content
    if [ -n "$ref" ] || ! script_content=$(read_local_cdn_bridge); then
        local url="https://raw.githubusercontent.com/supermegaelf/rm-files/${ref:-main}/scripts/bridge-xhttp-ya-cdn.sh"
        script_content=$(curl -q -fsSL --proto '=https' --connect-timeout 10 --max-time 60 "$url") ||
            error "Failed to download the Yandex CDN bridge script"
    fi

    grep -Fxq "readonly BRIDGE_LAUNCHER_VERSION=$launcher_version" <<< "$script_content" ||
        error "Incompatible Yandex CDN bridge script. Use matching scripts or pass --ref with the launcher's Git ref"
    [[ "$script_content" = *$'\nmain "$@"\nexit 0' ]] && bash -n <<< "$script_content" ||
        error "Incomplete or invalid Yandex CDN bridge script. Use matching scripts or pass --ref with the launcher's Git ref"
    exec {lock_fd}>&-
    exec bash /dev/fd/3 "$mode" "$launcher_version" 3<<< "$script_content" ||
        error "Failed to start the Yandex CDN bridge script"
}

select_bridge_type() {
    local lock_fd="$1"
    local ref="$2"
    local choice
    check_bridge_https_port
    show_bridge_type_menu
    read_input choice "Enter your choice: "

    case "$choice" in
        1)
            lock_legacy_cdn_bridge
            log_entry
            setup_standard_bridge
            ;;
        2)
            run_cdn_bridge "$lock_fd" --setup "$ref"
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

#==================
# MAIN ENTRY POINT
#==================

main() {
    check_root
    local ref=
    if [ "$#" -ne 0 ]; then
        [ "$#" -eq 2 ] && [ "$1" = --ref ] || error "Usage: bridge.sh [--ref <git-ref>]"
        [[ "$2" =~ ^[a-zA-Z0-9][a-zA-Z0-9._/-]*$ && "$2" != *..* && "$2" != *//* && "$2" != */ ]] ||
            error "Invalid Git ref"
        ref="$2"
    fi

    umask 077
    local lock_fd
    exec {lock_fd}> /run/rm-files-bridge.lock || error "Failed to open bridge lock file"
    flock -n "$lock_fd" || error "Another bridge operation is running"
    exec < /dev/tty || error "No interactive terminal available"

    if [ -s "$CDN_BRIDGE_DIR/bridge.conf" ] || [ -e "$CDN_BRIDGE_DIR/bridge-removing" ] ||
        [ -L "$CDN_BRIDGE_DIR/bridge-removing" ]; then
        if [ -e "$STATE_FILE" ] || [ -e "$NODES_FILE" ] || [ -e "$PENDING_NODES" ]; then
            error "Both bridge types have saved state on this server"
        fi
        run_cdn_bridge "$lock_fd" --manage "$ref"
    fi
    check_cdn_bridge_state

    check_os
    detect_bridge_state
    if [ "$BRIDGE_STATE" = absent ]; then
        select_bridge_type "$lock_fd" "$ref"
        return
    fi

    log_entry
    show_main_menu
    read_input SETUP_TYPE "Enter your choice: "

    if [[ "$BRIDGE_STATE" = installed || "$BRIDGE_STATE" = removing ]]; then
        case $SETUP_TYPE in
            1)
                [ "$BRIDGE_STATE" = installed ] || error "Bridge removal is pending"
                lock_legacy_cdn_bridge
                add_node
                ;;
            2)
                [ "$BRIDGE_STATE" = installed ] || error "Bridge removal is pending"
                lock_legacy_cdn_bridge
                remove_node
                ;;
            3)
                echo
                echo -e "${YELLOW}${WARNING}${NC} This will restore all node hosts in the panel and remove HAProxy."
                echo
                read_input confirm "Are you sure? (y/n): " "$YELLOW"
                echo
                if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
                    echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
                    echo
                    exit 0
                fi
                lock_legacy_cdn_bridge
                remove_bridge
                ;;
            4)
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
        case $SETUP_TYPE in
            1)
                [ "$BRIDGE_STATE" = installing ] || error "Cannot verify ownership of HAProxy"
                lock_legacy_cdn_bridge
                setup_standard_bridge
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

main "$@"
exec 1>&- 2>&-
wait
exit 0
