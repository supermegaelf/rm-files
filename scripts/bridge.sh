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
    local status ssh_port
    local ssh_ports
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
}

install_system_packages() {
    echo -e "${CYAN}${INFO}${NC} Installing system packages..."

    echo -e "${GRAY}  ${ARROW}${NC} Updating package lists"
    if ! apt-get update -y > /dev/null 2>&1; then
        error "Failed to update package list"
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
            echo -e "${GREEN}1.${NC} Continue bridge setup"
            echo -e "${YELLOW}2.${NC} Exit"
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
    if [ "$shared" = true ]; then
        echo "    default_backend yandex_cdn_backend" || return 1
    fi

    while IFS=: read -r node_domain node_ip bridge_ip original_host || [ -n "$node_domain" ]; do
        backend_name="$node_domain"
        if [ "$legacy" = true ]; then
            backend_name=$(echo "$node_domain" | sed 's/[.-]/_/g')
        fi
        printf '\nbackend %s_backend\n    server node %s:443\n' "$backend_name" "$node_ip" || return 1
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
    [[ "$BRIDGE_STATE" = installed || "$BRIDGE_STATE" = installing ]] ||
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
    local cdn_domain="${NODE_DOMAIN,,}"
    if [[ "$cdn_domain" = cdn.* ]] && is_shared_cdn_frontend &&
        [ -f "$CDN_BRIDGE_DIR/nodes/${cdn_domain#cdn.}/route.json" ]; then
        echo
        error "The SNI $NODE_DOMAIN is already used by the Yandex CDN bridge"
    fi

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
    [ -s "$NODES_FILE" ] || return 0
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

    local removal_target="its bridge route"
    if [ "${#node_domains[@]}" -eq 1 ] && ! is_shared_cdn_frontend; then
        removal_target="the bridge"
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

    if [ "${#node_domains[@]}" -eq 1 ] && ! is_shared_cdn_frontend; then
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
    [[ "$BRIDGE_STATE" = installed || "$BRIDGE_STATE" = removing ]] || error "Cannot verify ownership of HAProxy"
    if [ -s "$NODES_FILE" ]; then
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
            lock_cdn_bridge
            run_cdn_bridge setup
            exit $?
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

check_cdn_bridge_https_port() {
    local shared="${1:-false}"
    local listeners port=443
    if [ "$shared" = true ] || is_shared_cdn_frontend; then
        port="$CDN_LOCAL_HTTPS_PORT"
    fi
    listeners=$(ss -H -ltn "sport = :$port") || cdn_error "Failed to check bridge port $port"
    [ -z "$listeners" ] || cdn_error "Bridge port $port is already in use"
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
        echo -e "${GREEN}1.${NC} Add node"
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
    local hide_input="${4:-false}"
    local input_value
    local LC_ALL=C.UTF-8
    local read_options=(-r -e)

    if [ "$hide_input" = true ]; then
        read_options=(-r -s)
        printf -v prompt '%b%s%b' "$prompt_color" "$prompt" "$NC"
    else
        printf -v prompt '\001%b\002%s\001%b\002' "$prompt_color" "$prompt" "$NC"
    fi

    if ! IFS= read "${read_options[@]}" -p "$prompt" input_value 2>&1; then
        echo
        cdn_error "Failed to read input"
    fi
    if [ "$hide_input" = true ]; then
        echo
    fi

    input_value="${input_value#"${input_value%%[![:space:]]*}"}"
    input_value="${input_value%"${input_value##*[![:space:]]}"}"
    printf -v "$variable_name" '%s' "$input_value"
}

input_cdn_panel_url() {
    read_cdn_input PANEL_DOMAIN "Panel domain (e.g., example.com): "
    while [[ -z "$PANEL_DOMAIN" ]] || ! validate_cdn_domain "$PANEL_DOMAIN"; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
        echo
        read_cdn_input PANEL_DOMAIN "Panel domain: "
    done
    PANEL_URL="https://${PANEL_DOMAIN}"
}

input_cdn_api_token() {
    read_cdn_input API_TOKEN "API token (e.g., eyJhbGciOi...): " "$CYAN" true
    while [[ -z "$API_TOKEN" ]]; do
        echo
        echo -e "${RED}${CROSS}${NC} API token cannot be empty!"
        echo
        read_cdn_input API_TOKEN "API token (e.g., eyJhbGciOi...): " "$CYAN" true
    done
}

input_cdn_node_domain() {
    read_cdn_input NODE_DOMAIN "Node self-steal domain (e.g., example.com): "
    while [[ -z "$NODE_DOMAIN" ]] || ! validate_cdn_domain "$NODE_DOMAIN"; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
        echo
        read_cdn_input NODE_DOMAIN "Node selfsteal domain: "
    done
    NODE_DOMAIN="${NODE_DOMAIN,,}"
}

get_cdn_bridge_ip() {
    if ! BRIDGE_IP=$(curl -4 -fsS --connect-timeout 5 --max-time 10 https://api.ipify.org) ||
        ! validate_cdn_ip "$BRIDGE_IP"; then
        cdn_error "Failed to detect bridge server IP"
    fi
    echo -e "${CYAN}Bridge IP: ${WHITE}${BRIDGE_IP}${NC}"
}

input_cdn_node_ip() {
    read_cdn_input NODE_IP "Node IP address: "
    while [[ -z "$NODE_IP" ]] || ! validate_cdn_ip "$NODE_IP"; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid IP! Please enter a valid IPv4 address (e.g., 1.2.3.4)."
        echo
        read_cdn_input NODE_IP "Node IP address: "
    done
}


install_cdn_packages() {
    echo -e "${CYAN}${INFO}${NC} Installing system packages..."
    echo -e "${GRAY}  ${ARROW}${NC} Updating package lists"
    apt-get update -y >&2 || cdn_error "Failed to update package list"
    echo -e "${GRAY}  ${ARROW}${NC} Installing essential packages"
    apt-get install -y ca-certificates curl jq ufw certbot python3-certbot-dns-cloudflare \
        >&2 || cdn_error "Failed to install required packages"
    if ! command -v docker > /dev/null 2>&1; then
        local distro codename
        distro=$(. /etc/os-release && printf '%s' "$ID")
        codename=$(. /etc/os-release && printf '%s' "$VERSION_CODENAME")
        [[ "$distro" = ubuntu || "$distro" = debian ]] || cdn_error "Unsupported Linux distribution"
        install -m 755 -d /etc/apt/keyrings &&
            curl -fsSL "https://download.docker.com/linux/$distro/gpg" -o /etc/apt/keyrings/docker.asc &&
            chmod a+r /etc/apt/keyrings/docker.asc &&
            printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\n' \
                "$(dpkg --print-architecture)" "$distro" "$codename" > /etc/apt/sources.list.d/docker.list &&
            apt-get update >&2 &&
            apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >&2 ||
            cdn_error "Failed to install Docker"
    fi
    systemctl enable --now docker >&2 && docker compose version >&2 ||
        cdn_error "Docker Compose is not available"
    echo -e "${GRAY}  ${ARROW}${NC} Configuring UFW firewall"
    configure_bridge_firewall
    echo -e "${GREEN}${CHECK}${NC} System packages configured"
}

read_cdn_ssh_ports() {
    local ssh_port config
    read -r _ _ _ ssh_port <<< "${SSH_CONNECTION:-}"
    if [ -z "$ssh_port" ]; then
        read -r _ _ ssh_port <<< "${SSH_CLIENT:-}"
    fi
    if [ -n "$ssh_port" ]; then
        [[ "$ssh_port" =~ ^[0-9]+$ ]] || return 1
        printf '%s\n' "$ssh_port"
        return 0
    fi

    config=$(sshd -T) || return 1
    awk '
        $1 == "listenaddress" && $2 ~ /:[0-9]+$/ {
            sub(/^.*:/, "", $2)
            listeners[$2] = 1
            has_listeners = 1
        }
        $1 == "port" && $2 ~ /^[0-9]+$/ { ports[$2] = 1 }
        END {
            if (has_listeners) {
                for (port in listeners) print port
            } else {
                for (port in ports) print port
            }
        }
    ' <<< "$config"
}

configure_bridge_firewall() {
    local status rules panel_rule
    status=$(LC_ALL=C ufw status) || cdn_error "Failed to check UFW"
    rules=$(LC_ALL=C ufw show added) || cdn_error "Failed to read UFW rules"
    if ! is_shared_cdn_frontend && ! grep -Eq '^ufw allow 443/tcp([[:space:]]|$)' <<< "$rules"; then
        touch "$CDN_BRIDGE_DIR/https-ufw.owned" && ufw allow 443/tcp comment 'HTTPS' >&2 ||
            cdn_error "Failed to allow the bridge HTTPS port"
    fi
    panel_rule="ufw allow from $PANEL_IP to any port 2222 proto tcp"
    if ! awk -v rule="$panel_rule" '$0 == rule || index($0, rule " comment ") == 1 { found=1 } END { exit !found }' <<< "$rules"; then
        touch "$CDN_BRIDGE_DIR/panel-ufw.owned" &&
            ufw allow from "$PANEL_IP" to any port 2222 proto tcp comment 'Bridge XHTTP YA CDN panel' >&2 ||
            cdn_error "Failed to allow the panel IP"
    fi
    if ! is_shared_cdn_frontend && [[ "$status" != 'Status: active'* ]]; then
        local ssh_ports ssh_port owned_ports
        ssh_ports=$(read_cdn_ssh_ports) && [ -n "$ssh_ports" ] || cdn_error "Could not determine the SSH ports for UFW"
        owned_ports=$(read_state "$CDN_BRIDGE_DIR/ssh-ufw.owned") || cdn_error "Failed to read the bridge SSH firewall state"
        while IFS= read -r ssh_port; do
            if grep -Eq "^ufw allow $ssh_port/tcp([[:space:]]|$)" <<< "$rules"; then
                continue
            fi
            if ! grep -Fxq "$ssh_port" <<< "$owned_ports"; then
                [ -z "$owned_ports" ] || owned_ports+=$'\n'
                owned_ports+="$ssh_port"
                state_file "$CDN_BRIDGE_DIR/ssh-ufw.owned" "$owned_ports" || cdn_error "Failed to save the bridge SSH firewall state"
            fi
            ufw allow "$ssh_port/tcp" comment 'Bridge XHTTP YA CDN SSH' >&2 ||
                cdn_error "Failed to allow SSH before enabling UFW"
        done <<< "$ssh_ports"
        touch "$CDN_BRIDGE_DIR/ufw.was-inactive" && ufw --force enable >&2 || cdn_error "Failed to enable UFW"
    fi
}

save_cdn_credentials() {
    local candidate
    candidate=$(mktemp "$CDN_BRIDGE_DIR/.bridge.conf.XXXXXX") || return 1
    if ! printf 'PANEL_DOMAIN=%q\nAPI_TOKEN=%q\nPANEL_IP=%q\nBRIDGE_IP=%q\n' \
        "$PANEL_DOMAIN" "$API_TOKEN" "$PANEL_IP" "$BRIDGE_IP" > "$candidate" ||
        ! chmod 600 "$candidate" || ! mv -fT -- "$candidate" "$CDN_BRIDGE_CONFIG"; then
        rm -f -- "$candidate"
        return 1
    fi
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

check_exit_setup_state() {
    local dir="$CDN_BRIDGE_DIR/nodes/$NODE_DOMAIN"

    [ "$NODE_IP" != "$BRIDGE_IP" ] || cdn_error "The bridge and exit must have different IP addresses"
    if [ -f "$NODES_FILE" ] &&
        awk -F: -v domain="cdn.$NODE_DOMAIN" 'tolower($1) == tolower(domain) { found = 1 } END { exit !found }' "$NODES_FILE"; then
        echo
        cdn_error "The SNI cdn.$NODE_DOMAIN is already used by a Standard node"
    fi
    [ ! -f "$dir/removing" ] && [ ! -f "$dir/direct-restored" ] && [ ! -f "$dir/removal-pending" ] ||
        cdn_error "Finish removing this node before adding it again"
    [ ! -f "$dir/active" ] || cdn_error "Node domain $NODE_DOMAIN is already configured"
}

input_bridge_settings() {
    local shared="$1"
    local response
    [ ! -e /opt/remnanode/docker-compose.yml ] && [ ! -e /opt/remnanode/.env-node ] &&
        [ ! -e /opt/remnanode/nginx.conf ] &&
        [ ! -e "$CDN_RENEWAL_HOOK" ] ||
        cdn_error "An existing Remnawave node or renewal hook is already configured on this server"
    check_cdn_bridge_https_port "$shared"
    input_cdn_panel_url
    read_cdn_input PANEL_IP "Panel IP address: "
    if ! validate_cdn_ip "$PANEL_IP"; then
        echo
        cdn_error "Invalid panel IP"
    fi
    input_cdn_api_token
    response=$(api_request GET /api/nodes '' true) && [ "${response##*$'\n'}" = 200 ] ||
        cdn_error "Failed to access the panel API. Check the panel domain and API token"
    input_cdn_node_domain
    input_cdn_node_ip
    get_cdn_bridge_ip
    check_exit_setup_state

    rm -f -- "$CDN_BRIDGE_REMOVAL_FILE" || cdn_error "Failed to clear the previous bridge removal state"
    if [ "$shared" = true ]; then
        touch "$CDN_SHARED_FRONTEND_FILE" || cdn_error "Failed to save the shared frontend mode"
    else
        rm -f -- "$CDN_SHARED_FRONTEND_FILE" || cdn_error "Failed to clear the shared frontend mode"
    fi
    save_cdn_credentials || cdn_error "Failed to save bridge credentials"
}


#========================
# CDN BRIDGE CONFIGURATION
#========================

NODE_VERSION="3.4.6"
BRIDGE_NGINX_IMAGE="nginx:1.30"
BRIDGE_NGINX_CONF="/opt/remnanode/nginx.conf"

state_file() {
    local file="$1"
    shift
    printf '%s\n' "$1" > "$file.tmp" && mv -fT -- "$file.tmp" "$file"
}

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
    local args=(-sS --connect-timeout 5 --max-time 25 -X "$method"
        -H "Authorization: Bearer $API_TOKEN"
        -H 'Content-Type: application/json'
        -H 'X-Remnawave-Client-Type: browser')
    if [ "$include_status" = true ]; then
        args+=(-w '\n%{http_code}')
    else
        args+=(-f)
    fi
    if [ -n "$body" ]; then
        curl "${args[@]}" --data-binary @- "$PANEL_URL$path" <<< "$body"
    else
        curl "${args[@]}" "$PANEL_URL$path"
    fi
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

panel_object_id() {
    local path="$1"
    local object="$2"
    jq -er --arg path "$path" '
        if $path == "/api/users" then .id // .uuid else .uuid end |
        select((type == "number" and . > 0) or (type == "string" and length > 0))
    ' <<< "$object"
}

report_unconfirmed_panel_object() {
    local path="$1"
    local file="$2"
    printf 'A panel object matches the name in %s, but ownership was not confirmed for %s. Verify the object in the panel before continuing.\n' \
        "$file.request" "$path" >&2
    return 1
}

create_object() {
    local file="$1"
    local path="$2"
    local body="$3"
    local fallback_name="${4:-}"
    local intent="$file.request"
    local objects result object_id
    if [ -s "$file" ]; then
        rm -f -- "$intent"
        return $?
    fi
    objects=$(find_panel_objects "$path" "$body") || return 1
    if [ -s "$intent" ]; then
        [ "$objects" = '[]' ] || report_unconfirmed_panel_object "$path" "$file" || return 1
        if [ "$(cat "$intent")" != "$body" ]; then
            printf 'Saved creation request differs for %s\n' "$path" >&2
            return 1
        fi
    else
        if [ "$objects" != '[]' ] && [ -n "$fallback_name" ]; then
            body=$(jq -ce --arg name "$fallback_name" '.name = $name' <<< "$body") &&
                objects=$(find_panel_objects "$path" "$body") || return 1
        fi
        if [ "$objects" != '[]' ]; then
            printf 'A panel object already uses the requested name for %s\n' "$path" >&2
            return 1
        fi
        state_file "$intent" "$body" || return 1
    fi

    result=$(api_write POST "$path" "$body") &&
        object_id=$(panel_object_id "$path" "$result") || return 1
    state_file "$file" "$object_id" && rm -f -- "$intent"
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
    local uuid status
    uuid=$(read_panel_object_id "$path" "$file") || return 1
    if [ -z "$uuid" ]; then
        rm -f -- "$file.request"
        return $?
    fi
    status=$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 25 --request DELETE \
        -H "Authorization: Bearer $API_TOKEN" \
        -H 'X-Remnawave-Client-Type: browser' "$PANEL_URL$path/$uuid") || return 1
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

generate_exit_config() {
    local dir="$1"
    local profile
    profile=$(jq -er '.profile' "$dir/node.json") || return 1
    api_read "/api/config-profiles/$profile" | jq -ce --slurpfile node "$dir/node.json" '
        select(.uuid == $node[0].profile and .name == "YaCDNConfig") |
        .config | select(all(.routing.rules[]; .inboundTag == null)) |
        .inbounds = [{
            tag:("Exit_" + $node[0].name),listen:"127.0.0.1",port:$node[0].port,protocol:"vless",
            settings:{clients:[],decryption:"none"},
            sniffing:{enabled:true,routeOnly:true,destOverride:["http","tls","quic"]},
            streamSettings:{network:"xhttp",security:"none",xhttpSettings:{path:"/api/v1/stream/",mode:"auto"}}
        }]
    '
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

write_bridge_compose() {
    local secret="$1"
    install -d -m 755 /opt/remnanode || return 1
    printf '### APP ###\nNODE_PORT=2222\n\n### XRAY ###\nSECRET_KEY=%s\n' "$secret" > /opt/remnanode/.env-node || return 1
    cat > /opt/remnanode/docker-compose.yml <<EOF
services:
  remnawave-nginx:
    image: $BRIDGE_NGINX_IMAGE
    container_name: remnawave-nginx
    hostname: remnawave-nginx
    restart: always
    ulimits:
      nofile:
        soft: 65535
        hard: 65535
    volumes:
      - ./nginx.conf:/etc/nginx/conf.d/default.conf:ro
      - /etc/letsencrypt/live:/etc/letsencrypt/live:ro
      - /etc/letsencrypt/archive:/etc/letsencrypt/archive:ro
    command: sh -c 'sed -ri "s/worker_connections[[:space:]]+[0-9]+;/worker_connections 16384;/" /etc/nginx/nginx.conf && nginx -g "daemon off;"'
    network_mode: host
    depends_on:
      - remnanode
    logging:
      driver: 'json-file'
      options:
        max-size: '30m'
        max-file: '5'

  remnanode:
    image: remnawave/node:$NODE_VERSION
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
        required: true
    volumes:
      - /dev/shm:/dev/shm:rw
    logging:
      driver: 'json-file'
      options:
        max-size: '30m'
        max-file: '5'
EOF
}

reload_bridge_nginx() {
    (cd /opt/remnanode && docker compose exec -T remnawave-nginx nginx -t &&
        docker compose exec -T remnawave-nginx nginx -s reload) >&2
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
        reload_bridge_nginx || return 1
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

has_bridge_certificate() {
    local cert_dir="/etc/letsencrypt/live/cdn.$NODE_DOMAIN"
    [ -s "$cert_dir/fullchain.pem" ] && [ -s "$cert_dir/privkey.pem" ] &&
        openssl x509 -in "$cert_dir/fullchain.pem" -noout -checkhost "cdn.$NODE_DOMAIN" | grep -q "does match certificate" &&
        openssl x509 -in "$cert_dir/fullchain.pem" -noout -checkend 0 > /dev/null
}

input_cloudflare_credentials() {
    if has_bridge_certificate; then
        return 0
    fi

    read_cdn_input CERT_EMAIL "Cloudflare Email: "
    while [ -z "$CERT_EMAIL" ]; do
        echo
        echo -e "${RED}${CROSS}${NC} Cloudflare Email cannot be empty!"
        echo
        read_cdn_input CERT_EMAIL "Cloudflare Email: "
    done
    local api_key
    read_cdn_input api_key "Cloudflare API Key: " "$CYAN" true
    while [ -z "$api_key" ]; do
        echo
        echo -e "${RED}${CROSS}${NC} Cloudflare API Key cannot be empty!"
        echo
        read_cdn_input api_key "Cloudflare API Key: " "$CYAN" true
    done

    install -d -m 700 "$HOME/.secrets/certbot" &&
        state_file "$HOME/.secrets/certbot/$NODE_DOMAIN.ini" \
            "$(printf 'dns_cloudflare_email = %s\ndns_cloudflare_api_key = %s' "$CERT_EMAIL" "$api_key")" &&
        chmod 600 "$HOME/.secrets/certbot/$NODE_DOMAIN.ini"
}

configure_certificate() {
    if has_bridge_certificate; then
        return 0
    fi
    if [ -z "${CERT_EMAIL:-}" ] || [ ! -s "$HOME/.secrets/certbot/$NODE_DOMAIN.ini" ]; then
        printf '%s\n' 'Cloudflare credentials are missing.' >&2
        return 1
    fi

    certbot certonly --dns-cloudflare --dns-cloudflare-credentials "$HOME/.secrets/certbot/$NODE_DOMAIN.ini" \
        --dns-cloudflare-propagation-seconds 30 \
        --cert-name "cdn.$NODE_DOMAIN" -d "cdn.$NODE_DOMAIN" \
        --email "$CERT_EMAIL" --agree-tos --non-interactive --key-type ecdsa --elliptic-curve secp384r1 >&2
}

configure_renewal() {
    install -d /etc/letsencrypt/renewal-hooks/deploy &&
        touch "$CDN_BRIDGE_DIR/renewal.owned" || return 1
    cat > "$CDN_RENEWAL_HOOK" <<EOF || return 1
#!/bin/bash

domain=\${RENEWED_LINEAGE##*/}
[[ "\$domain" == cdn.* ]] && [ -f "$CDN_BRIDGE_DIR/nodes/\${domain#cdn.}/route.json" ] || exit 0
cd /opt/remnanode &&
    docker compose exec -T remnawave-nginx nginx -t &&
    docker compose exec -T remnawave-nginx nginx -s reload
EOF
    chmod 750 "$CDN_RENEWAL_HOOK"
}

snapshot_exit() {
    local dir="$1"
    local nodes hosts node host squads count name inbound_uuid profile_uuid
    nodes=$(api_read /api/nodes) && hosts=$(api_read /api/hosts) &&
        squads=$(api_read /api/internal-squads) || cdn_error "Failed to fetch node, hosts or squads"
    nodes=$(jq -ce --arg domain "$NODE_DOMAIN" 'arrays | map(select(.address == $domain))' <<< "$nodes") ||
        cdn_error "Failed to match nodes by panel address"
    count=$(jq -er 'length' <<< "$nodes") || cdn_error "Failed to count matching nodes"
    [ "$count" -eq 1 ] || cdn_error "Expected one node with panel address $NODE_DOMAIN, found $count"
    node=$(jq -ce '.[0]' <<< "$nodes") && name=$(jq -er '.name | strings | select(length > 0)' <<< "$node") ||
        cdn_error "Could not read the node name for $NODE_DOMAIN"
    [[ "$name" =~ ^CDN-[1-9][0-9]*$ ]] || cdn_error "Node $name has the wrong name for Yandex CDN setup: expected CDN-N"
    jq -e '.isConnected == true' <<< "$node" > /dev/null || cdn_error "Node $name is not connected to the panel"
    jq -e '.configProfile.activeInbounds | arrays | length == 1' <<< "$node" > /dev/null ||
        cdn_error "Node $name must have exactly one active inbound"
    jq -e '.configProfile.activeInbounds[0].tag == ("YA-" + .name)' <<< "$node" > /dev/null ||
        cdn_error "Node $name must use inbound tag YA-$name"
    jq -e '.configProfile.activeInbounds[0].port == (9999 + (.name[4:] | tonumber))' <<< "$node" > /dev/null ||
        cdn_error "Node $name has the wrong Yandex CDN inbound port"
    inbound_uuid=$(jq -er '.configProfile.activeInbounds[0].uuid' <<< "$node") &&
        profile_uuid=$(jq -er '.configProfile.activeConfigProfileUuid' <<< "$node") ||
        cdn_error "Original CDN inbound not found"
    host=$(jq -ce --arg inbound "$inbound_uuid" --arg profile "$profile_uuid" --arg cdn "cdn.$NODE_DOMAIN" '
        [.[] | select(.inbound.configProfileInboundUuid == $inbound)] |
        select(length == 1) | .[0] |
        select(.inbound.configProfileUuid == $profile and .port == 443 and .securityLayer == "TLS") |
        select(.sni == $cdn and .host == $cdn and .path == "/api/v1/stream") |
        select(.xhttpExtraParams.mode == "packet-up" and .xhttpExtraParams.path == .path) |
        select(.mapper == null or .mapper == {})
    ' <<< "$hosts") || cdn_error "Expected one matching Yandex CDN host"
    validate_cdn_ip "$(jq -r '.address' <<< "$host")" || cdn_error "Invalid CDN IP address"
    check_cdn_dependencies "$hosts" "$nodes" "$(jq -r '.uuid' <<< "$host")" "$inbound_uuid" \
        "$(jq -r '.uuid' <<< "$node")" || cdn_error "Another host or node uses the CDN inbound"
    local access
    access=$(jq -ce --arg inbound "$inbound_uuid" \
        '[.internalSquads[] | select(any(.inbounds[]; .uuid == $inbound)) | .uuid] | select(length > 0)' <<< "$squads") ||
        cdn_error "The direct host inbound has no user squad"
    mkdir -p "$dir" &&
        state_file "$dir/host.json" "$(jq -c '{uuid,inbound,address,port,path,sni,host,alpn,securityLayer,xhttpExtraParams,overrideSniFromAddress,keepSniBlank}' <<< "$host")" &&
        state_file "$dir/squads.json" "$access" &&
        state_file "$dir/node.json" "$(jq -c --arg ip "$NODE_IP" '{uuid,name,ip:$ip,address,tag:.configProfile.activeInbounds[0].tag,port:.configProfile.activeInbounds[0].port,profile:.configProfile.activeConfigProfileUuid,inbounds:[.configProfile.activeInbounds[].uuid]}' <<< "$node")" ||
        cdn_error "Failed to save node state"
}

ensure_exit_profile() {
    local dir="$1"
    local file="$dir/exit-profile"
    local id profile saved_inbound

    id=$(read_panel_object_id /api/config-profiles "$file") || return 1
    if [ -z "$id" ]; then
        local name config body
        name=$(jq -er '.name' "$dir/node.json") &&
            config=$(generate_exit_config "$dir") &&
            body=$(jq -c --arg name "$name" '{name:$name,config:.}' <<< "$config") || return 1
        create_object "$file" /api/config-profiles "$body" &&
            id=$(read_state "$file") || return 1
    fi

    rm -f -- "$file.request" && profile=$(api_read "/api/config-profiles/$id") &&
        saved_inbound=$(read_state "$dir/exit-inbound") || return 1
    jq -er --arg saved "$saved_inbound" --slurpfile node "$dir/node.json" '
        select(.name == $node[0].name) |
        .inbounds | select(type == "array" and length == 1) | .[0] |
        select(.type == "vless" and .network == "xhttp" and .port == $node[0].port) |
        select(.tag == ("Exit_" + $node[0].name) and ($saved == "" or .uuid == $saved)) |
        .uuid | select(type == "string" and length > 0)
    ' <<< "$profile"
}

load_bridge_name_suffix() {
    local file="$CDN_BRIDGE_DIR/name-suffix"
    local object
    BRIDGE_NAME_SUFFIX=""
    if [ -e "$file" ]; then
        BRIDGE_NAME_SUFFIX=$(read_state "$file") &&
            [[ "$BRIDGE_NAME_SUFFIX" =~ ^-[0-9]+-[0-9]+-[0-9]+-[0-9]+$ ]]
        return $?
    fi

    for object in backend-squad backend-user bridge-profile bridge-node; do
        if [ -s "$CDN_BRIDGE_DIR/$object" ] || [ -s "$CDN_BRIDGE_DIR/$object.request" ]; then
            return 0
        fi
    done
    validate_cdn_ip "$BRIDGE_IP" || return 1
    BRIDGE_NAME_SUFFIX="-${BRIDGE_IP//./-}"
    state_file "$file" "$BRIDGE_NAME_SUFFIX"
}

ensure_backend_user() {
    local inbound_uuid="$1"
    local squad_name="Bridge-Ya-CDN${BRIDGE_NAME_SUFFIX}"
    local username="bridge_ya_cdn${BRIDGE_NAME_SUFFIX}"
    local body squad user_id user

    body=$(jq -cn --arg name "$squad_name" --arg inbound "$inbound_uuid" '{name:$name,inbounds:[$inbound]}') || return 1
    create_object "$CDN_BRIDGE_DIR/backend-squad" /api/internal-squads "$body" || return 1
    squad=$(read_state "$CDN_BRIDGE_DIR/backend-squad")
    update_squad "$squad" "$inbound_uuid" add || return 1

    body=$(jq -cn --arg username "$username" --arg squad "$squad" \
        '{username:$username,expireAt:"2099-12-31T23:59:59Z",status:"ACTIVE",trafficLimitBytes:0,activeInternalSquads:[$squad]}') || return 1
    create_object "$CDN_BRIDGE_DIR/backend-user" /api/users "$body" || return 1
    user_id=$(read_state "$CDN_BRIDGE_DIR/backend-user") && [ -n "$user_id" ] || return 1

    user=$(api_read "/api/users/by-username/$username") || return 1
    jq -er --arg id "$user_id" '
        select((.id // .uuid | tostring) == $id) | .vlessUuid | select(type == "string" and length > 0)
    ' <<< "$user"
}

save_bridge_route() {
    local dir="$1"
    [ ! -s "$dir/route.json" ] || return 0
    local base_port=10000
    local routes index route listeners name inbound outbound inbounds
    routes=$(list_routes all) && listeners=$(ss -H -ltn) &&
        name=$(jq -er '.name' "$dir/node.json") || return 1
    inbound="In_$name"
    outbound="To_$name"
    if jq -e --arg domain "${NODE_DOMAIN,,}" --arg inbound "$inbound" --arg outbound "$outbound" '
        any(.[]; (.domain | ascii_downcase) == $domain or .inbound == $inbound or .outbound == $outbound)
    ' <<< "$routes" > /dev/null; then
        printf 'A bridge route already exists for %s\n' "$NODE_DOMAIN" >&2
        return 1
    fi
    inbounds=$(api_read /api/config-profiles/inbounds) || return 1
    jq -e --arg inbound "$inbound" '.inbounds | arrays | all(.[]; .tag != $inbound)' <<< "$inbounds" > /dev/null || {
        printf 'Could not verify that inbound tag %s is available\n' "$inbound" >&2
        return 1
    }

    index=0
    while jq -e --argjson port "$((base_port + index))" '
        any(.[]; .port == $port)
    ' <<< "$routes" > /dev/null ||
        awk -v port="$((base_port + index))" '$4 ~ (":" port "$") { found=1 } END { exit !found }' <<< "$listeners"; do
        index=$((index + 1))
        [ "$index" -lt 100 ] || return 1
    done
    route=$(jq -cn --arg domain "$NODE_DOMAIN" --arg ip "$NODE_IP" --arg name "$name" \
        --arg inbound "$inbound" --arg outbound "$outbound" \
        --slurpfile node "$dir/node.json" --argjson port "$((base_port + index))" '
        {domain:$domain,ip:$ip,nodeName:$name,port:$port,inbound:$inbound,outbound:$outbound,
         tag:$node[0].tag,exitPort:$node[0].port,profile:$node[0].profile}
    ') && state_file "$dir/route.json" "$route"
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
    if [ -n "$profile" ]; then
        verify_bridge_profile_hosts "$profile" "$routes" || cdn_error "The hosts linked to the bridge profile have changed"
        current=$(api_read "/api/config-profiles/$profile") || return 1
        if printf '%s\n' "$current" "$config" | jq -se '.[0].config == .[1]' > /dev/null; then
            printf '%s\n' "$current"
            return 0
        fi
        body=$(jq -c --arg uuid "$profile" '{uuid:$uuid,config:.}' <<< "$config") || return 1
        api_write PATCH /api/config-profiles "$body"
    else
        body=$(jq -c --arg name "Bridge-Ya-CDN${BRIDGE_NAME_SUFFIX}" '{name:$name,config:.}' <<< "$config") || return 1
        create_object "$CDN_BRIDGE_DIR/bridge-profile" /api/config-profiles "$body" || return 1
        api_read "/api/config-profiles/$(read_state "$CDN_BRIDGE_DIR/bridge-profile")"
    fi
}

ensure_bridge_node() {
    local profile="$1"
    local uuid inbounds body
    local name="RU-Bridge-Ya-CDN"
    [ ! -s "$CDN_BRIDGE_DIR/bridge-node" ] || return 0
    if [ -n "$BRIDGE_NAME_SUFFIX" ]; then
        name="RU-Bridge-YA${BRIDGE_NAME_SUFFIX}"
    fi
    uuid=$(jq -er '.uuid' <<< "$profile") && inbounds=$(jq -ce '[.inbounds[].uuid] | select(length > 0)' <<< "$profile") || return 1
    body=$(jq -cn \
        --arg name "$name" --arg address "$BRIDGE_IP" --arg uuid "$uuid" --argjson inbounds "$inbounds" '
        {name:$name,address:$address,port:2222,countryCode:"RU",
         configProfile:{activeConfigProfileUuid:$uuid,activeInbounds:$inbounds}}
    ') || return 1
    create_object "$CDN_BRIDGE_DIR/bridge-node" /api/nodes "$body"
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

update_cdn_panel_host() {
    local dir="$1"
    local inbound_uuid="$2"
    local host
    verify_saved_host "$dir" || return 1
    host=$(build_bridge_host "$dir" "$inbound_uuid") || return 1
    echo -e "${CYAN}${INFO}${NC} Updating host in panel..."
    echo -e "${GRAY}  ${ARROW}${NC} Linking cdn.${NODE_DOMAIN} to the bridge inbound"
    api_write PATCH /api/hosts "$host" > /dev/null && verify_saved_host "$dir" bridge || return 1
    echo -e "${GREEN}${CHECK}${NC} Host updated"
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
    echo -e "${YELLOW}${WARNING}${NC} Action required"
    echo
    echo -e "${CYAN}On $ip node ($domain), run:${NC}"
    echo
    echo -e "${WHITE}bash <(curl -fsSL https://raw.githubusercontent.com/supermegaelf/rm-files/main/scripts/bridge-xhttp-ya-cdn-node.sh)${arguments}${NC}"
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

check_xhttp_exit() (
    local route="$1"
    local config listening probe_pid attempt trace
    listening=$(ss -H -ltn 'sport = :10999') || return 1
    if [ -n "$listening" ]; then
        printf '%s\n' 'Port 10999 is already in use.' >&2
        return 1
    fi
    config=$(generate_bridge_config "$route" |
        jq -ce '
            .inbounds = [{tag:"PROBE",listen:"127.0.0.1",port:10999,protocol:"socks",
                settings:{auth:"noauth"}}] |
            .outbounds = [.outbounds[1]] | del(.routing)
        ') || return 1
    cd /opt/remnanode || return 1
    docker compose exec -T remnanode sh -c '
        umask 077
        probe_config=$(mktemp) || exit 1
        trap '\''rm -f -- "$probe_config"'\'' EXIT
        cat > "$probe_config" &&
            xray run -test -format json -c "$probe_config" >/dev/null &&
            timeout 20 xray run -format json -c "$probe_config"
    ' <<< "$config" >&2 &
    probe_pid=$!
    trap 'wait "$probe_pid" 2>/dev/null || true' EXIT
    for ((attempt=1; attempt<=10; attempt++)); do
        if [ -n "$(ss -H -ltn 'sport = :10999')" ]; then
            trace=$(curl -fsS --noproxy '' --proxy socks5h://127.0.0.1:10999 \
                --connect-timeout 4 --max-time 10 https://www.cloudflare.com/cdn-cgi/trace) &&
                grep -Eq '^ip=([0-9]{1,3}\.){3}[0-9]{1,3}$' <<< "$trace"
            return $?
        fi
        kill -0 "$probe_pid" 2>/dev/null || return 1
        sleep 1
    done
    return 1
)

probe_bridge_xhttp() {
    local domain="$1"
    local port="$2"
    local path="/api/v1/stream/"
    local session padding response status=0

    read -r session < /proc/sys/kernel/random/uuid || return 1
    printf -v padding '%0256d' 0
    response=$(curl -4 --noproxy '*' -s --http2 --connect-timeout 2 --max-time 3 \
        --resolve "$domain:443:127.0.0.1" --header "X-Cache: https://$domain${path}?_q=$padding" \
        --dump-header - -o /dev/null "https://$domain$path$session") || status=$?
    [[ "$status" = 0 || "$status" = 28 ]] &&
        grep -Eq '^HTTP/2 200[[:space:]]*$' <<< "$response" &&
        grep -Eiq '^cache-control:[[:space:]]*no-store[[:space:]]*$' <<< "$response" &&
        grep -Eiq "^x-bridge-upstream:[[:space:]]*127\.0\.0\.1:$port[[:space:]]*$" <<< "$response"
}

check_bridge_routes() {
    local routes="$1"
    local rows domain port listeners attempt
    rows=$(jq -er '.[] | [.domain,.port] | @tsv' <<< "$routes") || return 1
    while IFS=$'\t' read -r domain port; do
        [[ "$port" =~ ^[0-9]+$ ]] || return 1
        for ((attempt=1; attempt<=5; attempt++)); do
            listeners=$(ss -H -ltn "sport = :$port") || return 1
            if [[ "$listeners" == *"127.0.0.1:$port "* ]] && probe_bridge_xhttp "cdn.$domain" "$port"; then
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
    local finalize_bridge="${3:-false}"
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
    if [ "$finalize_bridge" = true ]; then
        echo -e "${CYAN}${INFO}${NC} Finalizing XHTTP bridge..."
        echo -e "${GRAY}  ${ARROW}${NC} Checking CDN HTTPS response"
    fi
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

setup_exit() {
    local dir="$CDN_BRIDGE_DIR/nodes/$NODE_DOMAIN"
    local operation="${1:-Preparing XHTTP bridge}"
    local running_services=""

    if [ -f "$CDN_BRIDGE_DIR/containers.owned" ] && [ -f /opt/remnanode/docker-compose.yml ]; then
        running_services=$(cd /opt/remnanode && docker compose ps --status running --services) ||
            cdn_error "Failed to check bridge services"
    fi
    if ! grep -Fxq remnawave-nginx <<< "$running_services"; then
        check_cdn_bridge_https_port
    fi

    echo -e "${CYAN}${INFO}${NC} ${operation}..."
    if [ ! -s "$dir/node.json" ]; then
        check_exit_https "$NODE_DOMAIN" "$NODE_IP" || cdn_error "The direct node HTTPS check failed"
        echo -e "${GRAY}  ${ARROW}${NC} Fetching hosts"
        snapshot_exit "$dir"
    elif [ "$(jq -r '.ip' "$dir/node.json")" != "$NODE_IP" ]; then
        cdn_error "The selected IP differs from the saved node IP"
    fi
    local exit_inbound service_uuid routes profile bridge_inbound node_uuid squad confirm
    save_bridge_route "$dir" || cdn_error "Failed to save the bridge route"
    verify_saved_host "$dir" && verify_exit_profile "$dir" ||
        cdn_error "The exit node or profile has changed since setup"
    verify_original_inbound "$dir"
    verify_original_access "$dir" || cdn_error "The original CDN profile or squad access has changed"
    echo -e "${GRAY}  ${ARROW}${NC} Preparing the XHTTP exit profile"
    exit_inbound=$(ensure_exit_profile "$dir") || cdn_error "Failed to prepare the exit profile"
    state_file "$dir/exit-inbound" "$exit_inbound" || cdn_error "Failed to save the exit inbound"
    load_bridge_name_suffix || cdn_error "Failed to load the bridge name suffix"
    service_uuid=$(ensure_backend_user "$exit_inbound") || cdn_error "Failed to prepare the bridge backend user"
    state_file "$CDN_BRIDGE_DIR/backend-vless" "$service_uuid" || cdn_error "Failed to save the backend user"
    routes=$(list_routes "$dir") && profile=$(update_bridge_profile "$routes") &&
        ensure_bridge_node "$profile" || cdn_error "Failed to prepare the bridge node in the panel"
    bridge_inbound=$(jq -er --arg tag "$(jq -r '.inbound' "$dir/route.json")" \
        '.inbounds[] | select(.tag == $tag) | .uuid' <<< "$profile") || cdn_error "Bridge inbound not found"
    state_file "$dir/bridge-inbound" "$bridge_inbound" || cdn_error "Failed to save the inbound"
    for squad in $(jq -r '.[]' "$dir/squads.json"); do
        update_squad "$squad" "$bridge_inbound" add || cdn_error "Failed to update a user squad"
    done

    echo -e "${GRAY}  ${ARROW}${NC} Writing configuration"
    local secret
    if [ ! -f "$CDN_BRIDGE_DIR/containers" ]; then
        secret=$(api_read /api/keygen | jq -er '.secretKey | select(length > 0)') ||
            cdn_error "Failed to get the node Secret Key"
        touch "$CDN_BRIDGE_DIR/containers.owned" || cdn_error "Failed to save bridge service ownership"
    fi
    write_bridge_nginx "$routes" || cdn_error "Failed to write Nginx configuration"
    if [ ! -f "$CDN_BRIDGE_DIR/containers" ]; then
        write_bridge_compose "$secret" ||
            cdn_error "Failed to write Docker Compose configuration"
    fi
    if [ ! -f "$CDN_BRIDGE_DIR/containers" ] || ! grep -Fxq remnanode <<< "$running_services" ||
        ! grep -Fxq remnawave-nginx <<< "$running_services"; then
        echo -e "${GRAY}  ${ARROW}${NC} Starting bridge services"
        (cd /opt/remnanode && docker compose config -q && docker compose up -d) >&2 ||
            cdn_error "Failed to start bridge services"
        touch "$CDN_BRIDGE_DIR/containers" || cdn_error "Failed to save bridge service state"
    fi
    activate_bridge_inbounds "$profile" || cdn_error "Failed to activate the bridge inbounds"
    if grep -Fxq remnawave-nginx <<< "$running_services"; then
        echo -e "${GRAY}  ${ARROW}${NC} Reloading Nginx"
        reload_bridge_nginx || cdn_error "Failed to reload Nginx"
    fi
    wait_for_inbound "$(read_state "$CDN_BRIDGE_DIR/bridge-node")" "$bridge_inbound" ||
        cdn_error "The panel cannot reach the bridge inbound"
    if is_shared_cdn_frontend; then
        if ! cmp -s "$HAPROXY_CONFIG" <(generate_haproxy_config "$NODES_FILE" false true) ||
            ! systemctl is-active --quiet haproxy; then
            publish_nodes false "$NODES_FILE" true
        else
            echo -e "${GRAY}  ${ARROW}${NC} Reloading HAProxy"
            reload_haproxy || cdn_error "Failed to reload HAProxy"
        fi
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Checking Nginx HTTPS and XHTTP listeners"
    check_bridge_routes "$routes" || cdn_error "The bridge XHTTP check failed"
    rm -f -- "$CDN_BRIDGE_DIR/nginx.pending" || cdn_error "Failed to confirm the Nginx update"

    echo -e "${GREEN}${CHECK}${NC} XHTTP bridge prepared"

    echo
    node_uuid=$(jq -er '.uuid' "$dir/node.json") || cdn_error "Saved node UUID not found"
    verify_original_inbound "$dir"
    verify_saved_host "$dir" && verify_exit_profile "$dir" ||
        cdn_error "The exit node or profile has changed since setup"
    verify_original_access "$dir" || cdn_error "The original CDN profile or user squad access has changed for $NODE_DOMAIN"
    touch "$dir/switching" || cdn_error "Failed to save the node switch state"
    print_node_command "$NODE_DOMAIN" "$NODE_IP" "$BRIDGE_IP"
    echo
    read_cdn_input confirm "Is the node configuration applied? (y/n): " "$YELLOW"
    echo
    [[ "$confirm" = y || "$confirm" = Y ]] ||
        cdn_error "Node setup is pending. Run Add node to continue or Remove node to restore direct access"

    verify_exit_profile "$dir" || cdn_error "The exit node or profile has changed since setup"
    echo -e "${CYAN}${INFO}${NC} Switching node to the exit profile..."
    echo -e "${GRAY}  ${ARROW}${NC} Activating the exit profile"
    assign_profile "$node_uuid" "$(read_state "$dir/exit-profile")" "$(jq -cn --arg id "$exit_inbound" '[$id]')" &&
        wait_for_inbound "$node_uuid" "$exit_inbound" || cdn_error "Failed to activate the exit profile"
    echo -e "${GREEN}${CHECK}${NC} Exit profile activated"
    echo

    echo -e "${CYAN}${INFO}${NC} Checking XHTTP connection..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking HTTPS on the node"
    check_exit_https "$NODE_DOMAIN" "$NODE_IP" ||
        cdn_error "The bridge cannot reach the exit over HTTP/2 with a valid certificate. Run Add node to retry or Remove node to restore direct access"
    echo -e "${GRAY}  ${ARROW}${NC} Checking XHTTP traffic through the exit"
    check_xhttp_exit "$(jq -sc '.' "$dir/route.json")" ||
        cdn_error "XHTTP traffic check failed. Run Add node to retry or Remove node to restore direct access"
    echo -e "${GREEN}${CHECK}${NC} XHTTP connection to the exit verified"

    echo
    update_cdn_panel_host "$dir" "$bridge_inbound" || cdn_error "Failed to publish the bridge host"
    echo
    confirm_cdn_origin "$dir" "$BRIDGE_IP" true ||
        cdn_error "CDN setup is pending. Run Add node to continue or Remove node to restore direct access"
    echo -e "${GRAY}  ${ARROW}${NC} Saving active route"
    touch "$dir/active" || cdn_error "Failed to save the active bridge route"
    echo -e "${GREEN}${CHECK}${NC} XHTTP bridge activated"
}

install_cdn_bridge() {
    check_cdn_bridge_https_port
    input_cloudflare_credentials || cdn_error "Failed to read Cloudflare credentials"

    echo
    echo -e "${GREEN}Installing packages${NC}"
    echo -e "${GREEN}===================${NC}"
    echo
    install_cdn_packages
    configure_certificate || cdn_error "Failed to prepare the bridge certificate"
    configure_renewal || cdn_error "Failed to configure certificate renewal"
    touch "$CDN_BRIDGE_DIR/bridge.ready" || cdn_error "Failed to save bridge preparation state"
    echo
    echo -e "${GREEN}Updating panel${NC}"
    echo -e "${GREEN}==============${NC}"
    echo
    setup_exit
    echo
    echo -e "${PURPLE}========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Installation complete"
    echo -e "${PURPLE}========================${NC}"
    echo
}

add_cdn_node() {
    echo
    echo -e "${PURPLE}=========${NC}"
    echo -e "${WHITE}Add Node${NC}"
    echo -e "${PURPLE}=========${NC}"
    echo
    load_cdn_credentials
    input_cdn_node_domain
    input_cdn_node_ip
    echo -e "${CYAN}Bridge IP: ${WHITE}${BRIDGE_IP}${NC}"
    check_pending_node_changes "$CDN_BRIDGE_DIR/nodes/$NODE_DOMAIN"
    check_exit_setup_state
    if [ ! -f "$CDN_BRIDGE_DIR/bridge.ready" ]; then
        install_cdn_bridge
        return
    fi
    input_cloudflare_credentials || cdn_error "Failed to read Cloudflare credentials"
    configure_certificate || cdn_error "Failed to prepare the bridge certificate"
    echo
    echo -e "${GREEN}Updating panel${NC}"
    echo -e "${GREEN}==============${NC}"
    echo
    setup_exit 'Adding node'
    echo
    echo -e "${PURPLE}=============${NC}"
    echo -e "${GREEN}${CHECK}${NC} Node added"
    echo -e "${PURPLE}=============${NC}"
    echo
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
    reload_bridge_nginx || cdn_error "Failed to reload Nginx"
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
    local rule="$1"
    shift
    local rules
    rules=$(LC_ALL=C ufw show added) || return 1
    if grep -Fxq "$rule" <<< "$rules"; then
        ufw --force delete "$@" >&2 || return 1
    fi
}

remove_owned_ufw_rule() {
    local marker="$1"
    shift
    [ -f "$marker" ] || return 0
    remove_ufw_rule "$@" && rm -f -- "$marker"
}

restore_bridge_firewall() {
    local ssh_ports ssh_port
    if [ -f "$CDN_BRIDGE_DIR/ufw.was-inactive" ]; then
        ufw disable >&2 && rm -f -- "$CDN_BRIDGE_DIR/ufw.was-inactive" ||
            cdn_error "Failed to restore the previous UFW status"
    fi
    if [ -f "$CDN_BRIDGE_DIR/ssh-ufw.owned" ]; then
        ssh_ports=$(read_state "$CDN_BRIDGE_DIR/ssh-ufw.owned") || cdn_error "Failed to read the bridge SSH firewall state"
        while IFS= read -r ssh_port; do
            [[ "$ssh_port" =~ ^[0-9]+$ ]] || cdn_error "Invalid port in the bridge SSH firewall state"
            remove_ufw_rule "ufw allow $ssh_port/tcp comment 'Bridge XHTTP YA CDN SSH'" allow "$ssh_port/tcp" ||
                cdn_error "Failed to remove the bridge SSH firewall rule"
        done <<< "$ssh_ports"
        rm -f -- "$CDN_BRIDGE_DIR/ssh-ufw.owned" || cdn_error "Failed to clear the bridge SSH firewall state"
    fi
    remove_owned_ufw_rule "$CDN_BRIDGE_DIR/panel-ufw.owned" \
        "ufw allow from $PANEL_IP to any port 2222 proto tcp comment 'Bridge XHTTP YA CDN panel'" \
        allow from "$PANEL_IP" to any port 2222 proto tcp ||
        cdn_error "Failed to remove the bridge management firewall rule"
    remove_owned_ufw_rule "$CDN_BRIDGE_DIR/https-ufw.owned" \
        "ufw allow 443/tcp comment 'HTTPS'" allow 443/tcp ||
        cdn_error "Failed to remove the HTTPS firewall rule"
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
    if [ -f "$CDN_BRIDGE_DIR/containers.owned" ]; then
        if [ -f /opt/remnanode/docker-compose.yml ]; then
            (cd /opt/remnanode && docker compose down) >&2 || cdn_error "Failed to remove bridge containers"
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

setup_cdn_bridge() {
    echo
    echo -e "${PURPLE}=============${NC}"
    echo -e "${WHITE}Bridge Setup${NC}"
    echo -e "${PURPLE}=============${NC}"
    echo

    input_bridge_settings "$1"
    install_cdn_bridge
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
    local attach="${2:-false}"
    local CDN_RUN_PID="$BASHPID"
    if [ "$attach" = true ]; then
        detect_bridge_state
        if [ "$BRIDGE_STATE" != installed ] || [ ! -f "$NODES_FILE" ] ||
            [ -e "$STATE_FILE" ] || [ -e "$PENDING_NODES" ]; then
            error "Finish the Standard bridge operation before adding a Yandex CDN node"
        fi
    elif ! is_shared_cdn_frontend &&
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
        check_cdn_bridge_state
        [ "$mode" = setup ] || cdn_error "Bridge configuration not found"
    else
        [ "$mode" != setup ] || cdn_error "The Yandex CDN bridge is already configured"
    fi

    prepare_error_log
    restore_bridge_nginx || cdn_error "Failed to restore the previous Nginx configuration"
    trap 'finish_bridge_run "$?"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    case "$mode" in
        setup)
            setup_cdn_bridge "$attach"
            return
            ;;
        add)
            add_cdn_node
            return
            ;;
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
        1) add_cdn_node ;;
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

#==================
# MAIN ENTRY POINT
#==================

main() {
    check_root
    [ "$#" -eq 0 ] || error "Usage: bridge.sh"

    umask 077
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
                    recover_pending_nodes
                    (run_cdn_bridge add)
                else
                    (run_cdn_bridge setup true)
                fi
                return "$?"
                ;;
            installed:2)
                lock_standard_bridge
                BRIDGE_NODE_TYPE=standard
                if is_shared_cdn_frontend; then
                    if [ -s "$NODES_FILE" ]; then
                        select_bridge_node_type || return 0
                    else
                        BRIDGE_NODE_TYPE=cdn
                    fi
                fi
                if [ "$BRIDGE_NODE_TYPE" = cdn ]; then
                    recover_pending_nodes
                    (run_cdn_bridge remove-node)
                else
                    remove_node
                fi
                return "$?"
                ;;
            installed:3|removing:3)
                echo
                if [ ! -f "$FULL_BRIDGE_REMOVAL_FILE" ]; then
                    local removal_message="This will restore all node hosts in the panel and remove HAProxy."
                    if is_shared_cdn_frontend; then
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
            installing:2|foreign:2)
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
