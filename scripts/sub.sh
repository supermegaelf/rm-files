#!/bin/bash

#===============
# REMNAWAVE SUB
#===============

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

DIR_SUB="/usr/local/remnawave_sub/"
HAPROXY_CONFIG="/etc/haproxy/haproxy.cfg"
PROXY_STATE_FILE="${DIR_SUB}proxy.state"
APT_STATUS_FILE="${DIR_SUB}proxy-apt.status"

#======================
# VALIDATION FUNCTIONS
#======================

validate_domain() {
    local domain="$1"
    local label='[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?'
    [ "${#domain}" -le 253 ] && [[ "$domain" =~ ^($label\.)+$label$ ]] &&
        [[ "${domain##*.}" =~ [a-zA-Z] ]]
}

validate_ip() {
    local ip="$1"
    local octet
    local -a octets
    [[ "$ip" =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || return 1
    IFS=. read -r -a octets <<< "$ip"
    for octet in "${octets[@]}"; do
        [ "$octet" -le 255 ] || return 1
    done
    return 0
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
    mkdir -p "$DIR_SUB" || error "Failed to create $DIR_SUB"
    LOGFILE="${DIR_SUB}rm-sub-setup.log"
    touch "$LOGFILE" || error "Failed to open $LOGFILE"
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
    echo -e "${CYAN}${INFO}${NC} Configuring UFW firewall..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking firewall rules"
    status=$(LC_ALL=C ufw status) || error "Failed to check UFW"
    ssh_ports=$(read_ssh_ports) || ssh_ports=
    case "$status" in
        'Status: active'*)
            if ! can_configure_ufw "$ssh_ports"; then
                echo -e "${YELLOW}${WARNING}${NC} Existing UFW rules or settings require review. HTTPS rule skipped."
                return 0
            fi
            ;;
        'Status: inactive'*)
            if ! can_configure_ufw "$ssh_ports"; then
                echo -e "${YELLOW}${WARNING}${NC} Existing UFW rules or settings require review. UFW remains inactive."
                return 0
            fi
            if [ -z "$ssh_ports" ] || ! can_enable_ufw "$ssh_ports"; then
                echo -e "${YELLOW}${WARNING}${NC} Existing services, network settings or ingress rules require review. UFW remains inactive."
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
    if ! ufw allow proto tcp from 0.0.0.0/0 to any port 443 comment 'HTTPS' > /dev/null 2>&1; then
        error "Failed to allow HTTPS in UFW"
    fi
    if [[ "$status" = 'Status: inactive'* ]] && ! ufw --force enable > /dev/null 2>&1; then
        error "Failed to enable UFW"
    fi
    UFW_HTTPS_CONFIGURED=true
    echo -e "${GREEN}${CHECK}${NC} UFW configured"
}

install_system_packages() {
    echo -e "${CYAN}${INFO}${NC} Installing system packages..."

    echo -e "${GRAY}  ${ARROW}${NC} Updating package lists"
    if ! apt-get update -y > /dev/null 2>&1; then
        error "Failed to update package list"
    fi

    detect_proxy_state
    if [[ "$PROXY_STATE" != absent && "$PROXY_STATE" != installing ]]; then
        error "The HAProxy configuration or service changed before setup"
    fi
    if [ -z "$HAPROXY_PACKAGE_STATUS" ] || [ "$HAPROXY_PACKAGE_STATUS" = not-installed ]; then
        rm -f -- "$APT_STATUS_FILE" || error "Failed to clear the APT transaction status"
    fi
    if [ "$PROXY_STATE" = absent ]; then
        save_proxy_state installing
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Installing essential packages"
    if [ "$HAPROXY_PACKAGE_STATUS" = half-installed ] &&
        ! LC_ALL=C apt-get -o APT::Status-Fd=3 install -y --reinstall --no-remove haproxy \
            3>> "$APT_STATUS_FILE" > /dev/null; then
        error "Failed to recover the interrupted HAProxy installation"
    fi
    if ! LC_ALL=C apt-get -o APT::Status-Fd=3 install -y --no-upgrade --no-remove \
        ca-certificates curl ufw haproxy unattended-upgrades 3>> "$APT_STATUS_FILE" > /dev/null; then
        error "Failed to install required packages. Run Setup proxy to retry."
    fi
    detect_proxy_state
    if [ "$PROXY_STATE" != installing ] || [ "$HAPROXY_PACKAGE_STATUS" != installed ]; then
        error "Could not verify that this script installed HAProxy. Check the package and service before retrying."
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Configuring TCP optimizations (BBR)"
    if ! grep -qE '^\s*net\.core\.default_qdisc\s*=\s*fq' /etc/sysctl.conf; then
        echo "net.core.default_qdisc = fq" >> /etc/sysctl.conf
    fi
    if ! grep -qE '^\s*net\.ipv4\.tcp_congestion_control\s*=\s*bbr' /etc/sysctl.conf; then
        echo "net.ipv4.tcp_congestion_control = bbr" >> /etc/sysctl.conf
    fi
    if ! grep -qE '^\s*net\.core\.somaxconn\s*=' /etc/sysctl.conf; then
        echo "net.core.somaxconn = 8192" >> /etc/sysctl.conf
    fi
    if ! grep -qE '^\s*net\.ipv4\.tcp_max_syn_backlog\s*=' /etc/sysctl.conf; then
        echo "net.ipv4.tcp_max_syn_backlog = 8192" >> /etc/sysctl.conf
    fi
    if ! sysctl -p >/dev/null; then
        error "Failed to apply TCP optimizations"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Configuring automatic security updates"
    if ! grep -Fxq 'Unattended-Upgrade::Mail "root";' /etc/apt/apt.conf.d/50unattended-upgrades; then
        echo 'Unattended-Upgrade::Mail "root";' >> /etc/apt/apt.conf.d/50unattended-upgrades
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

is_sub_configuration() {
    local config
    config=$(sed -E \
        -e '/^    tcp-request content set-var\(sess\.ssl_sni\) req\.ssl_sni$/d' \
        -e '/^    default_backend panel_backend$/d' \
        -e 's/^(    use_backend panel_backend if \{ req\.ssl_sni -i )[a-zA-Z0-9.-]+( \})$/\1SUB_DOMAIN\2/' \
        -e 's/^(    server panel )[0-9.]+(:443)( check)?$/\1PANEL_IP\2/' \
        "$HAPROXY_CONFIG") || return 1
    [ "$config" = "$(render_haproxy_config SUB_DOMAIN PANEL_IP)" ]
}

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

detect_proxy_state() {
    local state unit
    local apt_unpack_action=Installing
    if [ -e "$PROXY_STATE_FILE" ]; then
        if ! read -r state < "$PROXY_STATE_FILE" || [[ "$state" != installing && "$state" != removing ]]; then
            error "Failed to read the saved proxy state"
        fi
    fi

    HAPROXY_PACKAGE_STATUS=$(dpkg-query -W -f='${db:Status-Status}' haproxy 2>/dev/null) || HAPROXY_PACKAGE_STATUS=
    if [ "$HAPROXY_PACKAGE_STATUS" = half-installed ]; then
        apt_unpack_action='(Unpacking|Installing)'
    fi
    unit=$(systemctl show --all -p LoadState -p FragmentPath -p DropInPaths -p NeedDaemonReload haproxy) ||
        error "Failed to check the HAProxy service"

    PROXY_STATE=foreign
    if [ -n "$state" ]; then
        PROXY_STATE=unverified
    fi
    if ! is_packaged_haproxy_unit "$unit" || [ -L "$HAPROXY_CONFIG" ]; then
        return 0
    fi

    if [ ! -e "$HAPROXY_CONFIG" ] && ! command -v haproxy >/dev/null 2>&1 &&
        grep -Fxq 'LoadState=not-found' <<< "$unit"; then
        if [ -z "$HAPROXY_PACKAGE_STATUS" ] || [ "$HAPROXY_PACKAGE_STATUS" = not-installed ] ||
            { [ "$state" = removing ] && [ "$HAPROXY_PACKAGE_STATUS" = config-files ]; }; then
            PROXY_STATE="${state:-absent}"
            return 0
        fi
    fi
    if [ -n "$HAPROXY_PACKAGE_STATUS" ] && [ "$HAPROXY_PACKAGE_STATUS" != not-installed ]; then
        if [ -f "$HAPROXY_CONFIG" ] && is_sub_configuration; then
            PROXY_STATE="${state:-installed}"
        elif [ -n "$state" ] && [ -f "$APT_STATUS_FILE" ] &&
            grep -Eq "^pmstatus:haproxy(:[a-z0-9-]+)?:[^:]+:${apt_unpack_action} haproxy([[:space:]:]|$)" "$APT_STATUS_FILE" &&
            { [ ! -e "$HAPROXY_CONFIG" ] || is_packaged_conffile haproxy "$HAPROXY_CONFIG"; }; then
            PROXY_STATE="$state"
        fi
    fi
}

save_proxy_state() {
    local state="$1"
    if ! printf '%s\n' "$state" > "$PROXY_STATE_FILE.new" ||
        ! mv -fT -- "$PROXY_STATE_FILE.new" "$PROXY_STATE_FILE"; then
        error "Failed to save the proxy state"
    fi
}

show_main_menu() {
    detect_proxy_state

    echo
    echo -e "${PURPLE}==============${NC}"
    echo -e "${WHITE}REMNAWAVE SUB${NC}"
    echo -e "${PURPLE}==============${NC}"
    echo
    echo -e "${CYAN}Please select an option:${NC}"
    echo
    case "$PROXY_STATE" in
        installed|removing)
            echo -e "${RED}1.${NC} Remove proxy"
            ;;
        absent|installing)
            echo -e "${GREEN}1.${NC} Setup proxy"
            ;;
        foreign)
            echo -e "${YELLOW}${WARNING}${NC} Existing HAProxy configuration or service is managed separately."
            ;;
        unverified)
            echo -e "${YELLOW}${WARNING}${NC} Could not verify ownership of the existing HAProxy package or service."
            echo -e "  If a failed setup left HAProxy behind, verify its ownership before removing it manually and retrying."
            ;;
    esac
    echo -e "${YELLOW}2.${NC} Exit"
    if [ "$PROXY_STATE" = installing ]; then
        echo -e "${RED}3.${NC} Remove proxy"
    fi
    echo
    echo -ne "${CYAN}Enter your choice: ${NC}"
}

#=================
# INPUT FUNCTIONS
#=================

input_sub_domain() {
    echo -ne "${CYAN}Sub domain (e.g., example.com): ${NC}"
    read -r SUB_DOMAIN || { echo; error "Input ended while reading the subscription domain"; }
    while [[ -z "$SUB_DOMAIN" ]] || ! validate_domain "$SUB_DOMAIN"; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain (e.g., example.com)."
        echo
        echo -ne "${CYAN}Sub domain: ${NC}"
        read -r SUB_DOMAIN || { echo; error "Input ended while reading the subscription domain"; }
    done
}

input_panel_ip() {
    local addresses route
    addresses=$(ip -o -4 address show) || error "Failed to check the proxy server's IPv4 addresses"

    echo -ne "${CYAN}Panel IP address: ${NC}"
    read -r PANEL_IP || { echo; error "Input ended while reading the panel IP address"; }
    while true; do
        if ! validate_ip "$PANEL_IP"; then
            echo
            echo -e "${RED}${CROSS}${NC} Invalid IP! Please enter a valid IPv4 address (e.g., 1.2.3.4)."
        else
            route=$(ip -4 route get "$PANEL_IP" 2>/dev/null) || route=
            if [[ "$PANEL_IP" = 0.0.0.0 || "$PANEL_IP" = 127.* || "$route" = 'local '* ]] ||
                awk -v ip="$PANEL_IP" '{ split($4, address, "/"); if (address[1] == ip) found = 1 } END { exit !found }' <<< "$addresses"; then
                echo
                echo -e "${RED}${CROSS}${NC} Enter the panel server's IPv4 address. This address points back to the proxy server."
            else
                return 0
            fi
        fi
        echo
        echo -ne "${CYAN}Panel IP address: ${NC}"
        read -r PANEL_IP || { echo; error "Input ended while reading the panel IP address"; }
    done
}

#=================
# SETUP FUNCTIONS
#=================

render_haproxy_config() {
    local domain="$1"
    local panel_ip="$2"
    cat <<EOF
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
    tcp-request content accept if { req_ssl_hello_type 1 }

    use_backend panel_backend if { req.ssl_sni -i ${domain} }

backend panel_backend
    server panel ${panel_ip}:443
EOF
}

configure_haproxy() {
    local candidate validation_output
    echo -e "${CYAN}${INFO}${NC} Configuring HAProxy..."

    echo -e "${GRAY}  ${ARROW}${NC} Writing configuration"
    candidate=$(mktemp "${HAPROXY_CONFIG}.XXXXXX") || error "Failed to create a HAProxy configuration file"
    if ! render_haproxy_config "$SUB_DOMAIN" "$PANEL_IP" > "$candidate"; then
        rm -f -- "$candidate"
        error "Failed to write the HAProxy configuration"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Validating configuration"
    if ! validation_output=$(haproxy -c -f "$candidate" 2>&1); then
        rm -f -- "$candidate"
        printf '%s\n' "$validation_output"
        error "HAProxy configuration validation failed"
    fi
    detect_proxy_state
    if [ "$PROXY_STATE" != installing ]; then
        rm -f -- "$candidate"
        error "The HAProxy configuration changed during setup"
    fi
    if ! chmod 644 "$candidate" || ! mv -fT -- "$candidate" "$HAPROXY_CONFIG"; then
        rm -f -- "$candidate"
        error "Failed to publish the HAProxy configuration"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Enabling and starting HAProxy"
    if ! systemctl enable haproxy > /dev/null 2>&1; then
        error "Failed to enable HAProxy"
    fi
    if ! systemctl restart haproxy > /dev/null 2>&1 || ! systemctl is-active --quiet haproxy; then
        error "Failed to start HAProxy"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Checking HTTPS through HAProxy"
    HTTPS_VERIFIED=false
    if curl -q -s --max-time 5 --noproxy '*' \
        --resolve "$SUB_DOMAIN:443:127.0.0.1" -o /dev/null "https://$SUB_DOMAIN/"; then
        HTTPS_VERIFIED=true
    else
        echo -e "${YELLOW}${WARNING}${NC} HTTPS through HAProxy could not be verified. Check the panel address, HTTPS reachability, and certificate for $SUB_DOMAIN."
    fi

    echo -e "${GREEN}${CHECK}${NC} HAProxy configured"
}

#======================
# MAIN ENTRY FUNCTIONS
#======================

install_sub() {
    set -e

    echo
    echo -e "${GREEN}Installing packages${NC}"
    echo -e "${GREEN}===================${NC}"
    echo

    install_system_packages

    echo
    echo -e "${GREEN}Configuring proxy${NC}"
    echo -e "${GREEN}=================${NC}"
    echo

    configure_haproxy
    echo
    configure_firewall
    rm -f -- "$APT_STATUS_FILE" || error "Failed to clear the APT transaction status"
    rm -f -- "$PROXY_STATE_FILE" || error "Failed to clear the proxy setup state"

    echo
    if [ "$HTTPS_VERIFIED" = true ] && [ "$UFW_HTTPS_CONFIGURED" = true ]; then
        echo -e "${PURPLE}========================${NC}"
        echo -e "${GREEN}${CHECK}${NC} Installation complete"
        echo -e "${PURPLE}========================${NC}"
    else
        echo -e "${PURPLE}=============================================${NC}"
        if [ "$UFW_HTTPS_CONFIGURED" = false ]; then
            echo -e "${YELLOW}${WARNING}${NC} Proxy installed. Inbound firewall review pending."
            if [ "$HTTPS_VERIFIED" = false ]; then
                echo -e "${YELLOW}${WARNING}${NC} HTTPS through HAProxy verification pending."
            fi
        else
            echo -e "${YELLOW}${WARNING}${NC} Proxy installed. HTTPS verification pending."
        fi
        echo -e "${PURPLE}=============================================${NC}"
    fi
    echo
    local server_ip
    if ! server_ip=$(curl -fs --max-time 5 https://api.ipify.org) || ! validate_ip "$server_ip"; then
        server_ip="the proxy server's public IPv4 address"
    fi
    echo -e "${CYAN}Next Steps:${NC}"
    echo -e "${WHITE}• Update the A record of ${SUB_DOMAIN} to point to ${server_ip}${NC}"
    echo
    echo -e "${CYAN}Useful Commands:${NC}"
    echo -e "${WHITE}• Check status: systemctl status haproxy${NC}"
    echo -e "${WHITE}• Check logs: journalctl -u haproxy -f${NC}"
    echo -e "${WHITE}• Restart service: systemctl restart haproxy${NC}"
    echo
}

remove_sub() {
    local confirm unit_state
    echo
    echo -ne "${YELLOW}Remove this proxy, purge HAProxy and delete? (y/n): ${NC}"
    read -r confirm || confirm=""
    echo
    if [[ "$confirm" != y && "$confirm" != Y ]]; then
        echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
        echo
        return 0
    fi

    detect_proxy_state
    case "$PROXY_STATE" in
        installed|installing|removing) ;;
        *) error "The HAProxy configuration or service changed before removal" ;;
    esac
    if [ -n "$HAPROXY_PACKAGE_STATUS" ] && [ "$HAPROXY_PACKAGE_STATUS" != not-installed ] &&
        ! dpkg --no-act --purge haproxy > /dev/null; then
        error "HAProxy cannot be purged. Resolve the package errors before retrying."
    fi
    save_proxy_state removing

    echo -e "${GREEN}Removing proxy${NC}"
    echo -e "${GREEN}==============${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Stopping HAProxy..."
    echo -e "${GRAY}  ${ARROW}${NC} Stopping service"
    unit_state=$(systemctl show -p LoadState --value haproxy) || error "Failed to check the HAProxy service"
    if [ "$unit_state" = not-found ]; then
        echo -e "${GREEN}${CHECK}${NC} HAProxy service already absent"
    else
        if ! systemctl stop haproxy > /dev/null 2>&1; then
            error "Failed to stop HAProxy"
        fi
        if ! systemctl disable haproxy > /dev/null 2>&1; then
            error "Failed to disable HAProxy"
        fi
        echo -e "${GREEN}${CHECK}${NC} HAProxy stopped"
    fi

    echo
    echo -e "${CYAN}${INFO}${NC} Removing HAProxy..."
    echo -e "${GRAY}  ${ARROW}${NC} Uninstalling package"
    detect_proxy_state
    if [ "$PROXY_STATE" != removing ]; then
        error "The HAProxy configuration changed before uninstalling the package"
    fi
    if [ -z "$HAPROXY_PACKAGE_STATUS" ] || [ "$HAPROXY_PACKAGE_STATUS" = not-installed ]; then
        echo -e "${GREEN}${CHECK}${NC} HAProxy package already absent"
    elif ! dpkg --purge haproxy > /dev/null; then
        error "Failed to uninstall HAProxy. Run Remove proxy to retry."
    else
        echo -e "${GREEN}${CHECK}${NC} HAProxy removed"
    fi

    echo
    echo -e "${CYAN}${INFO}${NC} Cleaning up files..."
    echo -e "${GRAY}  ${ARROW}${NC} Removing ${DIR_SUB}"
    if ! rm -rf -- "$DIR_SUB"; then
        if [ -d "$DIR_SUB" ] && [ ! -f "$PROXY_STATE_FILE" ]; then
            save_proxy_state removing
        fi
        error "Failed to remove $DIR_SUB"
    fi
    echo -e "${GREEN}${CHECK}${NC} Files removed"

    echo
    echo -e "${PURPLE}================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Proxy removed"
    echo -e "${PURPLE}================${NC}"
    echo
}

#==================
# MAIN ENTRY POINT
#==================

main() {
    local lock_fd
    check_root
    exec {lock_fd}> /run/rm-files-sub.lock || error "Failed to open the proxy lock file"
    flock -n "$lock_fd" || error "Another proxy operation is running"
    log_entry

    show_main_menu
    read -r SETUP_TYPE || { echo; error "Input ended while reading your choice"; }

    case "$SETUP_TYPE:$PROXY_STATE" in
        1:installed|1:removing|3:installing)
            echo
            echo -e "${PURPLE}===============${NC}"
            echo -e "${WHITE}Remove Proxy${NC}"
            echo -e "${PURPLE}===============${NC}"
            echo

            remove_sub
            ;;
        1:absent|1:installing)
            echo
            echo -e "${PURPLE}=============${NC}"
            echo -e "${WHITE}Proxy Setup${NC}"
            echo -e "${PURPLE}=============${NC}"
            echo

            input_sub_domain
            input_panel_ip

            install_sub
            ;;
        2:*)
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
}

main
exit 0
