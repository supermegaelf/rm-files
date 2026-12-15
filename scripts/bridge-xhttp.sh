#!/bin/bash

#========================
# REMNAWAVE XHTTP BRIDGE
#========================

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

DIR_BRIDGE="/usr/local/remnawave_xhttp_bridge"
CREDS_FILE="$DIR_BRIDGE/bridge.conf"
BRIDGE_REMOVAL_FILE="$DIR_BRIDGE/bridge-removing"

#======================
# VALIDATION FUNCTIONS
#======================

validate_domain() {
    local domain=$1
    if [[ "$domain" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}$ ]]; then
        return 0
    fi
    return 1
}

validate_ip() {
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

#========================
# SYSTEM CHECK FUNCTIONS
#========================

error() {
    local message="$1"
    # Inside $(...) stdout is captured, so keep the reason in the command log for the caller.
    if [ "$BASHPID" != "$$" ]; then
        printf '%s\n' "$message" >&2
        exit 1
    fi
    if [ -n "${COMMAND_LOG:-}" ] &&
        { printf '%s\n' "$message"; cat "$COMMAND_LOG"; } > "$DIR_BRIDGE/errors.log"; then
        message="$message. See $DIR_BRIDGE/errors.log"
    fi
    printf '%b %s\n\n' "${RED}${CROSS}${NC}" "$message"
    exit 1
}

prepare_error_log() {
    mkdir -p "$DIR_BRIDGE/nodes" 2>/dev/null || error "Failed to create bridge directory"
    COMMAND_LOG=$(mktemp "$DIR_BRIDGE/.command-output.XXXXXX" 2>/dev/null) ||
        error "Failed to create the command log"
    trap 'rm -f -- "$COMMAND_LOG"' EXIT
    exec 2>"$COMMAND_LOG"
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
    HAPROXY_INSTALLED=false
    [ -s "$CREDS_FILE" ] && HAPROXY_INSTALLED=true

    echo
    echo -e "${PURPLE}=======================${NC}"
    echo -e "${WHITE}REMNAWAVE XHTTP BRIDGE${NC}"
    echo -e "${PURPLE}=======================${NC}"
    echo
    echo -e "${CYAN}Please select an option:${NC}"
    echo
    if [ "$HAPROXY_INSTALLED" = true ]; then
        if [ ! -f "$BRIDGE_REMOVAL_FILE" ]; then
            echo -e "${GREEN}1.${NC} Add node"
            echo -e "${RED}2.${NC} Remove node"
        fi
        echo -e "${RED}3.${NC} Remove bridge"
        echo -e "${YELLOW}4.${NC} Exit"
    else
        echo -e "${GREEN}1.${NC} Setup bridge"
        echo -e "${YELLOW}2.${NC} Exit"
    fi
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
    if ! IFS= read -r -e -p "$prompt" input_value 2>&1; then
        echo
        error "Failed to read input"
    fi

    input_value="${input_value#"${input_value%%[![:space:]]*}"}"
    input_value="${input_value%"${input_value##*[![:space:]]}"}"
    printf -v "$variable_name" '%s' "$input_value"
}

input_panel_url() {
    read_input PANEL_DOMAIN "Panel domain (e.g., example.com): "
    while [[ -z "$PANEL_DOMAIN" ]] || ! validate_domain "$PANEL_DOMAIN"; do
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
        echo
        read_input PANEL_DOMAIN "Panel domain: "
    done
    PANEL_URL="https://${PANEL_DOMAIN}"
}

input_api_token() {
    read_input API_TOKEN "API token (e.g., eyJhbGciOi...): "
    while [[ -z "$API_TOKEN" ]]; do
        echo -e "${RED}${CROSS}${NC} API token cannot be empty!"
        echo
        read_input API_TOKEN "API token (e.g., eyJhbGciOi...): "
    done
}

input_node_domain() {
    read_input NODE_DOMAIN "Node self-steal domain (e.g., example.com): "
    while [[ -z "$NODE_DOMAIN" ]] || ! validate_domain "$NODE_DOMAIN"; do
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
        echo
        read_input NODE_DOMAIN "Node selfsteal domain: "
    done
}

get_bridge_ip() {
    if ! BRIDGE_IP=$(curl -4 -fsS --connect-timeout 5 --max-time 10 https://api.ipify.org) ||
        ! validate_ip "$BRIDGE_IP"; then
        error "Failed to detect bridge server IP"
    fi
    echo -e "${CYAN}Bridge IP: ${WHITE}${BRIDGE_IP}${NC}"
}

input_node_ip() {
    read_input NODE_IP "Node IP address: "
    while [[ -z "$NODE_IP" ]] || ! validate_ip "$NODE_IP"; do
        echo -e "${RED}${CROSS}${NC} Invalid IP! Please enter a valid IPv4 address (e.g., 1.2.3.4)."
        echo
        read_input NODE_IP "Node IP address: "
    done
}


install_system_packages() {
    echo -e "${CYAN}${INFO}${NC} Installing system packages..."
    echo -e "${GRAY}  ${ARROW}${NC} Updating package lists"
    apt-get update -y >&2 || error "Failed to update package list"
    echo -e "${GRAY}  ${ARROW}${NC} Installing essential packages"
    apt-get install -y ca-certificates curl jq ufw certbot python3-certbot-dns-cloudflare \
        >&2 || error "Failed to install required packages"
    if [ ! -f "$DIR_BRIDGE/haproxy.before" ] && ! command -v haproxy >/dev/null 2>&1; then
        touch "$DIR_BRIDGE/haproxy.owned" || error "Failed to record HAProxy state"
        apt-get install -y haproxy >&2 || error "Failed to install HAProxy"
    fi
    if ! command -v docker > /dev/null 2>&1; then
        local distro codename
        distro=$(. /etc/os-release && printf '%s' "$ID")
        codename=$(. /etc/os-release && printf '%s' "$VERSION_CODENAME")
        [[ "$distro" = ubuntu || "$distro" = debian ]] || error "Unsupported Linux distribution"
        install -m 755 -d /etc/apt/keyrings &&
            curl -fsSL "https://download.docker.com/linux/$distro/gpg" -o /etc/apt/keyrings/docker.asc &&
            chmod a+r /etc/apt/keyrings/docker.asc &&
            printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\n' \
                "$(dpkg --print-architecture)" "$distro" "$codename" > /etc/apt/sources.list.d/docker.list &&
            apt-get update >&2 &&
            apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >&2 ||
            error "Failed to install Docker"
    fi
    systemctl enable --now docker >&2 && docker compose version >&2 ||
        error "Docker Compose is not available"
    if [ ! -f "$DIR_BRIDGE/haproxy.before" ]; then
        if [ ! -f "$DIR_BRIDGE/haproxy.owned" ]; then
            if systemctl is-active --quiet haproxy; then
                touch "$DIR_BRIDGE/haproxy.active" || error "Failed to save HAProxy state"
            fi
            if systemctl is-enabled --quiet haproxy; then
                touch "$DIR_BRIDGE/haproxy.enabled" || error "Failed to save HAProxy state"
            fi
        fi
        replace_haproxy_config /etc/haproxy/haproxy.cfg "$DIR_BRIDGE/haproxy.before" ||
            error "Failed to save HAProxy configuration"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Configuring UFW firewall"
    configure_bridge_firewall
    echo -e "${GREEN}${CHECK}${NC} System packages configured"
}

read_ssh_ports() {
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
    status=$(LC_ALL=C ufw status) || error "Failed to check UFW"
    rules=$(LC_ALL=C ufw show added) || error "Failed to read UFW rules"
    if ! grep -Eq '^ufw allow 443/tcp([[:space:]]|$)' <<< "$rules"; then
        touch "$DIR_BRIDGE/https-ufw.owned" && ufw allow 443/tcp comment 'HTTPS' >&2 ||
            error "Failed to allow the bridge HTTPS port"
    fi
    panel_rule="ufw allow from $PANEL_IP to any port 2222 proto tcp"
    if ! awk -v rule="$panel_rule" '$0 == rule || index($0, rule " comment ") == 1 { found=1 } END { exit !found }' <<< "$rules"; then
        touch "$DIR_BRIDGE/panel-ufw.owned" &&
            ufw allow from "$PANEL_IP" to any port 2222 proto tcp comment 'Bridge XHTTP panel' >&2 ||
            error "Failed to allow the panel IP"
    fi
    if [[ "$status" != 'Status: active'* ]]; then
        local ssh_ports ssh_port owned_ports
        ssh_ports=$(read_ssh_ports) && [ -n "$ssh_ports" ] || error "Could not determine the SSH ports for UFW"
        owned_ports=$(read_state "$DIR_BRIDGE/ssh-ufw.owned") || error "Failed to read the bridge SSH firewall state"
        while IFS= read -r ssh_port; do
            if grep -Eq "^ufw allow $ssh_port/tcp([[:space:]]|$)" <<< "$rules"; then
                continue
            fi
            if ! grep -Fxq "$ssh_port" <<< "$owned_ports"; then
                [ -z "$owned_ports" ] || owned_ports+=$'\n'
                owned_ports+="$ssh_port"
                state_file "$DIR_BRIDGE/ssh-ufw.owned" "$owned_ports" || error "Failed to save the bridge SSH firewall state"
            fi
            ufw allow "$ssh_port/tcp" comment 'Bridge XHTTP SSH' >&2 ||
                error "Failed to allow SSH before enabling UFW"
        done <<< "$ssh_ports"
        touch "$DIR_BRIDGE/ufw.was-inactive" && ufw --force enable >&2 || error "Failed to enable UFW"
    fi
}

save_credentials() {
    {
        printf 'PANEL_DOMAIN=%q\nAPI_TOKEN=%q\n' "$PANEL_DOMAIN" "$API_TOKEN"
        printf 'PANEL_IP=%q\nBRIDGE_IP=%q\nBRIDGE_DOMAIN=%q\nCERT_DOMAIN=%q\n' \
            "$PANEL_IP" "$BRIDGE_IP" "$BRIDGE_DOMAIN" "$CERT_DOMAIN"
    } > "$CREDS_FILE"
}

load_credentials() {
    [ -s "$CREDS_FILE" ] || error "Bridge configuration not found"
    source "$CREDS_FILE"
    PANEL_URL="https://$PANEL_DOMAIN"
}

check_exit_setup_state() {
    local dir="$DIR_BRIDGE/nodes/$NODE_DOMAIN"

    [ ! -f "$dir/removing" ] && [ ! -f "$dir/direct-restored" ] && [ ! -f "$dir/removal-pending" ] ||
        error "Finish removing this node before adding it again"
    [ ! -f "$dir/active" ] || error "Node domain $NODE_DOMAIN is already configured"
}

input_bridge_settings() {
    local response
    [ ! -e /opt/remnanode/docker-compose.yml ] && [ ! -e /opt/remnanode/.env-node ] &&
        [ ! -e /opt/remnanode/nginx.conf ] &&
        [ ! -e /etc/letsencrypt/renewal-hooks/deploy/20-remnawave-xhttp-bridge ] ||
        error "An existing Remnawave node or renewal hook is already configured on this server"
    input_panel_url
    read_input PANEL_IP "Panel IP address: "
    validate_ip "$PANEL_IP" || error "Invalid panel IP"
    input_api_token
    response=$(api_request GET /api/nodes '' true) && [ "${response##*$'\n'}" = 200 ] ||
        error "Failed to access the panel API. Check the panel domain and API token"
    input_node_domain
    input_node_ip
    get_bridge_ip
    check_exit_setup_state

    BRIDGE_DOMAIN="$NODE_DOMAIN"
    CERT_DOMAIN="$NODE_DOMAIN"
    rm -f -- "$BRIDGE_REMOVAL_FILE" || error "Failed to clear the previous bridge removal state"
    save_credentials || error "Failed to save bridge credentials"
}


#======================
# BRIDGE CONFIGURATION
#======================

NODE_VERSION="3.2.2"
BRIDGE_NGINX_IMAGE="nginx:1.28"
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
        args+=(-d "$body")
    fi
    curl "${args[@]}" "$PANEL_URL$path"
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

        # Wait for an in-progress start before requesting another one, and send the PATCH only once.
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
        # A stale status message means the last Xray start on the node failed.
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
            # Read back the state even if the PATCH response was lost.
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

generate_xray_config() {
    local role="$1"
    local routes="$2"
    local service_uuid="${3:-}"
    local exit_tag="${4:-}"
    jq -cn --arg role "$role" --argjson routes "$routes" --arg user "$service_uuid" --arg exit_tag "$exit_tag" '
        def private_ips: [
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
            "100.64.0.0/10", "0.0.0.0/8", "224.0.0.0/4", "::/128", "::1/128", "fc00::/7",
            "fe80::/10", "ff00::/8"
        ];
        def inbound($tag; $port; $transport):
            {tag:$tag, listen:"127.0.0.1", port:$port, protocol:"vless",
             settings:{clients:[],decryption:"none"}, streamSettings:$transport};
        def route($tag; $out): {type:"field",inboundTag:[$tag],outboundTag:$out};
        {log:{loglevel:"warning"},outbounds:[{tag:"BLOCK",protocol:"blackhole"}],
         routing:{domainStrategy:"IPIfNonMatch",rules:[{type:"field",ip:private_ips,outboundTag:"BLOCK"}]}}
        | if $role == "exit" then
            .dns = {
                servers:["https+local://8.8.8.8/dns-query","https+local://1.1.1.1/dns-query"],
                queryStrategy:"UseIPv4"
            } |
            .inbounds = [inbound($exit_tag;10000;{
                network:"xhttp",security:"none",xhttpSettings:{path:"/api/v1/stream/",mode:"auto"}
            }) + {sniffing:{enabled:true,routeOnly:true,destOverride:["http","tls","quic"]}}] |
            .outbounds += [{tag:"DIRECT",protocol:"freedom",settings:{},
                streamSettings:{sockopt:{domainStrategy:"UseIPv4"}}}] |
            .routing.rules += [
                {type:"field",protocol:["bittorrent"],outboundTag:"BLOCK"},
                {type:"field",domain:["geosite:category-ads-all"],outboundTag:"BLOCK"},
                route($exit_tag;"DIRECT")
            ]
          else
            .inbounds = [$routes[] | inbound(.inbound;.port;{
                network:"ws",security:"none",wsSettings:{path:.path}
            })] |
            .outbounds += [$routes[] | {tag:.outbound,protocol:"vless",
                settings:{vnext:[{address:.ip,port:443,users:[{id:$user,encryption:"none"}]}]},
                streamSettings:{network:"xhttp",security:"tls",
                    tlsSettings:{serverName:.domain,alpn:["h2"]},
                    xhttpSettings:{host:.domain,mode:"packet-up",path:"/api/v1/stream/"}}}] |
            .routing.rules += [$routes[] | route(.inbound;.outbound)]
          end
    '
}

list_routes() (
    set -o pipefail
    local include="${1:-}"
    local file dir
    for file in "$DIR_BRIDGE"/nodes/*/route.json; do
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
    local route_rows path port
    route_rows=$(jq -er 'select(type == "array" and length > 0) | .[] | [.path,.port] | @tsv' <<< "$routes") ||
        return 1

    cat <<'EOF' || return 1
map $http_upgrade $connection_upgrade {
    default upgrade;
    "" close;
}
EOF
    cat <<EOF || return 1

server {
    listen 127.0.0.1:8443 ssl;
    server_name $BRIDGE_DOMAIN;
    ssl_certificate /etc/nginx/ssl/$CERT_DOMAIN/fullchain.pem;
    ssl_certificate_key /etc/nginx/ssl/$CERT_DOMAIN/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
EOF
    while IFS=$'\t' read -r path port; do
        cat <<EOF || return 1

    location = $path {
        proxy_pass http://127.0.0.1:$port;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;
        proxy_set_header Host \$host;
        proxy_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
EOF
    done <<< "$route_rows"
    cat <<'EOF'

    location / {
        return 404;
    }
}
EOF
}

validate_bridge_nginx() {
    local config="$1"
    local cert_dir="/etc/letsencrypt/live/$CERT_DOMAIN"
    local nginx_cert_dir="/etc/nginx/ssl/$CERT_DOMAIN"

    docker run --rm --network none --entrypoint nginx \
        --mount "type=bind,src=$config,dst=/etc/nginx/conf.d/default.conf,readonly" \
        --mount "type=bind,src=$cert_dir/fullchain.pem,dst=$nginx_cert_dir/fullchain.pem,readonly" \
        --mount "type=bind,src=$cert_dir/privkey.pem,dst=$nginx_cert_dir/privkey.pem,readonly" \
        "$BRIDGE_NGINX_IMAGE" -t >&2
}

write_bridge_nginx() {
    local routes="$1"
    local candidate="$DIR_BRIDGE/nginx.next"

    generate_bridge_nginx "$routes" > "$candidate" && validate_bridge_nginx "$candidate" || return 1
    install -d -m 755 "${BRIDGE_NGINX_CONF%/*}" || return 1

    if [ ! -e "$BRIDGE_NGINX_CONF" ]; then
        [ ! -f "$DIR_BRIDGE/containers" ] &&
            cp -- "$candidate" "$BRIDGE_NGINX_CONF.tmp" &&
            mv -fT -- "$BRIDGE_NGINX_CONF.tmp" "$BRIDGE_NGINX_CONF"
        return $?
    fi

    if cmp -s "$candidate" "$BRIDGE_NGINX_CONF"; then
        return 0
    fi

    cp -- "$BRIDGE_NGINX_CONF" "$DIR_BRIDGE/nginx.before" &&
        touch "$DIR_BRIDGE/nginx.pending" || return 1
    # Keep the inode used by the existing Docker bind mount.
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
      - /etc/letsencrypt/live/$CERT_DOMAIN/fullchain.pem:/etc/nginx/ssl/$CERT_DOMAIN/fullchain.pem:ro
      - /etc/letsencrypt/live/$CERT_DOMAIN/privkey.pem:/etc/nginx/ssl/$CERT_DOMAIN/privkey.pem:ro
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
    [ -f "$DIR_BRIDGE/nginx.pending" ] || return 0

    echo -e "${CYAN}${INFO}${NC} Restoring the previous Nginx configuration..."
    local backup="$DIR_BRIDGE/nginx.before"
    [ -s "$backup" ] && [ -f "$BRIDGE_NGINX_CONF" ] || return 1
    if ! cmp -s "$backup" "$BRIDGE_NGINX_CONF"; then
        cat -- "$backup" > "$BRIDGE_NGINX_CONF" || return 1
    fi

    local running
    running=$(cd /opt/remnanode && docker compose ps --status running --services remnawave-nginx) || return 1
    if [ "$running" = remnawave-nginx ]; then
        reload_bridge_nginx || return 1
    elif [ -f "$DIR_BRIDGE/containers" ]; then
        (cd /opt/remnanode && docker compose up -d --no-deps remnawave-nginx &&
            docker compose exec -T remnawave-nginx nginx -t) >&2 || return 1
    fi

    rm -f -- "$DIR_BRIDGE/nginx.pending" || return 1
    echo -e "${GREEN}${CHECK}${NC} Nginx configuration restored"
    echo
}

finish_bridge_run() {
    local status="$1"

    if ! restore_bridge_nginx; then
        cat "$COMMAND_LOG" >> "$DIR_BRIDGE/errors.log"
        echo -e "${RED}${CROSS}${NC} Failed to restore Nginx. Run this script again to retry. See $DIR_BRIDGE/errors.log"
        status=1
    fi
    rm -f -- "$COMMAND_LOG"
    exit "$status"
}

has_bridge_certificate() {
    local cert_dir="/etc/letsencrypt/live/$CERT_DOMAIN"
    [ -s "$cert_dir/fullchain.pem" ] && [ -s "$cert_dir/privkey.pem" ] &&
        openssl x509 -in "$cert_dir/fullchain.pem" -noout -checkhost "$BRIDGE_DOMAIN" > /dev/null &&
        openssl x509 -in "$cert_dir/fullchain.pem" -noout -checkend 0 > /dev/null
}

input_cloudflare_credentials() {
    if has_bridge_certificate; then
        return 0
    fi

    read_input CERT_EMAIL "Cloudflare Email: "
    while [ -z "$CERT_EMAIL" ]; do
        echo -e "${RED}${CROSS}${NC} Cloudflare Email cannot be empty!"
        echo
        read_input CERT_EMAIL "Cloudflare Email: "
    done
    local api_key
    read_input api_key "Cloudflare API Key: "
    while [ -z "$api_key" ]; do
        echo -e "${RED}${CROSS}${NC} Cloudflare API Key cannot be empty!"
        echo
        read_input api_key "Cloudflare API Key: "
    done

    install -d -m 700 "$HOME/.secrets/certbot" &&
        state_file "$HOME/.secrets/certbot/cloudflare.ini" \
            "$(printf 'dns_cloudflare_email = %s\ndns_cloudflare_api_key = %s' "$CERT_EMAIL" "$api_key")" &&
        chmod 600 "$HOME/.secrets/certbot/cloudflare.ini"
}

configure_certificate() {
    if has_bridge_certificate; then
        return 0
    fi
    if [ -z "${CERT_EMAIL:-}" ] || [ ! -s "$HOME/.secrets/certbot/cloudflare.ini" ]; then
        printf '%s\n' 'Cloudflare credentials are missing.' >&2
        return 1
    fi

    certbot certonly --dns-cloudflare --dns-cloudflare-credentials "$HOME/.secrets/certbot/cloudflare.ini" \
        --dns-cloudflare-propagation-seconds 30 \
        -d "$CERT_DOMAIN" -d "*.$CERT_DOMAIN" \
        --email "$CERT_EMAIL" --agree-tos --non-interactive --key-type ecdsa --elliptic-curve secp384r1 >&2
}

configure_renewal() {
    install -d /etc/letsencrypt/renewal-hooks/deploy &&
        touch "$DIR_BRIDGE/renewal.owned" || return 1
    cat > /etc/letsencrypt/renewal-hooks/deploy/20-remnawave-xhttp-bridge <<EOF || return 1
#!/bin/bash

[ "\$RENEWED_LINEAGE" = "/etc/letsencrypt/live/$CERT_DOMAIN" ] || exit 0
cd /opt/remnanode &&
    docker compose up -d --no-deps --pull never --force-recreate remnawave-nginx
EOF
    chmod 750 /etc/letsencrypt/renewal-hooks/deploy/20-remnawave-xhttp-bridge
}

#===================
# HAPROXY FUNCTIONS
#===================

replace_haproxy_config() {
    local source="$1"
    local target="$2"
    local metadata="$source"
    local temporary

    target=$(readlink -f -- "$target") || return 1
    [ ! -f "$target" ] || metadata="$target"
    temporary=$(mktemp "$target.tmp.XXXXXX") || return 1
    if cat -- "$source" > "$temporary" &&
        cp --attributes-only --preserve=mode,ownership -- "$metadata" "$temporary" &&
        mv -fT -- "$temporary" "$target"; then
        return 0
    fi

    rm -f -- "$temporary"
    return 1
}

generate_haproxy_config() {
    local source="$DIR_BRIDGE/haproxy.before"
    if ! cmp -s /etc/haproxy/haproxy.cfg "$source" && ! cmp -s /etc/haproxy/haproxy.cfg "$DIR_BRIDGE/haproxy.next"; then
        error "HAProxy configuration changed since setup"
    fi
    if ! grep -Eq '^frontend[[:space:]]+main_front([[:space:]]|$)' "$source"; then
        [ -f "$DIR_BRIDGE/haproxy.owned" ] || error "Expected the frontend generated by bridge.sh"
        source="$DIR_BRIDGE/haproxy.base"
        cat > "$source" <<'EOF' || return 1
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
    fi
    if grep -Fq "$BRIDGE_DOMAIN" "$source" || grep -Eq '^backend[[:space:]]+xhttp_bridge_backend([[:space:]]|$)' "$source"; then
        error "HAProxy already contains this SNI or backend"
    fi
    awk -v domain="$BRIDGE_DOMAIN" '
        /^frontend[[:space:]]+main_front([[:space:]]|$)/ { front=1 }
        { print }
        front && /tcp-request content accept if/ {
            print "    use_backend xhttp_bridge_backend if { req.ssl_sni -i " domain " }"
            front=0
            routes++
        }
        END { if (routes != 1) exit 1 }
    ' "$source" > "$DIR_BRIDGE/haproxy.next" || return 1
    cat >> "$DIR_BRIDGE/haproxy.next" <<'EOF' || return 1

backend xhttp_bridge_backend
    timeout tunnel 1h
    server nginx_bridge 127.0.0.1:8443
EOF
    echo -e "${GRAY}  ${ARROW}${NC} Validating configuration"
    haproxy -c -f "$DIR_BRIDGE/haproxy.next" >&2 &&
        replace_haproxy_config "$DIR_BRIDGE/haproxy.next" /etc/haproxy/haproxy.cfg
}

reload_haproxy() {
    if systemctl is-active --quiet haproxy; then
        systemctl reload haproxy
    else
        systemctl enable --now haproxy
    fi
} >&2

#==================
# PANEL OPERATIONS
#==================

snapshot_exit() {
    local dir="$1"
    local nodes hosts node host squads inbound_uuid profile_uuid
    nodes=$(api_read /api/nodes) && hosts=$(api_read /api/hosts) &&
        squads=$(api_read /api/internal-squads) || error "Failed to fetch node, hosts or squads"
    node=$(jq -ce --arg domain "$NODE_DOMAIN" --arg ip "$NODE_IP" '
        [.[] | select(.address == $domain or .address == $ip)] |
        select(length == 1) | .[0] |
        select(.isConnected and (.configProfile.activeInbounds | length == 1)) |
        select(.configProfile.activeInbounds[0] | .security == "reality" and .port == 443)
    ' <<< "$nodes") || error "Expected one connected Reality node installed by install.sh"
    inbound_uuid=$(jq -r '.configProfile.activeInbounds[0].uuid' <<< "$node")
    profile_uuid=$(jq -er '.configProfile.activeConfigProfileUuid' <<< "$node") ||
        error "Original node profile not found"
    host=$(jq -ce --arg inbound "$inbound_uuid" --arg profile "$profile_uuid" --arg domain "$NODE_DOMAIN" --arg ip "$NODE_IP" '
        [.[] | select(.inbound.configProfileInboundUuid == $inbound) |
         select(.inbound.configProfileUuid == $profile and (.address == $domain or .address == $ip)) |
         select(.port == 443 and .securityLayer == "DEFAULT" and .sni == $domain) |
         select((.path // "") == "" and (.host // "") == "" and (.alpn // "") == "") |
         select((.remark // "" | test("cdn"; "i") | not) and (.mapper == null or .mapper == {}))] |
        select(length == 1) | .[0] |
        select(.uuid | type == "string" and length > 0)
    ' <<< "$hosts") || error "Expected one matching direct Reality host"
    check_reality_host_dependencies "$hosts" "$nodes" "$(jq -r '.uuid' <<< "$host")" "$inbound_uuid" \
        "$(jq -r '.uuid' <<< "$node")" "$NODE_DOMAIN" "$NODE_IP" ||
        error "Another host may depend on the original node inbound"
    local access
    access=$(jq -ce --arg inbound "$inbound_uuid" \
        '[.internalSquads[] | select(any(.inbounds[]; .uuid == $inbound)) | .uuid] | select(length > 0)' <<< "$squads") ||
        error "The direct host inbound has no user squad"
    mkdir -p "$dir" &&
        state_file "$dir/host.json" "$(jq -c '{uuid,inbound,address,port,path,sni,host,alpn,securityLayer,overrideSniFromAddress,keepSniBlank}' <<< "$host")" &&
        state_file "$dir/squads.json" "$access" &&
        state_file "$dir/node.json" "$(jq -c --arg ip "$NODE_IP" '{uuid,ip:$ip,address,profile:.configProfile.activeConfigProfileUuid,inbounds:[.configProfile.activeInbounds[].uuid]}' <<< "$node")" ||
        error "Failed to save node state"
}

read_exit_node_name() {
    local dir="$1"
    local node_uuid node

    node_uuid=$(jq -er '.uuid' "$dir/node.json") &&
        node=$(api_read "/api/nodes/$node_uuid") || return 1
    jq -er '.name | strings | select(test("^[A-Za-z0-9_ -]{2,30}$"))' <<< "$node" || {
        printf 'The node name must be 2 to 30 characters using letters, digits, spaces, underscores or hyphens\n' >&2
        return 1
    }
}

ensure_exit_profile() {
    local dir="$1"
    local file="$dir/exit-profile"
    local id profile saved_inbound

    id=$(read_panel_object_id /api/config-profiles "$file") || return 1
    if [ -z "$id" ]; then
        local name config body request=""
        name=$(jq -er '.nodeName // ""' "$dir/route.json") || return 1
        if [ -z "$name" ]; then
            name=$(read_exit_node_name "$dir") || return 1
        fi

        if [ -s "$file.request" ]; then
            request=$(cat "$file.request") || return 1
        fi
        config=$(generate_xray_config exit '[]' '' "Exit_$name") &&
            body=$(jq -cn --arg name "$name" --argjson config "$config" '{name:$name,config:$config}') ||
            return 1
        if [ -n "$request" ] && [ "$request" != "$body" ]; then
            rm -f -- "$file.request" || return 1
        fi
        create_object "$file" /api/config-profiles "$body" &&
            id=$(read_state "$file") || return 1
    fi

    rm -f -- "$file.request" && profile=$(api_read "/api/config-profiles/$id") &&
        saved_inbound=$(read_state "$dir/exit-inbound") || return 1
    jq -er --arg saved "$saved_inbound" '
        .name as $name |
        .inbounds | select(type == "array" and length == 1) | .[0] |
        select(.type == "vless" and .network == "xhttp" and .port == 10000) |
        select(if $saved != "" then .uuid == $saved
               else .tag == ("Exit_" + $name) or .tag == $name or
                    (.tag | test("^(Exit_In_[a-z0-9_-]+|EXIT_IN(_[0-9]+|_[0-9a-fA-F]{32})?)$")) end) |
        .uuid | select(type == "string" and length > 0)
    ' <<< "$profile"
}

ensure_backend_user() {
    local inbound_uuid="$1"
    local squad_name="Bridge"
    local username="bridge"
    local body squad user_id user

    # Resume squad creation started with the previous name.
    if jq -e '.name == "BridgeBackend"' "$DIR_BRIDGE/backend-squad.request" > /dev/null 2>&1; then
        squad_name="BridgeBackend"
    fi
    body=$(jq -cn --arg name "$squad_name" --arg inbound "$inbound_uuid" '{name:$name,inbounds:[$inbound]}') || return 1
    create_object "$DIR_BRIDGE/backend-squad" /api/internal-squads "$body" || return 1
    squad=$(read_state "$DIR_BRIDGE/backend-squad")
    update_squad "$squad" "$inbound_uuid" add || return 1

    # Resume user creation started with the previous username.
    if jq -e '.username == "bridge_backend"' "$DIR_BRIDGE/backend-user.request" > /dev/null 2>&1; then
        username="bridge_backend"
    fi
    body=$(jq -cn --arg username "$username" --arg squad "$squad" \
        '{username:$username,expireAt:"2099-12-31T23:59:59Z",status:"ACTIVE",trafficLimitBytes:0,activeInternalSquads:[$squad]}') || return 1
    create_object "$DIR_BRIDGE/backend-user" /api/users "$body" || return 1
    user_id=$(read_state "$DIR_BRIDGE/backend-user") && [ -n "$user_id" ] || return 1

    for username in bridge bridge_backend; do
        if user=$(api_read "/api/users/by-username/$username") && jq -er --arg id "$user_id" '
            select((.id // .uuid | tostring) == $id) | .vlessUuid | select(type == "string" and length > 0)
        ' <<< "$user"; then
            return 0
        fi
    done
    return 1
}

save_bridge_route() {
    local dir="$1"
    [ ! -s "$dir/route.json" ] || return 0
    local base_port=10000
    local routes index route listeners name inbound outbound inbounds
    routes=$(list_routes all) && listeners=$(ss -H -ltn) &&
        name=$(read_exit_node_name "$dir") || return 1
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
        --argjson base_port "$base_port" --argjson port "$((base_port + index))" '
        {domain:$domain,ip:$ip,nodeName:$name,port:$port,inbound:$inbound,outbound:$outbound,
         path:(if $port == $base_port then "/api/v1/gateway/" else "/api/v1/gateway/" + $domain + "/" end)}
    ') && state_file "$dir/route.json" "$route"
}

verify_bridge_profile_hosts() {
    local profile="$1"
    local routes="$2"
    local hosts uuids uuid file dir host

    hosts=$(api_read /api/hosts) || error "Failed to fetch hosts from the panel"
    uuids=$(jq -er --arg profile "$profile" '
        [.[] | select(.inbound.configProfileUuid == $profile) | .uuid] | join("\n")
    ' <<< "$hosts") || return 1
    while IFS= read -r uuid; do
        [ -n "$uuid" ] || continue
        dir=""
        for file in "$DIR_BRIDGE"/nodes/*/host.json; do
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

    for file in "$DIR_BRIDGE"/nodes/*/route.json; do
        dir="${file%/*}"
        [ -f "$file" ] && [ -f "$dir/active" ] && [ ! -f "$dir/removing" ] &&
            [ ! -f "$dir/direct-restored" ] && [ ! -f "$dir/removal-pending" ] || continue
        uuid=$(jq -er '.uuid' "$dir/host.json") && grep -Fxq -- "$uuid" <<< "$uuids" || return 1
    done
}

update_bridge_profile() {
    local routes="$1"
    local config body profile current
    config=$(generate_xray_config bridge "$routes" "$(read_state "$DIR_BRIDGE/backend-vless")") || return 1
    profile=$(read_state "$DIR_BRIDGE/bridge-profile")
    if [ -n "$profile" ]; then
        verify_bridge_profile_hosts "$profile" "$routes" || error "The hosts linked to the bridge profile have changed"
        current=$(api_read "/api/config-profiles/$profile") || return 1
        if jq -e --argjson config "$config" '.config == $config' <<< "$current" > /dev/null; then
            printf '%s\n' "$current"
            return 0
        fi
        body=$(jq -cn --arg uuid "$profile" --argjson config "$config" '{uuid:$uuid,config:$config}') || return 1
        api_write PATCH /api/config-profiles "$body"
    else
        local name="Bridge"
        # Resume profile creation started with the previous name.
        if jq -e '.name == "BridgeConfig"' "$DIR_BRIDGE/bridge-profile.request" > /dev/null 2>&1; then
            name="BridgeConfig"
        fi
        body=$(jq -cn --arg name "$name" --argjson config "$config" '{name:$name,config:$config}') || return 1
        create_object "$DIR_BRIDGE/bridge-profile" /api/config-profiles "$body" || return 1
        api_read "/api/config-profiles/$(read_state "$DIR_BRIDGE/bridge-profile")"
    fi
}

activate_bridge_inbounds() {
    local profile="$1"
    local uuid inbounds
    uuid=$(jq -er '.uuid' <<< "$profile") && inbounds=$(jq -ce '[.inbounds[].uuid] | select(length > 0)' <<< "$profile") || return 1
    if [ ! -s "$DIR_BRIDGE/bridge-node" ]; then
        create_object "$DIR_BRIDGE/bridge-node" /api/nodes "$(jq -cn \
            --arg address "$BRIDGE_IP" --arg uuid "$uuid" --argjson inbounds "$inbounds" '
            {name:"RU-Bridge",address:$address,port:2222,countryCode:"RU",
             configProfile:{activeConfigProfileUuid:$uuid,activeInbounds:$inbounds}}
        ')" || return 1
    else
        assign_profile "$(read_state "$DIR_BRIDGE/bridge-node")" "$uuid" "$inbounds"
    fi
}

build_bridge_host() {
    local dir="$1"
    local inbound_uuid="$2"
    local path
    path=$(jq -er '.path' "$dir/route.json") || return 1
    jq -ce \
        --arg profile "$(read_state "$DIR_BRIDGE/bridge-profile")" \
        --arg inbound "$inbound_uuid" --arg address "$BRIDGE_IP" --arg domain "$BRIDGE_DOMAIN" --arg path "$path" '
        . + {inbound:{configProfileUuid:$profile,configProfileInboundUuid:$inbound},
             address:$address,port:443,sni:$domain,host:$domain,path:$path,
             alpn:"http/1.1",securityLayer:"TLS",overrideSniFromAddress:false,keepSniBlank:false}
    ' "$dir/host.json"
}

check_reality_host_dependencies() {
    local hosts="$1"
    local nodes="$2"
    local host_uuid="$3"
    local inbound_uuid="$4"
    local node_uuid="$5"
    local domain="$6"
    local ip="$7"

    jq -e --argjson nodes "$nodes" --arg host "$host_uuid" --arg inbound "$inbound_uuid" \
        --arg node "$node_uuid" --arg domain "$domain" --arg ip "$ip" '
        type == "array" and ($nodes | type == "array") and all(.[];
            . as $current |
            .uuid == $host or .inbound.configProfileInboundUuid != $inbound or
            (.address != $domain and .address != $ip and .sni == .address and
             .port == 443 and .securityLayer == "DEFAULT" and
             (.path // "") == "" and (.host // "") == "" and (.alpn // "") == "" and
             (.remark // "" | test("cdn"; "i") | not) and (.mapper == null or .mapper == {}) and
             any($nodes[]; .uuid != $node and .isConnected == true and .isDisabled != true and
                 .address == $current.address and
                 .configProfile.activeConfigProfileUuid == $current.inbound.configProfileUuid and
                 any(.configProfile.activeInbounds[]?; .uuid == $inbound)))
        )
    ' <<< "$hosts" > /dev/null
}

verify_original_inbound() {
    local dir="$1"
    local domain="$2"
    local ip="$3"
    local original_inbound host_uuid node_uuid hosts nodes

    original_inbound=$(jq -er '.inbounds[0]' "$dir/node.json") &&
        host_uuid=$(jq -er '.uuid' "$dir/host.json") &&
        node_uuid=$(jq -er '.uuid' "$dir/node.json") || error "Failed to read the saved Reality node and host"
    hosts=$(api_read /api/hosts) && nodes=$(api_read /api/nodes) || error "Failed to fetch nodes and hosts from the panel"
    check_reality_host_dependencies "$hosts" "$nodes" "$host_uuid" "$original_inbound" "$node_uuid" "$domain" "$ip" ||
        error "Another host may depend on the original node inbound"
}

verify_saved_host() {
    local dir="$1"
    local expected="${2:-either}"
    local original current bridge='null' uuid inbound_uuid

    original=$(jq -ce --slurpfile route "$dir/route.json" --slurpfile node "$dir/node.json" '
        select(.address == $route[0].domain or .address == $route[0].ip) |
        select(.sni == $route[0].domain and .port == 443 and .securityLayer == "DEFAULT") |
        select((.path // "") == "" and (.host // "") == "" and (.alpn // "") == "") |
        select(.inbound.configProfileUuid == $node[0].profile and
               .inbound.configProfileInboundUuid == $node[0].inbounds[0])
    ' "$dir/host.json") || error "The saved host is not a direct Reality host"
    uuid=$(jq -er '.uuid | select(type == "string" and length > 0)' <<< "$original") ||
        error "Saved host UUID not found"
    current=$(api_read "/api/hosts/$uuid") || error "Failed to verify the current host in the panel"
    inbound_uuid=$(read_state "$dir/bridge-inbound") || return 1
    if [ -n "$inbound_uuid" ] && [ -s "$DIR_BRIDGE/bridge-profile" ]; then
        bridge=$(build_bridge_host "$dir" "$inbound_uuid") || return 1
    fi

    jq -e --arg expected "$expected" --argjson original "$original" --argjson bridge "$bridge" '
        def settings:
            {uuid, address, port, inbound: (.inbound | {configProfileUuid, configProfileInboundUuid}),
             sni: (.sni // ""), host: (.host // ""), path: (.path // ""), alpn: (.alpn // ""),
             securityLayer, overrideSniFromAddress: (.overrideSniFromAddress // false),
             keepSniBlank: (.keepSniBlank // false)};
        select((.remark // "" | test("cdn"; "i") | not) and (.mapper == null or .mapper == {})) |
        settings as $current |
        ($expected != "bridge" and $current == ($original | settings)) or
        ($expected != "original" and $bridge != null and $current == ($bridge | settings))
    ' <<< "$current" > /dev/null || error "The saved host has changed or belongs to a CDN"
}

error_bound_host() {
    local host="$1"
    local context="$2"
    local description

    description=$(jq -er '
        "Host \((.remark // "Unnamed host") | @json) (\(.uuid)) is using inbound \(.inbound.configProfileInboundUuid // "unknown")"
    ' <<< "$host") || error "Failed to read the conflicting host"
    error "$description ($context)"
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
    ' <<< "$hosts") || error "Failed to check hosts for inbound $inbound"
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
    jq -e --arg profile "$profile" --argjson inbounds "$inbounds" '
        .uuid == $profile and
        ([.inbounds[] | select(.security == "reality" and .port == 443) | .uuid] as $available |
         all($inbounds[]; . as $id | $available | index($id) != null))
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

update_panel_host() {
    local dir="$1"
    local inbound_uuid="$2"
    local host
    verify_saved_host "$dir" || return 1
    host=$(build_bridge_host "$dir" "$inbound_uuid") || return 1
    echo -e "${CYAN}${INFO}${NC} Updating host in panel..."
    echo -e "${GRAY}  ${ARROW}${NC} Setting address=${BRIDGE_IP}, sni=${BRIDGE_DOMAIN}"
    api_write PATCH /api/hosts "$host" > /dev/null && verify_saved_host "$dir" bridge || return 1
    echo -e "${GREEN}${CHECK}${NC} Host updated"
}

restore_panel_host() {
    local dir="$1"
    local host
    verify_saved_host "$dir" || return 1
    host=$(jq -ce 'del(
        (.overrideSniFromAddress | select(. == null)),
        (.keepSniBlank | select(. == null))
    )' "$dir/host.json") || return 1
    echo -e "${GRAY}  ${ARROW}${NC} Restoring address=$(jq -r '.address' <<< "$host"), sni=$(jq -r '.sni' <<< "$host")"
    api_write PATCH /api/hosts "$host" > /dev/null && verify_saved_host "$dir" original
}

#======================
# MAIN ENTRY FUNCTIONS
#======================

print_node_command() {
    local domain="$1"
    local ip="$2"
    local bridge_ip="${3:-}"
    local arguments=" restore"

    if [ -n "$bridge_ip" ]; then
        arguments=" configure $domain $bridge_ip"
    fi
    echo -e "${YELLOW}${WARNING}${NC} Action required"
    echo -e "${CYAN}On $ip node ($domain), run:${NC}"
    echo -e "${WHITE}bash <(curl -fsSL https://raw.githubusercontent.com/supermegaelf/rm-files/${BRIDGE_XHTTP_REF:-main}/scripts/bridge-xhttp-node.sh)${arguments}${NC}"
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
    config=$(generate_xray_config bridge "$route" "$(read_state "$DIR_BRIDGE/backend-vless")" |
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

check_bridge_routes() {
    local routes="$1"
    local paths path code attempt max_attempts=5
    paths=$(jq -er '[.[].path] | join("\n")' <<< "$routes") || return 1

    while IFS= read -r path; do
        [ -n "$path" ] || continue
        for ((attempt=1; attempt<=max_attempts; attempt++)); do
            # The idle connection can close or time out after the HTTP 101 response.
            code=$(curl -4 --noproxy '*' -sS --http1.1 --connect-timeout 2 --max-time 3 \
                --resolve "$BRIDGE_DOMAIN:443:127.0.0.1" \
                -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
                -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
                -o /dev/null -w '%{http_code}' "https://$BRIDGE_DOMAIN$path" || true)
            [ "$code" = 101 ] && break
            if [ "$attempt" -lt "$max_attempts" ]; then
                echo -e "${GRAY}  ${ARROW}${NC} Retrying WebSocket upgrade for $path in 2 seconds"
                sleep 2
            fi
        done
        if [ "$code" != 101 ]; then
            printf 'WebSocket upgrade failed for %s (HTTP %s)\n' "$path" "${code:-unknown}" >&2
            return 1
        fi
    done <<< "$paths"
}

check_pending_node_changes() {
    local selected="$1"
    local file dir
    for file in "$DIR_BRIDGE"/nodes/*/route.json; do
        [ -f "$file" ] || continue
        dir="${file%/*}"
        [ "$dir" != "$selected" ] || continue
        if [ ! -f "$dir/active" ] || [ -f "$dir/removing" ] ||
            [ -f "$dir/direct-restored" ] || [ -f "$dir/removal-pending" ]; then
            error "Finish the pending operation for ${dir##*/} first, or select Remove bridge"
        fi
    done
}

setup_exit() {
    local dir="$DIR_BRIDGE/nodes/$NODE_DOMAIN"
    local operation="${1:-Preparing XHTTP bridge}"
    echo -e "${CYAN}${INFO}${NC} ${operation}..."
    if [ ! -s "$dir/node.json" ]; then
        check_exit_https "$NODE_DOMAIN" "$NODE_IP" || error "The direct node HTTPS check failed"
        echo -e "${GRAY}  ${ARROW}${NC} Fetching hosts"
        snapshot_exit "$dir"
    elif [ "$(jq -r '.ip' "$dir/node.json")" != "$NODE_IP" ]; then
        error "The selected IP differs from the saved node IP"
    fi
    local exit_inbound service_uuid routes profile bridge_inbound node_uuid squad confirm
    save_bridge_route "$dir" || error "Failed to save the bridge route"
    verify_saved_host "$dir" && verify_exit_profile "$dir" ||
        error "The exit node or profile has changed since setup"
    verify_original_inbound "$dir" "$NODE_DOMAIN" "$NODE_IP"
    echo -e "${GRAY}  ${ARROW}${NC} Preparing the XHTTP exit profile"
    exit_inbound=$(ensure_exit_profile "$dir") || error "Failed to prepare the exit profile"
    state_file "$dir/exit-inbound" "$exit_inbound" || error "Failed to save the exit inbound"
    service_uuid=$(ensure_backend_user "$exit_inbound") || error "Failed to prepare the bridge backend user"
    state_file "$DIR_BRIDGE/backend-vless" "$service_uuid" || error "Failed to save the backend user"
    routes=$(list_routes "$dir") && profile=$(update_bridge_profile "$routes") &&
        activate_bridge_inbounds "$profile" || error "Failed to configure the bridge node"
    bridge_inbound=$(jq -er --arg tag "$(jq -r '.inbound' "$dir/route.json")" \
        '.inbounds[] | select(.tag == $tag) | .uuid' <<< "$profile") || error "Bridge inbound not found"
    state_file "$dir/bridge-inbound" "$bridge_inbound" || error "Failed to save the inbound"
    for squad in $(jq -r '.[]' "$dir/squads.json"); do
        update_squad "$squad" "$bridge_inbound" add || error "Failed to update a user squad"
    done

    echo -e "${GRAY}  ${ARROW}${NC} Writing configuration"
    local secret
    if [ ! -f "$DIR_BRIDGE/containers" ]; then
        secret=$(api_read /api/keygen | jq -er '.secretKey | select(length > 0)') ||
            error "Failed to get the node Secret Key"
        touch "$DIR_BRIDGE/containers.owned" || error "Failed to save bridge service ownership"
    fi
    write_bridge_nginx "$routes" || error "Failed to write Nginx configuration"
    if [ ! -f "$DIR_BRIDGE/containers" ]; then
        write_bridge_compose "$secret" ||
            error "Failed to write Docker Compose configuration"
        echo -e "${GRAY}  ${ARROW}${NC} Starting bridge services"
        (cd /opt/remnanode && docker compose config -q && docker compose up -d) >&2 ||
            error "Failed to start bridge services"
        touch "$DIR_BRIDGE/containers" || error "Failed to save bridge service state"
    else
        echo -e "${GRAY}  ${ARROW}${NC} Reloading Nginx"
        reload_bridge_nginx || error "Failed to reload Nginx"
    fi
    wait_for_inbound "$(read_state "$DIR_BRIDGE/bridge-node")" "$bridge_inbound" ||
        error "The panel cannot reach the bridge inbound"
    echo -e "${GRAY}  ${ARROW}${NC} Checking WebSocket routes through HAProxy"
    check_bridge_routes "$routes" || error "The bridge WebSocket check failed"
    rm -f -- "$DIR_BRIDGE/nginx.pending" || error "Failed to confirm the Nginx update"

    echo -e "${GREEN}${CHECK}${NC} XHTTP bridge prepared"

    echo
    node_uuid=$(jq -er '.uuid' "$dir/node.json") || error "Saved node UUID not found"
    verify_original_inbound "$dir" "$NODE_DOMAIN" "$NODE_IP"
    verify_saved_host "$dir" && verify_exit_profile "$dir" ||
        error "The exit node or profile has changed since setup"
    verify_original_access "$dir" || error "The original Reality profile or user squad access has changed for $NODE_DOMAIN"
    echo -e "${CYAN}${INFO}${NC} Switching node to XHTTP..."
    echo -e "${GRAY}  ${ARROW}${NC} Activating the exit profile"
    assign_profile "$node_uuid" "$(read_state "$dir/exit-profile")" "$(jq -cn --arg id "$exit_inbound" '[$id]')" &&
        wait_for_inbound "$node_uuid" "$exit_inbound" || error "Failed to activate the exit profile"
    echo -e "${GREEN}${CHECK}${NC} Exit profile activated"
    echo
    print_node_command "$NODE_DOMAIN" "$NODE_IP" "$BRIDGE_IP"
    echo
    read_input confirm "Is the node configuration applied? (y/n): " "$YELLOW"
    echo
    [[ "$confirm" = y || "$confirm" = Y ]] ||
        error "Node setup is pending. Run Add node to continue or Remove node to restore direct access"

    echo -e "${CYAN}${INFO}${NC} Checking XHTTP connection..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking HTTPS on the node"
    check_exit_https "$NODE_DOMAIN" "$NODE_IP" ||
        error "The bridge cannot reach the exit over HTTP/2 with a valid certificate. Run Add node to retry or Remove node to restore direct access"
    echo -e "${GRAY}  ${ARROW}${NC} Checking XHTTP traffic through the exit"
    check_xhttp_exit "$(jq -sc '.' "$dir/route.json")" ||
        error "XHTTP traffic check failed. Run Add node to retry or Remove node to restore direct access"
    echo -e "${GREEN}${CHECK}${NC} XHTTP connection verified"

    echo
    update_panel_host "$dir" "$bridge_inbound" &&
        touch "$dir/active" || error "Failed to publish the bridge host"
}

install_bridge() {
    input_cloudflare_credentials || error "Failed to read Cloudflare credentials"

    echo
    echo -e "${GREEN}Installing packages${NC}"
    echo -e "${GREEN}===================${NC}"
    echo
    install_system_packages
    configure_certificate || error "Failed to prepare the bridge certificate"
    configure_renewal || error "Failed to configure certificate renewal"
    echo
    echo -e "${GREEN}Configuring bridge${NC}"
    echo -e "${GREEN}==================${NC}"
    echo
    echo -e "${CYAN}${INFO}${NC} Configuring HAProxy..."
    echo -e "${GRAY}  ${ARROW}${NC} Writing configuration"
    generate_haproxy_config || error "HAProxy configuration validation failed"
    echo -e "${GRAY}  ${ARROW}${NC} Enabling and starting HAProxy"
    reload_haproxy && touch "$DIR_BRIDGE/haproxy.ready" || error "Failed to start HAProxy"
    echo -e "${GREEN}${CHECK}${NC} HAProxy configured"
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

add_node() {
    echo
    echo -e "${PURPLE}=========${NC}"
    echo -e "${WHITE}Add Node${NC}"
    echo -e "${PURPLE}=========${NC}"
    echo
    load_credentials
    input_node_domain
    input_node_ip
    echo -e "${CYAN}Bridge IP: ${WHITE}${BRIDGE_IP}${NC}"
    check_pending_node_changes "$DIR_BRIDGE/nodes/$NODE_DOMAIN"
    check_exit_setup_state
    if [ ! -f "$DIR_BRIDGE/haproxy.ready" ]; then
        install_bridge
        return
    fi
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
        error "The exit node or profile has changed since setup"
    verify_original_access "$dir" ||
        error "The original Reality profile or user squad access has changed for ${dir##*/}"
    if [ -n "$exit_inbound" ] || [ -n "$bridge_inbound" ]; then
        hosts=$(api_read /api/hosts) || error "Failed to fetch hosts from the panel"
        bridge_tag=$(jq -r '.inbound // empty' "$dir/route.json") || return 1
        check_inbound_hosts "$hosts" "$exit_inbound" "exit inbound"
        check_inbound_hosts "$hosts" "$bridge_inbound" "bridge inbound${bridge_tag:+ $bridge_tag}" "$host_uuid"
    fi
}

restore_exit() {
    local dir="$1"
    local block_title="${2:-}"
    local full_removal="${3:-false}"
    local can_cancel=false
    local route domain ip confirm node_uuid profile_uuid inbounds bridge_inbound exit_inbound squad
    if [ -f "$dir/removal-pending" ]; then
        if [ -n "$block_title" ]; then
            echo -e "${CYAN}${INFO}${NC} ${block_title}..."
            echo -e "${GRAY}  ${ARROW}${NC} Continuing removal of the restored node"
        fi
        return 0
    fi
    route=$(cat "$dir/route.json") || return 1
    domain=$(jq -er '.domain' <<< "$route") && ip=$(jq -er '.ip' <<< "$route") || return 1
    exit_inbound=$(read_state "$dir/exit-inbound") && bridge_inbound=$(read_state "$dir/bridge-inbound") || return 1
    if [ ! -f "$dir/removing" ] && [ ! -f "$dir/local-restored" ] &&
        [ ! -f "$dir/direct-restored" ] && [ ! -f "$BRIDGE_REMOVAL_FILE" ]; then
        can_cancel=true
    fi
    verify_exit_restoration "$dir" || return 1
    if [ "$full_removal" = true ]; then
        touch "$BRIDGE_REMOVAL_FILE" || error "Failed to save the bridge removal state"
    fi
    touch "$dir/removing" || error "Failed to save the node removal state"
    if [ ! -f "$dir/direct-restored" ]; then
        print_node_command "$domain" "$ip"
        echo
        read_input confirm "Is the previous node configuration restored? (y/n): " "$YELLOW"
        echo
        if [ "$can_cancel" = true ] && [[ "$confirm" = n || "$confirm" = N ]]; then
            rm -f -- "$dir/removing" || error "Failed to cancel node removal"
            if [ "$full_removal" = true ]; then
                rm -f -- "$BRIDGE_REMOVAL_FILE" || error "Failed to cancel bridge removal"
            fi
            echo -e "${YELLOW}${WARNING}${NC} Cancelled"
            echo
            exit 0
        fi
        [[ "$confirm" = y || "$confirm" = Y ]] || return 1
    fi
    verify_exit_restoration "$dir" || return 1
    node_uuid=$(jq -er '.uuid' "$dir/node.json") &&
        profile_uuid=$(jq -er '.profile' "$dir/node.json") &&
        inbounds=$(jq -ce '.inbounds | select(type == "array" and length > 0)' "$dir/node.json") ||
        error "Failed to read the original node profile"
    assign_profile "$node_uuid" "$profile_uuid" "$inbounds" ||
        error "Failed to restore the original node profile in the panel"
    wait_for_inbound "$node_uuid" "$(jq -r '.[0]' <<< "$inbounds")" ||
        error "The original node inbound did not become ready. Check that the node configuration is restored and run the removal again"
    check_exit_https "$domain" "$ip" true ||
        error "The restored node did not respond over direct HTTPS with HTTP/2"
    touch "$dir/direct-restored" || error "Failed to save the verified node restoration"
    echo -e "${CYAN}${INFO}${NC} ${block_title:-Restoring host in panel}..."
    restore_panel_host "$dir" || return 1
    if [ -z "$block_title" ]; then
        echo -e "${GREEN}${CHECK}${NC} Host restored"
    fi

    if [ -n "$bridge_inbound" ]; then
        for squad in $(jq -r '.[]' "$dir/squads.json"); do
            update_squad "$squad" "$bridge_inbound" remove || return 1
        done
    fi
    if [ -s "$dir/exit-profile" ] || [ -s "$dir/exit-profile.request" ]; then
        local backend_squad
        backend_squad=$(read_state "$DIR_BRIDGE/backend-squad")
        if [ -n "$exit_inbound" ] && [ -n "$backend_squad" ]; then
            update_squad "$backend_squad" "$exit_inbound" remove || return 1
        fi
        delete_object /api/config-profiles "$dir/exit-profile" || return 1
    fi
    touch "$dir/removal-pending"
}

clear_exit_state() {
    local dir="$1"
    rm -f -- "$dir"/{active,switching,node.json,host.json,squads.json,bridge-inbound,exit-inbound,local-restored,direct-restored,removing,exit-profile,exit-profile.request} &&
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
        -o -name switching -o -name local-restored \
        -o -name node.json.tmp -o -name host.json.tmp -o -name squads.json.tmp -o -name route.json.tmp \) \) \
        -print -quit) || return 1
    [ -z "$unexpected" ] || return 1
    rm -f -- "$dir"/{node.json,host.json,squads.json,switching,local-restored,node.json.tmp,host.json.tmp,squads.json.tmp,route.json.tmp} &&
        rmdir -- "$dir"
}

show_node_removed() {
    echo
    echo -e "${PURPLE}===============${NC}"
    echo -e "${GREEN}${CHECK}${NC} Node removed"
    echo -e "${PURPLE}===============${NC}"
    echo
}

remove_node() {
    local file dir selection i=1
    local directories=()
    echo
    echo -e "${PURPLE}============${NC}"
    echo -e "${WHITE}Remove Node${NC}"
    echo -e "${PURPLE}============${NC}"
    echo
    load_credentials
    echo -e "${CYAN}Configured nodes:${NC}"
    echo
    for file in "$DIR_BRIDGE"/nodes/*/route.json; do
        [ -f "$file" ] || continue
        echo -e "${WHITE}${i}.${NC} $(jq -r '.domain + " → " + .ip' "$file") (bridge IP: ${BRIDGE_IP})"
        directories+=("$(dirname "$file")")
        i=$((i + 1))
    done
    [ "${#directories[@]}" -gt 0 ] || error "No nodes configured"
    echo
    read_input selection "Select node to remove (1-${#directories[@]}): "
    echo
    [[ "$selection" =~ ^[1-9][0-9]{0,2}$ ]] && [ "$selection" -lt "$i" ] || error "Invalid selection"
    dir="${directories[$((selection - 1))]}"
    echo -e "${GREEN}Removing node${NC}"
    echo -e "${GREEN}=============${NC}"
    echo
    if [ "${#directories[@]}" -gt 1 ] && [ ! -f "$dir/active" ] &&
        [ ! -f "$dir/removing" ] && [ ! -f "$dir/removal-pending" ] &&
        [ ! -s "$dir/exit-inbound" ] && [ ! -s "$dir/bridge-inbound" ]; then
        local exit_profile
        exit_profile=$(read_panel_object_id /api/config-profiles "$dir/exit-profile") ||
            error "Failed to verify the pending exit profile"
        if [ -z "$exit_profile" ]; then
            verify_saved_host "$dir" && verify_exit_profile "$dir" ||
                error "The pending node or host has changed since setup"
            echo -e "${CYAN}${INFO}${NC} Removing pending node..."
            echo -e "${GRAY}  ${ARROW}${NC} Removing saved state for ${dir##*/}"
            rm -f -- "$DIR_BRIDGE/errors.log" ||
                error "Failed to remove the bridge error log"
            clear_exit_state "$dir" || error "Failed to remove pending node state"
            echo -e "${GREEN}${CHECK}${NC} Saved state removed"
            show_node_removed
            return
        fi
    fi
    check_pending_node_changes "$dir"
    verify_configured_bridge_hosts
    local routes profile block_title="Updating bridge"
    if [ "${#directories[@]}" -eq 1 ]; then
        verify_haproxy_removal
        block_title="Restoring node in panel"
    fi
    restore_exit "$dir" "$block_title" || error "Node restoration did not complete"
    local removed_inbound hosts bridge_tag
    removed_inbound=$(read_state "$dir/bridge-inbound") || error "Failed to read the saved bridge inbound"
    if [ -n "$removed_inbound" ]; then
        hosts=$(api_read /api/hosts) || error "Failed to fetch hosts from the panel"
        bridge_tag=$(jq -r '.inbound // empty' "$dir/route.json") || error "Failed to read the bridge route"
        check_inbound_hosts "$hosts" "$removed_inbound" "bridge inbound${bridge_tag:+ $bridge_tag}"
    fi
    routes=$(list_routes) || error "Failed to read the remaining routes"
    if [ "$routes" = '[]' ]; then
        echo -e "${GREEN}${CHECK}${NC} Node restored in panel"
        echo
        remove_bridge_services
        return
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Updating configuration"
    profile=$(update_bridge_profile "$routes") && activate_bridge_inbounds "$profile" &&
        write_bridge_nginx "$routes" ||
        error "Failed to update the remaining routes"
    echo -e "${GRAY}  ${ARROW}${NC} Reloading Nginx"
    reload_bridge_nginx || error "Failed to reload Nginx"
    echo -e "${GRAY}  ${ARROW}${NC} Checking remaining WebSocket routes through HAProxy"
    check_bridge_routes "$routes" || error "A remaining bridge WebSocket route did not respond"
    rm -f -- "$DIR_BRIDGE/nginx.pending" || error "Failed to confirm the Nginx update"
    rm -f -- "$DIR_BRIDGE/errors.log" ||
        error "Failed to remove the bridge error log"
    clear_exit_state "$dir" || error "Failed to remove the restored node state"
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
    if [ -f "$DIR_BRIDGE/ufw.was-inactive" ]; then
        ufw disable >&2 && rm -f -- "$DIR_BRIDGE/ufw.was-inactive" ||
            error "Failed to restore the previous UFW status"
    fi
    if [ -f "$DIR_BRIDGE/ssh-ufw.owned" ]; then
        ssh_ports=$(read_state "$DIR_BRIDGE/ssh-ufw.owned") || error "Failed to read the bridge SSH firewall state"
        while IFS= read -r ssh_port; do
            [[ "$ssh_port" =~ ^[0-9]+$ ]] || error "Invalid port in the bridge SSH firewall state"
            remove_ufw_rule "ufw allow $ssh_port/tcp comment 'Bridge XHTTP SSH'" allow "$ssh_port/tcp" ||
                error "Failed to remove the bridge SSH firewall rule"
        done <<< "$ssh_ports"
        rm -f -- "$DIR_BRIDGE/ssh-ufw.owned" || error "Failed to clear the bridge SSH firewall state"
    fi
    remove_owned_ufw_rule "$DIR_BRIDGE/panel-ufw.owned" \
        "ufw allow from $PANEL_IP to any port 2222 proto tcp comment 'Bridge XHTTP panel'" \
        allow from "$PANEL_IP" to any port 2222 proto tcp ||
        error "Failed to remove the bridge management firewall rule"
    remove_owned_ufw_rule "$DIR_BRIDGE/https-ufw.owned" \
        "ufw allow 443/tcp comment 'HTTPS'" allow 443/tcp ||
        error "Failed to remove the HTTPS firewall rule"
}

verify_haproxy_removal() {
    if [ ! -f "$DIR_BRIDGE/haproxy.before" ] || [ -f "$DIR_BRIDGE/haproxy.restored" ]; then
        return 0
    fi
    if [ -f "$DIR_BRIDGE/haproxy.owned" ] && ! command -v haproxy >/dev/null 2>&1; then
        return 0
    fi
    cmp -s /etc/haproxy/haproxy.cfg "$DIR_BRIDGE/haproxy.next" ||
        cmp -s /etc/haproxy/haproxy.cfg "$DIR_BRIDGE/haproxy.before" ||
        error "HAProxy configuration changed since setup"
}

verify_configured_bridge_hosts() {
    local profile routes
    profile=$(read_panel_object_id /api/config-profiles "$DIR_BRIDGE/bridge-profile") ||
        error "Failed to read the bridge profile"
    if [ -n "$profile" ]; then
        routes=$(list_routes configured) || error "Failed to read the bridge routes"
        verify_bridge_profile_hosts "$profile" "$routes" ||
            error "The hosts linked to the bridge profile have changed"
    fi
}

remove_bridge_services() {
    local profile hosts file dir conflict
    verify_haproxy_removal
    profile=$(read_panel_object_id /api/config-profiles "$DIR_BRIDGE/bridge-profile") ||
        error "Failed to read the bridge profile"
    if [ -n "$profile" ]; then
        hosts=$(api_read /api/hosts) || error "Failed to fetch hosts from the panel"
        conflict=$(jq -c --arg profile "$profile" '
            first(.[] | select(.inbound.configProfileUuid == $profile))
        ' <<< "$hosts") || error "Failed to check hosts for the bridge profile"
        if [ -n "$conflict" ]; then
            error_bound_host "$conflict" "bridge profile"
        fi
    fi
    echo -e "${GREEN}Removing bridge${NC}"
    echo -e "${GREEN}===============${NC}"
    echo
    touch "$BRIDGE_REMOVAL_FILE" || error "Failed to save the bridge removal state"
    for dir in "$DIR_BRIDGE"/nodes/*; do
        [ -d "$dir" ] && [ ! -e "$dir/route.json" ] && [ ! -f "$dir/removal-pending" ] || continue
        clear_unrouted_exit_state "$dir" || error "Failed to clear the incomplete snapshot for ${dir##*/}"
    done
    delete_object /api/nodes "$DIR_BRIDGE/bridge-node" &&
        delete_object /api/config-profiles "$DIR_BRIDGE/bridge-profile" &&
        delete_object /api/users "$DIR_BRIDGE/backend-user" &&
        delete_object /api/internal-squads "$DIR_BRIDGE/backend-squad" ||
        error "Failed to remove objects created by the bridge"

    echo -e "${CYAN}${INFO}${NC} Stopping HAProxy..."
    echo -e "${GRAY}  ${ARROW}${NC} Stopping service"
    if { [ -f "$DIR_BRIDGE/haproxy.before" ] || [ -f "$DIR_BRIDGE/haproxy.owned" ]; } &&
        [ ! -f "$DIR_BRIDGE/haproxy.restored" ]; then
        if [ -f "$DIR_BRIDGE/haproxy.owned" ] && ! command -v haproxy >/dev/null 2>&1; then
            echo -e "${GRAY}  ${ARROW}${NC} HAProxy package already removed"
        elif [ -f "$DIR_BRIDGE/haproxy.owned" ]; then
            systemctl disable --now haproxy >&2 || error "Failed to stop and disable HAProxy"
            apt-get -o DPkg::Lock::Timeout=120 purge -y haproxy >&2 || error "Failed to purge HAProxy"
        else
            haproxy -c -f "$DIR_BRIDGE/haproxy.before" >&2 &&
                replace_haproxy_config "$DIR_BRIDGE/haproxy.before" /etc/haproxy/haproxy.cfg ||
                error "Failed to restore HAProxy configuration"
            if [ -f "$DIR_BRIDGE/haproxy.active" ]; then
                reload_haproxy || error "Failed to reload HAProxy"
            else
                systemctl stop haproxy >&2 || error "Failed to stop HAProxy"
            fi
            if [ ! -f "$DIR_BRIDGE/haproxy.enabled" ]; then
                systemctl disable haproxy >&2 || error "Failed to restore HAProxy startup state"
            fi
        fi
        touch "$DIR_BRIDGE/haproxy.restored" || error "Failed to save the restored HAProxy state"
    fi
    echo -e "${GREEN}${CHECK}${NC} HAProxy configuration restored"
    echo
    echo -e "${CYAN}${INFO}${NC} Cleaning up files..."
    echo -e "${GRAY}  ${ARROW}${NC} Removing bridge files"
    if [ -f "$DIR_BRIDGE/containers.owned" ]; then
        if [ -f /opt/remnanode/docker-compose.yml ]; then
            (cd /opt/remnanode && docker compose down) >&2 || error "Failed to remove bridge containers"
        fi
        rm -f -- /opt/remnanode/docker-compose.yml "$BRIDGE_NGINX_CONF" "$BRIDGE_NGINX_CONF.tmp" /opt/remnanode/.env-node ||
            error "Failed to remove bridge files"
    elif [ -f "$DIR_BRIDGE/nginx.next" ] && [ ! -L /opt/remnanode/nginx.conf ] &&
        cmp -s "$DIR_BRIDGE/nginx.next" /opt/remnanode/nginx.conf; then
        rm -f -- /opt/remnanode/nginx.conf || error "Failed to remove the incomplete bridge Nginx configuration"
    fi
    if [ -f "$DIR_BRIDGE/renewal.owned" ]; then
        rm -f -- /etc/letsencrypt/renewal-hooks/deploy/20-remnawave-xhttp-bridge ||
            error "Failed to remove the renewal hook"
    fi
    restore_bridge_firewall
    for file in "$DIR_BRIDGE"/nodes/*/removal-pending; do
        [ -f "$file" ] || continue
        clear_exit_state "${file%/*}" || error "Failed to remove the restored node state"
    done
    rm -f -- "$DIR_BRIDGE/backend-vless" "$DIR_BRIDGE/containers" "$DIR_BRIDGE/containers.owned" \
        "$DIR_BRIDGE"/haproxy.{before,base,next,owned,active,enabled,ready,restored} "$DIR_BRIDGE"/nginx.{before,next,pending} \
        "$DIR_BRIDGE/renewal.owned" "$DIR_BRIDGE/errors.log" ||
        error "Failed to remove bridge state"
    rm -f -- "$CREDS_FILE" "$BRIDGE_REMOVAL_FILE" || error "Failed to clear the bridge removal state"
    echo -e "${GREEN}${CHECK}${NC} Files removed"
    echo
    echo -e "${PURPLE}=================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Bridge removed"
    echo -e "${PURPLE}=================${NC}"
    echo
}

remove_bridge() {
    local file dir
    local directories=()
    verify_haproxy_removal
    verify_configured_bridge_hosts
    for file in "$DIR_BRIDGE"/nodes/*/route.json; do
        [ -f "$file" ] || continue
        dir="${file%/*}"
        verify_exit_restoration "$dir" || error "Failed to verify a node before bridge removal"
        directories+=("$dir")
    done

    echo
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
        else
            restore_exit "$dir" "" true || error "Node restoration did not complete. Run Remove bridge to continue"
        fi
        echo
    done
    remove_bridge_services
}

#==================
# MAIN ENTRY POINT
#==================

main() {
    if ! { exec < /dev/tty; } 2>/dev/null; then
        error "Failed to open the terminal for input"
    fi
    check_root
    [[ "${BRIDGE_XHTTP_REF:-main}" =~ ^[a-zA-Z0-9._/-]+$ ]] || error "Invalid script ref"
    umask 077
    prepare_error_log
    exec 9>"$DIR_BRIDGE/lock" || error "Failed to open the bridge lock file"
    flock -n 9 || error "Another bridge operation is running"
    restore_bridge_nginx || error "Failed to restore the previous Nginx configuration"
    trap 'finish_bridge_run "$?"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    show_main_menu
    read_input SETUP_TYPE "Enter your choice: "

    if [ "$HAPROXY_INSTALLED" = true ]; then
        if [ -f "$BRIDGE_REMOVAL_FILE" ] && [[ "$SETUP_TYPE" != 3 && "$SETUP_TYPE" != 4 ]]; then
            echo
            error "Bridge removal is pending. Please enter 3 or 4"
        fi
        case $SETUP_TYPE in
            1) add_node ;;
            2) remove_node ;;
            3)
                load_credentials
                echo
                echo -e "${YELLOW}${WARNING}${NC} This will restore all node hosts in the panel and remove the XHTTP bridge"
                echo
                read_input confirm "Are you sure? (y/n): " "$YELLOW"
                if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
                    echo
                    echo -e "${YELLOW}${WARNING}${NC} Cancelled"
                    echo
                    exit 0
                fi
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
                echo -e "${RED}${CROSS}${NC} Invalid option. Please enter 1-4."
                echo
                exit 1
                ;;
        esac
    else
        case $SETUP_TYPE in
            1)
                echo
                echo -e "${PURPLE}=============${NC}"
                echo -e "${WHITE}Bridge Setup${NC}"
                echo -e "${PURPLE}=============${NC}"
                echo

                input_bridge_settings

                install_bridge
                ;;
            2)
                echo
                echo -e "${YELLOW}${WARNING}${NC} Exiting..."
                echo
                exit 0
                ;;
            *)
                echo
                echo -e "${RED}${CROSS}${NC} Invalid option. Please enter 1-2."
                echo
                exit 1
                ;;
        esac
    fi
}

main "$@"
exit 0
