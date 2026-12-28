#!/bin/bash

#===============================
# REMNAWAVE XHTTP YA CDN BRIDGE
#===============================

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

readonly BRIDGE_LAUNCHER_VERSION=1
readonly BRIDGE_STAGING_PATTERN='(backend-vless|name-suffix|ssh-ufw\.owned|(bridge-node|bridge-profile|backend-user|backend-squad)(\.request)?)\.tmp'
DIR_BRIDGE="/usr/local/remnawave_xhttp_ya_cdn_bridge"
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

check_bridge_https_port() {
    local listeners
    listeners=$(ss -H -ltn 'sport = :443') || error "Failed to check bridge port 443"
    [ -z "$listeners" ] || error "Bridge port 443 is already in use"
}

#=====================
# MAIN MENU FUNCTIONS
#=====================

show_main_menu() {
    echo
    echo -e "${PURPLE}==============================${NC}"
    echo -e "${WHITE}REMNAWAVE XHTTP YA CDN BRIDGE${NC}"
    echo -e "${PURPLE}==============================${NC}"
    echo
    echo -e "${CYAN}Please select an option:${NC}"
    echo
    if [ "$BRIDGE_CONFIGURED" = true ]; then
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
        error "Failed to read input"
    fi
    if [ "$hide_input" = true ]; then
        echo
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
    read_input API_TOKEN "API token (e.g., eyJhbGciOi...): "
    while [[ -z "$API_TOKEN" ]]; do
        echo
        echo -e "${RED}${CROSS}${NC} API token cannot be empty!"
        echo
        read_input API_TOKEN "API token (e.g., eyJhbGciOi...): "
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
    NODE_DOMAIN="${NODE_DOMAIN,,}"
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
        echo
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
            ufw allow from "$PANEL_IP" to any port 2222 proto tcp comment 'Bridge XHTTP YA CDN panel' >&2 ||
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
            ufw allow "$ssh_port/tcp" comment 'Bridge XHTTP YA CDN SSH' >&2 ||
                error "Failed to allow SSH before enabling UFW"
        done <<< "$ssh_ports"
        touch "$DIR_BRIDGE/ufw.was-inactive" && ufw --force enable >&2 || error "Failed to enable UFW"
    fi
}

save_credentials() {
    local candidate
    candidate=$(mktemp "$DIR_BRIDGE/.bridge.conf.XXXXXX") || return 1
    if ! printf 'PANEL_DOMAIN=%q\nAPI_TOKEN=%q\nPANEL_IP=%q\nBRIDGE_IP=%q\n' \
        "$PANEL_DOMAIN" "$API_TOKEN" "$PANEL_IP" "$BRIDGE_IP" > "$candidate" ||
        ! chmod 600 "$candidate" || ! mv -fT -- "$candidate" "$CREDS_FILE"; then
        rm -f -- "$candidate"
        return 1
    fi
}

load_credentials() {
    [ -f "$CREDS_FILE" ] && [ ! -L "$CREDS_FILE" ] && [ -s "$CREDS_FILE" ] ||
        error "Invalid bridge credentials file. Restore $CREDS_FILE"
    unset PANEL_DOMAIN API_TOKEN PANEL_IP BRIDGE_IP
    source "$CREDS_FILE" || error "Failed to read bridge credentials. Restore $CREDS_FILE"
    validate_domain "${PANEL_DOMAIN:-}" && validate_ip "${PANEL_IP:-}" && validate_ip "${BRIDGE_IP:-}" &&
        [[ "${API_TOKEN:-}" = *[![:space:]]* && "$API_TOKEN" != *[[:cntrl:]]* ]] ||
        error "Invalid saved bridge credentials. Restore $CREDS_FILE"
    PANEL_URL="https://$PANEL_DOMAIN"
}

check_exit_setup_state() {
    local dir="$DIR_BRIDGE/nodes/$NODE_DOMAIN"

    [ "$NODE_IP" != "$BRIDGE_IP" ] || error "The bridge and exit must have different IP addresses"
    [ ! -f "$dir/removing" ] && [ ! -f "$dir/direct-restored" ] && [ ! -f "$dir/removal-pending" ] ||
        error "Finish removing this node before adding it again"
    [ ! -f "$dir/active" ] || error "Node domain $NODE_DOMAIN is already configured"
}

input_bridge_settings() {
    local response
    [ ! -e /opt/remnanode/docker-compose.yml ] && [ ! -e /opt/remnanode/.env-node ] &&
        [ ! -e /opt/remnanode/nginx.conf ] &&
        [ ! -e /etc/letsencrypt/renewal-hooks/deploy/20-remnawave-xhttp-ya-cdn-bridge ] ||
        error "An existing Remnawave node or renewal hook is already configured on this server"
    check_bridge_https_port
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

    rm -f -- "$BRIDGE_REMOVAL_FILE" || error "Failed to clear the previous bridge removal state"
    save_credentials || error "Failed to save bridge credentials"
}


#======================
# BRIDGE CONFIGURATION
#======================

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
        --rawfile user "$DIR_BRIDGE/backend-vless" '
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
    local route_rows domain port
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
    listen 443 ssl;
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

    read_input CERT_EMAIL "Cloudflare Email: "
    while [ -z "$CERT_EMAIL" ]; do
        echo
        echo -e "${RED}${CROSS}${NC} Cloudflare Email cannot be empty!"
        echo
        read_input CERT_EMAIL "Cloudflare Email: "
    done
    local api_key
    read_input api_key "Cloudflare API Key: " "$CYAN" true
    while [ -z "$api_key" ]; do
        echo
        echo -e "${RED}${CROSS}${NC} Cloudflare API Key cannot be empty!"
        echo
        read_input api_key "Cloudflare API Key: " "$CYAN" true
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
        touch "$DIR_BRIDGE/renewal.owned" || return 1
    cat > /etc/letsencrypt/renewal-hooks/deploy/20-remnawave-xhttp-ya-cdn-bridge <<EOF || return 1
#!/bin/bash

domain=\${RENEWED_LINEAGE##*/}
[[ "\$domain" == cdn.* ]] && [ -f "$DIR_BRIDGE/nodes/\${domain#cdn.}/route.json" ] || exit 0
cd /opt/remnanode &&
    docker compose exec -T remnawave-nginx nginx -t &&
    docker compose exec -T remnawave-nginx nginx -s reload
EOF
    chmod 750 /etc/letsencrypt/renewal-hooks/deploy/20-remnawave-xhttp-ya-cdn-bridge
}

snapshot_exit() {
    local dir="$1"
    local nodes hosts node host squads count name inbound_uuid profile_uuid
    nodes=$(api_read /api/nodes) && hosts=$(api_read /api/hosts) &&
        squads=$(api_read /api/internal-squads) || error "Failed to fetch node, hosts or squads"
    nodes=$(jq -ce --arg domain "$NODE_DOMAIN" 'arrays | map(select(.address == $domain))' <<< "$nodes") ||
        error "Failed to match nodes by panel address"
    count=$(jq -er 'length' <<< "$nodes") || error "Failed to count matching nodes"
    [ "$count" -eq 1 ] || error "Expected one node with panel address $NODE_DOMAIN, found $count"
    node=$(jq -ce '.[0]' <<< "$nodes") && name=$(jq -er '.name | strings | select(length > 0)' <<< "$node") ||
        error "Could not read the node name for $NODE_DOMAIN"
    [[ "$name" =~ ^CDN-[1-9][0-9]*$ ]] || error "Node $name has the wrong name for Yandex CDN setup: expected CDN-N"
    jq -e '.isConnected == true' <<< "$node" > /dev/null || error "Node $name is not connected to the panel"
    jq -e '.configProfile.activeInbounds | arrays | length == 1' <<< "$node" > /dev/null ||
        error "Node $name must have exactly one active inbound"
    jq -e '.configProfile.activeInbounds[0].tag == ("YA-" + .name)' <<< "$node" > /dev/null ||
        error "Node $name must use inbound tag YA-$name"
    jq -e '.configProfile.activeInbounds[0].port == (9999 + (.name[4:] | tonumber))' <<< "$node" > /dev/null ||
        error "Node $name has the wrong Yandex CDN inbound port"
    inbound_uuid=$(jq -er '.configProfile.activeInbounds[0].uuid' <<< "$node") &&
        profile_uuid=$(jq -er '.configProfile.activeConfigProfileUuid' <<< "$node") ||
        error "Original CDN inbound not found"
    host=$(jq -ce --arg inbound "$inbound_uuid" --arg profile "$profile_uuid" --arg cdn "cdn.$NODE_DOMAIN" '
        [.[] | select(.inbound.configProfileInboundUuid == $inbound)] |
        select(length == 1) | .[0] |
        select(.inbound.configProfileUuid == $profile and .port == 443 and .securityLayer == "TLS") |
        select(.sni == $cdn and .host == $cdn and .path == "/api/v1/stream") |
        select(.xhttpExtraParams.mode == "packet-up" and .xhttpExtraParams.path == .path) |
        select(.mapper == null or .mapper == {})
    ' <<< "$hosts") || error "Expected one matching Yandex CDN host"
    validate_ip "$(jq -r '.address' <<< "$host")" || error "Invalid CDN IP address"
    check_cdn_dependencies "$hosts" "$nodes" "$(jq -r '.uuid' <<< "$host")" "$inbound_uuid" \
        "$(jq -r '.uuid' <<< "$node")" || error "Another host or node uses the CDN inbound"
    local access
    access=$(jq -ce --arg inbound "$inbound_uuid" \
        '[.internalSquads[] | select(any(.inbounds[]; .uuid == $inbound)) | .uuid] | select(length > 0)' <<< "$squads") ||
        error "The direct host inbound has no user squad"
    mkdir -p "$dir" &&
        state_file "$dir/host.json" "$(jq -c '{uuid,inbound,address,port,path,sni,host,alpn,securityLayer,xhttpExtraParams,overrideSniFromAddress,keepSniBlank}' <<< "$host")" &&
        state_file "$dir/squads.json" "$access" &&
        state_file "$dir/node.json" "$(jq -c --arg ip "$NODE_IP" '{uuid,name,ip:$ip,address,tag:.configProfile.activeInbounds[0].tag,port:.configProfile.activeInbounds[0].port,profile:.configProfile.activeConfigProfileUuid,inbounds:[.configProfile.activeInbounds[].uuid]}' <<< "$node")" ||
        error "Failed to save node state"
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
    local file="$DIR_BRIDGE/name-suffix"
    local object
    BRIDGE_NAME_SUFFIX=""
    if [ -e "$file" ]; then
        BRIDGE_NAME_SUFFIX=$(read_state "$file") &&
            [[ "$BRIDGE_NAME_SUFFIX" =~ ^-[0-9]+-[0-9]+-[0-9]+-[0-9]+$ ]]
        return $?
    fi

    for object in backend-squad backend-user bridge-profile bridge-node; do
        if [ -s "$DIR_BRIDGE/$object" ] || [ -s "$DIR_BRIDGE/$object.request" ]; then
            return 0
        fi
    done
    validate_ip "$BRIDGE_IP" || return 1
    BRIDGE_NAME_SUFFIX="-${BRIDGE_IP//./-}"
    state_file "$file" "$BRIDGE_NAME_SUFFIX"
}

ensure_backend_user() {
    local inbound_uuid="$1"
    local squad_name="Bridge-Ya-CDN${BRIDGE_NAME_SUFFIX}"
    local username="bridge_ya_cdn${BRIDGE_NAME_SUFFIX}"
    local body squad user_id user

    body=$(jq -cn --arg name "$squad_name" --arg inbound "$inbound_uuid" '{name:$name,inbounds:[$inbound]}') || return 1
    create_object "$DIR_BRIDGE/backend-squad" /api/internal-squads "$body" || return 1
    squad=$(read_state "$DIR_BRIDGE/backend-squad")
    update_squad "$squad" "$inbound_uuid" add || return 1

    body=$(jq -cn --arg username "$username" --arg squad "$squad" \
        '{username:$username,expireAt:"2099-12-31T23:59:59Z",status:"ACTIVE",trafficLimitBytes:0,activeInternalSquads:[$squad]}') || return 1
    create_object "$DIR_BRIDGE/backend-user" /api/users "$body" || return 1
    user_id=$(read_state "$DIR_BRIDGE/backend-user") && [ -n "$user_id" ] || return 1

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
    config=$(generate_bridge_config "$routes") || return 1
    profile=$(read_state "$DIR_BRIDGE/bridge-profile")
    if [ -n "$profile" ]; then
        verify_bridge_profile_hosts "$profile" "$routes" || error "The hosts linked to the bridge profile have changed"
        current=$(api_read "/api/config-profiles/$profile") || return 1
        if printf '%s\n' "$current" "$config" | jq -se '.[0].config == .[1]' > /dev/null; then
            printf '%s\n' "$current"
            return 0
        fi
        body=$(jq -c --arg uuid "$profile" '{uuid:$uuid,config:.}' <<< "$config") || return 1
        api_write PATCH /api/config-profiles "$body"
    else
        body=$(jq -c --arg name "Bridge-Ya-CDN${BRIDGE_NAME_SUFFIX}" '{name:$name,config:.}' <<< "$config") || return 1
        create_object "$DIR_BRIDGE/bridge-profile" /api/config-profiles "$body" || return 1
        api_read "/api/config-profiles/$(read_state "$DIR_BRIDGE/bridge-profile")"
    fi
}

ensure_bridge_node() {
    local profile="$1"
    local uuid inbounds body
    local name="RU-Bridge-Ya-CDN"
    [ ! -s "$DIR_BRIDGE/bridge-node" ] || return 0
    if [ -n "$BRIDGE_NAME_SUFFIX" ]; then
        name="RU-Bridge-YA${BRIDGE_NAME_SUFFIX}"
    fi
    uuid=$(jq -er '.uuid' <<< "$profile") && inbounds=$(jq -ce '[.inbounds[].uuid] | select(length > 0)' <<< "$profile") || return 1
    body=$(jq -cn \
        --arg name "$name" --arg address "$BRIDGE_IP" --arg uuid "$uuid" --argjson inbounds "$inbounds" '
        {name:$name,address:$address,port:2222,countryCode:"RU",
         configProfile:{activeConfigProfileUuid:$uuid,activeInbounds:$inbounds}}
    ') || return 1
    create_object "$DIR_BRIDGE/bridge-node" /api/nodes "$body"
}

activate_bridge_inbounds() {
    local profile="$1"
    local uuid inbounds node_uuid
    uuid=$(jq -er '.uuid' <<< "$profile") && inbounds=$(jq -ce '[.inbounds[].uuid] | select(length > 0)' <<< "$profile") || return 1
    node_uuid=$(read_state "$DIR_BRIDGE/bridge-node") && [ -n "$node_uuid" ] || return 1
    assign_profile "$node_uuid" "$uuid" "$inbounds"
}

build_bridge_host() {
    local dir="$1"
    local inbound_uuid="$2"
    local profile
    profile=$(read_state "$DIR_BRIDGE/bridge-profile") && [ -n "$profile" ] || return 1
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
        node_uuid=$(jq -er '.uuid' "$dir/node.json") || error "Failed to read the saved CDN node and host"
    hosts=$(api_read /api/hosts) && nodes=$(api_read /api/nodes) || error "Failed to fetch nodes and hosts from the panel"
    check_cdn_dependencies "$hosts" "$nodes" "$host_uuid" "$original_inbound" "$node_uuid" ||
        error "Another host or node may depend on the original CDN inbound"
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
    ' "$dir/host.json") || error "The saved host is not a Yandex CDN host"
    uuid=$(jq -er '.uuid | select(type == "string" and length > 0)' <<< "$original") ||
        error "Saved host UUID not found"
    current=$(api_read "/api/hosts/$uuid") || error "Failed to verify the current host in the panel"
    inbound_uuid=$(read_state "$dir/bridge-inbound") || return 1
    if [ -n "$inbound_uuid" ] && [ -s "$DIR_BRIDGE/bridge-profile" ]; then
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
    ' <<< "$current" > /dev/null || error "The saved CDN host has changed"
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

update_panel_host() {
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

restore_panel_host() {
    local dir="$1"
    local host
    verify_saved_host "$dir" || return 1
    host=$(jq -ce '{uuid,inbound:(.inbound | {configProfileUuid,configProfileInboundUuid})}' "$dir/host.json") ||
        return 1
    echo -e "${GRAY}  ${ARROW}${NC} Restoring the original inbound for cdn.${dir##*/}"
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
    read_input confirm "Does XHTTP work through the new origin? (y/n): " "$YELLOW"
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
    local running_services=""

    if [ -f "$DIR_BRIDGE/containers.owned" ] && [ -f /opt/remnanode/docker-compose.yml ]; then
        running_services=$(cd /opt/remnanode && docker compose ps --status running --services) ||
            error "Failed to check bridge services"
    fi
    if ! grep -Fxq remnawave-nginx <<< "$running_services"; then
        check_bridge_https_port
    fi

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
    verify_original_inbound "$dir"
    verify_original_access "$dir" || error "The original CDN profile or squad access has changed"
    echo -e "${GRAY}  ${ARROW}${NC} Preparing the XHTTP exit profile"
    exit_inbound=$(ensure_exit_profile "$dir") || error "Failed to prepare the exit profile"
    state_file "$dir/exit-inbound" "$exit_inbound" || error "Failed to save the exit inbound"
    load_bridge_name_suffix || error "Failed to load the bridge name suffix"
    service_uuid=$(ensure_backend_user "$exit_inbound") || error "Failed to prepare the bridge backend user"
    state_file "$DIR_BRIDGE/backend-vless" "$service_uuid" || error "Failed to save the backend user"
    routes=$(list_routes "$dir") && profile=$(update_bridge_profile "$routes") &&
        ensure_bridge_node "$profile" || error "Failed to prepare the bridge node in the panel"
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
    fi
    if [ ! -f "$DIR_BRIDGE/containers" ] || ! grep -Fxq remnanode <<< "$running_services" ||
        ! grep -Fxq remnawave-nginx <<< "$running_services"; then
        echo -e "${GRAY}  ${ARROW}${NC} Starting bridge services"
        (cd /opt/remnanode && docker compose config -q && docker compose up -d) >&2 ||
            error "Failed to start bridge services"
        touch "$DIR_BRIDGE/containers" || error "Failed to save bridge service state"
    fi
    activate_bridge_inbounds "$profile" || error "Failed to activate the bridge inbounds"
    if grep -Fxq remnawave-nginx <<< "$running_services"; then
        echo -e "${GRAY}  ${ARROW}${NC} Reloading Nginx"
        reload_bridge_nginx || error "Failed to reload Nginx"
    fi
    wait_for_inbound "$(read_state "$DIR_BRIDGE/bridge-node")" "$bridge_inbound" ||
        error "The panel cannot reach the bridge inbound"
    echo -e "${GRAY}  ${ARROW}${NC} Checking Nginx HTTPS and XHTTP listeners"
    check_bridge_routes "$routes" || error "The bridge XHTTP check failed"
    rm -f -- "$DIR_BRIDGE/nginx.pending" || error "Failed to confirm the Nginx update"

    echo -e "${GREEN}${CHECK}${NC} XHTTP bridge prepared"

    echo
    node_uuid=$(jq -er '.uuid' "$dir/node.json") || error "Saved node UUID not found"
    verify_original_inbound "$dir"
    verify_saved_host "$dir" && verify_exit_profile "$dir" ||
        error "The exit node or profile has changed since setup"
    verify_original_access "$dir" || error "The original CDN profile or user squad access has changed for $NODE_DOMAIN"
    touch "$dir/switching" || error "Failed to save the node switch state"
    print_node_command "$NODE_DOMAIN" "$NODE_IP" "$BRIDGE_IP"
    echo
    read_input confirm "Is the node configuration applied? (y/n): " "$YELLOW"
    echo
    [[ "$confirm" = y || "$confirm" = Y ]] ||
        error "Node setup is pending. Run Add node to continue or Remove node to restore direct access"

    verify_exit_profile "$dir" || error "The exit node or profile has changed since setup"
    echo -e "${CYAN}${INFO}${NC} Switching node to the exit profile..."
    echo -e "${GRAY}  ${ARROW}${NC} Activating the exit profile"
    assign_profile "$node_uuid" "$(read_state "$dir/exit-profile")" "$(jq -cn --arg id "$exit_inbound" '[$id]')" &&
        wait_for_inbound "$node_uuid" "$exit_inbound" || error "Failed to activate the exit profile"
    echo -e "${GREEN}${CHECK}${NC} Exit profile activated"
    echo

    echo -e "${CYAN}${INFO}${NC} Checking XHTTP connection..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking HTTPS on the node"
    check_exit_https "$NODE_DOMAIN" "$NODE_IP" ||
        error "The bridge cannot reach the exit over HTTP/2 with a valid certificate. Run Add node to retry or Remove node to restore direct access"
    echo -e "${GRAY}  ${ARROW}${NC} Checking XHTTP traffic through the exit"
    check_xhttp_exit "$(jq -sc '.' "$dir/route.json")" ||
        error "XHTTP traffic check failed. Run Add node to retry or Remove node to restore direct access"
    echo -e "${GREEN}${CHECK}${NC} XHTTP connection to the exit verified"

    echo
    update_panel_host "$dir" "$bridge_inbound" || error "Failed to publish the bridge host"
    echo
    confirm_cdn_origin "$dir" "$BRIDGE_IP" true ||
        error "CDN setup is pending. Run Add node to continue or Remove node to restore direct access"
    echo -e "${GRAY}  ${ARROW}${NC} Saving active route"
    touch "$dir/active" || error "Failed to save the active bridge route"
    echo -e "${GREEN}${CHECK}${NC} XHTTP bridge activated"
}

install_bridge() {
    check_bridge_https_port
    input_cloudflare_credentials || error "Failed to read Cloudflare credentials"

    echo
    echo -e "${GREEN}Installing packages${NC}"
    echo -e "${GREEN}===================${NC}"
    echo
    install_system_packages
    configure_certificate || error "Failed to prepare the bridge certificate"
    configure_renewal || error "Failed to configure certificate renewal"
    touch "$DIR_BRIDGE/bridge.ready" || error "Failed to save bridge preparation state"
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
    if [ ! -f "$DIR_BRIDGE/bridge.ready" ]; then
        install_bridge
        return
    fi
    input_cloudflare_credentials || error "Failed to read Cloudflare credentials"
    configure_certificate || error "Failed to prepare the bridge certificate"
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
    verify_original_inbound "$dir"
    verify_original_access "$dir" ||
        error "The original CDN profile or user squad access has changed for ${dir##*/}"
    if [ -n "$exit_inbound" ] || [ -n "$bridge_inbound" ]; then
        hosts=$(api_read /api/hosts) || error "Failed to fetch hosts from the panel"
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
        [ ! -f "$dir/direct-restored" ] && [ ! -f "$BRIDGE_REMOVAL_FILE" ]; then
        can_cancel=true
    fi
    verify_exit_restoration "$dir" || return 1
    if [ "$full_removal" = true ]; then
        touch "$BRIDGE_REMOVAL_FILE" || error "Failed to save the bridge removal state"
    fi
    touch "$dir/removing" || error "Failed to save the node removal state"
    if [ -f "$dir/switching" ] && [ ! -f "$dir/direct-restored" ]; then
        print_node_command "$domain" "$ip"
        echo
        read_input confirm "Is the previous node configuration restored? (y/n): " "$YELLOW"
        echo
        if [ "$can_cancel" = true ] && [[ "$confirm" = n || "$confirm" = N ]]; then
            rm -f -- "$dir/removing" || error "Failed to cancel node removal"
            if [ "$full_removal" = true ]; then
                rm -f -- "$BRIDGE_REMOVAL_FILE" || error "Failed to cancel bridge removal"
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
        error "Failed to read the original node profile"

    echo -e "${CYAN}${INFO}${NC} Restoring node in panel..."
    echo -e "${GRAY}  ${ARROW}${NC} Restoring the original node profile"
    assign_profile "$node_uuid" "$profile_uuid" "$inbounds" ||
        error "Failed to restore the original node profile in the panel"
    wait_for_inbound "$node_uuid" "$(jq -r '.[0]' <<< "$inbounds")" ||
        error "The original node inbound did not become ready. Check that the node configuration is restored and run the removal again"
    check_exit_https "$domain" "$ip" true ||
        error "The restored node did not respond over direct HTTPS with HTTP/2"
    touch "$dir/direct-restored" || error "Failed to save the verified node restoration"
    if [ -f "$dir/switching" ]; then
        restore_panel_host "$dir" || return 1
    fi
    echo -e "${GREEN}${CHECK}${NC} Node restored in panel"
    echo

    if [ -f "$dir/switching" ]; then
        confirm_cdn_origin "$dir" "$ip" || error "Direct CDN access is unconfirmed. Restore the origin and retry removal"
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
        echo -e "${WHITE}${i}.${NC} $(jq -r '.domain + " → " + .ip' "$file") ${GRAY}(bridge IP: ${BRIDGE_IP})${NC}"
        directories+=("$(dirname "$file")")
        i=$((i + 1))
    done
    [ "${#directories[@]}" -gt 0 ] || error "No nodes configured"
    echo
    read_input selection "Select node to remove (1-${#directories[@]}): "
    echo
    [[ "$selection" =~ ^[1-9][0-9]{0,2}$ ]] && [ "$selection" -lt "$i" ] || error "Invalid selection"
    dir="${directories[$((selection - 1))]}"
    if [ "${#directories[@]}" -eq 1 ]; then
        echo -e "${YELLOW}${WARNING}${NC} This will restore direct CDN access for ${dir##*/} and remove the bridge"
    else
        echo -e "${YELLOW}${WARNING}${NC} This will restore direct CDN access for ${dir##*/} and remove its bridge route"
    fi
    echo
    local confirm
    read_input confirm "Are you sure? (y/n): " "$YELLOW"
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
    local routes profile
    restore_exit "$dir" || error "Node restoration did not complete"
    local removed_inbound hosts bridge_tag
    removed_inbound=$(read_state "$dir/bridge-inbound") || error "Failed to read the saved bridge inbound"
    if [ -n "$removed_inbound" ]; then
        hosts=$(api_read /api/hosts) || error "Failed to fetch hosts from the panel"
        bridge_tag=$(jq -r '.inbound // empty' "$dir/route.json") || error "Failed to read the bridge route"
        check_inbound_hosts "$hosts" "$removed_inbound" "bridge inbound${bridge_tag:+ $bridge_tag}"
    fi
    routes=$(list_routes) || error "Failed to read the remaining routes"
    if [ "$routes" = '[]' ]; then
        remove_bridge_services
        return
    fi

    echo -e "${CYAN}${INFO}${NC} Updating bridge..."
    echo -e "${GRAY}  ${ARROW}${NC} Updating configuration"
    profile=$(update_bridge_profile "$routes") && activate_bridge_inbounds "$profile" &&
        write_bridge_nginx "$routes" ||
        error "Failed to update the remaining routes"
    echo -e "${GRAY}  ${ARROW}${NC} Reloading Nginx"
    reload_bridge_nginx || error "Failed to reload Nginx"
    echo -e "${GRAY}  ${ARROW}${NC} Checking remaining HTTPS and XHTTP listeners"
    check_bridge_routes "$routes" || error "A remaining bridge XHTTP route did not respond"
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
            remove_ufw_rule "ufw allow $ssh_port/tcp comment 'Bridge XHTTP YA CDN SSH'" allow "$ssh_port/tcp" ||
                error "Failed to remove the bridge SSH firewall rule"
        done <<< "$ssh_ports"
        rm -f -- "$DIR_BRIDGE/ssh-ufw.owned" || error "Failed to clear the bridge SSH firewall state"
    fi
    remove_owned_ufw_rule "$DIR_BRIDGE/panel-ufw.owned" \
        "ufw allow from $PANEL_IP to any port 2222 proto tcp comment 'Bridge XHTTP YA CDN panel'" \
        allow from "$PANEL_IP" to any port 2222 proto tcp ||
        error "Failed to remove the bridge management firewall rule"
    remove_owned_ufw_rule "$DIR_BRIDGE/https-ufw.owned" \
        "ufw allow 443/tcp comment 'HTTPS'" allow 443/tcp ||
        error "Failed to remove the HTTPS firewall rule"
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

remove_staged_bridge_state() {
    find "$DIR_BRIDGE" -regextype posix-extended -maxdepth 1 -type f \
        \( -regex "$DIR_BRIDGE/$BRIDGE_STAGING_PATTERN" -o -name '.bridge.conf.??????' \) -delete
}

remove_bridge_services() {
    local profile hosts file dir conflict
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
        rm -f -- /etc/letsencrypt/renewal-hooks/deploy/20-remnawave-xhttp-ya-cdn-bridge ||
            error "Failed to remove the renewal hook"
    fi
    restore_bridge_firewall
    for file in "$DIR_BRIDGE"/nodes/*/removal-pending; do
        [ -f "$file" ] || continue
        clear_exit_state "${file%/*}" || error "Failed to remove the restored node state"
    done
    rm -f -- "$DIR_BRIDGE/backend-vless" "$DIR_BRIDGE/name-suffix" "$DIR_BRIDGE/containers" "$DIR_BRIDGE/containers.owned" \
        "$DIR_BRIDGE/bridge.ready" "$DIR_BRIDGE"/nginx.{before,next,pending} \
        "$DIR_BRIDGE/renewal.owned" "$DIR_BRIDGE/errors.log" ||
        error "Failed to remove bridge state"
    remove_staged_bridge_state || error "Failed to remove staged bridge state"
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
            echo
        else
            restore_exit "$dir" true || error "Node restoration did not complete. Run Remove bridge to continue"
        fi
    done
    remove_bridge_services
}

find_bridge_state() {
    local renewal_hook=/etc/letsencrypt/renewal-hooks/deploy/20-remnawave-xhttp-ya-cdn-bridge
    if [ -e "$renewal_hook" ] || [ -L "$renewal_hook" ]; then
        printf '%s\n' "$renewal_hook"
        return
    fi
    find "$DIR_BRIDGE" -regextype posix-extended -mindepth 1 ! \( \
        -type d -path "$DIR_BRIDGE/nodes" -o \
        -type f \( -path "$BRIDGE_REMOVAL_FILE" -o -path "$DIR_BRIDGE/lock" -o \
        -path "$DIR_BRIDGE/.command-output.??????" -o -path "$DIR_BRIDGE/errors.log" -o \
        -regex "$DIR_BRIDGE/$BRIDGE_STAGING_PATTERN" -o \
        -path "$DIR_BRIDGE/.bridge.conf.??????" -o \( -path "$CREDS_FILE" -size 0 \) \) \
        \) -print -quit
}

finish_interrupted_bridge_removal() {
    local remaining_state file
    remaining_state=$(find_bridge_state) || error "Failed to check bridge removal state"
    for file in /opt/remnanode/{docker-compose.yml,.env-node} "$BRIDGE_NGINX_CONF" "$BRIDGE_NGINX_CONF.tmp"; do
        if [ -e "$file" ] || [ -L "$file" ]; then
            remaining_state="$file"
            break
        fi
    done
    [ -z "$remaining_state" ] || error "Bridge credentials are missing. Restore $CREDS_FILE before retrying removal"
    remove_staged_bridge_state || error "Failed to remove staged bridge state"
    rm -f -- "$BRIDGE_REMOVAL_FILE" || error "Failed to clear the bridge removal state"
    echo
    echo -e "${GREEN}${CHECK}${NC} Bridge removal completed"
    echo
}

setup_bridge() {
    echo
    echo -e "${PURPLE}=============${NC}"
    echo -e "${WHITE}Bridge Setup${NC}"
    echo -e "${PURPLE}=============${NC}"
    echo

    input_bridge_settings
    install_bridge
}

#==================
# MAIN ENTRY POINT
#==================

main() {
    local mode="${1:-}"
    local standard_dir="/usr/local/remnawave_bridge"
    local lock_fd remaining_state
    case "$mode" in
        --setup|--manage)
            [ "${2:-}" = "$BRIDGE_LAUNCHER_VERSION" ] || error "Incompatible bridge launcher"
            ;;
        '')
            ;;
        *)
            error "Invalid bridge mode"
            ;;
    esac

    if ! { exec < /dev/tty; } 2>/dev/null; then
        error "Failed to open the terminal for input"
    fi
    check_root
    umask 077
    exec {lock_fd}> /run/rm-files-bridge.lock || error "Failed to open bridge lock file"
    flock -n "$lock_fd" || error "Another bridge operation is running"
    if [ -e "$standard_dir/bridge.state" ] || [ -e "$standard_dir/nodes.conf" ] ||
        [ -e "$standard_dir/nodes.conf.pending" ]; then
        error "A standard bridge has saved state on this server"
    fi

    [ ! -L "$DIR_BRIDGE" ] || error "Invalid bridge directory"
    mkdir -p "$DIR_BRIDGE/nodes" 2>/dev/null || error "Failed to create bridge directory"
    exec 9>"$DIR_BRIDGE/lock" || error "Failed to open the bridge lock file"
    flock -n 9 || error "Another bridge operation is running"

    if [ -L "$CREDS_FILE" ] || { [ -e "$CREDS_FILE" ] && [ ! -f "$CREDS_FILE" ]; }; then
        error "Invalid bridge credentials file. Restore $CREDS_FILE"
    fi
    if [ -L "$BRIDGE_REMOVAL_FILE" ] || { [ -e "$BRIDGE_REMOVAL_FILE" ] && [ ! -f "$BRIDGE_REMOVAL_FILE" ]; }; then
        error "Invalid bridge removal state"
    fi
    BRIDGE_CONFIGURED=false
    if [ -s "$CREDS_FILE" ]; then
        BRIDGE_CONFIGURED=true
    elif [ -f "$BRIDGE_REMOVAL_FILE" ]; then
        finish_interrupted_bridge_removal
        return
    else
        remaining_state=$(find_bridge_state) || error "Failed to check bridge state"
        [ -z "$remaining_state" ] || error "Bridge state remains. Restore $CREDS_FILE to manage it"
    fi

    case "$mode" in
        --setup)
            [ "$BRIDGE_CONFIGURED" = false ] || error "The Yandex CDN bridge is already configured"
            ;;
        --manage)
            [ "$BRIDGE_CONFIGURED" = true ] || error "Bridge configuration not found"
            ;;
    esac

    prepare_error_log
    restore_bridge_nginx || error "Failed to restore the previous Nginx configuration"
    trap 'finish_bridge_run "$?"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    if [ "$mode" = --setup ]; then
        setup_bridge
        return
    fi

    show_main_menu
    read_input SETUP_TYPE "Enter your choice: "

    if [ "$BRIDGE_CONFIGURED" = true ]; then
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
                    echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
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
                echo -e "${RED}${CROSS}${NC} Invalid option. Please select an option from the menu."
                echo
                exit 1
                ;;
        esac
    else
        case $SETUP_TYPE in
            1) setup_bridge ;;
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
exit 0
