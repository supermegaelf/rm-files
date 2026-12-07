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

DIR_BRIDGE="/usr/local/remnawave_xhttp_bridge"
CREDS_FILE="$DIR_BRIDGE/bridge.conf"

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

log_entry() {
    mkdir -p "$DIR_BRIDGE/nodes" || error "Failed to create bridge directory"
    LOGFILE="$DIR_BRIDGE/rm-bridge-setup.log"
    exec > >(tee -a "$LOGFILE") 2>&1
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
    echo -e "${PURPLE}=================${NC}"
    echo -e "${WHITE}REMNAWAVE BRIDGE${NC}"
    echo -e "${PURPLE}=================${NC}"
    echo
    echo -e "${CYAN}Please select an option:${NC}"
    echo
    if [ "$HAPROXY_INSTALLED" = true ]; then
        echo -e "${GREEN}1.${NC} Add node"
        echo -e "${RED}2.${NC} Remove node"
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
    if ! IFS= read -r -e -p "$prompt" input_value; then
        echo
        echo -e "${RED}${CROSS}${NC} Failed to read input"
        exit 1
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
} > /dev/tty 2>&1

input_node_domain() {
    read_input NODE_DOMAIN "Node self-steal domain (e.g., example.com): "
    while [[ -z "$NODE_DOMAIN" ]] || ! validate_domain "$NODE_DOMAIN"; do
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
        echo
        read_input NODE_DOMAIN "Node selfsteal domain: "
    done
}

get_bridge_ip() {
    BRIDGE_IP=$(curl -4 -fsS --connect-timeout 5 --max-time 10 https://api.ipify.org)
    if ! validate_ip "$BRIDGE_IP"; then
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
    apt-get update -y > /dev/null 2>&1 || error "Failed to update package list"
    echo -e "${GRAY}  ${ARROW}${NC} Installing essential packages"
    apt-get install -y ca-certificates curl jq ufw certbot python3-certbot-dns-cloudflare \
        > /dev/null 2>&1 || error "Failed to install required packages"
    if [ ! -f "$DIR_BRIDGE/haproxy.before" ] && ! command -v haproxy >/dev/null 2>&1; then
        touch "$DIR_BRIDGE/haproxy.owned" || error "Failed to record HAProxy state"
        apt-get install -y haproxy > /dev/null 2>&1 || error "Failed to install HAProxy"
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
            apt-get update > /dev/null 2>&1 &&
            apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin > /dev/null 2>&1 ||
            error "Failed to install Docker"
    fi
    systemctl enable --now docker > /dev/null 2>&1 && docker compose version > /dev/null ||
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
        cp -p "$HAPROXY_CONF" "$DIR_BRIDGE/haproxy.before" || error "Failed to save HAProxy configuration"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Configuring UFW firewall"
    configure_bridge_firewall
    echo -e "${GREEN}${CHECK}${NC} System packages configured"
}

configure_bridge_firewall() {
    local status rules
    status=$(LC_ALL=C ufw status) || error "Failed to check UFW"
    rules=$(LC_ALL=C ufw show added) || error "Failed to read UFW rules"
    if ! grep -Eq '^ufw allow 443/tcp([[:space:]]|$)' <<< "$rules"; then
        touch "$DIR_BRIDGE/https-ufw.owned" && ufw allow 443/tcp comment 'HTTPS' > /dev/null ||
            error "Failed to allow the bridge HTTPS port"
    fi
    if ! grep -Fq "from $PANEL_IP to any port 2222" <<< "$rules"; then
        touch "$DIR_BRIDGE/panel-ufw.owned" &&
            ufw allow from "$PANEL_IP" to any port 2222 proto tcp comment 'Bridge XHTTP panel' > /dev/null ||
            error "Failed to allow the panel IP"
    fi
    if [[ "$status" != 'Status: active'* ]]; then
        local ssh_port
        ssh_port=$(sshd -T | awk '$1 == "port" { print $2; exit }')
        [[ "$ssh_port" =~ ^[0-9]+$ ]] || error "Could not determine the SSH port for UFW"
        if ! grep -Eq "^ufw allow $ssh_port/tcp([[:space:]]|$)" <<< "$rules"; then
            state_file "$DIR_BRIDGE/ssh-ufw.owned" "$ssh_port" &&
                ufw allow "$ssh_port/tcp" comment 'Bridge XHTTP SSH' > /dev/null ||
                error "Failed to allow SSH before enabling UFW"
        fi
        touch "$DIR_BRIDGE/ufw.was-inactive" && ufw --force enable > /dev/null || error "Failed to enable UFW"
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

input_bridge_settings() {
    [ ! -e "$APP_DIR/docker-compose.yml" ] && [ ! -e "$APP_DIR/.env-node" ] &&
        [ ! -e "$APP_DIR/nginx.conf" ] && [ ! -e "$RENEW_HOOK" ] ||
        error "An existing Remnawave node or renewal hook is already configured on this server"
    input_panel_url
    read_input PANEL_IP "Panel IP address: "
    validate_ip "$PANEL_IP" || error "Invalid panel IP"
    input_api_token
    input_node_domain
    input_node_ip
    get_bridge_ip

    BRIDGE_DOMAIN="$NODE_DOMAIN"
    CERT_DOMAIN="$NODE_DOMAIN"
    save_credentials || error "Failed to save bridge credentials"
}


#=====================
# BRIDGE CONFIGURATION
#=====================

APP_DIR="/opt/remnanode"
HAPROXY_CONF="/etc/haproxy/haproxy.cfg"
NODE_VERSION="3.2.2"
CERTBOT_CREDENTIALS="$HOME/.secrets/certbot/cloudflare.ini"
RENEW_HOOK="/etc/letsencrypt/renewal-hooks/deploy/20-remnawave-xhttp-bridge"
EDITOR_URL="https://raw.githubusercontent.com/supermegaelf/rm-files/${BRIDGE_XHTTP_REF:-main}/scripts/bridge-xhttp-edit.sh"

state_file() {
    local file="$1"
    shift
    printf '%s\n' "$1" > "$file.tmp" && mv -f -- "$file.tmp" "$file"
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
    local args=(-fsS --connect-timeout 5 --max-time 25 -X "$method"
        -H "Authorization: Bearer $API_TOKEN"
        -H 'Content-Type: application/json'
        -H 'X-Remnawave-Client-Type: browser')
    if [ -n "$body" ]; then
        args+=(-d "$body")
    fi
    curl "${args[@]}" "$PANEL_URL$path"
}

api_read() {
    local response
    response=$(api_request GET "$1") && jq -ce '.response | select(. != null)' <<< "$response"
}

api_write() {
    local response
    response=$(api_request "$1" "$2" "$3") && jq -ce '.response | select(. != null and . != false)' <<< "$response"
}

create_object() {
    local file="$1"
    local path="$2"
    local body="$3"
    local result object_id
    if [ -s "$file" ]; then
        return 0
    fi
    result=$(api_write POST "$path" "$body") &&
        object_id=$(jq -er --arg path "$path" '
            if $path == "/api/users" then .id // .uuid else .uuid end |
            select(type == "number" or (type == "string" and length > 0))
        ' <<< "$result") &&
        state_file "$file" "$object_id"
}

delete_object() {
    local path="$1"
    local file="$2"
    local uuid status
    uuid=$(read_state "$file")
    [ -n "$uuid" ] || return 0
    status=$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 25 --request DELETE \
        -H "Authorization: Bearer $API_TOKEN" \
        -H 'X-Remnawave-Client-Type: browser' "$PANEL_URL$path/$uuid") || return 1
    [[ "$status" =~ ^2[0-9][0-9]$ || "$status" = 404 ]] && rm -f -- "$file"
}

assign_profile() {
    local node_uuid="$1"
    local profile_uuid="$2"
    local inbounds="$3"
    api_write PATCH /api/nodes "$(jq -cn \
        --arg uuid "$node_uuid" --arg profile "$profile_uuid" --argjson inbounds "$inbounds" \
        '{uuid:$uuid, configProfile:{activeConfigProfileUuid:$profile,activeInbounds:$inbounds}}')" > /dev/null
}

wait_for_inbound() {
    local node_uuid="$1"
    local inbound_uuid="$2"
    local attempt
    for ((attempt=1; attempt<=10; attempt++)); do
        if api_read "/api/nodes/$node_uuid" | jq -e --arg inbound "$inbound_uuid" \
            '.isConnected and any(.configProfile.activeInbounds[]; .uuid == $inbound)' > /dev/null; then
            return 0
        fi
        sleep 2
    done
    return 1
}

update_squad() {
    local squad_uuid="$1"
    local inbound_uuid="$2"
    local action="$3"
    local squad body
    squad=$(api_read "/api/internal-squads/$squad_uuid") || return 1
    body=$(jq -ce --arg id "$inbound_uuid" --arg action "$action" '
        {uuid, inbounds: ([.inbounds[].uuid] |
            if $action == "add" then if index($id) then . else . + [$id] end
            else map(select(. != $id)) end)}
    ' <<< "$squad") || return 1
    api_write PATCH /api/internal-squads "$body" > /dev/null
}

generate_xray_config() {
    local role="$1"
    local routes="$2"
    local service_uuid="${3:-}"
    jq -cn --arg role "$role" --argjson routes "$routes" --arg user "$service_uuid" '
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
            .inbounds = [inbound("EXIT_IN";10000;{
                network:"xhttp",security:"none",xhttpSettings:{path:"/xhttp-lab/",mode:"auto"}
            })] |
            .outbounds += [{tag:"DIRECT",protocol:"freedom",settings:{},
                streamSettings:{sockopt:{domainStrategy:"UseIPv4"}}}] |
            .routing.rules += [route("EXIT_IN";"DIRECT")]
          else
            .inbounds = [$routes[] | inbound(.inbound;.port;{
                network:"ws",security:"none",wsSettings:{path:.path}
            })] |
            .outbounds += [$routes[] | {tag:.outbound,protocol:"vless",
                settings:{vnext:[{address:.ip,port:443,users:[{id:$user,encryption:"none"}]}]},
                streamSettings:{network:"xhttp",security:"tls",
                    tlsSettings:{serverName:.domain,alpn:["h2"]},
                    xhttpSettings:{host:.domain,mode:"packet-up",path:"/xhttp-lab/"}}}] |
            .routing.rules += [$routes[] | route(.inbound;.outbound)]
          end
    '
}

list_routes() {
    local excluded="${1:-}"
    local file
    for file in "$DIR_BRIDGE"/nodes/*/route.json; do
        [ -f "$file" ] && [ "$(dirname "$file")" != "$excluded" ] || continue
        cat "$file" || return 1
    done | jq -sc '.'
}

write_bridge_nginx() {
    local routes="$1"
    local path port
    install -d -m 755 "$APP_DIR" || return 1
    {
        cat <<'EOF'
map $http_upgrade $connection_upgrade {
    default upgrade;
    "" close;
}
EOF
        cat <<EOF

server {
    listen 127.0.0.1:8443 ssl;
    server_name $BRIDGE_DOMAIN;
    ssl_certificate /etc/nginx/ssl/$CERT_DOMAIN/fullchain.pem;
    ssl_certificate_key /etc/nginx/ssl/$CERT_DOMAIN/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
EOF
        while IFS=$'\t' read -r path port; do
            cat <<EOF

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
        done < <(jq -r '.[] | [.path,.port] | @tsv' <<< "$routes")
        cat <<'EOF'

    location / {
        return 404;
    }
}
EOF
    } > "$DIR_BRIDGE/nginx.next" || return 1
    # Preserve the inode mounted in the container.
    cat "$DIR_BRIDGE/nginx.next" > "$APP_DIR/nginx.conf"
}

write_bridge_compose() {
    local secret="$1"
    install -d -m 755 "$APP_DIR" || return 1
    printf '### APP ###\nNODE_PORT=2222\n\n### XRAY ###\nSECRET_KEY=%s\n' "$secret" > "$APP_DIR/.env-node" || return 1
    cat > "$APP_DIR/docker-compose.yml" <<EOF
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
    local output
    if ! output=$( (cd "$APP_DIR" && docker compose exec -T remnawave-nginx nginx -t &&
        docker compose exec -T remnawave-nginx nginx -s reload) 2>&1); then
        state_file "$DIR_BRIDGE/errors.log" "$output"
        return 1
    fi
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
    if [ -s "$CERTBOT_CREDENTIALS" ]; then
        local saved_credentials
        local old_key_pattern='^dns_cloudflare_api_token = ([[:xdigit:]]{37})$'
        saved_credentials=$(< "$CERTBOT_CREDENTIALS") || return 1
        # Recover a Global API Key saved in the token field by the previous installer.
        [[ "$saved_credentials" =~ $old_key_pattern ]] || return 0
        api_key="${BASH_REMATCH[1]}"
    else
        read_input api_key "Cloudflare API Key: " > /dev/tty 2>&1
        while [[ ! "$api_key" =~ ^[a-zA-Z0-9_-]+$ ]]; do
            echo -e "${RED}${CROSS}${NC} Invalid Cloudflare API Key!"
            echo
            read_input api_key "Cloudflare API Key: " > /dev/tty 2>&1
        done
    fi

    install -d -m 700 "$(dirname "$CERTBOT_CREDENTIALS")" &&
        state_file "$CERTBOT_CREDENTIALS" "$(printf 'dns_cloudflare_email = %s\ndns_cloudflare_api_key = %s' "$CERT_EMAIL" "$api_key")" &&
        chmod 600 "$CERTBOT_CREDENTIALS"
}

configure_certificate() {
    if has_bridge_certificate; then
        return 0
    fi
    if [ -z "${CERT_EMAIL:-}" ] || [ ! -s "$CERTBOT_CREDENTIALS" ]; then
        state_file "$DIR_BRIDGE/errors.log" "Cloudflare credentials are missing."
        return 1
    fi

    local output
    if ! output=$(certbot certonly --dns-cloudflare --dns-cloudflare-credentials "$CERTBOT_CREDENTIALS" \
        --dns-cloudflare-propagation-seconds 30 \
        -d "$CERT_DOMAIN" -d "*.$CERT_DOMAIN" \
        --email "$CERT_EMAIL" --agree-tos --non-interactive --key-type ecdsa --elliptic-curve secp384r1 2>&1); then
        state_file "$DIR_BRIDGE/errors.log" "$output"
        return 1
    fi
}

configure_renewal() {
    install -d /etc/letsencrypt/renewal-hooks/deploy || return 1
    cat > "$RENEW_HOOK" <<EOF
#!/bin/bash

[ "\$RENEWED_LINEAGE" = "/etc/letsencrypt/live/$CERT_DOMAIN" ] || exit 0
cd /opt/remnanode &&
    docker compose up -d --no-deps --pull never --force-recreate remnawave-nginx
EOF
    chmod 750 "$RENEW_HOOK" && touch "$DIR_BRIDGE/renewal.owned"
}

#==================
# HAPROXY FUNCTIONS
#==================

generate_haproxy_config() {
    local source="$DIR_BRIDGE/haproxy.before"
    if ! cmp -s "$HAPROXY_CONF" "$source" && ! cmp -s "$HAPROXY_CONF" "$DIR_BRIDGE/haproxy.next"; then
        error "HAProxy configuration changed since setup"
    fi
    if ! grep -Eq '^frontend[[:space:]]+main_front([[:space:]]|$)' "$source"; then
        [ -f "$DIR_BRIDGE/haproxy.owned" ] || error "Expected the frontend generated by bridge.sh"
        source="$DIR_BRIDGE/haproxy.base"
        cat > "$source" <<'EOF'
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
    cat >> "$DIR_BRIDGE/haproxy.next" <<'EOF'

backend xhttp_bridge_backend
    timeout tunnel 1h
    server nginx_bridge 127.0.0.1:8443
EOF
    echo -e "${GRAY}  ${ARROW}${NC} Validating configuration"
    haproxy -c -f "$DIR_BRIDGE/haproxy.next" > /dev/null 2>&1 &&
        cp -- "$DIR_BRIDGE/haproxy.next" "$HAPROXY_CONF"
}

reload_haproxy() {
    if systemctl is-active --quiet haproxy; then
        systemctl reload haproxy
    else
        systemctl enable --now haproxy
    fi
}

#=================
# PANEL OPERATIONS
#=================

snapshot_exit() {
    local dir="$1"
    local nodes hosts node host squads inbound_uuid
    nodes=$(api_read /api/nodes) && hosts=$(api_read /api/hosts) &&
        squads=$(api_read /api/internal-squads) || error "Failed to fetch node, hosts or squads"
    node=$(jq -ce --arg domain "$NODE_DOMAIN" --arg ip "$NODE_IP" '
        [.[] | select(.address == $domain or .address == $ip)] |
        select(length == 1) | .[0] |
        select(.isConnected and (.configProfile.activeInbounds | length == 1)) |
        select(.configProfile.activeInbounds[0] | .security == "reality" and .port == 443)
    ' <<< "$nodes") || error "Expected one connected Reality node installed by install.sh"
    inbound_uuid=$(jq -r '.configProfile.activeInbounds[0].uuid' <<< "$node")
    host=$(jq -ce --arg inbound "$inbound_uuid" --arg domain "$NODE_DOMAIN" --arg ip "$NODE_IP" '
        [.[] | select(.inbound.configProfileInboundUuid == $inbound) |
         select(.address == $domain or .address == $ip or .sni == $domain)] |
        select(length == 1) | .[0] |
        select(.port == 443 and .securityLayer == "DEFAULT") |
        select(.mapper == null or .mapper == {})
    ' <<< "$hosts") || error "Expected one matching direct Reality host"
    local access
    access=$(jq -ce --arg inbound "$inbound_uuid" \
        '[.internalSquads[] | select(any(.inbounds[]; .uuid == $inbound)) | .uuid] | select(length > 0)' <<< "$squads") ||
        error "The direct host inbound has no user squad"
    mkdir -p "$dir" &&
        state_file "$dir/host.json" "$(jq -c '{uuid,inbound,address,port,path,sni,host,alpn,securityLayer,overrideSniFromAddress,keepSniBlank}' <<< "$host")" &&
        state_file "$dir/squads.json" "$access" &&
        state_file "$dir/node.json" "$(jq -c --arg ip "$NODE_IP" '{uuid,ip:$ip,profile:.configProfile.activeConfigProfileUuid,inbounds:[.configProfile.activeInbounds[].uuid]}' <<< "$node")" ||
        error "Failed to save node state"
}

ensure_exit_profile() {
    local dir="$1"
    local domain="${NODE_DOMAIN//./-}"
    local config body id node_uuid
    node_uuid=$(jq -er '.uuid' "$dir/node.json") || return 1
    local name="ExitConfig-${domain:0:10}-${node_uuid:0:8}"
    config=$(generate_xray_config exit '[]') || return 1
    body=$(jq -cn --arg name "$name" --argjson config "$config" '{name:$name,config:$config}') || return 1
    create_object "$dir/exit-profile" /api/config-profiles "$body" || return 1
    id=$(read_state "$dir/exit-profile")
    api_read "/api/config-profiles/$id" | jq -er '.inbounds[] | select(.tag=="EXIT_IN") | .uuid'
}

ensure_backend_user() {
    local inbound_uuid="$1"
    local body squad
    body=$(jq -cn --arg inbound "$inbound_uuid" '{name:"BridgeBackend",inbounds:[$inbound]}') || return 1
    create_object "$DIR_BRIDGE/backend-squad" /api/internal-squads "$body" || return 1
    squad=$(read_state "$DIR_BRIDGE/backend-squad")
    update_squad "$squad" "$inbound_uuid" add || return 1

    body=$(jq -cn --arg squad "$squad" \
        '{username:"bridge_backend",expireAt:"2099-12-31T23:59:59Z",status:"ACTIVE",trafficLimitBytes:0,activeInternalSquads:[$squad]}') || return 1
    create_object "$DIR_BRIDGE/backend-user" /api/users "$body" || return 1
    api_read '/api/users/by-username/bridge_backend' |
        jq -er --arg id "$(read_state "$DIR_BRIDGE/backend-user")" '
            select((.id // .uuid | tostring) == $id) | .vlessUuid | select(type == "string" and length > 0)
        '
}

save_bridge_route() {
    local dir="$1"
    [ ! -s "$dir/route.json" ] || return 0
    local routes index route listeners
    routes=$(list_routes) || return 1
    listeners=$(ss -H -ltn) || return 1
    index=0
    while jq -e --argjson port "$((10080 + index))" 'any(.[]; .port == $port)' <<< "$routes" > /dev/null ||
        awk -v port="$((10080 + index))" '$4 ~ (":" port "$") { found=1 } END { exit !found }' <<< "$listeners"; do
        index=$((index + 1))
        [ "$index" -lt 100 ] || return 1
    done
    route=$(jq -cn --arg domain "$NODE_DOMAIN" --arg ip "$NODE_IP" --argjson i "$index" '
        {domain:$domain,ip:$ip,port:(10080+$i),
         inbound:(if $i == 0 then "BRIDGE_IN" else "BRIDGE_IN_" + ($i|tostring) end),
         outbound:(if $i == 0 then "TO_EXIT" else "TO_EXIT_" + ($i|tostring) end),
         path:(if $i == 0 then "/ws-lab/" else "/ws-" + $domain + "/" end)}
    ') && state_file "$dir/route.json" "$route"
}

update_bridge_profile() {
    local routes="$1"
    local config body profile
    config=$(generate_xray_config bridge "$routes" "$(read_state "$DIR_BRIDGE/backend-vless")") || return 1
    profile=$(read_state "$DIR_BRIDGE/bridge-profile")
    if [ -n "$profile" ]; then
        body=$(jq -cn --arg uuid "$profile" --argjson config "$config" '{uuid:$uuid,config:$config}') || return 1
        api_write PATCH /api/config-profiles "$body"
    else
        body=$(jq -cn --argjson config "$config" '{name:"BridgeConfig",config:$config}') || return 1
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

update_panel_host() {
    local dir="$1"
    local inbound_uuid="$2"
    local host path
    path=$(jq -er '.path' "$dir/route.json") || return 1
    host=$(jq -ce \
        --arg profile "$(read_state "$DIR_BRIDGE/bridge-profile")" \
        --arg inbound "$inbound_uuid" --arg address "$BRIDGE_IP" --arg domain "$BRIDGE_DOMAIN" --arg path "$path" '
        . + {inbound:{configProfileUuid:$profile,configProfileInboundUuid:$inbound},
             address:$address,port:443,sni:$domain,host:$domain,path:$path,
             alpn:"http/1.1",securityLayer:"TLS",overrideSniFromAddress:false,keepSniBlank:false}
    ' "$dir/host.json") || return 1
    echo -e "${CYAN}${INFO}${NC} Updating host in panel..."
    echo -e "${GRAY}  ${ARROW}${NC} Setting address=${BRIDGE_IP}, sni=${BRIDGE_DOMAIN}"
    api_write PATCH /api/hosts "$host" > /dev/null || return 1
    echo -e "${GREEN}${CHECK}${NC} Host updated"
}

restore_panel_host() {
    local dir="$1"
    local host
    host=$(jq -ce 'del(
        (.overrideSniFromAddress | select(. == null)),
        (.keepSniBlank | select(. == null))
    )' "$dir/host.json") || return 1
    echo -e "${GRAY}  ${ARROW}${NC} Restoring address=$(jq -r '.address' <<< "$host"), sni=$(jq -r '.sni' <<< "$host")"
    api_write PATCH /api/hosts "$host" > /dev/null
}

#======================
# MAIN ENTRY FUNCTIONS
#======================

print_node_command() {
    local operation="$1"
    local domain="$2"
    local ip="$3"
    local args="$operation"
    if [ "$operation" = configure ]; then
        args+=" $domain $BRIDGE_IP"
    fi
    echo -e "${YELLOW}${WARNING} Action required${NC}"
    echo -e "${CYAN}On \"$domain\" node ($ip), run:${NC}"
    echo -e "${WHITE}bash <(curl -fsSL $EDITOR_URL) $args${NC}"
}

check_exit_https() {
    local domain="$1"
    local ip="$2"
    local version
    version=$(curl -4 --noproxy '*' -fsS --http2 --connect-timeout 5 --max-time 12 \
        --resolve "$domain:443:$ip" -o /dev/null -w '%{http_version}' "https://$domain/") || return 1
    [ "$version" = 2 ]
}

check_xhttp_exit() (
    local route="$1"
    local config listening probe_pid attempt trace
    local error_log="$DIR_BRIDGE/errors.log"
    : > "$error_log" || return 1
    listening=$(ss -H -ltn 'sport = :10999') || return 1
    if [ -n "$listening" ]; then
        printf '%s\n' 'Port 10999 is already in use.' >> "$error_log"
        return 1
    fi
    config=$(generate_xray_config bridge "$route" "$(read_state "$DIR_BRIDGE/backend-vless")" |
        jq -ce '
            .inbounds = [{tag:"PROBE",listen:"127.0.0.1",port:10999,protocol:"socks",
                settings:{auth:"noauth"}}] |
            .outbounds = [.outbounds[1]] | del(.routing)
        ') || return 1
    cd "$APP_DIR" || return 1
    # Run a bounded client in the existing container and keep its SOCKS port local.
    docker compose exec -T remnanode sh -c '
        umask 077
        probe_config=$(mktemp) || exit 1
        trap '\''rm -f -- "$probe_config"'\'' EXIT
        cat > "$probe_config" &&
            xray run -test -format json -c "$probe_config" >/dev/null &&
            timeout 20 xray run -format json -c "$probe_config"
    ' <<< "$config" >> "$error_log" 2>&1 &
    probe_pid=$!
    trap 'wait "$probe_pid" 2>/dev/null || true' EXIT
    for ((attempt=1; attempt<=10; attempt++)); do
        if [ -n "$(ss -H -ltn 'sport = :10999')" ]; then
            trace=$(curl -fsS --noproxy '' --proxy socks5h://127.0.0.1:10999 \
                --connect-timeout 4 --max-time 10 https://www.cloudflare.com/cdn-cgi/trace 2>> "$error_log") &&
                grep -Eq '^ip=([0-9]{1,3}\.){3}[0-9]{1,3}$' <<< "$trace"
            return $?
        fi
        kill -0 "$probe_pid" 2>/dev/null || return 1
        sleep 1
    done
    return 1
)

setup_exit() {
    local dir="$DIR_BRIDGE/nodes/$NODE_DOMAIN"
    local operation="${1:-Preparing XHTTP bridge}"
    if [ -f "$dir/active" ]; then
        error "Node domain $NODE_DOMAIN is already configured"
    fi
    echo -e "${CYAN}${INFO}${NC} ${operation}..."
    if [ ! -s "$dir/node.json" ]; then
        check_exit_https "$NODE_DOMAIN" "$NODE_IP" || error "The direct node HTTPS check failed"
        echo -e "${GRAY}  ${ARROW}${NC} Fetching hosts"
        snapshot_exit "$dir"
    elif [ "$(jq -r '.ip' "$dir/node.json")" != "$NODE_IP" ]; then
        error "The selected IP differs from the saved node IP"
    fi
    local exit_inbound service_uuid routes profile bridge_inbound node_uuid squad confirm output
    save_bridge_route "$dir" || error "Failed to save the bridge route"
    echo -e "${GRAY}  ${ARROW}${NC} Preparing the XHTTP exit profile"
    exit_inbound=$(ensure_exit_profile "$dir") || error "Failed to prepare the exit profile"
    state_file "$dir/exit-inbound" "$exit_inbound" || error "Failed to save the exit inbound"
    service_uuid=$(ensure_backend_user "$exit_inbound") || error "Failed to prepare the bridge backend user"
    state_file "$DIR_BRIDGE/backend-vless" "$service_uuid" || error "Failed to save the backend user"
    routes=$(list_routes) && profile=$(update_bridge_profile "$routes") &&
        activate_bridge_inbounds "$profile" || error "Failed to configure the bridge node"
    bridge_inbound=$(jq -er --arg tag "$(jq -r '.inbound' "$dir/route.json")" \
        '.inbounds[] | select(.tag == $tag) | .uuid' <<< "$profile") || error "Bridge inbound not found"
    state_file "$dir/bridge-inbound" "$bridge_inbound" || error "Failed to save the inbound"
    for squad in $(jq -r '.[]' "$dir/squads.json"); do
        update_squad "$squad" "$bridge_inbound" add || error "Failed to update a user squad"
    done

    echo -e "${GRAY}  ${ARROW}${NC} Writing configuration"
    write_bridge_nginx "$routes" || error "Failed to write Nginx configuration"
    if [ ! -f "$DIR_BRIDGE/containers" ]; then
        local secret
        secret=$(api_read /api/keygen | jq -er '.secretKey | select(length > 0)') ||
            error "Failed to get the node Secret Key"
        touch "$DIR_BRIDGE/containers.owned" && write_bridge_compose "$secret" ||
            error "Failed to write Docker Compose configuration"
        echo -e "${GRAY}  ${ARROW}${NC} Starting bridge services"
        if ! output=$( (cd "$APP_DIR" && docker compose config -q && docker compose up -d) 2>&1); then
            state_file "$DIR_BRIDGE/errors.log" "$output"
            error "Failed to start bridge services. See $DIR_BRIDGE/errors.log"
        fi
        touch "$DIR_BRIDGE/containers" || error "Failed to save bridge service state"
    else
        echo -e "${GRAY}  ${ARROW}${NC} Reloading Nginx"
        reload_bridge_nginx || error "Failed to reload Nginx. See $DIR_BRIDGE/errors.log"
    fi
    wait_for_inbound "$(read_state "$DIR_BRIDGE/bridge-node")" "$bridge_inbound" ||
        error "The panel cannot reach the bridge inbound"

    node_uuid=$(jq -er '.uuid' "$dir/node.json") || error "Saved node UUID not found"
    assign_profile "$node_uuid" "$(read_state "$dir/exit-profile")" "$(jq -cn --arg id "$exit_inbound" '[$id]')" &&
        wait_for_inbound "$node_uuid" "$exit_inbound" || error "Failed to activate the exit profile"
    echo -e "${GREEN}${CHECK}${NC} XHTTP bridge prepared"

    echo
    print_node_command configure "$NODE_DOMAIN" "$NODE_IP"
    echo
    read_input confirm "Is the node configuration applied? (y/n): " "$YELLOW"
    [[ "$confirm" = y || "$confirm" = Y ]] || error "Node setup is pending. Run this menu option again to continue."

    echo
    echo -e "${CYAN}${INFO}${NC} Checking XHTTP connection..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking HTTPS on the node"
    check_exit_https "$NODE_DOMAIN" "$NODE_IP" ||
        error "The bridge cannot reach the exit over HTTP/2 with a valid certificate"
    echo -e "${GRAY}  ${ARROW}${NC} Checking XHTTP traffic through the exit"
    check_xhttp_exit "$(jq -sc '.' "$dir/route.json")" ||
        error "XHTTP traffic check failed. See $DIR_BRIDGE/errors.log"
    rm -f -- "$DIR_BRIDGE/errors.log" || error "Failed to remove the bridge error log"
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
    configure_certificate || error "Failed to prepare the bridge certificate. See $DIR_BRIDGE/errors.log"
    configure_renewal || error "Failed to configure certificate renewal"
    echo
    echo -e "${GREEN}Configuring bridge${NC}"
    echo -e "${GREEN}==================${NC}"
    echo
    echo -e "${CYAN}${INFO}${NC} Configuring HAProxy..."
    echo -e "${GRAY}  ${ARROW}${NC} Writing configuration"
    generate_haproxy_config || error "HAProxy configuration validation failed"
    echo -e "${GRAY}  ${ARROW}${NC} Enabling and starting HAProxy"
    reload_haproxy > /dev/null 2>&1 && touch "$DIR_BRIDGE/haproxy.ready" || error "Failed to start HAProxy"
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
    echo
    if [ ! -f "$DIR_BRIDGE/haproxy.ready" ]; then
        install_bridge
        return
    fi
    setup_exit 'Adding node'
    echo
    echo -e "${PURPLE}=============${NC}"
    echo -e "${GREEN}${CHECK}${NC} Node added"
    echo -e "${PURPLE}=============${NC}"
    echo
}

restore_exit() {
    local dir="$1"
    local block_title="${2:-}"
    local route domain ip confirm node_uuid profile_uuid inbounds bridge_inbound exit_inbound squad
    route=$(cat "$dir/route.json") || return 1
    domain=$(jq -er '.domain' <<< "$route") && ip=$(jq -er '.ip' <<< "$route") || return 1
    if [ ! -f "$dir/local-restored" ]; then
        print_node_command restore "$domain" "$ip"
        echo
        read_input confirm "Is the previous node configuration restored? (y/n): " "$YELLOW"
        echo
        [[ "$confirm" = y || "$confirm" = Y ]] && touch "$dir/local-restored" || return 1
    fi
    node_uuid=$(jq -er '.uuid' "$dir/node.json") &&
        profile_uuid=$(jq -er '.profile' "$dir/node.json") &&
        inbounds=$(jq -ce '.inbounds' "$dir/node.json") &&
        assign_profile "$node_uuid" "$profile_uuid" "$inbounds" &&
        wait_for_inbound "$node_uuid" "$(jq -r '.[0]' <<< "$inbounds")" &&
        check_exit_https "$domain" "$ip" || return 1
    echo -e "${CYAN}${INFO}${NC} ${block_title:-Restoring host in panel}..."
    restore_panel_host "$dir" || return 1
    if [ -z "$block_title" ]; then
        echo -e "${GREEN}${CHECK}${NC} Host restored"
    fi

    bridge_inbound=$(read_state "$dir/bridge-inbound")
    if [ -n "$bridge_inbound" ]; then
        for squad in $(jq -r '.[]' "$dir/squads.json"); do
            update_squad "$squad" "$bridge_inbound" remove || return 1
        done
    fi
    if [ -s "$dir/exit-profile" ]; then
        exit_inbound=$(read_state "$dir/exit-inbound")
        local backend_squad
        backend_squad=$(read_state "$DIR_BRIDGE/backend-squad")
        if [ -n "$exit_inbound" ] && [ -n "$backend_squad" ]; then
            update_squad "$backend_squad" "$exit_inbound" remove || return 1
        fi
        delete_object /api/config-profiles "$dir/exit-profile" || return 1
    fi
    rm -f -- "$dir/active" "$dir/route.json" "$dir/node.json" "$dir/host.json" \
        "$dir/squads.json" "$dir/bridge-inbound" "$dir/exit-inbound" "$dir/local-restored" &&
        rmdir "$dir"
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
    local routes profile block_title="Updating bridge"
    if [ "${#directories[@]}" -eq 1 ]; then
        block_title="Restoring node in panel"
    fi
    restore_exit "$dir" "$block_title" || error "Node restoration did not complete"
    routes=$(list_routes) || error "Failed to read the remaining routes"
    if [ "$routes" = '[]' ]; then
        echo -e "${GREEN}${CHECK}${NC} Node restored in panel"
        echo
        echo -e "${YELLOW}${WARNING}${NC} No nodes remaining, removing bridge"
        echo
        remove_bridge_services
        return
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Updating configuration"
    profile=$(update_bridge_profile "$routes") && activate_bridge_inbounds "$profile" &&
        write_bridge_nginx "$routes" ||
        error "Failed to update the remaining routes"
    echo -e "${GRAY}  ${ARROW}${NC} Reloading Nginx"
    reload_bridge_nginx || error "Failed to reload Nginx. See $DIR_BRIDGE/errors.log"
    rm -f -- "$DIR_BRIDGE/errors.log" "$DIR_BRIDGE/exit-check.log" ||
        error "Failed to remove the bridge error log"
    echo -e "${GREEN}${CHECK}${NC} Bridge configuration updated"

    echo
    echo -e "${PURPLE}===============${NC}"
    echo -e "${GREEN}${CHECK}${NC} Node removed"
    echo -e "${PURPLE}===============${NC}"
    echo
}

remove_owned_ufw_rule() {
    local marker="$1"
    local rule="$2"
    shift 2
    [ -f "$marker" ] || return 0

    local rules
    rules=$(LC_ALL=C ufw show added) || return 1
    if grep -Fxq "$rule" <<< "$rules"; then
        ufw --force delete "$@" > /dev/null || return 1
    fi
    rm -f -- "$marker"
}

restore_bridge_firewall() {
    local ssh_port
    if [ -f "$DIR_BRIDGE/ufw.was-inactive" ]; then
        ufw disable > /dev/null && rm -f -- "$DIR_BRIDGE/ufw.was-inactive" ||
            error "Failed to restore the previous UFW status"
    fi
    if [ -f "$DIR_BRIDGE/ssh-ufw.owned" ]; then
        ssh_port=$(read_state "$DIR_BRIDGE/ssh-ufw.owned")
        remove_owned_ufw_rule "$DIR_BRIDGE/ssh-ufw.owned" \
            "ufw allow $ssh_port/tcp comment 'Bridge XHTTP SSH'" allow "$ssh_port/tcp" ||
            error "Failed to remove the bridge SSH firewall rule"
    fi
    remove_owned_ufw_rule "$DIR_BRIDGE/panel-ufw.owned" \
        "ufw allow from $PANEL_IP to any port 2222 proto tcp comment 'Bridge XHTTP panel'" \
        allow from "$PANEL_IP" to any port 2222 proto tcp ||
        error "Failed to remove the bridge management firewall rule"
    remove_owned_ufw_rule "$DIR_BRIDGE/https-ufw.owned" \
        "ufw allow 443/tcp comment 'HTTPS'" allow 443/tcp ||
        error "Failed to remove the HTTPS firewall rule"
}

remove_bridge_services() {
    delete_object /api/nodes "$DIR_BRIDGE/bridge-node" &&
        delete_object /api/config-profiles "$DIR_BRIDGE/bridge-profile" &&
        delete_object /api/users "$DIR_BRIDGE/backend-user" &&
        delete_object /api/internal-squads "$DIR_BRIDGE/backend-squad" ||
        error "Failed to remove objects created by the bridge"

    echo -e "${CYAN}${INFO}${NC} Stopping HAProxy..."
    echo -e "${GRAY}  ${ARROW}${NC} Stopping service"
    if [ -f "$DIR_BRIDGE/haproxy.before" ]; then
        if ! cmp -s "$HAPROXY_CONF" "$DIR_BRIDGE/haproxy.next" &&
            ! cmp -s "$HAPROXY_CONF" "$DIR_BRIDGE/haproxy.before"; then
            error "HAProxy configuration changed since setup"
        fi
        if [ -f "$DIR_BRIDGE/haproxy.owned" ]; then
            systemctl disable --now haproxy && apt-get purge -y haproxy > /dev/null ||
                error "Failed to remove HAProxy"
        else
            cp -- "$DIR_BRIDGE/haproxy.before" "$HAPROXY_CONF" || error "Failed to restore HAProxy configuration"
            if [ -f "$DIR_BRIDGE/haproxy.active" ]; then
                reload_haproxy || error "Failed to reload HAProxy"
            else
                systemctl stop haproxy || error "Failed to stop HAProxy"
            fi
            if [ ! -f "$DIR_BRIDGE/haproxy.enabled" ]; then
                systemctl disable haproxy || error "Failed to restore HAProxy startup state"
            fi
        fi
    fi
    echo -e "${GREEN}${CHECK}${NC} HAProxy configuration restored"
    echo
    echo -e "${CYAN}${INFO}${NC} Cleaning up files..."
    echo -e "${GRAY}  ${ARROW}${NC} Removing bridge files"
    if [ -f "$DIR_BRIDGE/containers.owned" ]; then
        if [ -f "$APP_DIR/docker-compose.yml" ]; then
            local output
            if ! output=$( (cd "$APP_DIR" && docker compose down) 2>&1); then
                state_file "$DIR_BRIDGE/errors.log" "$output"
                error "Failed to remove bridge containers. See $DIR_BRIDGE/errors.log"
            fi
        fi
        rm -f -- "$APP_DIR/docker-compose.yml" "$APP_DIR/nginx.conf" "$APP_DIR/.env-node" ||
            error "Failed to remove bridge files"
    fi
    if [ -f "$DIR_BRIDGE/renewal.owned" ]; then
        rm -f -- "$RENEW_HOOK" || error "Failed to remove the renewal hook"
    fi
    restore_bridge_firewall
    rm -f -- "$CREDS_FILE" "$DIR_BRIDGE/backend-vless" "$DIR_BRIDGE/containers" "$DIR_BRIDGE/containers.owned" \
        "$DIR_BRIDGE"/haproxy.{before,base,next,owned,active,enabled,ready} "$DIR_BRIDGE/nginx.next" \
        "$DIR_BRIDGE/renewal.owned" "$DIR_BRIDGE/exit-check.log" "$DIR_BRIDGE/errors.log" ||
        error "Failed to remove bridge state"
    echo -e "${GREEN}${CHECK}${NC} Files removed"
    echo
    echo -e "${PURPLE}=================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Bridge removed"
    echo -e "${PURPLE}=================${NC}"
    echo
}

remove_bridge() {
    echo
    echo -e "${GREEN}Restoring hosts${NC}"
    echo -e "${GREEN}===============${NC}"
    echo
    local file
    for file in "$DIR_BRIDGE"/nodes/*/route.json; do
        [ -f "$file" ] || continue
        restore_exit "$(dirname "$file")" || error "Node restoration did not complete"
        echo
    done
    remove_bridge_services
}

#==================
# MAIN ENTRY POINT
#==================

main() {
    exec < /dev/tty
    check_root
    [[ "${BRIDGE_XHTTP_REF:-main}" =~ ^[a-zA-Z0-9._/-]+$ ]] || error "Invalid script ref"
    umask 077
    log_entry
    exec 9>"$DIR_BRIDGE/lock"
    flock -n 9 || error "Another bridge operation is running"

    show_main_menu
    read_input SETUP_TYPE "Enter your choice: "

    if [ "$HAPROXY_INSTALLED" = true ]; then
        case $SETUP_TYPE in
            1) add_node ;;
            2) remove_node ;;
            3)
                load_credentials
                echo
                echo -e "${YELLOW}${WARNING}${NC} This will restore all node hosts in the panel and remove the XHTTP bridge."
                read_input confirm "Are you sure? (y/n): " "$YELLOW"
                if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
                    echo -e "${YELLOW}${WARNING}${NC} Cancelled"
                    exit 0
                fi
                remove_bridge
                ;;
            4)
                echo
                echo -e "${YELLOW}${WARNING}${NC} Exiting..."
                exit 0
                ;;
            *)
                echo
                echo -e "${RED}${CROSS}${NC} Invalid option. Please enter 1-4."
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
                exit 0
                ;;
            *)
                echo
                echo -e "${RED}${CROSS}${NC} Invalid option. Please enter 1-2."
                exit 1
                ;;
        esac
    fi
}

main "$@"
exec 1>&- 2>&-
wait
exit 0
