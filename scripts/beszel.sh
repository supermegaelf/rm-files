#!/bin/bash

#==================
# REMNAWAVE BESZEL
#==================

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

PANEL_IP=""
MONITOR_DOMAIN=""
BASE_DOMAIN=""
HUB_DOMAIN=""
HUB_PUBLIC_KEY=""
INSTALL_STEP=""
HUB_CREATED=false
AGENT_CREATED=false
AGENT_FIREWALL_IP=""
NGINX_CONFIG="/opt/remnawave/nginx.conf"
NGINX_BACKUP=""
NGINX_CANDIDATE=""
NGINX_MODIFIED=false
BINARY_INSTALLED=false
BRIDGE_AGENT_CONFIGURED=false

#======================
# VALIDATION FUNCTIONS
#======================

check_root_privileges() {
    if [ "$(id -u)" != "0" ]; then
        echo -e "${RED}${CROSS}${NC} This script must be run as root"
        echo
        exit 1
    fi
}

validate_ip() {
    local ip="$1"
    local octet octets

    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    IFS=. read -r -a octets <<< "$ip"
    for octet in "${octets[@]}"; do
        [[ "$octet" =~ ^(0|[1-9][0-9]{0,2})$ ]] && [ "$octet" -le 255 ] || return 1
    done
}

validate_domain() {
    local domain="$1"
    local label='[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?'

    [ "${#domain}" -le 253 ] && [[ "$domain" =~ ^($label\.)+[a-zA-Z]{2,63}$ ]]
}

validate_hub_public_key() {
    local key="$1"
    [[ "$key" =~ ^ssh-ed25519[[:blank:]]+AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}([[:blank:]]+.*)?$ ]]
}

error() {
    echo -e "${RED}${CROSS}${NC} $1"
    echo
    exit 1
}

check_commands() {
    local tool
    for tool in "$@"; do
        command -v "$tool" > /dev/null 2>&1 || error "Required command not found: $tool"
    done
}

#===============================
# INSTALLATION STATUS FUNCTIONS
#===============================

check_panel_installed() {
    [ ! -L /opt/beszel ] && [ -f /opt/beszel/docker-compose.yml ] &&
        grep -Fxq '    container_name: beszel' /opt/beszel/docker-compose.yml
}

check_agent_compose() {
    [ ! -L /opt/beszel-agent ] && [ -f /opt/beszel-agent/docker-compose.yml ] &&
        grep -Fxq '    container_name: beszel-agent' /opt/beszel-agent/docker-compose.yml
}

check_node_installed() {
    check_agent_compose && [ ! -e /opt/beszel ] && [ ! -L /opt/beszel ] && ! check_bridge_installed
}

check_bridge_installed() {
    [ -f /etc/systemd/system/beszel-agent.service ]
}

check_install_paths() {
    local path
    for path in /opt/beszel /opt/beszel-agent /etc/systemd/system/beszel-agent.service /usr/local/bin/beszel-agent; do
        if [ -e "$path" ] || [ -L "$path" ]; then
            echo -e "${RED}${CROSS}${NC} Existing Beszel file or directory: $path"
            return 1
        fi
    done
}

check_docker_install_paths() {
    local containers
    check_install_paths || return 1
    if ! containers=$(docker ps -a --format '{{.Names}}'); then
        echo -e "${RED}${CROSS}${NC} Failed to list Docker containers"
        return 1
    fi
    if grep -Fqx -e beszel -e beszel-agent <<< "$containers"; then
        echo -e "${RED}${CROSS}${NC} A Beszel Docker container already exists"
        return 1
    fi
}

#============================
# INPUT VALIDATION FUNCTIONS
#============================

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

input_panel_ip() {
    read_input PANEL_IP "Panel IP address: "
    while [[ -z "$PANEL_IP" ]] || ! validate_ip "$PANEL_IP"; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid IP! Please enter a valid IPv4 address (e.g., 1.2.3.4)."
        echo
        read_input PANEL_IP "Panel IP address: "
    done
}

input_monitor_domain() {
    read_input MONITOR_DOMAIN "Panel monitoring domain (e.g., monitoring.example.com): "
    while [[ -z "$MONITOR_DOMAIN" ]] || ! validate_domain "$MONITOR_DOMAIN"; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain (e.g., monitoring.example.com)."
        echo
        read_input MONITOR_DOMAIN "Panel monitoring domain: "
    done
}

input_hub_domain() {
    read_input HUB_DOMAIN "Panel monitoring domain (e.g., monitoring.example.com): "
    while [[ -z "$HUB_DOMAIN" ]] || ! validate_domain "$HUB_DOMAIN"; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain (e.g., monitoring.example.com)."
        echo
        read_input HUB_DOMAIN "Panel monitoring domain: "
    done
}

extract_base_domain() {
    echo -e "${CYAN}${INFO}${NC} Extracting base domain..."
    echo -e "${GRAY}  ${ARROW}${NC} Processing monitoring domain"
    local domain="${MONITOR_DOMAIN,,}"
    while [[ "$domain" == *.* ]]; do
        if [ -r "/etc/letsencrypt/live/$domain/fullchain.pem" ] &&
            [ -r "/etc/letsencrypt/live/$domain/privkey.pem" ] &&
            LC_ALL=C openssl x509 -in "/etc/letsencrypt/live/$domain/fullchain.pem" \
                -noout -checkhost "$MONITOR_DOMAIN" 2>/dev/null |
                grep -Fxq "Hostname $MONITOR_DOMAIN does match certificate"; then
            BASE_DOMAIN="$domain"
            break
        fi
        domain="${domain#*.}"
    done
    if [ -z "$BASE_DOMAIN" ]; then
        echo -e "${RED}${CROSS}${NC} No certificate found for $MONITOR_DOMAIN"
        return 1
    fi
    echo -e "${GREEN}${CHECK}${NC} Base domain extracted: ${WHITE}$BASE_DOMAIN${NC}"
}

fetch_hub_public_key() {
    echo
    echo -e "${CYAN}${INFO}${NC} Fetching hub public key..."
    echo -e "${GRAY}  ${ARROW}${NC} Reading key from /opt/beszel/data/id_ed25519"

    local key attempt
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        if [ -f "/opt/beszel/data/id_ed25519" ] &&
            key=$(ssh-keygen -y -f /opt/beszel/data/id_ed25519 2>/dev/null) &&
            validate_hub_public_key "$key"; then
            HUB_PUBLIC_KEY="$key"
            echo -e "${GREEN}${CHECK}${NC} Hub public key fetched"
            return 0
        fi
        if [ "$attempt" -lt 10 ]; then
            echo -e "${GRAY}  ${ARROW}${NC} Key unavailable (attempt $attempt/10), retrying in 3 seconds"
            sleep 3
        fi
    done

    echo -e "${RED}${CROSS}${NC} Failed to read hub public key from /opt/beszel/data/id_ed25519"
    return 1
}

input_hub_public_key() {
    echo
    echo -e "${CYAN}Hub public key is required.${NC}"
    echo -e "${WHITE}Run this command on your panel server and paste the output:${NC}"
    echo -e "${WHITE}ssh-keygen -y -f /opt/beszel/data/id_ed25519${NC}"
    echo
    read_input HUB_PUBLIC_KEY "Hub public key (ssh-ed25519 AAAA...): "
    while ! validate_hub_public_key "$HUB_PUBLIC_KEY"; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid key! Key must start with 'ssh-ed25519 AAAA...'."
        echo
        read_input HUB_PUBLIC_KEY "Hub public key: "
    done
    local key_type key_data comment
    read -r key_type key_data comment <<< "$HUB_PUBLIC_KEY"
    HUB_PUBLIC_KEY="$key_type $key_data"
}

ensure_docker_compose() {
    echo
    echo -e "${CYAN}${INFO}${NC} Preparing Docker Compose..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking Docker Compose availability"
    if ! docker compose version > /dev/null 2>&1; then
        echo -e "${GRAY}  ${ARROW}${NC} Installing Docker Compose plugin"
        local result
        if ! result=$(apt-get update 2>&1 && apt-get install -y docker-compose-plugin 2>&1) ||
            ! docker compose version > /dev/null 2>&1; then
            echo -e "${RED}${CROSS}${NC} Failed to install Docker Compose from configured APT sources"
            printf '%s\n' "$result"
            return 1
        fi
    fi
    echo -e "${GREEN}${CHECK}${NC} Docker Compose available"
}

#===================
# SERVICE UTILITIES
#===================

install_step() {
    INSTALL_STEP="$1"
    shift
    "$@"
}

container_running() {
    [ "$(docker inspect --type container --format '{{.State.Status}}' "$1" 2>/dev/null)" = running ]
}

wait_for_beszel() {
    local attempt
    for attempt in 1 2 3 4 5; do
        if "$@"; then
            return 0
        fi
        if [ "$attempt" -lt 5 ]; then
            echo -e "${GRAY}  ${ARROW}${NC} Check failed (attempt $attempt/5), retrying in 2 seconds"
            sleep 2
        fi
    done
    return 1
}

remove_compose_project() {
    local directory="$1"
    local result
    [ -d "$directory" ] || return 0
    if [ -f "$directory/docker-compose.yml" ] &&
        ! result=$(cd "$directory" && docker compose down 2>&1); then
        echo -e "${RED}${CROSS}${NC} Failed to stop Docker services in $directory"
        printf '%s\n' "$result"
        return 1
    fi
    if ! rm -rf -- "$directory"; then
        echo -e "${RED}${CROSS}${NC} Failed to remove $directory"
        return 1
    fi
}

#========================
# PANEL SETUP FUNCTIONS
#========================

create_hub_structure() {
    echo
    echo -e "${GREEN}Beszel Hub Setup${NC}"
    echo -e "${GREEN}================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Creating Beszel Hub directory structure..."
    echo -e "${GRAY}  ${ARROW}${NC} Creating /opt/beszel directory"
    mkdir /opt/beszel || return 1
    HUB_CREATED=true
    echo -e "${GRAY}  ${ARROW}${NC} Creating data directory"
    mkdir /opt/beszel/data || return 1
    echo -e "${GREEN}${CHECK}${NC} Directory structure created"
}

create_hub_docker_compose() {
    echo
    echo -e "${CYAN}${INFO}${NC} Creating Docker Compose configuration..."
    echo -e "${GRAY}  ${ARROW}${NC} Generating docker-compose.yml"

    cat > /opt/beszel/docker-compose.yml << 'EOF' || return 1
services:
  beszel:
    image: henrygd/beszel:latest
    container_name: beszel
    restart: unless-stopped
    ports:
      - "127.0.0.1:8090:8090"
    volumes:
      - ./data:/beszel_data
EOF

    echo -e "${GREEN}${CHECK}${NC} Docker Compose configuration created"
}

start_hub_container() {
    echo
    echo -e "${CYAN}${INFO}${NC} Starting Beszel Hub container..."
    echo -e "${GRAY}  ${ARROW}${NC} Starting service"

    local result
    if result=$(cd /opt/beszel && docker compose up -d 2>&1); then
        echo -e "${GREEN}${CHECK}${NC} Beszel Hub started successfully"
    else
        echo -e "${RED}${CROSS}${NC} Failed to start Beszel Hub"
        printf '%s\n' "$result"
        return 1
    fi
}

create_agent_structure() {
    echo
    echo -e "${GREEN}Beszel Agent Setup${NC}"
    echo -e "${GREEN}==================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Creating Beszel Agent directory structure..."
    echo -e "${GRAY}  ${ARROW}${NC} Creating /opt/beszel-agent directory"
    mkdir /opt/beszel-agent || return 1
    AGENT_CREATED=true
    echo -e "${GRAY}  ${ARROW}${NC} Creating data directory"
    mkdir /opt/beszel-agent/beszel_agent_data || return 1
    echo -e "${GREEN}${CHECK}${NC} Directory structure created"
}

create_agent_docker_compose() {
    local domain="$1"
    local port="$2"

    echo
    echo -e "${CYAN}${INFO}${NC} Creating Agent Docker Compose configuration..."
    echo -e "${GRAY}  ${ARROW}${NC} Generating docker-compose.yml"

    (
        umask 077
        cat > /opt/beszel-agent/docker-compose.yml << EOF
services:
  beszel-agent:
    image: henrygd/beszel-agent
    container_name: beszel-agent
    restart: unless-stopped
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./beszel_agent_data:/var/lib/beszel-agent
    environment:
      LISTEN: "$port"
      KEY: '$HUB_PUBLIC_KEY'
      TOKEN: 'TOKEN'
      HUB_URL: https://$domain
EOF
    ) || return 1

    echo -e "${GREEN}${CHECK}${NC} Agent Docker Compose configuration created"
}

start_agent_container() {
    echo
    echo -e "${CYAN}${INFO}${NC} Starting Beszel Agent container..."
    echo -e "${GRAY}  ${ARROW}${NC} Starting service"

    local result
    if result=$(cd /opt/beszel-agent && docker compose up -d 2>&1); then
        echo -e "${GREEN}${CHECK}${NC} Beszel Agent started successfully"
    else
        echo -e "${RED}${CROSS}${NC} Failed to start Beszel Agent"
        printf '%s\n' "$result"
        return 1
    fi
}

backup_nginx_config() {
    echo
    echo -e "${GREEN}Nginx Configuration Backup${NC}"
    echo -e "${GREEN}===========================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Creating backup of nginx configuration..."
    echo -e "${GRAY}  ${ARROW}${NC} Creating backup copy"

    if [ ! -f "$NGINX_CONFIG" ] || [ -L "$NGINX_CONFIG" ] ||
        ! NGINX_BACKUP=$(mktemp "${NGINX_CONFIG}.beszel-backup.XXXXXX") ||
        ! NGINX_CANDIDATE=$(mktemp "${NGINX_CONFIG}.beszel-candidate.XXXXXX") ||
        ! cp -p -- "$NGINX_CONFIG" "$NGINX_BACKUP" ||
        ! cp -p -- "$NGINX_BACKUP" "$NGINX_CANDIDATE"; then
        echo -e "${RED}${CROSS}${NC} Failed to back up nginx configuration"
        return 1
    fi

    echo -e "${GREEN}${CHECK}${NC} Nginx configuration backed up"
}

add_beszel_to_nginx() {
    echo
    echo -e "${GREEN}Nginx Configuration Update${NC}"
    echo -e "${GREEN}==========================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Adding Beszel configuration to Nginx..."
    echo -e "${GRAY}  ${ARROW}${NC} Preparing configuration"

    if grep -Eq '^# (BEGIN|END) BESZEL$|proxy_pass[[:space:]]+http://127\.0\.0\.1:8090;' "$NGINX_CANDIDATE"; then
        echo -e "${RED}${CROSS}${NC} Beszel block already exists in nginx.conf"
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Appending Beszel server block"
    if [ -n "$(tail -c 1 "$NGINX_CANDIDATE")" ]; then
        printf '\n' >> "$NGINX_CANDIDATE" || return 1
    fi
    if ! cat >> "$NGINX_CANDIDATE" << EOF
# BEGIN BESZEL
server {
    server_name  $MONITOR_DOMAIN;

    listen       443 ssl;
    http2        on;

    location / {
        proxy_redirect          off;
        proxy_http_version      1.1;
        proxy_pass              http://127.0.0.1:8090;
        proxy_set_header        Upgrade \$http_upgrade;
        proxy_set_header        Connection "upgrade";
        proxy_set_header        Host \$host;
        proxy_set_header        X-Real-IP \$remote_addr;
        proxy_set_header        X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header        X-Forwarded-Proto \$scheme;
        proxy_read_timeout      86400s;
        proxy_send_timeout      86400s;
    }

    ssl_certificate "/etc/nginx/ssl/$BASE_DOMAIN/fullchain.pem";
    ssl_certificate_key "/etc/nginx/ssl/$BASE_DOMAIN/privkey.pem";
    ssl_trusted_certificate "/etc/nginx/ssl/$BASE_DOMAIN/fullchain.pem";

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519:prime256v1:secp384r1;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-CHACHA20-POLY1305;
    ssl_prefer_server_ciphers on;
    ssl_session_timeout 1d;
    ssl_session_cache shared:MozSSL:10m;
}

# END BESZEL
EOF
    then
        echo -e "${RED}${CROSS}${NC} Failed to write Beszel configuration"
        return 1
    fi

    echo -e "${GREEN}${CHECK}${NC} Beszel configuration prepared"
}

restart_nginx_container() {
    (cd /opt/remnawave &&
        docker compose restart remnawave-nginx &&
        docker compose exec -T remnawave-nginx nginx -t)
}

apply_nginx_config() {
    echo
    echo -e "${GREEN}Nginx Container Restart${NC}"
    echo -e "${GREEN}=======================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Restarting Nginx container..."
    echo -e "${GRAY}  ${ARROW}${NC} Validating nginx configuration"

    local result
    if ! result=$(cd /opt/remnawave &&
        docker compose -f docker-compose.yml -f - run --rm --no-deps -T \
            --entrypoint nginx remnawave-nginx -t 2>&1 << EOF
services:
  remnawave-nginx:
    volumes:
      - "$NGINX_CANDIDATE:/etc/nginx/conf.d/default.conf:ro"
EOF
    ); then
        echo -e "${RED}${CROSS}${NC} Nginx rejected the prepared configuration"
        printf '%s\n' "$result"
        return 1
    fi
    if [ -n "$MONITOR_DOMAIN" ] && grep -Fiq "conflicting server name \"$MONITOR_DOMAIN\"" <<< "$result"; then
        echo -e "${RED}${CROSS}${NC} The monitoring domain already exists in nginx configuration"
        printf '%s\n' "$result"
        return 1
    fi

    if ! cmp -s -- "$NGINX_CONFIG" "$NGINX_BACKUP" ||
        ! mv -fT -- "$NGINX_CANDIDATE" "$NGINX_CONFIG"; then
        echo -e "${RED}${CROSS}${NC} Failed to update nginx configuration"
        return 1
    fi
    NGINX_MODIFIED=true

    echo -e "${GRAY}  ${ARROW}${NC} Restarting remnawave-nginx service"
    if ! result=$(restart_nginx_container 2>&1); then
        echo -e "${RED}${CROSS}${NC} Failed to restart Nginx"
        printf '%s\n' "$result"
        return 1
    fi
    echo -e "${GREEN}${CHECK}${NC} Nginx restarted successfully"
}

restore_nginx_config() {
    [ "$NGINX_MODIFIED" = true ] || return 0
    echo
    echo -e "${GREEN}Nginx Configuration Restoration${NC}"
    echo -e "${GREEN}================================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Restoring nginx configuration from backup..."
    echo -e "${GRAY}  ${ARROW}${NC} Restoring configuration file"

    if ! cp -p -- "$NGINX_BACKUP" "$NGINX_CANDIDATE" ||
        ! mv -fT -- "$NGINX_CANDIDATE" "$NGINX_CONFIG"; then
        echo -e "${RED}${CROSS}${NC} Failed to restore nginx configuration. Backup: $NGINX_BACKUP"
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Restarting Nginx container"
    local result
    if ! result=$(restart_nginx_container 2>&1); then
        echo -e "${RED}${CROSS}${NC} Failed to restart Nginx after restoration. Backup: $NGINX_BACKUP"
        printf '%s\n' "$result"
        return 1
    fi

    NGINX_MODIFIED=false
    echo -e "${GREEN}${CHECK}${NC} Nginx configuration restored"
}

discard_nginx_work_files() {
    rm -f -- "$NGINX_BACKUP" "$NGINX_CANDIDATE"
}

remove_beszel_from_nginx() {
    echo
    echo -e "${CYAN}${INFO}${NC} Removing Beszel configuration from Nginx..."
    echo -e "${GRAY}  ${ARROW}${NC} Finding the Beszel server block"

    if ! awk '
        /^# BEGIN BESZEL$/ {
            if (marked || removed) exit 1
            marked = 1
            next
        }
        /^# END BESZEL$/ {
            if (!marked) exit 1
            marked = 0
            removed++
            next
        }
        marked { next }
        /^server \{$/ {
            if (in_server) exit 1
            block = ""
            in_server = 1
        }
        in_server {
            block = block $0 ORS
            if ($0 == "}") {
                if (index(block, "\n        proxy_pass              http://127.0.0.1:8090;\n") &&
                    index(block, "\n        proxy_read_timeout      86400s;\n") &&
                    index(block, "\n        proxy_send_timeout      86400s;\n")) {
                    removed++
                } else {
                    printf "%s", block
                }
                in_server = 0
            }
            next
        }
        { print }
        END { if (marked || in_server || removed != 1) exit 1 }
    ' "$NGINX_BACKUP" > "$NGINX_CANDIDATE" ||
        grep -Eq '^# (BEGIN|END) BESZEL$|proxy_pass[[:space:]]+http://127\.0\.0\.1:8090;' "$NGINX_CANDIDATE"; then
        echo -e "${RED}${CROSS}${NC} Failed to identify a single Beszel server block"
        return 1
    fi

    echo -e "${GREEN}${CHECK}${NC} Nginx configuration prepared without the Beszel block"
}

verify_panel_installation() {
    echo
    echo -e "${GREEN}Installation Verification${NC}"
    echo -e "${GREEN}=========================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Verifying Beszel installation..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking the Beszel Hub and Agent containers"
    if ! wait_for_beszel container_running beszel || ! wait_for_beszel container_running beszel-agent; then
        echo -e "${RED}${CROSS}${NC} Beszel Hub or Agent container is not running"
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Testing the HTTPS endpoint through Nginx"
    if ! wait_for_beszel curl -fsS --noproxy '*' --max-time 4 \
        --resolve "$MONITOR_DOMAIN:443:127.0.0.1" -o /dev/null "https://$MONITOR_DOMAIN/api/health"; then
        echo -e "${RED}${CROSS}${NC} Beszel HTTPS endpoint is not responding"
        return 1
    fi

    echo -e "${GREEN}${CHECK}${NC} Installation verification completed"
}

display_panel_completion() {
    echo

    echo -e "${PURPLE}=========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Installation complete"
    echo -e "${PURPLE}=========================${NC}"
    echo

    echo -e "${CYAN}Next Steps:${NC}"
    echo -e "${WHITE}1. Follow the link and create admin account:${NC}"
    echo -e "${WHITE}https://$MONITOR_DOMAIN${NC}"
    echo
    echo -e "${WHITE}2. Create a universal token for the panel agent:${NC}"
    echo -e "${WHITE}https://$MONITOR_DOMAIN/settings/tokens${NC}"
    echo
    echo -e "${WHITE}3. Set TOKEN to that value in:${NC}"
    echo -e "${WHITE}nano /opt/beszel-agent/docker-compose.yml${NC}"

    echo
    echo -e "${WHITE}4. Run:${NC}"
    echo -e "${WHITE}cd /opt/beszel-agent && docker compose up -d${NC}"
}

rollback_panel_installation() {
    echo
    echo -e "${RED}${CROSS}${NC} Installation failed at step: $INSTALL_STEP"
    echo
    echo -e "${YELLOW}${WARNING}${NC} Starting rollback..."

    restore_nginx_config || return 1
    discard_nginx_work_files || return 1

    echo
    echo -e "${CYAN}${INFO}${NC} Cleaning up..."
    local failed=false
    if [ "$AGENT_CREATED" = true ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Removing Beszel Agent"
        remove_compose_project /opt/beszel-agent || { echo; failed=true; }
    fi
    if [ "$HUB_CREATED" = true ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Removing Beszel Hub"
        remove_compose_project /opt/beszel || { echo; failed=true; }
    fi
    if [ "$failed" = true ]; then
        echo -e "${RED}${CROSS}${NC} Rollback incomplete"
        return 1
    fi

    echo -e "${GREEN}${CHECK}${NC} Rollback completed"
}

install_panel_beszel() {
    echo
    echo -e "${PURPLE}===============================${NC}"
    echo -e "${WHITE}Beszel Monitoring Installation${NC}"
    echo -e "${PURPLE}===============================${NC}"
    echo

    check_commands docker curl openssl ssh-keygen
    input_monitor_domain

    echo
    echo -e "${GREEN}Configuration Summary${NC}"
    echo -e "${GREEN}=====================${NC}"
    echo

    extract_base_domain || return 1

    echo
    echo -e "${CYAN}${INFO}${NC} Checking installation requirements..."
    echo -e "${GRAY}  ${ARROW}${NC} Verifying existing Beszel installation"

    check_docker_install_paths || return 1
    echo -e "${GREEN}${CHECK}${NC} System requirements validated"

    ensure_docker_compose || return 1

    if ! install_step "Creating Hub structure" create_hub_structure ||
        ! install_step "Creating Hub docker-compose" create_hub_docker_compose ||
        ! install_step "Starting Hub container" start_hub_container ||
        ! install_step "Fetching hub public key" fetch_hub_public_key ||
        ! install_step "Creating Agent structure" create_agent_structure ||
        ! install_step "Creating Agent docker-compose" create_agent_docker_compose "$MONITOR_DOMAIN" 45877 ||
        ! install_step "Starting Agent container" start_agent_container ||
        ! install_step "Backing up nginx config" backup_nginx_config ||
        ! install_step "Adding Beszel to nginx" add_beszel_to_nginx ||
        ! install_step "Applying nginx configuration" apply_nginx_config ||
        ! install_step "Verification" verify_panel_installation; then
        rollback_panel_installation
        return 1
    fi

    discard_nginx_work_files || return 1
    display_panel_completion
}

uninstall_panel_beszel() {
    echo
    read_input CONFIRM "Uninstall Beszel from the panel and delete the Hub data? (y/n): " "$YELLOW"

    if [[ ! "$CONFIRM" =~ ^[Yy]$ ]]; then
        echo
        echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
        return 0
    fi

    check_commands docker
    if { [ -e /opt/beszel-agent ] || [ -L /opt/beszel-agent ]; } && ! check_agent_compose; then
        echo -e "${RED}${CROSS}${NC} Could not identify the Beszel Agent Compose configuration"
        return 1
    fi
    echo
    echo -e "${PURPLE}=================================${NC}"
    echo -e "${WHITE}Beszel Monitoring Uninstallation${NC}"
    echo -e "${PURPLE}=================================${NC}"

    if [ ! -r "$NGINX_CONFIG" ]; then
        echo -e "${RED}${CROSS}${NC} Nginx configuration is unavailable"
        return 1
    fi
    if grep -Eq '^# (BEGIN|END) BESZEL$|proxy_pass[[:space:]]+http://127\.0\.0\.1:8090;' "$NGINX_CONFIG"; then
        if ! backup_nginx_config || ! remove_beszel_from_nginx || ! apply_nginx_config; then
            restore_nginx_config && discard_nginx_work_files
            return 1
        fi
        discard_nginx_work_files || return 1
    fi

    echo
    echo -e "${GREEN}Docker Services Removal${NC}"
    echo -e "${GREEN}=======================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Removing Docker services..."
    echo -e "${GRAY}  ${ARROW}${NC} Removing Beszel Agent"
    remove_compose_project /opt/beszel-agent || return 1
    echo -e "${GRAY}  ${ARROW}${NC} Removing Beszel Hub and its data"
    remove_compose_project /opt/beszel || return 1
    echo -e "${GREEN}${CHECK}${NC} Docker services removed"

    echo
    echo -e "${PURPLE}===========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Uninstallation complete"
    echo -e "${PURPLE}===========================${NC}"
}

#======================
# NODE SETUP FUNCTIONS
#======================

configure_node_firewall() {
    echo
    echo -e "${GREEN}Firewall Configuration${NC}"
    echo -e "${GREEN}======================${NC}"
    echo

    configure_agent_firewall
}

configure_agent_firewall() {
    echo -e "${CYAN}${INFO}${NC} Configuring UFW firewall rules..."
    echo -e "${GRAY}  ${ARROW}${NC} Adding rule for Beszel Agent (45876)"

    local result added existing
    if ! added=$(LC_ALL=C ufw show added 2>&1); then
        echo -e "${RED}${CROSS}${NC} Failed to list saved firewall rules"
        printf '%s\n' "$added"
        return 1
    fi
    existing=$(awk -v ip="$PANEL_IP" '
        $1 == "ufw" && $2 ~ /^(allow|deny|reject|limit)$/ {
            sub(/ comment .*/, "")
            if ($0 ~ / on | out | log | log-all /) next
            if ($0 ~ / proto / && $0 !~ / proto tcp( |$)/) next
            for (i = 3; i <= NF; i++) {
                if ($i == "from") source = $(i+1)
                if ($i == "to") destination = $(i+1)
            }
            if ((source == ip || source == ip "/32") && destination == "any" &&
                $0 ~ / to any port 45876( |$)/) print $2
            source = destination = ""
        }
    ' <<< "$added") || return 1
    if grep -Eq '^(deny|reject|limit)$' <<< "$existing"; then
        echo -e "${RED}${CROSS}${NC} An existing firewall rule restricts Beszel Agent access"
        return 1
    fi
    if [ "$existing" = allow ]; then
        echo -e "${GREEN}${CHECK}${NC} Existing firewall rule retained"
        return 0
    fi

    if ! result=$(LC_ALL=C ufw allow from "$PANEL_IP" to any port 45876 \
        proto tcp 2>&1); then
        echo -e "${RED}${CROSS}${NC} Failed to add the Beszel Agent firewall rule"
        printf '%s\n' "$result"
        return 1
    fi

    if grep -Fxq -e 'Rule added' -e 'Rules updated' <<< "$result"; then
        AGENT_FIREWALL_IP="$PANEL_IP"
        if ! printf '%s\n' "$AGENT_FIREWALL_IP" > /opt/beszel-agent/ufw-source; then
            echo -e "${RED}${CROSS}${NC} Failed to save the Beszel Agent firewall rule"
            return 1
        fi
        echo -e "${GREEN}${CHECK}${NC} Firewall rules configured"
    elif grep -Fxq 'Skipping adding existing rule' <<< "$result"; then
        echo -e "${GREEN}${CHECK}${NC} Existing firewall rule retained"
    else
        echo -e "${RED}${CROSS}${NC} Could not confirm the Beszel Agent firewall rule"
        printf '%s\n' "$result"
        return 1
    fi
}

remove_agent_firewall() {
    local source_ip="$AGENT_FIREWALL_IP"
    if [ -z "$source_ip" ] && [ -f /opt/beszel-agent/ufw-source ]; then
        read -r source_ip < /opt/beszel-agent/ufw-source || return 1
    fi
    if [ -z "$source_ip" ]; then
        echo -e "${YELLOW}${WARNING}${NC} No recorded firewall rule to remove"
        return 0
    fi
    if ! validate_ip "$source_ip" ||
        ! ufw --force delete allow from "$source_ip" to any port 45876 proto tcp; then
        echo -e "${RED}${CROSS}${NC} Failed to remove the recorded Beszel Agent firewall rule"
        return 1
    fi
    rm -f /opt/beszel-agent/ufw-source
}

verify_node_installation() {
    echo
    echo -e "${GREEN}Installation Verification${NC}"
    echo -e "${GREEN}=========================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Verifying Beszel installation..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking Beszel Agent container"
    if ! wait_for_beszel container_running beszel-agent; then
        echo -e "${RED}${CROSS}${NC} Beszel Agent container is not running"
        return 1
    fi

    echo -e "${GREEN}${CHECK}${NC} Installation verification completed"
}

display_node_completion() {
    echo

    echo -e "${PURPLE}=========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Installation complete"
    echo -e "${PURPLE}=========================${NC}"
    echo

    echo -e "${CYAN}Next Steps:${NC}"
    echo -e "${WHITE}1. Follow the link and login your panel account:${NC}"
    echo -e "${WHITE}https://$HUB_DOMAIN${NC}"
    echo
    echo -e "${WHITE}2. Click \"Add System\" and fill in the fields:${NC}"
    echo -e "${WHITE}Name: Node${NC}"
    echo -e "${WHITE}Host/IP: $(hostname -I | awk '{print $1}')${NC}"
    echo
    echo -e "${WHITE}3. Click \"Copy docker compose\", copy the TOKEN value, then update it in:${NC}"
    echo -e "${WHITE}nano /opt/beszel-agent/docker-compose.yml${NC}"

    echo
    echo -e "${WHITE}4. Run:${NC}"
    echo -e "${WHITE}cd /opt/beszel-agent && docker compose up -d${NC}"
}

rollback_node_installation() {
    echo
    echo -e "${RED}${CROSS}${NC} Installation failed at step: $INSTALL_STEP"
    echo
    echo -e "${YELLOW}${WARNING}${NC} Starting rollback..."
    echo

    echo -e "${CYAN}${INFO}${NC} Cleaning up..."
    if [ -n "$AGENT_FIREWALL_IP" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Removing the Beszel Agent firewall rule"
        remove_agent_firewall || return 1
    fi
    if [ "$AGENT_CREATED" = true ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Removing Beszel Agent"
        remove_compose_project /opt/beszel-agent || return 1
    fi

    echo -e "${GREEN}${CHECK}${NC} Rollback completed"
}

install_node_beszel() {
    echo
    echo -e "${PURPLE}==========================${NC}"
    echo -e "${WHITE}Beszel Agent Installation${NC}"
    echo -e "${PURPLE}==========================${NC}"
    echo

    check_commands docker ufw
    input_panel_ip
    input_hub_domain
    input_hub_public_key

    echo
    echo -e "${GREEN}Configuration Summary${NC}"
    echo -e "${GREEN}=====================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Checking installation requirements..."
    echo -e "${GRAY}  ${ARROW}${NC} Verifying existing Beszel installation"

    check_docker_install_paths || return 1
    echo -e "${GREEN}${CHECK}${NC} System requirements validated"

    ensure_docker_compose || return 1

    if ! install_step "Creating Agent structure" create_agent_structure ||
        ! install_step "Creating Agent docker-compose" create_agent_docker_compose "$HUB_DOMAIN" 45876 ||
        ! install_step "Starting Agent container" start_agent_container ||
        ! install_step "Configuring firewall" configure_node_firewall ||
        ! install_step "Verification" verify_node_installation; then
        rollback_node_installation
        return 1
    fi

    display_node_completion
}

uninstall_node_beszel() {
    echo
    read_input CONFIRM "Are you sure you want to uninstall Beszel Agent from the node? (y/n): " "$YELLOW"

    if [[ ! "$CONFIRM" =~ ^[Yy]$ ]]; then
        echo
        echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
        return 0
    fi

    check_commands docker
    echo
    echo -e "${PURPLE}============================${NC}"
    echo -e "${WHITE}Beszel Agent Uninstallation${NC}"
    echo -e "${PURPLE}============================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Removing Beszel Agent..."
    echo -e "${GRAY}  ${ARROW}${NC} Stopping Beszel Agent"
    local result
    if ! result=$(cd /opt/beszel-agent && docker compose down 2>&1); then
        echo -e "${RED}${CROSS}${NC} Failed to stop Beszel Agent"
        printf '%s\n' "$result"
        return 1
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Removing the Beszel Agent firewall rule"
    remove_agent_firewall || return 1
    echo -e "${GRAY}  ${ARROW}${NC} Removing /opt/beszel-agent"
    rm -rf /opt/beszel-agent || return 1
    echo -e "${GREEN}${CHECK}${NC} Beszel Agent removed"

    echo
    echo -e "${PURPLE}===========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Uninstallation complete"
    echo -e "${PURPLE}===========================${NC}"
}

#==========================
# BRIDGE SETUP FUNCTIONS
#==========================

download_bridge_agent() {
    echo -e "${CYAN}${INFO}${NC} Downloading Beszel Agent binary..."
    echo -e "${GRAY}  ${ARROW}${NC} Fetching latest release info"

    local arch
    arch=$(uname -m)
    case "$arch" in
        x86_64)  arch="amd64" ;;
        aarch64) arch="arm64" ;;
        *)
            echo -e "${RED}${CROSS}${NC} Unsupported architecture: $arch"
            return 1
            ;;
    esac

    local release version
    if ! release=$(curl -fsSL --connect-timeout 10 --max-time 30 \
        "https://api.github.com/repos/henrygd/beszel/releases/latest") ||
        ! version=$(jq -er '.tag_name | strings | select(test("^v[0-9]+\\.[0-9]+\\.[0-9]+$"))' <<< "$release"); then
        echo -e "${RED}${CROSS}${NC} Failed to fetch latest stable version"
        return 1
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Downloading beszel-agent ${version} (${arch})"
    local directory
    if ! directory=$(mktemp -d); then
        return 1
    fi
    if ! curl -fsSL --connect-timeout 10 --max-time 120 \
        -o "$directory/agent.tar.gz" \
        "https://github.com/henrygd/beszel/releases/download/${version}/beszel-agent_linux_${arch}.tar.gz" ||
        ! tar -xOzf "$directory/agent.tar.gz" beszel-agent > "$directory/beszel-agent" ||
        [ ! -s "$directory/beszel-agent" ]; then
        rm -rf -- "$directory"
        echo -e "${RED}${CROSS}${NC} Failed to download or extract binary"
        return 1
    fi

    BINARY_INSTALLED=true
    if ! install -m 0755 "$directory/beszel-agent" /usr/local/bin/beszel-agent; then
        rm -rf -- "$directory"
        echo -e "${RED}${CROSS}${NC} Failed to install Beszel Agent binary"
        return 1
    fi
    rm -rf -- "$directory"
    echo -e "${GREEN}${CHECK}${NC} Beszel Agent binary installed"
}

create_bridge_agent_dir() {
    echo -e "${CYAN}${INFO}${NC} Creating Beszel Agent directory..."
    echo -e "${GRAY}  ${ARROW}${NC} Creating /opt/beszel-agent directory"
    mkdir /opt/beszel-agent || return 1
    AGENT_CREATED=true
    echo -e "${GREEN}${CHECK}${NC} Directory created"
}

create_bridge_agent_service() {
    echo -e "${CYAN}${INFO}${NC} Creating systemd service..."
    echo -e "${GRAY}  ${ARROW}${NC} Writing environment file"

    (
        umask 077
        cat > /opt/beszel-agent/agent.env << EOF
LISTEN=45876
KEY=${HUB_PUBLIC_KEY}
TOKEN=TOKEN
HUB_URL=https://${HUB_DOMAIN}
EOF
    ) || return 1

    echo -e "${GRAY}  ${ARROW}${NC} Writing service file"
    BRIDGE_AGENT_CONFIGURED=true
    cat > /etc/systemd/system/beszel-agent.service << 'EOF' || return 1
[Unit]
Description=Beszel Agent
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/beszel-agent
EnvironmentFile=/opt/beszel-agent/agent.env
ExecStart=/usr/local/bin/beszel-agent
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload || return 1
    echo -e "${GREEN}${CHECK}${NC} Systemd service created"
}

start_bridge_agent_service() {
    echo -e "${CYAN}${INFO}${NC} Starting Beszel Agent service..."
    echo -e "${GRAY}  ${ARROW}${NC} Enabling service"
    systemctl enable beszel-agent || return 1
    echo -e "${GRAY}  ${ARROW}${NC} Starting service"

    if ! systemctl start beszel-agent; then
        echo -e "${RED}${CROSS}${NC} Failed to start Beszel Agent service"
        return 1
    fi

    echo -e "${GREEN}${CHECK}${NC} Beszel Agent service started"
}

verify_bridge_installation() {
    echo -e "${CYAN}${INFO}${NC} Verifying Beszel installation..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking Beszel Agent service"
    if ! wait_for_beszel systemctl is-active --quiet beszel-agent; then
        echo -e "${RED}${CROSS}${NC} Beszel Agent service is not running"
        return 1
    fi
    echo -e "${GREEN}${CHECK}${NC} Installation verification completed"
}

display_bridge_completion() {
    echo

    echo -e "${PURPLE}=========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Installation complete"
    echo -e "${PURPLE}=========================${NC}"
    echo

    echo -e "${CYAN}Next Steps:${NC}"
    echo -e "${WHITE}1. Follow the link and login your panel account:${NC}"
    echo -e "${WHITE}https://$HUB_DOMAIN${NC}"
    echo
    echo -e "${WHITE}2. Click \"Add System\" and fill in the fields:${NC}"
    echo -e "${WHITE}Name: Bridge${NC}"
    echo -e "${WHITE}Host/IP: $(hostname -I | awk '{print $1}')${NC}"
    echo
    echo -e "${WHITE}3. Click \"Copy docker compose\". In the snippet, find the TOKEN line:${NC}"
    echo -e "${WHITE}TOKEN: 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'${NC}"
    echo
    echo -e "${WHITE}4. Open the agent config and replace TOKEN=TOKEN with that UUID:${NC}"
    echo -e "${WHITE}nano /opt/beszel-agent/agent.env${NC}"
    echo
    echo -e "${WHITE}Change: TOKEN=TOKEN${NC}"
    echo -e "${WHITE}    To: TOKEN=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx${NC}"
    echo
    echo -e "${WHITE}5. Restart the agent:${NC}"
    echo -e "${WHITE}systemctl restart beszel-agent${NC}"
}

rollback_bridge_installation() {
    echo
    echo -e "${RED}${CROSS}${NC} Installation failed at step: $INSTALL_STEP"
    echo
    echo -e "${YELLOW}${WARNING}${NC} Starting rollback..."
    echo

    echo -e "${CYAN}${INFO}${NC} Cleaning up..."
    if [ -n "$AGENT_FIREWALL_IP" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Removing the Beszel Agent firewall rule"
        remove_agent_firewall || return 1
    fi
    if [ "$BRIDGE_AGENT_CONFIGURED" = true ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Stopping and removing service"
        remove_bridge_service || return 1
    fi
    if [ "$BINARY_INSTALLED" = true ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Removing binary"
        rm -f /usr/local/bin/beszel-agent || return 1
    fi
    if [ "$AGENT_CREATED" = true ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Removing /opt/beszel-agent"
        rm -rf /opt/beszel-agent || return 1
    fi

    echo -e "${GREEN}${CHECK}${NC} Rollback completed"
}

remove_bridge_service() {
    if ! systemctl disable --now beszel-agent ||
        ! rm -f /etc/systemd/system/beszel-agent.service ||
        ! systemctl daemon-reload; then
        echo -e "${RED}${CROSS}${NC} Failed to remove Beszel Agent service"
        return 1
    fi
}

bridge_install_step() {
    echo
    install_step "$@"
}

install_bridge_beszel() {
    echo
    echo -e "${PURPLE}==========================${NC}"
    echo -e "${WHITE}Beszel Agent Installation${NC}"
    echo -e "${PURPLE}==========================${NC}"
    echo

    check_commands curl jq tar systemctl ufw
    input_panel_ip
    input_hub_domain
    input_hub_public_key

    echo
    echo -e "${GREEN}Configuration Summary${NC}"
    echo -e "${GREEN}=====================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Checking installation requirements..."
    echo -e "${GRAY}  ${ARROW}${NC} Verifying existing Beszel installation"

    check_install_paths || return 1
    if command -v docker > /dev/null 2>&1; then
        check_docker_install_paths || return 1
    fi
    echo -e "${GREEN}${CHECK}${NC} System requirements validated"

    if ! bridge_install_step "Downloading binary" download_bridge_agent ||
        ! bridge_install_step "Creating directory" create_bridge_agent_dir ||
        ! bridge_install_step "Creating systemd service" create_bridge_agent_service ||
        ! bridge_install_step "Starting service" start_bridge_agent_service ||
        ! bridge_install_step "Configuring firewall" configure_agent_firewall ||
        ! bridge_install_step "Verification" verify_bridge_installation; then
        rollback_bridge_installation
        return 1
    fi

    display_bridge_completion
}

uninstall_bridge_beszel() {
    echo
    read_input CONFIRM "Are you sure you want to uninstall Beszel Agent from the bridge? (y/n): " "$YELLOW"

    if [[ ! "$CONFIRM" =~ ^[Yy]$ ]]; then
        echo
        echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
        return 0
    fi

    check_commands systemctl
    echo
    echo -e "${PURPLE}============================${NC}"
    echo -e "${WHITE}Beszel Agent Uninstallation${NC}"
    echo -e "${PURPLE}============================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Removing Beszel Agent..."
    echo -e "${GRAY}  ${ARROW}${NC} Stopping and disabling Beszel Agent"
    if ! systemctl disable --now beszel-agent; then
        echo -e "${RED}${CROSS}${NC} Failed to stop and disable Beszel Agent"
        return 1
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Removing the Beszel Agent firewall rule"
    remove_agent_firewall || return 1
    echo -e "${GRAY}  ${ARROW}${NC} Removing agent files and service"
    if ! rm -f /usr/local/bin/beszel-agent || ! rm -rf /opt/beszel-agent ||
        ! rm -f /etc/systemd/system/beszel-agent.service || ! systemctl daemon-reload; then
        echo -e "${RED}${CROSS}${NC} Failed to remove Beszel Agent files or reload systemd"
        return 1
    fi
    echo -e "${GREEN}${CHECK}${NC} Beszel Agent removed"

    echo
    echo -e "${PURPLE}===========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Uninstallation complete"
    echo -e "${PURPLE}===========================${NC}"
}

#================
# MENU FUNCTIONS
#================

show_main_menu() {
    local panel_installed="$1"
    local node_installed="$2"
    local bridge_installed="$3"

    echo -e "${CYAN}Please select an option:${NC}"
    echo

    if [ "$panel_installed" = true ]; then
        echo -e "${RED}1.${NC} Uninstall from Panel"
    else
        echo -e "${GREEN}1.${NC} Install on Panel"
    fi

    if [ "$node_installed" = true ]; then
        echo -e "${RED}2.${NC} Uninstall from Node"
    else
        echo -e "${GREEN}2.${NC} Install on Node"
    fi

    if [ "$bridge_installed" = true ]; then
        echo -e "${RED}3.${NC} Uninstall from Bridge"
    else
        echo -e "${GREEN}3.${NC} Install on Bridge"
    fi

    echo -e "${YELLOW}4.${NC} Exit"
    echo
}

handle_user_choice() {
    local panel_installed="$1"
    local node_installed="$2"
    local bridge_installed="$3"

    while true; do
        read_input CHOICE "Enter your choice: "

        case $CHOICE in
            1)
                if [ "$panel_installed" = true ]; then
                    uninstall_panel_beszel
                else
                    install_panel_beszel
                fi
                return $?
                ;;
            2)
                if [ "$node_installed" = true ]; then
                    uninstall_node_beszel
                else
                    install_node_beszel
                fi
                return $?
                ;;
            3)
                if [ "$bridge_installed" = true ]; then
                    uninstall_bridge_beszel
                else
                    install_bridge_beszel
                fi
                return $?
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
                ;;
        esac
    done
}

#==================
# MAIN ENTRY POINT
#==================

main() {
    check_root_privileges
    check_commands flock

    local lock_fd
    if ! exec {lock_fd}> /run/lock/rm-files-beszel.lock || ! flock -n "$lock_fd"; then
        error "Could not acquire the Beszel setup lock"
    fi

    echo
    echo -e "${PURPLE}=================${NC}"
    echo -e "${WHITE}REMNAWAVE BESZEL${NC}"
    echo -e "${PURPLE}=================${NC}"
    echo

    local panel_installed=false node_installed=false bridge_installed=false
    check_panel_installed && panel_installed=true
    check_node_installed && node_installed=true
    check_bridge_installed && bridge_installed=true

    show_main_menu "$panel_installed" "$node_installed" "$bridge_installed"
    handle_user_choice "$panel_installed" "$node_installed" "$bridge_installed"
    local status=$?
    echo
    return "$status"
}

main
