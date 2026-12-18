#!/bin/bash

#==========================
# REMNAWAVE HYSTERIA2 NODE
#==========================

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

#======================
# VALIDATION FUNCTIONS
#======================

validate_host_remark() {
    jq -ne --arg remark "$1" '
        ($remark | explode | map(if . > 65535 then 2 else 1 end) | add // 0) as $length |
        $length >= 1 and $length <= 100
    ' >/dev/null
}

#========================
# SYSTEM CHECK FUNCTIONS
#========================

error() {
    echo -e "${RED}${CROSS}${NC} $1" >&2
    report_saved_state
    exit 1
}

report_saved_state() {
    echo >&2
    if [ -f "/opt/remnanode/.hysteria2/state.sh" ]; then
        echo -e "${YELLOW}${WARNING}${NC} Setup state and backups saved in /opt/remnanode/.hysteria2" >&2
        echo >&2
    fi
}

check_system() {
    [ "$EUID" -eq 0 ] || error "Script must be run as root"
    [ -f "/opt/remnanode/docker-compose.yml" ] && [ -f "/opt/remnanode/remnawave-node-vars.sh" ] ||
        error "Existing Remnanode installation not found"

    local tool
    for tool in curl jq docker ufw flock ss openssl sha256sum; do
        command -v "$tool" >/dev/null 2>&1 || error "Required command not found: $tool"
    done
    cd "/opt/remnanode" || error "Failed to open /opt/remnanode"
    docker compose version >/dev/null 2>&1 || error "Docker Compose is not available"
    exec 9>"/opt/remnanode/.hysteria2.lock" || error "Failed to open operation lock"
    flock -n 9 || error "Another Hysteria2 operation is running"
}

#=====================
# MAIN MENU FUNCTIONS
#=====================

show_main_menu() {
    echo
    echo -e "${PURPLE}=========================${NC}"
    echo -e "${WHITE}REMNAWAVE HYSTERIA2 NODE${NC}"
    echo -e "${PURPLE}=========================${NC}"
    echo
    echo -e "${GREEN}1.${NC} Install"
    if [ -f "/opt/remnanode/.hysteria2/state.sh" ]; then
        echo -e "${RED}2.${NC} Remove"
        echo -e "${YELLOW}3.${NC} Exit"
    else
        echo -e "${YELLOW}2.${NC} Exit"
    fi
    echo
    echo -ne "${CYAN}Enter your choice: ${NC}"
}

#===================
# UTILITY FUNCTIONS
#===================

extract_domain() {
    local domain="$1"
    echo "$domain" | awk -F'.' '{if (NF > 2) {print $(NF-1)"."$NF} else {print $0}}'
}

load_node_credentials() {
    source "/opt/remnanode/remnawave-node-vars.sh" || error "Failed to load node variables"
    if [ -f "/opt/remnanode/rm-node-config.env" ]; then
        source "/opt/remnanode/rm-node-config.env" || error "Failed to load node credentials"
    fi
    if ! [[ "$SELFSTEAL_DOMAIN" =~ ^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$ ]]; then
        error "Invalid node domain in saved variables"
    fi
    if ! [[ "$PANEL_NODE_DOMAIN" =~ ^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$ ]] || [ -z "$PANEL_NODE_TOKEN" ]; then
        error "Panel API credentials not found in saved node variables"
    fi
    PANEL_NODE_URL="https://$PANEL_NODE_DOMAIN"
}

save_state() {
    local temp_file
    temp_file=$(mktemp "/opt/remnanode/.hysteria2/state.XXXXXX") || error "Failed to prepare setup state"
    if ! printf '%s=%q\n' \
        SAVED_DOMAIN "$SELFSTEAL_DOMAIN" SAVED_PANEL "$PANEL_NODE_DOMAIN" \
        SAVED_NODE_UUID "$NODE_UUID" SAVED_PROFILE_UUID "$PROFILE_UUID" \
        CERT_DOMAIN "$CERT_DOMAIN" HOST_REMARK "$HOST_REMARK" HOST_UUID "$HOST_UUID" \
        HY2_UUID "$HY2_UUID" UFW_OWNED "$UFW_OWNED" \
        ORIGINAL_HOOK "$ORIGINAL_HOOK" UPDATED_HOOK "$UPDATED_HOOK" \
        ACTIVATION_PENDING "$ACTIVATION_PENDING" INBOUND_TAG_PENDING "$INBOUND_TAG_PENDING" \
        SQUAD_TAG_PENDING "$SQUAD_TAG_PENDING" \
        INBOUND_CREATE_INTENT "$INBOUND_CREATE_INTENT" SQUAD_ADD_INTENT "$SQUAD_ADD_INTENT" \
        PHASE "$PHASE" > "$temp_file" || ! mv -f "$temp_file" "/opt/remnanode/.hysteria2/state.sh"; then
        error "Failed to save setup state"
    fi
}

load_state() {
    source "/opt/remnanode/.hysteria2/state.sh" || error "Failed to load setup state"
    if [ "$SAVED_DOMAIN" != "$SELFSTEAL_DOMAIN" ] || [ "$SAVED_PANEL" != "$PANEL_NODE_DOMAIN" ] ||
        [ "$SAVED_NODE_UUID" != "$NODE_UUID" ] || [ "$SAVED_PROFILE_UUID" != "$PROFILE_UUID" ]; then
        error "Saved setup state belongs to a different node or profile"
    fi
    ACTIVATION_PENDING="${ACTIVATION_PENDING:-false}"
    INBOUND_TAG_PENDING="${INBOUND_TAG_PENDING:-false}"
    SQUAD_TAG_PENDING="${SQUAD_TAG_PENDING:-false}"
    INBOUND_CREATE_INTENT="${INBOUND_CREATE_INTENT:-}"
    SQUAD_ADD_INTENT="${SQUAD_ADD_INTENT:-}"
    set_certificate_paths
}

#=================
# INPUT FUNCTIONS
#=================

input_host_remark() {
    echo -ne "${CYAN}Host remark (e.g., 🇩🇪 Германия | Резерв, 🇳🇱 Нидерланды | Резерв, 🇫🇮 Финляндия | Резерв): ${NC}"
    read -r HOST_REMARK || error "Failed to read host remark"
    while ! validate_host_remark "$HOST_REMARK"; do
        echo -e "${RED}${CROSS}${NC} Host remark must be between 1 and 100 characters!"
        echo
        echo -ne "${CYAN}Host remark: ${NC}"
        read -r HOST_REMARK || error "Failed to read host remark"
    done
}

#====================================
# CONFIGURATION GENERATION FUNCTIONS
#====================================

set_certificate_paths() {
    CERT_DIR="/etc/letsencrypt/live/$CERT_DOMAIN"
    RENEWAL_FILE="/etc/letsencrypt/renewal/$CERT_DOMAIN.conf"
}

build_inbound_config() {
    jq -n '{
        tag: "HYSTERIA BBR",
        port: 443,
        listen: "0.0.0.0",
        protocol: "hysteria",
        settings: {
            clients: [],
            version: 2
        },
        sniffing: {
            enabled: true,
            destOverride: ["http", "tls", "quic"]
        },
        streamSettings: {
            network: "hysteria",
            security: "tls",
            finalmask: {
                quicParams: {
                    congestion: "bbr"
                }
            },
            tlsSettings: {
                alpn: ["h3"],
                certificates: [{
                    keyFile: "/etc/remnanode/hy2/privkey.pem",
                    certificateFile: "/etc/remnanode/hy2/fullchain.pem"
                }]
            },
            hysteriaSettings: {
                version: 2
            }
        }
    }'
}

render_compose() {
    local action="$1"
    local source="$2"
    local block existing
    block=$(cat <<EOF
      # BEGIN HYSTERIA2
      - $CERT_DIR/fullchain.pem:/etc/remnanode/hy2/fullchain.pem:ro
      - $CERT_DIR/privkey.pem:/etc/remnanode/hy2/privkey.pem:ro
      # END HYSTERIA2
EOF
)
    existing=$(grep -Fc '# BEGIN HYSTERIA2' "$source")
    awk -v action="$action" -v block="$block" -v existing="$existing" '
        BEGIN { count = split(block, lines, "\n") }
        /^  [^ ]/ { node = ($0 ~ /^  remnanode:[[:space:]]*$/); volumes = 0 }
        /^    [^ ]/ { volumes = (node && $0 ~ /^    volumes:[[:space:]]*$/) }
        $0 == lines[1] {
            if (!volumes || ++found != 1) exit 1
            if (action == "install") print
            for (i = 2; i <= count; i++) {
                if (getline <= 0 || $0 != lines[i]) exit 1
                if (action == "install") print
            }
            next
        }
        { print }
        volumes && /^    volumes:[[:space:]]*$/ {
            headers++
            if (action == "install" && !existing) print block
        }
        END { if (headers != 1 || (existing && found != 1)) exit 1 }
    ' "$source"
}

check_compose_mounts() {
    local action="$1"
    local config="$2"
    local mounts
    mounts=$(jq -ce '
        [.services.remnanode.volumes[] | select(.target | startswith("/etc/remnanode/hy2/"))]
    ' <<< "$config") || return 1
    if [ "$action" = install ]; then
        jq -e --arg source "$CERT_DIR" '
            length == 2 and
            any(.[]; .type == "bind" and .source == ($source + "/fullchain.pem")
                and .target == "/etc/remnanode/hy2/fullchain.pem" and .read_only == true) and
            any(.[]; .type == "bind" and .source == ($source + "/privkey.pem")
                and .target == "/etc/remnanode/hy2/privkey.pem" and .read_only == true)
        ' <<< "$mounts" >/dev/null
    else
        jq -e 'length == 0' <<< "$mounts" >/dev/null
    fi
}

check_container_mounts() {
    local action="$1"
    local mounts expected actual
    mounts=$(docker inspect --format '{{json .Mounts}}' remnanode 2>/dev/null) || return 1
    if [ "$action" = install ]; then
        jq -e --arg source "$CERT_DIR" '
            any(.[]; .Source == ($source + "/fullchain.pem") and .Destination == "/etc/remnanode/hy2/fullchain.pem" and .RW == false) and
            any(.[]; .Source == ($source + "/privkey.pem") and .Destination == "/etc/remnanode/hy2/privkey.pem" and .RW == false)
        ' <<< "$mounts" >/dev/null || return 1
        expected=$(sha256sum "$CERT_DIR/fullchain.pem" "$CERT_DIR/privkey.pem") || return 1
        actual=$(docker compose exec -T remnanode sha256sum /etc/remnanode/hy2/fullchain.pem /etc/remnanode/hy2/privkey.pem) || return 1
        [ "$(awk '{print $1}' <<< "$expected")" = "$(awk '{print $1}' <<< "$actual")" ]
    else
        jq -e 'all(.[]; .Destination | startswith("/etc/remnanode/hy2/") | not)' <<< "$mounts" >/dev/null
    fi
}

#=======================
# API REQUEST FUNCTIONS
#=======================

make_panel_api_request() {
    local method="$1"
    local path="$2"
    local data="${3:-}"
    local response status
    local args=(-s --connect-timeout 10 --max-time 30 -X "$method"
        -H "Authorization: Bearer $PANEL_NODE_TOKEN"
        -H "Content-Type: application/json"
        -H "X-Remnawave-Client-Type: browser")

    [ -n "$data" ] && args+=(-d "$data")
    if ! response=$(curl "${args[@]}" -w $'\n%{http_code}' "${PANEL_NODE_URL}${path}"); then
        echo -e "${RED}${CROSS}${NC} Panel API is not reachable" >&2
        return 1
    fi
    status="${response##*$'\n'}"
    response="${response%$'\n'*}"
    if [[ "$status" != 2?? ]]; then
        echo -e "${RED}${CROSS}${NC} Panel API $method $path failed (HTTP $status)" >&2
        return 1
    fi
    printf '%s' "$response"
}

fetch_node() {
    local response
    response=$(make_panel_api_request GET "/api/nodes/$NODE_UUID") || return 1
    jq -ce --arg uuid "$NODE_UUID" '.response | select(.uuid == $uuid)' <<< "$response"
}

fetch_profile() {
    local response
    response=$(make_panel_api_request GET "/api/config-profiles/$PROFILE_UUID") || return 1
    jq -ce --arg uuid "$PROFILE_UUID" '.response | select(.uuid == $uuid and .name == "StealConfig" and (.config.inbounds | type == "array"))' <<< "$response"
}

fetch_default_squad() {
    local response
    response=$(make_panel_api_request GET "/api/internal-squads") || return 1
    jq -ce '.response.internalSquads | map(select(.name == "Default-Squad")) | select(length == 1) | .[0]' <<< "$response"
}

find_hy2_inbound() {
    local profile="$1"
    jq -er '
        [.inbounds[] | select(.tag == "HYSTERIA BBR")] |
        if length == 0 then "" elif length == 1 then .[0].uuid else error("Duplicate inbound tag") end
    ' <<< "$profile"
}

check_hy2_config() {
    local profile="$1"
    jq -e --argjson expected "$HY2_CONFIG" '
        [.config.inbounds[] | select(.tag == "HYSTERIA BBR")] == [$expected]
    ' <<< "$profile" >/dev/null
}

check_hy2_position() {
    local profile="$1"
    jq -e --arg reality "$REALITY_TAG" '
        [.config.inbounds[].tag] as $tags | ($tags | index($reality)) as $index |
        $index != null and $tags[$index + 1] == "HYSTERIA BBR"
    ' <<< "$profile" >/dev/null
}

find_node_in_panel() {
    echo -e "${CYAN}${INFO}${NC} Checking node configuration..."
    echo -e "${GRAY}  ${ARROW}${NC} Fetching node and config profile"
    local response node profile
    response=$(make_panel_api_request GET "/api/nodes") || error "Failed to fetch nodes"
    node=$(jq -ce --arg address "$SELFSTEAL_DOMAIN" '
        .response | map(select(.address == $address and .port == 2222)) |
        select(length == 1) | .[0]
    ' <<< "$response") || error "Expected exactly one node with address $SELFSTEAL_DOMAIN and port 2222"
    NODE_UUID=$(jq -er '.uuid' <<< "$node") || error "Node UUID not found"
    NODE_NAME=$(jq -er '.name' <<< "$node") || error "Node name not found"
    PROFILE_UUID=$(jq -er '.configProfile.activeConfigProfileUuid | strings' <<< "$node") || error "Node has no active profile"
    profile=$(fetch_profile) || error "Node must use StealConfig"
    REALITY_UUID=$(jq -er '
        [.configProfile.activeInbounds[] | select(.type == "vless" and .security == "reality" and .port == 443)] |
        select(length == 1) | .[0].uuid
    ' <<< "$node") || error "Expected one active VLESS Reality inbound on port 443"
    REALITY_TAG=$(jq -er --arg uuid "$REALITY_UUID" '.inbounds[] | select(.uuid == $uuid) | .tag' <<< "$profile") || error "Reality inbound not found in StealConfig"
    HOST_TAG="HY2:${NODE_UUID//-/}"
    HOST_TAG="${HOST_TAG^^}"
    HY2_CONFIG=$(build_inbound_config) || error "Failed to generate Hysteria2 config"
    echo -e "${GREEN}${CHECK}${NC} Node configuration checked"
}

wait_for_node() {
    local expected="${1:-any}"
    local attempt=1 max_attempts=30 node udp_listener tcp_listener
    while [ "$attempt" -le "$max_attempts" ]; do
        udp_listener=$(ss -H -lun 'sport = :443') || return 1
        tcp_listener=$(ss -H -ltn 'sport = :443') || return 1
        if [ -n "$tcp_listener" ] && node=$(fetch_node) &&
            jq -e '.isConnected == true and .isDisabled == false and .xrayUptime > 0' <<< "$node" >/dev/null; then
            if [ "$expected" = any ] ||
                { [ "$expected" = active ] && [ -n "$udp_listener" ]; } ||
                { [ "$expected" = inactive ] && [ -z "$udp_listener" ]; }; then
                return 0
            fi
        fi
        if [ "$attempt" -lt "$max_attempts" ]; then
            if [ "$attempt" -eq 1 ]; then
                echo -e "${GRAY}  ${ARROW}${NC} Waiting for node"
            fi
            sleep 3
        fi
        ((attempt++))
    done
    return 1
}

#===============================
# LOCAL CONFIGURATION FUNCTIONS
#===============================

check_certificate() {
    local cert_key private_key
    [ -f "$CERT_DIR/fullchain.pem" ] && [ -f "$CERT_DIR/privkey.pem" ] && [ -f "$RENEWAL_FILE" ] ||
        error "Let's Encrypt certificate or renewal configuration not found for $CERT_DOMAIN"
    openssl x509 -in "$CERT_DIR/fullchain.pem" -noout -checkend 0 >/dev/null 2>&1 ||
        error "Certificate is invalid or expired"
    cert_key=$(openssl x509 -in "$CERT_DIR/fullchain.pem" -pubkey -noout 2>/dev/null) ||
        error "Failed to read certificate public key"
    private_key=$(openssl pkey -in "$CERT_DIR/privkey.pem" -pubout -passin pass: 2>/dev/null) ||
        error "Certificate private key is invalid"
    [ -n "$cert_key" ] && [ "$cert_key" = "$private_key" ] || error "Certificate and private key do not match"
}

prepare_installation() {
    local profile node squad config
    profile=$(fetch_profile) || error "Failed to read StealConfig"
    HY2_UUID=$(find_hy2_inbound "$profile") || error "Failed to identify Hysteria2 inbound"
    if [ -n "$HY2_UUID" ]; then
        check_hy2_config "$profile" || error "Existing HYSTERIA BBR inbound has different settings. Review it in the panel first."
        check_hy2_position "$profile" || error "Existing HYSTERIA BBR inbound is not immediately after Reality"
    fi
    node=$(fetch_node) || error "Failed to read node"
    if ! jq -e --arg uuid "$HY2_UUID" '
        .isConnected == true and .isDisabled == false and
        all(.configProfile.activeInbounds[]; .uuid != $uuid and .type != "hysteria")
    ' <<< "$node" >/dev/null; then
        error "Node must be connected and have no active Hysteria2 inbound before installation"
    fi
    local udp_listener
    udp_listener=$(ss -H -lun 'sport = :443') || error "Failed to check UDP port 443"
    [ -z "$udp_listener" ] || error "UDP port 443 is already in use"
    squad=$(fetch_default_squad) || error "Default-Squad not found"
    jq -e --arg uuid "$REALITY_UUID" 'any(.inbounds[]; .uuid == $uuid)' <<< "$squad" >/dev/null ||
        error "Default-Squad does not contain this node's Reality inbound"

    CERT_DOMAIN=$(extract_domain "$SELFSTEAL_DOMAIN")
    set_certificate_paths
    check_certificate

    ORIGINAL_HOOK=$(grep -E '^renew_hook[[:space:]]*=' "$RENEWAL_FILE")
    if [[ "$ORIGINAL_HOOK" != *"/opt/remnanode"* ]] ||
        [[ "$ORIGINAL_HOOK" != *"docker compose up -d --force-recreate --no-deps remnawave-nginx"* ]] ||
        [[ "$ORIGINAL_HOOK" == *$'\n'* ]]; then
        error "Unrecognized certificate renewal hook in $RENEWAL_FILE"
    fi
    UPDATED_HOOK="${ORIGINAL_HOOK/--no-deps remnawave-nginx/--no-deps remnanode remnawave-nginx}"
    config=$(docker compose config --format json) || error "Invalid Docker Compose configuration"
    check_compose_mounts remove "$config" || error "Hysteria2 certificate mounts already exist"
    if grep -Fq '# BEGIN HYSTERIA2' "/opt/remnanode/docker-compose.yml"; then
        error "Hysteria2 Compose block exists without setup state"
    fi

    local response
    response=$(make_panel_api_request GET "/api/hosts") || error "Failed to read hosts"
    jq -e --arg address "$SELFSTEAL_DOMAIN" --arg inbound "$HY2_UUID" --arg tag "$HOST_TAG" '
        all(.response[]; ((.tags // []) | index($tag) | not) and
            (.address != $address or .inbound.configProfileInboundUuid != $inbound))
    ' <<< "$response" >/dev/null || error "An existing Hysteria2 host requires manual review"

    HOST_UUID=""
    UFW_OWNED=false
    ACTIVATION_PENDING=false
    INBOUND_TAG_PENDING=false
    SQUAD_TAG_PENDING=false
    INBOUND_CREATE_INTENT=""
    SQUAD_ADD_INTENT=""
    PHASE=installing
    mkdir -p -m 700 "/opt/remnanode/.hysteria2" && chmod 700 "/opt/remnanode/.hysteria2" || error "Failed to create backup directory"
    cp -a "/opt/remnanode/docker-compose.yml" "/opt/remnanode/.hysteria2/docker-compose.yml.before" &&
        cp -a "$RENEWAL_FILE" "/opt/remnanode/.hysteria2/renewal.conf.before" ||
        error "Failed to save original configuration"
    (umask 077; printf '%s\n' "$profile" > "/opt/remnanode/.hysteria2/stealconfig.json.before") ||
        error "Failed to save original StealConfig"
    save_state
}

recreate_node() {
    docker compose up -d --no-deps --force-recreate --pull never remnanode > "/opt/remnanode/.hysteria2/compose.log" 2>&1
}

restore_pending_compose() {
    echo -e "${CYAN}${INFO}${NC} Restoring previous Docker Compose configuration..."
    local candidate
    if ! cmp -s "/opt/remnanode/docker-compose.yml" "/opt/remnanode/.hysteria2/docker-compose.yml.previous"; then
        echo -e "${GRAY}  ${ARROW}${NC} Restoring saved Compose file"
        cmp -s "/opt/remnanode/docker-compose.yml" "/opt/remnanode/.hysteria2/docker-compose.yml.pending" ||
            error "Compose file changed during an incomplete operation. Review the saved copies"
        candidate=$(mktemp "/opt/remnanode/.hysteria2-compose.XXXXXX.yml") || error "Failed to prepare Compose recovery"
        cp -a "/opt/remnanode/.hysteria2/docker-compose.yml.previous" "$candidate" &&
            cmp -s "/opt/remnanode/docker-compose.yml" "/opt/remnanode/.hysteria2/docker-compose.yml.pending" &&
            mv -f "$candidate" "/opt/remnanode/docker-compose.yml" ||
            error "Failed to restore the previous Compose file"
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Recreating remnanode and checking node status"
    docker compose config -q && recreate_node && wait_for_node ||
        error "Failed to restore Compose configuration. Review /opt/remnanode/.hysteria2/compose.log"
    rm -f "/opt/remnanode/.hysteria2/docker-compose.yml.pending" || error "Failed to clear completed Compose recovery"
    echo -e "${GREEN}${CHECK}${NC} Previous Docker Compose configuration restored"
}

configure_compose() {
    local action="$1"
    local candidate config snapshot pending
    if [ -f "/opt/remnanode/.hysteria2/docker-compose.yml.pending" ]; then
        restore_pending_compose
        echo
    fi
    echo -e "${CYAN}${INFO}${NC} Updating Docker Compose configuration..."
    snapshot=$(mktemp "/opt/remnanode/.hysteria2-compose.XXXXXX.yml") || error "Failed to prepare Compose snapshot"
    cp -a "/opt/remnanode/docker-compose.yml" "$snapshot" || error "Failed to copy Compose file"
    candidate=$(mktemp "/opt/remnanode/.hysteria2-compose.XXXXXX.yml") || error "Failed to prepare Compose file"
    cp -a "$snapshot" "$candidate" || error "Failed to copy Compose snapshot"
    echo -e "${GRAY}  ${ARROW}${NC} Preparing and validating Compose file"
    if ! render_compose "$action" "$snapshot" > "$candidate" ||
        ! docker compose -f "$candidate" config -q; then
        rm -f "$snapshot" "$candidate"
        error "Failed to prepare valid Compose configuration"
    fi
    if ! config=$(docker compose -f "$candidate" config --format json) ||
        ! check_compose_mounts "$action" "$config"; then
        rm -f "$snapshot" "$candidate"
        error "Unexpected Hysteria2 certificate mounts"
    fi

    if ! cmp -s "/opt/remnanode/docker-compose.yml" "$snapshot"; then
        rm -f "$snapshot" "$candidate"
        error "Compose file changed while preparing the update. Run the script again"
    fi
    if cmp -s "$snapshot" "$candidate" && check_container_mounts "$action"; then
        rm -f "$snapshot" "$candidate"
        echo -e "${GRAY}  ${ARROW}${NC} Compose configuration already applied"
        echo -e "${GREEN}${CHECK}${NC} Docker Compose unchanged"
        return 0
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Backing up current Compose file"
    cp -a "$snapshot" "/opt/remnanode/.hysteria2/docker-compose.yml.previous" || error "Failed to back up Compose file"
    pending=$(mktemp "/opt/remnanode/.hysteria2/compose-pending.XXXXXX") || error "Failed to prepare Compose recovery"
    cp -a "$candidate" "$pending" &&
        mv -f "$pending" "/opt/remnanode/.hysteria2/docker-compose.yml.pending" ||
        error "Failed to save Compose recovery state"
    if ! cmp -s "/opt/remnanode/docker-compose.yml" "$snapshot"; then
        rm -f "$snapshot" "$candidate" "/opt/remnanode/.hysteria2/docker-compose.yml.pending"
        error "Compose file changed before replacement. Run the script again"
    fi
    mv -f "$candidate" "/opt/remnanode/docker-compose.yml" || error "Failed to replace Compose file"
    rm -f "$snapshot"
    echo -e "${GRAY}  ${ARROW}${NC} Recreating remnanode and checking node status"
    if config=$(docker compose config --format json) &&
        check_compose_mounts "$action" "$config" &&
        recreate_node && check_container_mounts "$action" && wait_for_node; then
        rm -f "/opt/remnanode/.hysteria2/docker-compose.yml.pending" || error "Failed to clear completed Compose recovery"
        echo -e "${GREEN}${CHECK}${NC} Docker Compose updated"
        return 0
    fi

    echo -e "${RED}${CROSS}${NC} Failed to update Docker Compose" >&2
    echo
    restore_pending_compose
    report_saved_state
    exit 1
}

configure_renewal_hook() {
    local action="$1"
    local current desired previous candidate snapshot
    previous="$ORIGINAL_HOOK"
    desired="$UPDATED_HOOK"
    if [ "$action" = remove ]; then
        previous="$UPDATED_HOOK"
        desired="$ORIGINAL_HOOK"
    fi
    echo -e "${CYAN}${INFO}${NC} Updating certificate renewal hook..."
    snapshot=$(mktemp "${RENEWAL_FILE}.XXXXXX") || error "Failed to prepare renewal snapshot"
    cp -a "$RENEWAL_FILE" "$snapshot" || error "Failed to copy renewal configuration"
    if ! current=$(grep -E '^renew_hook[[:space:]]*=' "$snapshot"); then
        rm -f "$snapshot"
        error "Renewal hook not found"
    fi
    if [ "$current" = "$desired" ]; then
        rm -f "$snapshot"
        echo -e "${GRAY}  ${ARROW}${NC} Renewal hook already configured"
        echo -e "${GREEN}${CHECK}${NC} Renewal hook unchanged"
        return 0
    fi
    if [ "$current" != "$previous" ]; then
        rm -f "$snapshot"
        error "Renewal hook changed since setup. Review $RENEWAL_FILE"
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Writing renewal configuration"
    candidate=$(mktemp "${RENEWAL_FILE}.XXXXXX") || error "Failed to prepare renewal file"
    if ! cp -a "$snapshot" "$candidate" ||
        ! HY2_RENEW_HOOK="$desired" awk '/^renew_hook[[:space:]]*=/ {print ENVIRON["HY2_RENEW_HOOK"]; next} {print}' "$snapshot" > "$candidate" ||
        ! cmp -s "$RENEWAL_FILE" "$snapshot" ||
        ! mv -f "$candidate" "$RENEWAL_FILE"; then
        rm -f "$snapshot" "$candidate"
        error "Renewal configuration changed or could not be updated. Run the script again"
    fi
    rm -f "$snapshot"
    echo -e "${GREEN}${CHECK}${NC} Renewal hook updated"
}

configure_firewall() {
    local action="$1"
    local rules
    echo -e "${CYAN}${INFO}${NC} Updating UFW rules..."
    rules=$(ufw show added) || error "Failed to read UFW rules"
    if [ "$action" = install ]; then
        if grep -Eq '^ufw allow 443/udp( |$)' <<< "$rules"; then
            echo -e "${GRAY}  ${ARROW}${NC} UDP port 443 already allowed"
        else
            echo -e "${GRAY}  ${ARROW}${NC} Allowing UDP port 443"
            UFW_OWNED=true
            save_state
            ufw allow 443/udp comment 'Hysteria2' >/dev/null || error "Failed to allow UDP port 443"
            rules=$(ufw show added) || error "Failed to verify UFW rules"
            grep -Eq "^ufw allow 443/udp comment (Hysteria2|'Hysteria2'|\"Hysteria2\")$" <<< "$rules" || error "Hysteria2 firewall rule was not added"
        fi
    elif [ "$UFW_OWNED" = true ] && grep -Eq "^ufw allow 443/udp comment (Hysteria2|'Hysteria2'|\"Hysteria2\")$" <<< "$rules"; then
        echo -e "${GRAY}  ${ARROW}${NC} Removing Hysteria2 firewall rule"
        ufw --force delete allow 443/udp >/dev/null || error "Failed to remove Hysteria2 firewall rule"
        rules=$(ufw show added) || error "Failed to verify UFW rules"
        if grep -Eq "^ufw allow 443/udp comment (Hysteria2|'Hysteria2'|\"Hysteria2\")$" <<< "$rules"; then
            error "Hysteria2 firewall rule was not removed"
        fi
    else
        echo -e "${GRAY}  ${ARROW}${NC} No Hysteria2 firewall rule to remove"
    fi
    echo -e "${GREEN}${CHECK}${NC} UFW rules updated"
}

#===============================
# PANEL CONFIGURATION FUNCTIONS
#===============================

# Shared profile and squad updates must be run sequentially across nodes.
shared_ownership_tag() {
    local tag="HY2:${HY2_UUID//-/}"
    echo "${tag^^}"
}

has_shared_ownership() {
    local object="$1"
    jq -e --arg tag "$(shared_ownership_tag)" '(.tags // []) | index($tag) != null' <<< "$object" >/dev/null
}

update_shared_ownership() {
    local resource="$1"
    local action="$2"
    local object endpoint tags data response tag
    tag=$(shared_ownership_tag)
    if [ "$resource" = profile ]; then
        object=$(fetch_profile) || return 1
        endpoint="/api/config-profiles/tags"
    else
        object=$(fetch_default_squad) || return 1
        endpoint="/api/internal-squads/tags"
    fi
    tags=$(jq -ce '.tags // [] | select(type == "array")' <<< "$object") || return 1
    if [ "$action" = add ]; then
        has_shared_ownership "$object" && return 0
        if [ "$(jq 'length' <<< "$tags")" -ge 10 ]; then
            echo -e "${YELLOW}${WARNING}${NC} No free tag slot for shared Hysteria2 ownership. Keeping this resource on removal"
            return 2
        fi
        tags=$(jq -c --arg tag "$tag" '. + [$tag]' <<< "$tags") || return 1
    else
        has_shared_ownership "$object" || return 0
        tags=$(jq -c --arg tag "$tag" 'map(select(. != $tag))' <<< "$tags") || return 1
    fi
    data=$(jq -c --argjson tags "$tags" '{uuid, tags: $tags}' <<< "$object") || return 1
    response=$(make_panel_api_request PATCH "$endpoint" "$data") || return 1
    jq -e --argjson data "$data" '
        .response.uuid == $data.uuid and (.response.tags | sort) == ($data.tags | sort)
    ' <<< "$response" >/dev/null
}

record_pending_ownership() {
    local resource="$1"
    local result
    if update_shared_ownership "$resource" add; then
        result=0
    else
        result=$?
    fi
    [ "$result" -eq 0 ] || [ "$result" -eq 2 ] || error "Failed to record shared Hysteria2 ownership"
    if [ "$resource" = profile ]; then
        INBOUND_TAG_PENDING=false
    else
        SQUAD_TAG_PENDING=false
    fi
    save_state
}

reconcile_shared_intents() {
    local object existing confirmed
    if [ -n "$INBOUND_CREATE_INTENT" ]; then
        object=$(fetch_profile) || error "Failed to reconcile pending StealConfig update"
        existing=$(find_hy2_inbound "$object") || error "Failed to identify pending Hysteria2 inbound"
        confirmed=false
        if [ -n "$existing" ]; then
            HY2_UUID="$existing"
            if jq -e --argjson intent "$INBOUND_CREATE_INTENT" '
                $intent.priorAbsent == true and .uuid == $intent.uuid and .config == $intent.config
            ' <<< "$object" >/dev/null || has_shared_ownership "$object"; then
                confirmed=true
            fi
        fi
        if [ "$confirmed" = true ]; then
            INBOUND_TAG_PENDING=true
            save_state
        else
            INBOUND_TAG_PENDING=false
            echo -e "${YELLOW}${WARNING}${NC} Pending inbound creation could not be confirmed. Keeping any unproven shared inbound on removal"
        fi
        INBOUND_CREATE_INTENT=""
        save_state
        if [ "$confirmed" = true ]; then
            record_pending_ownership profile
        fi
    fi
    if [ -n "$SQUAD_ADD_INTENT" ]; then
        object=$(fetch_default_squad) || error "Failed to reconcile pending Default-Squad update"
        confirmed=false
        if jq -e --argjson intent "$SQUAD_ADD_INTENT" --arg inbound "$HY2_UUID" '
            $intent.priorAbsent == true and .uuid == $intent.uuid and
            ($intent.inbounds | index($inbound)) != null and
            ([.inbounds[].uuid] | sort) == ($intent.inbounds | sort)
        ' <<< "$object" >/dev/null || has_shared_ownership "$object"; then
            confirmed=true
        fi
        if [ "$confirmed" = true ]; then
            SQUAD_TAG_PENDING=true
            save_state
        else
            SQUAD_TAG_PENDING=false
            echo -e "${YELLOW}${WARNING}${NC} Pending squad update could not be confirmed. Keeping any unproven squad membership on removal"
        fi
        SQUAD_ADD_INTENT=""
        save_state
        if [ "$confirmed" = true ]; then
            record_pending_ownership squad
        fi
    fi
}

add_hy2_inbound() {
    echo -e "${CYAN}${INFO}${NC} Updating StealConfig..."
    local profile existing data response
    profile=$(fetch_profile) || error "Failed to read StealConfig"
    existing=$(find_hy2_inbound "$profile") || error "Failed to identify Hysteria2 inbound"
    if [ -n "$existing" ]; then
        check_hy2_config "$profile" || error "Existing HYSTERIA BBR inbound has different settings"
        check_hy2_position "$profile" || error "Existing HYSTERIA BBR inbound is not immediately after Reality"
        [ -z "$HY2_UUID" ] || [ "$HY2_UUID" = "$existing" ] || error "Hysteria2 inbound UUID changed"
        HY2_UUID="$existing"
        echo -e "${GRAY}  ${ARROW}${NC} Hysteria2 inbound already exists"
    else
        echo -e "${GRAY}  ${ARROW}${NC} Adding Hysteria2 inbound after Reality"
        data=$(jq -c --arg reality "$REALITY_TAG" --argjson hy2 "$HY2_CONFIG" '
            {uuid, config: (.config | .inbounds |= map(if .tag == $reality then ., $hy2 else . end))}
        ' <<< "$profile") || error "Failed to build StealConfig update"
        INBOUND_CREATE_INTENT=$(jq -c '. + {priorAbsent: true}' <<< "$data") || error "Failed to prepare inbound creation intent"
        save_state
        response=$(make_panel_api_request PATCH "/api/config-profiles" "$data") || error "Failed to update StealConfig"
        jq -e --argjson data "$data" '.response.uuid == $data.uuid and .response.config == $data.config' <<< "$response" >/dev/null ||
            error "Failed to validate StealConfig update"
        HY2_UUID=$(find_hy2_inbound "$(jq -c '.response' <<< "$response")") || error "Failed to identify new inbound"
        [ -n "$HY2_UUID" ] || error "Hysteria2 inbound UUID not found"
        reconcile_shared_intents
        profile=$(fetch_profile) || error "Failed to read updated StealConfig"
        check_hy2_config "$profile" && check_hy2_position "$profile" || error "Hysteria2 inbound was not added correctly"
    fi
    [ -n "$HY2_UUID" ] || error "Hysteria2 inbound UUID not found"
    save_state
    if [ "$INBOUND_TAG_PENDING" = true ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Recording Hysteria2 inbound ownership"
        record_pending_ownership profile
    fi
    echo -e "${GREEN}${CHECK}${NC} StealConfig updated"
}

update_node_inbounds() {
    local action="$1"
    local node data response inbounds
    node=$(fetch_node) || return 1
    jq -e --arg profile "$PROFILE_UUID" --arg reality "$REALITY_UUID" '
        .configProfile.activeConfigProfileUuid == $profile and any(.configProfile.activeInbounds[]; .uuid == $reality)
    ' <<< "$node" >/dev/null || return 1
    inbounds=$(jq -c '[.configProfile.activeInbounds[].uuid]' <<< "$node") || return 1
    if [ "$action" = install ]; then
        jq -e --arg uuid "$HY2_UUID" 'index($uuid) != null' <<< "$inbounds" >/dev/null && return 0
        inbounds=$(jq -c --arg uuid "$HY2_UUID" '. + [$uuid]' <<< "$inbounds") || return 1
    else
        jq -e --arg uuid "$HY2_UUID" 'index($uuid) == null' <<< "$inbounds" >/dev/null && return 0
        inbounds=$(jq -c --arg uuid "$HY2_UUID" 'map(select(. != $uuid))' <<< "$inbounds") || return 1
    fi
    data=$(jq -n --arg uuid "$NODE_UUID" --arg profile "$PROFILE_UUID" --argjson inbounds "$inbounds" '{
        uuid: $uuid,
        configProfile: {
            activeConfigProfileUuid: $profile,
            activeInbounds: $inbounds
        }
    }') || return 1
    response=$(make_panel_api_request PATCH "/api/nodes" "$data") || return 1
    jq -e --arg uuid "$NODE_UUID" --argjson inbounds "$inbounds" '
        .response.uuid == $uuid and ([.response.configProfile.activeInbounds[].uuid] | sort) == ($inbounds | sort)
    ' <<< "$response" >/dev/null
}

restore_previous_inbounds() {
    echo -e "${CYAN}${INFO}${NC} Restoring previous node inbounds..."
    echo -e "${GRAY}  ${ARROW}${NC} Deactivating Hysteria2 on $NODE_NAME"
    update_node_inbounds remove && wait_for_node inactive ||
        error "Failed to restore previous node inbounds"
    ACTIVATION_PENDING=false
    save_state
    echo -e "${GREEN}${CHECK}${NC} Previous node inbounds restored"
}

configure_node_inbounds() {
    local action="$1"
    echo -e "${CYAN}${INFO}${NC} Updating active node inbounds..."
    if [ "$action" = install ]; then
        local node
        node=$(fetch_node) || error "Failed to read node"
        if jq -e --arg uuid "$HY2_UUID" 'any(.configProfile.activeInbounds[]; .uuid == $uuid)' <<< "$node" >/dev/null; then
            echo -e "${GRAY}  ${ARROW}${NC} Hysteria2 is already active on $NODE_NAME"
            wait_for_node active || error "Existing Hysteria2 inbound is not running"
            ACTIVATION_PENDING=false
            save_state
            echo -e "${GREEN}${CHECK}${NC} Node inbounds unchanged"
            return 0
        fi
        echo -e "${GRAY}  ${ARROW}${NC} Activating Hysteria2 on $NODE_NAME"
        ACTIVATION_PENDING=true
        save_state
        if ! update_node_inbounds install || ! wait_for_node active; then
            echo -e "${RED}${CROSS}${NC} Hysteria2 activation failed" >&2
            echo
            restore_previous_inbounds
            report_saved_state
            exit 1
        fi
    else
        echo -e "${GRAY}  ${ARROW}${NC} Deactivating Hysteria2 on $NODE_NAME"
        update_node_inbounds remove && wait_for_node inactive ||
            error "Failed to deactivate Hysteria2 or restore node connectivity"
    fi
    ACTIVATION_PENDING=false
    save_state
    echo -e "${GREEN}${CHECK}${NC} Node inbounds updated"
}

recover_interrupted_activation() {
    local node
    if [ "$ACTIVATION_PENDING" != true ] && [ "$PHASE" != installing ]; then
        return 0
    fi
    [ -n "$HY2_UUID" ] || return 0
    node=$(fetch_node) || error "Failed to check interrupted Hysteria2 activation"
    if ! jq -e --arg uuid "$HY2_UUID" 'any(.configProfile.activeInbounds[]; .uuid == $uuid)' <<< "$node" >/dev/null; then
        return 0
    fi
    echo
    echo -e "${CYAN}${INFO}${NC} Checking interrupted Hysteria2 activation..."
    if ! wait_for_node active; then
        echo -e "${RED}${CROSS}${NC} Hysteria2 is not running" >&2
        echo
        restore_previous_inbounds
        return 0
    fi
    ACTIVATION_PENDING=false
    save_state
    echo -e "${GREEN}${CHECK}${NC} Interrupted activation checked"
}

configure_squad() {
    local action="$1"
    local squad inbounds data response
    echo -e "${CYAN}${INFO}${NC} Updating Default-Squad..."
    squad=$(fetch_default_squad) || error "Default-Squad not found"
    inbounds=$(jq -c '[.inbounds[].uuid]' <<< "$squad") || error "Failed to read squad inbounds"
    if [ "$action" = install ]; then
        if ! jq -e --arg uuid "$REALITY_UUID" 'index($uuid) != null' <<< "$inbounds" >/dev/null; then
            error "Default-Squad does not contain this node's Reality inbound"
        fi
        if jq -e --arg uuid "$HY2_UUID" 'index($uuid) != null' <<< "$inbounds" >/dev/null; then
            echo -e "${GRAY}  ${ARROW}${NC} Hysteria2 inbound already enabled"
            if [ "$SQUAD_TAG_PENDING" = true ]; then
                record_pending_ownership squad
            fi
            echo -e "${GREEN}${CHECK}${NC} Default-Squad unchanged"
            return 0
        fi
        inbounds=$(jq -c --arg uuid "$HY2_UUID" '. + [$uuid]' <<< "$inbounds")
    else
        if jq -e --arg uuid "$HY2_UUID" 'index($uuid) == null' <<< "$inbounds" >/dev/null; then
            echo -e "${GRAY}  ${ARROW}${NC} Hysteria2 inbound already removed"
            update_shared_ownership squad remove || error "Failed to clear Hysteria2 squad ownership"
            echo -e "${GREEN}${CHECK}${NC} Default-Squad unchanged"
            return 0
        fi
        inbounds=$(jq -c --arg uuid "$HY2_UUID" 'map(select(. != $uuid))' <<< "$inbounds")
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Sending squad update"
    data=$(jq -c --argjson inbounds "$inbounds" '{uuid, inbounds: $inbounds}' <<< "$squad") ||
        error "Failed to build squad update"
    if [ "$action" = install ]; then
        SQUAD_ADD_INTENT=$(jq -c '. + {priorAbsent: true}' <<< "$data") || error "Failed to prepare squad update intent"
        save_state
    fi
    response=$(make_panel_api_request PATCH "/api/internal-squads" "$data") || error "Failed to update Default-Squad"
    jq -e --arg uuid "$(jq -r '.uuid' <<< "$squad")" --argjson inbounds "$inbounds" '
        .response.uuid == $uuid and ([.response.inbounds[].uuid] | sort) == ($inbounds | sort)
    ' <<< "$response" >/dev/null || error "Failed to validate Default-Squad update"
    if [ "$action" = install ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Recording Hysteria2 squad ownership"
        reconcile_shared_intents
    else
        update_shared_ownership squad remove || error "Failed to clear Hysteria2 squad ownership"
    fi
    echo -e "${GREEN}${CHECK}${NC} Default-Squad updated"
}

find_managed_host() {
    local response hosts
    response=$(make_panel_api_request GET "/api/hosts") || return 1
    hosts=$(jq -ce --arg tag "$HOST_TAG" --arg uuid "$HOST_UUID" '
        .response | map(select(.uuid == $uuid or ((.tags // []) | index($tag) != null))) |
        select(length <= 1)
    ' <<< "$response") || return 1
    if jq -e 'length == 0' <<< "$hosts" >/dev/null; then
        return 0
    fi
    jq -ce --arg address "$SELFSTEAL_DOMAIN" --arg profile "$PROFILE_UUID" --arg inbound "$HY2_UUID" --arg tag "$HOST_TAG" '
        .[0] | select(.address == $address and .inbound.configProfileUuid == $profile and
            .inbound.configProfileInboundUuid == $inbound and ((.tags // []) | index($tag) != null))
    ' <<< "$hosts"
}

configure_host() {
    local action="$1"
    local host data response
    echo -e "${CYAN}${INFO}${NC} Updating Hysteria2 host..."
    host=$(find_managed_host) || error "Failed to verify Hysteria2 host ownership"
    if [ "$action" = install ]; then
        if [ -n "$host" ]; then
            jq -e --arg address "$SELFSTEAL_DOMAIN" '
                .port == 443 and .sni == $address and .securityLayer == "TLS" and
                .alpn == "h3" and .fingerprint == "firefox" and .isDisabled == false and
                .finalMask.quicParams == {congestion: "bbr", maxIdleTimeout: 30, keepAlivePeriod: 10}
            ' <<< "$host" >/dev/null || error "Existing Hysteria2 host settings changed"
            HOST_UUID=$(jq -er '.uuid' <<< "$host") || error "Host UUID not found"
            save_state
            echo -e "${GRAY}  ${ARROW}${NC} Hysteria2 host already exists"
            echo -e "${GREEN}${CHECK}${NC} Hysteria2 host unchanged"
            return 0
        fi
        echo -e "${GRAY}  ${ARROW}${NC} Creating host for $SELFSTEAL_DOMAIN"
        data=$(jq -n \
            --arg remark "$HOST_REMARK" \
            --arg address "$SELFSTEAL_DOMAIN" \
            --arg profile "$PROFILE_UUID" \
            --arg inbound "$HY2_UUID" \
            --arg tag "$HOST_TAG" '{
                remark: $remark,
                address: $address,
                port: 443,
                sni: $address,
                securityLayer: "TLS",
                alpn: "h3",
                fingerprint: "firefox",
                isDisabled: false,
                tags: [$tag],
                finalMask: {
                    quicParams: {
                        congestion: "bbr",
                        maxIdleTimeout: 30,
                        keepAlivePeriod: 10
                    }
                },
                inbound: {
                    configProfileUuid: $profile,
                    configProfileInboundUuid: $inbound
                }
            }') || error "Failed to build host configuration"
        if ! response=$(make_panel_api_request POST "/api/hosts" "$data"); then
            if host=$(find_managed_host) && [ -z "$host" ]; then
                HOST_REMARK=""
                save_state
            fi
            error "Failed to create Hysteria2 host"
        fi
        HOST_UUID=$(jq -er '.response.uuid | strings' <<< "$response") || error "Host UUID not found"
        save_state
        echo -e "${GREEN}${CHECK}${NC} Hysteria2 host created"
    elif [ -n "$host" ]; then
        HOST_UUID=$(jq -er '.uuid' <<< "$host") || error "Host UUID not found"
        echo -e "${GRAY}  ${ARROW}${NC} Removing host for $SELFSTEAL_DOMAIN"
        make_panel_api_request DELETE "/api/hosts/$HOST_UUID" >/dev/null || error "Failed to remove Hysteria2 host"
        echo -e "${GREEN}${CHECK}${NC} Hysteria2 host removed"
    else
        echo -e "${GRAY}  ${ARROW}${NC} Hysteria2 host already removed"
        echo -e "${GREEN}${CHECK}${NC} Host step skipped"
    fi
}

remove_hy2_inbound() {
    echo -e "${CYAN}${INFO}${NC} Checking shared Hysteria2 inbound..."
    local profile existing nodes hosts squads squad data response
    profile=$(fetch_profile) || error "Failed to read StealConfig"
    existing=$(find_hy2_inbound "$profile") || error "Failed to identify Hysteria2 inbound"
    if [ -z "$existing" ] || [ -z "$HY2_UUID" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} No managed Hysteria2 inbound to remove"
        if [ -n "$HY2_UUID" ]; then
            update_shared_ownership profile remove && update_shared_ownership squad remove ||
                error "Failed to clear completed Hysteria2 ownership"
        fi
        echo -e "${GREEN}${CHECK}${NC} StealConfig unchanged"
        return 0
    fi
    [ "$existing" = "$HY2_UUID" ] && check_hy2_config "$profile" ||
        error "Hysteria2 inbound changed since setup"
    nodes=$(make_panel_api_request GET "/api/nodes") || error "Failed to check other nodes"
    hosts=$(make_panel_api_request GET "/api/hosts") || error "Failed to check other hosts"
    squads=$(make_panel_api_request GET "/api/internal-squads") || error "Failed to check other squads"
    jq -e '.response | type == "array"' <<< "$nodes" >/dev/null &&
        jq -e '.response | type == "array"' <<< "$hosts" >/dev/null &&
        jq -e '.response.internalSquads | type == "array"' <<< "$squads" >/dev/null ||
        error "Failed to validate shared inbound references"
    if ! jq -e --arg uuid "$HY2_UUID" 'all(.response[].configProfile.activeInbounds[]; .uuid != $uuid)' <<< "$nodes" >/dev/null ||
        ! jq -e --arg uuid "$HY2_UUID" 'all(.response[]; .inbound.configProfileInboundUuid != $uuid)' <<< "$hosts" >/dev/null ||
        ! jq -e --arg uuid "$HY2_UUID" 'all(.response.internalSquads[] | select(.name != "Default-Squad") | .inbounds[]; .uuid != $uuid)' <<< "$squads" >/dev/null ||
        ! jq -e 'all(.config.routing.rules[]?; ((.inboundTag // []) | index("HYSTERIA BBR")) == null)' <<< "$profile" >/dev/null; then
        echo -e "${GRAY}  ${ARROW}${NC} Hysteria2 inbound is still in use, keeping it"
        echo -e "${GREEN}${CHECK}${NC} StealConfig unchanged"
        return 0
    fi

    squad=$(fetch_default_squad) || error "Default-Squad not found"
    if has_shared_ownership "$squad"; then
        echo -e "${GRAY}  ${ARROW}${NC} No other nodes, hosts or squads use Hysteria2"
        echo -e "${GREEN}${CHECK}${NC} Managed squad membership can be removed"
        echo
        configure_squad remove
        squad=$(fetch_default_squad) || error "Failed to read updated Default-Squad"
        echo
        echo -e "${CYAN}${INFO}${NC} Checking shared Hysteria2 inbound..."
    fi
    if ! has_shared_ownership "$profile" ||
        jq -e --arg uuid "$HY2_UUID" 'any(.inbounds[]; .uuid == $uuid)' <<< "$squad" >/dev/null; then
        echo -e "${GRAY}  ${ARROW}${NC} Shared inbound or squad membership is not owned by this script, keeping it"
        echo -e "${GREEN}${CHECK}${NC} StealConfig unchanged"
        return 0
    fi
    echo -e "${GRAY}  ${ARROW}${NC} No remaining references to Hysteria2"
    echo -e "${GREEN}${CHECK}${NC} Managed Hysteria2 inbound can be removed"
    echo
    echo -e "${CYAN}${INFO}${NC} Updating StealConfig..."
    echo -e "${GRAY}  ${ARROW}${NC} Removing Hysteria2 inbound"
    profile=$(fetch_profile) || error "Failed to read StealConfig"
    check_hy2_config "$profile" && has_shared_ownership "$profile" ||
        error "Hysteria2 inbound changed during removal"
    data=$(jq -c '{uuid, config: (.config | .inbounds |= map(select(.tag != "HYSTERIA BBR")))}' <<< "$profile") ||
        error "Failed to build StealConfig update"
    response=$(make_panel_api_request PATCH "/api/config-profiles" "$data") || error "Failed to remove Hysteria2 inbound"
    jq -e --argjson data "$data" '
        .response.uuid == $data.uuid and .response.config == $data.config and all(.response.inbounds[]; .tag != "HYSTERIA BBR")
    ' <<< "$response" >/dev/null || error "Failed to validate StealConfig update"
    update_shared_ownership profile remove || error "Failed to clear Hysteria2 profile ownership"
    echo -e "${GREEN}${CHECK}${NC} StealConfig updated"
}

#====================
# SCENARIO FUNCTIONS
#====================

install_hysteria2() {
    echo
    echo -e "${GREEN}Preparing node${NC}"
    echo -e "${GREEN}==============${NC}"
    echo
    find_node_in_panel
    if [ -f "/opt/remnanode/.hysteria2/state.sh" ]; then
        load_state
        [ "$PHASE" != removing ] || error "Complete Hysteria2 removal before installing again"
        reconcile_shared_intents
        recover_interrupted_activation
        check_certificate
        if ! validate_host_remark "$HOST_REMARK"; then
            local host
            host=$(find_managed_host) || error "Failed to verify Hysteria2 host ownership"
            if [ -n "$host" ]; then
                HOST_REMARK=$(jq -er '.remark' <<< "$host") || error "Host remark not found"
            else
                echo
                input_host_remark
            fi
            save_state
        fi
    else
        prepare_installation
    fi

    echo
    configure_renewal_hook install
    echo
    configure_compose install
    echo
    configure_firewall install

    echo
    echo -e "${GREEN}Configuring panel${NC}"
    echo -e "${GREEN}=================${NC}"
    echo
    add_hy2_inbound
    echo
    configure_squad install
    echo
    configure_node_inbounds install
    echo
    configure_host install
    PHASE=installed
    save_state

    echo
    echo -e "${PURPLE}========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Installation complete"
    echo -e "${PURPLE}========================${NC}"
    echo
    echo -e "${WHITE}• If automatic server selection is enabled, add the UUID of the new Hysteria2 host to the Xray JSON template!${NC}"
    echo
}

remove_hysteria2() {
    echo
    echo -e "${GREEN}Configuring panel${NC}"
    echo -e "${GREEN}=================${NC}"
    echo
    find_node_in_panel > /dev/null
    load_state
    echo -e "${YELLOW}${WARNING}${NC} Hysteria2 will be removed from $NODE_NAME ($SELFSTEAL_DOMAIN)"
    echo
    echo -ne "${YELLOW}Are you sure? (y/n): ${NC}"
    local confirm
    read -r confirm || confirm=""
    echo
    confirm=$(printf '%s' "$confirm" | tr -cd 'a-zA-Z')
    if [ "$confirm" != y ] && [ "$confirm" != Y ]; then
        echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
        echo
        return 0
    fi
    PHASE=removing
    save_state
    reconcile_shared_intents
    local profile existing
    profile=$(fetch_profile) || error "Failed to read StealConfig"
    existing=$(find_hy2_inbound "$profile") || error "Failed to identify Hysteria2 inbound"
    if [ -n "$existing" ]; then
        check_hy2_config "$profile" || error "Hysteria2 inbound changed since setup"
        [ -z "$HY2_UUID" ] || [ "$HY2_UUID" = "$existing" ] || error "Hysteria2 inbound UUID changed"
        HY2_UUID="$existing"
        save_state
        if [ "$INBOUND_TAG_PENDING" = true ]; then
            record_pending_ownership profile
        fi
        if [ "$SQUAD_TAG_PENDING" = true ]; then
            local squad
            squad=$(fetch_default_squad) || error "Default-Squad not found"
            if jq -e --arg uuid "$HY2_UUID" 'any(.inbounds[]; .uuid == $uuid)' <<< "$squad" >/dev/null; then
                record_pending_ownership squad
            fi
        fi
    fi

    configure_host remove
    echo
    configure_node_inbounds remove
    echo
    remove_hy2_inbound

    echo
    echo -e "${GREEN}Restoring node${NC}"
    echo -e "${GREEN}==============${NC}"
    echo
    configure_compose remove
    echo
    configure_renewal_hook remove
    echo
    configure_firewall remove

    local backup_dir="/opt/remnanode/hysteria2-backup-$(date +%Y%m%d-%H%M%S)-$$"
    mv "/opt/remnanode/.hysteria2" "$backup_dir" || error "Failed to archive setup backups"
    echo
    echo -e "${PURPLE}=====================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Removal complete"
    echo -e "${PURPLE}=====================${NC}"
    echo
    echo -e "${WHITE}• If automatic server selection is enabled, delete the UUID of the current Hysteria2 host from the Xray JSON template!${NC}"
    echo
}

#==================
# MAIN ENTRY POINT
#==================

main() {
    check_system
    local choice
    show_main_menu
    if ! read -r choice; then
        echo
        error "Failed to read menu choice"
    fi
    case "$choice" in
        1)
            load_node_credentials
            if [ ! -f "/opt/remnanode/.hysteria2/state.sh" ]; then
                echo
                input_host_remark
            fi
            install_hysteria2
            ;;
        2)
            if [ -f "/opt/remnanode/.hysteria2/state.sh" ]; then
                load_node_credentials
                remove_hysteria2
            else
                echo
                echo -e "${YELLOW}${WARNING}${NC} Exiting..."
                echo
                exit 0
            fi
            ;;
        3)
            if [ ! -f "/opt/remnanode/.hysteria2/state.sh" ]; then
                echo
                echo -e "${RED}${CROSS}${NC} Invalid option. Please enter 1-2."
                echo
                exit 1
            fi
            echo
            echo -e "${YELLOW}${WARNING}${NC} Exiting..."
            echo
            exit 0
            ;;
        *)
            local max_option=2
            [ -f "/opt/remnanode/.hysteria2/state.sh" ] && max_option=3
            echo
            echo -e "${RED}${CROSS}${NC} Invalid option. Please enter 1-$max_option."
            echo
            exit 1
            ;;
    esac
}

main
exit 0
