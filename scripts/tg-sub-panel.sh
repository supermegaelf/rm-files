#!/bin/bash

#==============
# TG-SUB PANEL
#==============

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

REMNAWAVE_DIR="/opt/remnawave"
SHIM_DIR="${REMNAWAVE_DIR}/tg-sub-expire"
STATE_FILE="${SHIM_DIR}/tg-sub-expire.state"
NGINX_CONF="${REMNAWAVE_DIR}/nginx.conf"
COMPOSE_OVERRIDE="${REMNAWAVE_DIR}/docker-compose.override.yml"
SHIM_COMPOSE="${SHIM_DIR}/docker-compose.yml"

SUB_PREFIX="sub"
SWAP_STATUSES="expired,limited"

#=======================
# VALIDATION AND CHECKS
#=======================
error() {
    echo -e "${RED}${CROSS}${NC} $1"
    echo
    exit 1
}

check_root() {
    if [[ $EUID -ne 0 ]]; then
        error "Script must be run as root"
    fi
}

check_prerequisites() {
    [ -f "${REMNAWAVE_DIR}/docker-compose.yml" ] || error "Remnawave not found at ${REMNAWAVE_DIR}"
    [ -f "$NGINX_CONF" ] || error "nginx.conf not found at ${NGINX_CONF}"
    command -v docker > /dev/null 2>&1 || error "Docker is not installed"
    command -v curl > /dev/null 2>&1 || error "curl is not installed"
    command -v jq > /dev/null 2>&1 || error "jq is not installed"
    command -v flock > /dev/null 2>&1 || error "flock is not installed"
}

#=================
# INPUT FUNCTIONS
#=================
input_service_shortuuid() {
    echo -ne "${CYAN}TG service shortUuid: ${NC}"
    read -r SERVICE_SHORT_UUID || { echo; error "Input cancelled"; }
    while ! [[ "$SERVICE_SHORT_UUID" =~ ^[A-Za-z0-9_-]{4,64}$ ]]; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid shortUuid!"
        echo
        echo -ne "${CYAN}TG service shortUuid: ${NC}"
        read -r SERVICE_SHORT_UUID || { echo; error "Input cancelled"; }
    done
}

input_grace_days() {
    echo -ne "${CYAN}Grace days (default 1, 0 = unlimited): ${NC}"
    read -r GRACE_DAYS || { echo; error "Input cancelled"; }
    GRACE_DAYS="${GRACE_DAYS:-1}"
    while ! [[ "$GRACE_DAYS" =~ ^[0-9]+$ ]]; do
        echo
        echo -e "${RED}${CROSS}${NC} Enter a whole number (0 or more)!"
        echo
        echo -ne "${CYAN}Grace days (default 1, 0 = unlimited): ${NC}"
        read -r GRACE_DAYS || { echo; error "Input cancelled"; }
        GRACE_DAYS="${GRACE_DAYS:-1}"
    done
    GRACE_DAYS="${GRACE_DAYS#"${GRACE_DAYS%%[!0]*}"}"
    GRACE_DAYS="${GRACE_DAYS:-0}"
}

input_bot_username() {
    echo -ne "${CYAN}Telegram bot for renewals (e.g., @test_bot): ${NC}"
    read -r BOT_USERNAME || { echo; error "Input cancelled"; }
    BOT_USERNAME="${BOT_USERNAME#@}"
    while ! [[ "$BOT_USERNAME" =~ ^[A-Za-z0-9_]{4,32}$ ]]; do
        echo
        echo -e "${RED}${CROSS}${NC} Invalid bot username!"
        echo
        echo -ne "${CYAN}Telegram bot for renewals (e.g., @test_bot): ${NC}"
        read -r BOT_USERNAME || { echo; error "Input cancelled"; }
        BOT_USERNAME="${BOT_USERNAME#@}"
    done
    BOT_USERNAME="@${BOT_USERNAME}"
}

#=================
# COMPOSE HELPERS
#=================
select_compose_file() {
    SHIM_FILE="$SHIM_COMPOSE"
    if [ -f "$COMPOSE_OVERRIDE" ]; then
        if grep -Eq '^  remnawave-tg-shim:[[:space:]]*$' "$COMPOSE_OVERRIDE"; then
            if [ -f "$SHIM_COMPOSE" ]; then
                error "Multiple shim Compose configurations found"
            fi
            if ! awk '
                /^[[:space:]]*($|#)/ { next }
                /^[^[:space:]]/ && $0 != "services:" { exit 1 }
                /^  [^[:space:]]/ && $0 != "  remnawave-tg-shim:" { exit 1 }
            ' "$COMPOSE_OVERRIDE" ||
                ! grep -Fxq '    container_name: remnawave-tg-shim' "$COMPOSE_OVERRIDE" ||
                [ ! -f "${SHIM_DIR}/router.php" ]; then
                error "The existing Compose override contains other configuration or an unmanaged shim"
            fi
            SHIM_FILE="$COMPOSE_OVERRIDE"
        fi
    fi
}

compose_shim() {
    if [ "$SHIM_FILE" = "$COMPOSE_OVERRIDE" ]; then
        (cd "$REMNAWAVE_DIR" && docker compose -f docker-compose.yml -f "$COMPOSE_OVERRIDE" "$@")
    else
        (cd "$SHIM_DIR" && docker compose -p remnawave-tg-shim -f "$SHIM_COMPOSE" "$@")
    fi
}

check_service_subscription() {
    local user_response
    [ -f "${REMNAWAVE_DIR}/remnawave-vars.sh" ] || error "Panel API credentials not found"
    source "${REMNAWAVE_DIR}/remnawave-vars.sh" || error "Failed to load panel API credentials"
    [ -n "$REMNAWAVE_TOKEN" ] || error "Panel API token not found"

    user_response=$(curl -fsS --connect-timeout 10 --max-time 30 \
        -H "Authorization: Bearer $REMNAWAVE_TOKEN" \
        -H 'X-Forwarded-For: 127.0.0.1' \
        -H 'X-Forwarded-Proto: https' \
        -H 'X-Remnawave-Client-Type: browser' \
        "http://127.0.0.1:3000/api/users/by-short-uuid/${SERVICE_SHORT_UUID}") || error "Failed to check TG service user"
    if ! jq -e --arg uuid "$SERVICE_SHORT_UUID" '
        .response.shortUuid == $uuid and .response.username == "tg-service" and
        .response.status == "ACTIVE" and
        (.response.activeInternalSquads | type == "array" and length == 1 and .[0].name == "TG-Only")
    ' <<< "$user_response" > /dev/null; then
        error "Subscription must belong to an active tg-service user in the TG-Only squad"
    fi
}

#====================
# SHIM CONFIGURATION
#====================
deploy_shim() {
    echo -e "${CYAN}${INFO}${NC} Deploying subscription shim..."

    mkdir -p "$SHIM_DIR" || error "Failed to create shim directory"

    echo -e "${GRAY}  ${ARROW}${NC} Writing router.php"
    cat > "${SHIM_DIR}/router.php" <<'PHP_EOF' || error "Failed to write router.php"
<?php
declare(strict_types=1);
ini_set('log_errors', '1');

$PANEL   = rtrim((string) (getenv('PANEL_URL')   ?: 'http://127.0.0.1:3000'), '/');
$SUBPAGE = rtrim((string) (getenv('SUBPAGE_URL') ?: 'http://127.0.0.1:3010'), '/');
$SERVICE = trim((string) getenv('SERVICE_SHORT_UUID'));
$SWAP    = array_values(array_filter(array_map('trim',
    explode(',', strtolower((string) (getenv('SWAP_STATUSES') ?: 'expired,limited'))))));
$PREFIX  = trim((string) (getenv('SUB_PREFIX') ?: 'sub'), '/');
$GRACE   = (int) (getenv('GRACE_DAYS') ?: 0);

$method   = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$uri      = $_SERVER['REQUEST_URI'] ?? '/';
$path     = parse_url($uri, PHP_URL_PATH) ?: '/';
$query    = parse_url($uri, PHP_URL_QUERY);
$qs       = $query ? ('?' . $query) : '';

$accept   = $_SERVER['HTTP_ACCEPT'] ?? '';
$clientIp = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? ($_SERVER['REMOTE_ADDR'] ?? '');

function fwdHeaders(): array
{
    $incoming = array_change_key_case(getallheaders(), CASE_LOWER);
    $drop = ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
        'te', 'trailer', 'transfer-encoding', 'upgrade', 'content-length', 'accept-encoding'];
    $drop = array_merge($drop, array_map('trim', explode(',', strtolower($incoming['connection'] ?? ''))));
    $headers = [];
    foreach ($incoming as $name => $value) {
        if (!in_array($name, $drop, true)) {
            $headers[] = $name . ': ' . $value;
        }
    }
    return $headers;
}

function httpReq(string $method, string $url, array $headers, ?string $body = null): array
{
    $opts = ['http' => [
        'method'          => $method,
        'header'          => implode("\r\n", $headers),
        'ignore_errors'   => true,
        'timeout'         => 15,
        'follow_location' => 0,
    ]];
    if ($body !== null) {
        $opts['http']['content'] = $body;
    }
    $out = @file_get_contents($url, false, stream_context_create($opts));

    $code        = 0;
    $respHeaders = [];
    foreach ($http_response_header ?? [] as $line) {
        if (preg_match('#^HTTP/\S+\s+(\d{3})#', $line, $mm)) {
            $code        = (int) $mm[1];
            $respHeaders = [];
            continue;
        }
        $p = explode(':', $line, 2);
        if (count($p) === 2) {
            $respHeaders[strtolower(trim($p[0]))][] = trim($p[1]);
        }
    }

    return ['code' => $code, 'headers' => $respHeaders, 'body' => $out === false ? '' : $out];
}

function emitHeaders(array $headers, array $exclude = []): void
{
    $drop = array_merge(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
        'te', 'trailer', 'transfer-encoding', 'upgrade', 'content-length'], $exclude);
    foreach ($headers['connection'] ?? [] as $value) {
        $drop = array_merge($drop, array_map('trim', explode(',', strtolower($value))));
    }
    foreach ($headers as $name => $values) {
        if (in_array($name, $drop, true)) {
            continue;
        }
        foreach ($values as $value) {
            header($name . ': ' . $value, false);
        }
    }
}

function emitResponse(array $response): void
{
    emitHeaders($response['headers']);
    http_response_code($response['code'] ?: 502);
    echo $response['body'];
}

function passthrough(): void
{
    global $SUBPAGE, $uri, $method;
    $reqBody = ($method === 'GET' || $method === 'HEAD') ? null : file_get_contents('php://input');
    emitResponse(httpReq($method, $SUBPAGE . $uri, fwdHeaders(), $reqBody));
}

if (!preg_match('#^/' . preg_quote($PREFIX, '#') . '/([A-Za-z0-9_-]{4,64})(?=/|$)#', $path, $m)) {
    passthrough();
    exit;
}
$shortUuid = $m[1];

if ($SERVICE === '' || $method !== 'GET' || $shortUuid === $SERVICE) {
    passthrough();
    exit;
}

if (stripos($accept, 'text/html') !== false) {
    passthrough();
    exit;
}

$infoHeaders = ['Accept: application/json', 'X-Forwarded-For: ' . $clientIp, 'X-Forwarded-Proto: https'];
$info   = httpReq('GET', $PANEL . '/api/sub/' . rawurlencode($shortUuid) . '/info', $infoHeaders);
$status    = 'active';
$expiresAt = '';
if ($info['code'] === 200) {
    $data      = json_decode($info['body'], true);
    $status    = strtolower((string) ($data['response']['user']['userStatus'] ?? 'active'));
    $expiresAt = (string) ($data['response']['user']['expiresAt'] ?? '');
} elseif ($info['code'] === 0 || $info['code'] >= 500) {
    error_log("tg-shim sub=$shortUuid action=pass reason=info-fail info={$info['code']}");
}

if (!in_array($status, $SWAP, true)) {
    passthrough();
    exit;
}

if ($GRACE > 0) {
    $expTs = strtotime($expiresAt);
    if ($expTs === false || time() > $expTs + $GRACE * 86400) {
        error_log("tg-shim sub=$shortUuid action=pass reason=grace-expired status=$status");
        passthrough();
        exit;
    }
}

$rest = substr($path, strlen('/' . $PREFIX . '/' . $shortUuid));
$orig = httpReq('GET', $SUBPAGE . $uri, fwdHeaders());
if ($orig['code'] !== 200 ||
    in_array('true', array_map('strtolower', $orig['headers']['x-hwid-max-devices-reached'] ?? []), true) ||
    in_array('true', array_map('strtolower', $orig['headers']['x-hwid-not-supported'] ?? []), true)) {
    emitResponse($orig);
    exit;
}
$svc  = httpReq('GET', $SUBPAGE . '/' . $PREFIX . '/' . rawurlencode($SERVICE)   . $rest . $qs, fwdHeaders());

if ($svc['code'] !== 200 || $svc['body'] === '' ||
    in_array('true', array_map('strtolower', $svc['headers']['x-hwid-max-devices-reached'] ?? []), true) ||
    in_array('true', array_map('strtolower', $svc['headers']['x-hwid-not-supported'] ?? []), true)) {
    error_log("tg-shim sub=$shortUuid action=pass reason=svc-fail status=$status svc={$svc['code']}");
    emitResponse($orig);
    exit;
}

http_response_code(200);
error_log("tg-shim sub=$shortUuid action=swap status=$status svc=200 orig={$orig['code']}");
header('Cache-Control: no-store');

emitHeaders($orig['headers'], ['content-type', 'content-encoding', 'etag', 'last-modified',
    'content-range', 'accept-ranges', 'cache-control', 'expires', 'announce']);
$graceAnnounce = ($status === 'expired')
    ? trim((string) @file_get_contents('/app/grace-announce.txt'))
    : '';
$announce = $graceAnnounce !== ''
    ? 'base64:' . base64_encode($graceAnnounce)
    : ($orig['headers']['announce'][0] ?? null);
if ($announce !== null) {
    header('announce: ' . $announce);
}
header('Content-Type: ' . ($svc['headers']['content-type'][0] ?? 'text/plain; charset=utf-8'));
if (isset($svc['headers']['content-encoding'][0])) {
    header('Content-Encoding: ' . $svc['headers']['content-encoding'][0]);
}
echo $svc['body'];
PHP_EOF

    echo -e "${GRAY}  ${ARROW}${NC} Writing Compose configuration"
    (
        umask 077
        cat > "$SHIM_FILE" <<EOF
services:
  remnawave-tg-shim:
    image: php:8.3-cli-alpine
    container_name: remnawave-tg-shim
    hostname: remnawave-tg-shim
    restart: always
    environment:
      - PANEL_URL=http://127.0.0.1:3000
      - SUBPAGE_URL=http://127.0.0.1:3010
      - SERVICE_SHORT_UUID=${SERVICE_SHORT_UUID}
      - SWAP_STATUSES=${SWAP_STATUSES}
      - GRACE_DAYS=${GRACE_DAYS}
      - SUB_PREFIX=${SUB_PREFIX}
      - PHP_CLI_SERVER_WORKERS=4
    command: php -S 127.0.0.1:3011 /app/router.php
    working_dir: /app
    volumes:
      - ./router.php:/app/router.php:ro
      - ./grace-announce.txt:/app/grace-announce.txt:ro
    network_mode: host
    logging:
      driver: json-file
      options:
        max-size: '30m'
        max-file: '5'
EOF
    ) || error "Failed to write Compose configuration"
    chmod 600 "$SHIM_FILE" || error "Failed to protect Compose configuration"

    if [ ! -f "${SHIM_DIR}/grace-announce.txt" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Writing grace-announce.txt"
        cat > "${SHIM_DIR}/grace-announce.txt" <<GRACE_EOF || error "Failed to write grace announcement"
⚠️ Подписка истекла ⏳
1. Выключите VPN ➔ нажмите 🔄 ➔ включите VPN
2. Откройте Telegram ➔ ${BOT_USERNAME} ➔ Подписка ⭐️ ➔ Продлить 💳
GRACE_EOF
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Starting shim container"
    if ! compose_shim up -d --no-deps remnawave-tg-shim > /tmp/.tgshim.log 2>&1; then
        cat /tmp/.tgshim.log
        error "Failed to start shim container"
    fi

    if ! compose_shim exec -T remnawave-tg-shim php -l /app/router.php >> /tmp/.tgshim.log 2>&1; then
        error "Failed to validate shim router. See /tmp/.tgshim.log"
    fi
    local attempt=1 response
    while ! response=$(curl -fsS --max-time 5 -A 'Happ' -H 'Accept: */*' \
        -H 'X-Forwarded-For: 127.0.0.1' \
        -H 'X-Forwarded-Proto: https' \
        -w $'\n%{http_code}' "http://127.0.0.1:3011/${SUB_PREFIX}/${SERVICE_SHORT_UUID}" 2>> /tmp/.tgshim.log) ||
        [ "${response##*$'\n'}" != 200 ] || [ -z "${response%$'\n'*}" ]; do
        if [ "$attempt" -ge 5 ]; then
            error "Shim did not start. See /tmp/.tgshim.log"
        fi
        echo -e "${GRAY}  ${ARROW}${NC} Waiting for shim (attempt $attempt of 5)"
        sleep 2
        ((attempt++))
    done
    echo -e "${GREEN}${CHECK}${NC} Shim deployed"
}

update_nginx_upstream() {
    local source_port="$1"
    local target_port="$2"
    local backup updated
    backup=$(mktemp "${NGINX_CONF}.tg-sub.XXXXXX") || error "Failed to prepare nginx backup"
    updated=$(mktemp "${NGINX_CONF}.tg-sub.XXXXXX") || error "Failed to prepare nginx update"
    cp "$NGINX_CONF" "$backup" || error "Failed to back up nginx configuration"
    if ! awk -v source="$source_port" -v target="$target_port" '
        /^[[:space:]]*location[[:space:]]+\/sub[[:space:]]*\{/ { in_sub = 1 }
        in_sub && /^[[:space:]]*proxy_pass[[:space:]]+http:\/\/127\.0\.0\.1:[0-9]+;[[:space:]]*$/ {
            if ($0 ~ ":" source ";") { sub(":" source ";", ":" target ";"); matched++ }
            else if ($0 ~ ":" target ";") { matched++ }
        }
        in_sub && /^[[:space:]]*\}/ { in_sub = 0 }
        { print }
        END { if (matched != 1) exit 1 }
    ' "$backup" > "$updated"; then
        rm -f "$backup" "$updated"
        error "Expected subscription proxy location not found in nginx.conf"
    fi
    if ! cat "$updated" > "$NGINX_CONF" ||
        ! docker exec remnawave-nginx nginx -t > /tmp/.tgshim-nginx.log 2>&1 ||
        ! docker exec remnawave-nginx nginx -s reload >> /tmp/.tgshim-nginx.log 2>&1; then
        if ! cat "$backup" > "$NGINX_CONF"; then
            error "Failed to restore nginx configuration. Backup: $backup"
        fi
        rm -f "$backup" "$updated"
        error "Failed to update nginx. See /tmp/.tgshim-nginx.log"
    fi
    rm -f "$backup" "$updated"
}

patch_nginx() {
    echo -e "${CYAN}${INFO}${NC} Updating nginx..."
    echo -e "${GRAY}  ${ARROW}${NC} Reloading nginx"
    update_nginx_upstream 3010 3011
    echo -e "${GREEN}${CHECK}${NC} nginx updated"
}

save_state() {
    (umask 077; cat > "$STATE_FILE" <<EOF
PANEL_URL="http://127.0.0.1:3000"
SERVICE_SHORT_UUID="${SERVICE_SHORT_UUID}"
SWAP_STATUSES="${SWAP_STATUSES}"
GRACE_DAYS="${GRACE_DAYS}"
EOF
    ) || error "Failed to save shim state"
    chmod 600 "$STATE_FILE" || error "Failed to protect shim state"
}

#=====================
# INSTALL AND REMOVAL
#=====================
install_tg() {
    echo
    echo -e "${GREEN}Deploying telegram fallback${NC}"
    echo -e "${GREEN}===========================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Checking TG service subscription..."
    check_service_subscription
    echo -e "${GREEN}${CHECK}${NC} TG service subscription checked"
    echo
    if [ -f "$SHIM_FILE" ]; then
        echo -e "${CYAN}${INFO}${NC} Restoring direct subscription proxy..."
        update_nginx_upstream 3011 3010
        if [ "$SHIM_FILE" = "$COMPOSE_OVERRIDE" ]; then
            compose_shim rm -sf remnawave-tg-shim > /tmp/.tgshim.log 2>&1 || error "Failed to remove legacy shim container. See /tmp/.tgshim.log"
            rm -f "$COMPOSE_OVERRIDE" || error "Failed to remove legacy shim Compose file"
            SHIM_FILE="$SHIM_COMPOSE"
        fi
        echo -e "${GREEN}${CHECK}${NC} Direct subscription proxy restored"
        echo
    fi

    deploy_shim
    save_state
    echo
    patch_nginx

    echo
    echo -e "${PURPLE}========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Installation complete"
    echo -e "${PURPLE}========================${NC}"
    echo
    echo -e "${CYAN}Summary:${NC}"
    echo -e "${WHITE}• TG service shortUuid: ${SERVICE_SHORT_UUID}${NC}"
    echo -e "${WHITE}• Grace days: ${GRACE_DAYS} $([ "$GRACE_DAYS" = "0" ] && echo '(unlimited)')${NC}"
    echo
}

remove_tg() {
    echo
    echo -e "${GREEN}Removing telegram fallback${NC}"
    echo -e "${GREEN}==========================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Restoring nginx..."
    echo -e "${GRAY}  ${ARROW}${NC} Reverting proxy_pass to 3010"
    update_nginx_upstream 3011 3010
    echo -e "${GREEN}${CHECK}${NC} nginx restored"

    echo
    echo -e "${CYAN}${INFO}${NC} Removing shim container..."
    echo -e "${GRAY}  ${ARROW}${NC} Stopping and removing container"
    if ! compose_shim rm -sf remnawave-tg-shim > /tmp/.tgshim.log 2>&1; then
        error "Failed to remove shim container. See /tmp/.tgshim.log"
    fi
    echo -e "${GREEN}${CHECK}${NC} Shim removed"

    echo
    echo -e "${CYAN}${INFO}${NC} Cleaning up files..."
    echo -e "${GRAY}  ${ARROW}${NC} Removing state file and router.php"
    rm -f "$SHIM_FILE" "$STATE_FILE" "${SHIM_DIR}/router.php" "${SHIM_DIR}/grace-announce.txt" || error "Failed to remove shim files"
    rmdir "$SHIM_DIR" 2>/dev/null || true
    echo -e "${GREEN}${CHECK}${NC} Files removed"

    echo
    echo -e "${PURPLE}===================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Removal complete"
    echo -e "${PURPLE}===================${NC}"
    echo
}

#====================
# MENU AND SCENARIOS
#====================
show_main_menu() {
    SHIM_INSTALLED=false
    [ -f "$SHIM_FILE" ] && SHIM_INSTALLED=true

    echo
    echo -e "${PURPLE}=============${NC}"
    echo -e "${WHITE}TG-SUB PANEL${NC}"
    echo -e "${PURPLE}=============${NC}"
    echo
    echo -e "${CYAN}Please select an option:${NC}"
    echo
    if [ "$SHIM_INSTALLED" = true ]; then
        echo -e "${RED}1.${NC} Remove telegram fallback"
        echo -e "${YELLOW}2.${NC} Exit"
        echo -e "${GREEN}3.${NC} Setup telegram fallback"
    else
        echo -e "${GREEN}1.${NC} Setup telegram fallback"
        echo -e "${YELLOW}2.${NC} Exit"
    fi
    echo
    echo -ne "${CYAN}Enter your choice: ${NC}"
}

setup_tg() {
    echo
    echo -e "${PURPLE}==============${NC}"
    echo -e "${WHITE}Fallback Setup${NC}"
    echo -e "${PURPLE}==============${NC}"
    echo
    input_service_shortuuid
    input_grace_days
    if [ ! -f "${SHIM_DIR}/grace-announce.txt" ]; then
        input_bot_username
    fi
    install_tg
}

confirm_removal() {
    local confirm
    echo
    echo -e "${YELLOW}${WARNING}${NC} Telegram fallback will be removed from this panel"
    echo
    echo -ne "${YELLOW}Are you sure? (y/n): ${NC}"
    read -r confirm || confirm=""
    if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
        echo
        echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
        echo
        exit 0
    fi
    remove_tg
}

#==================
# MAIN ENTRY POINT
#==================
main() {
    exec < /dev/tty || error "Interactive terminal required"
    check_root
    check_prerequisites
    exec 9> /run/lock/tg-sub-panel.lock || error "Failed to prepare panel lock"
    flock -n 9 || error "Another TG-SUB PANEL operation is running"
    select_compose_file

    show_main_menu
    read -r CHOICE || exit 0

    if [ "$SHIM_INSTALLED" = true ]; then
        case $CHOICE in
            1) confirm_removal ;;
            2)
                echo
                echo -e "${YELLOW}${WARNING}${NC} Exiting..."
                echo
                exit 0
                ;;
            3) setup_tg ;;
            *) echo; error "Invalid option. Please select an option from the menu." ;;
        esac
    else
        case $CHOICE in
            1) setup_tg ;;
            2)
                echo
                echo -e "${YELLOW}${WARNING}${NC} Exiting..."
                echo
                exit 0
                ;;
            *) echo; error "Invalid option. Please select an option from the menu." ;;
        esac
    fi
}

main
