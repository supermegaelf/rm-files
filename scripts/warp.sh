#!/bin/bash

#===================
# WARP-WGCF MANAGER
#===================

readonly RED='\033[0;31m'
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[1;33m'
readonly BLUE='\033[0;34m'
readonly PURPLE='\033[0;35m'
readonly CYAN='\033[0;36m'
readonly WHITE='\033[1;37m'
readonly GRAY='\033[0;90m'
readonly NC='\033[0m'

readonly LOG_FILE="/root/warp-output.txt"
readonly WARP_CONFIG="/etc/wireguard/warp.conf"
readonly WARP_SERVICE="wg-quick@warp"
readonly WGCF_BIN="/usr/local/bin/wgcf"
readonly WGCF_ACCOUNT="$HOME/wgcf-account.toml"
readonly WGCF_PROFILE="$HOME/wgcf-profile.conf"
readonly WGCF_ACCOUNT_DIR="$HOME/.wgcf-register"
readonly WGCF_CANDIDATE="$WGCF_ACCOUNT_DIR/wgcf-account.toml"
readonly DNS_FILE="/etc/resolv.conf"
readonly DNS_BACKUP_DIR="${DNS_FILE}.warp-wgcf"
readonly LOCK_FILE="/run/warp-wgcf.lock"

readonly CHECK="✓"
readonly CROSS="✗"
readonly WARNING="!"
readonly INFO="*"
readonly ARROW="→"

error_exit() {
    echo -e "${RED}${CROSS}${NC} $1"
    SHOW_LOG_HINT=1
    exit 1
}

ok() {
    echo -e "${GREEN}${CHECK}${NC} $1"
}

warn() {
    echo -e "${YELLOW}${WARNING}${NC} $1"
}

info() {
    echo -e "${CYAN}${INFO}${NC} $1"
}

#==================
# UTILITY FUNCTIONS
#==================

lock_changes() {
    umask 077
    local tool
    for tool in flock systemctl ip timeout; do
        command -v "$tool" >/dev/null 2>&1 || error_exit "Required command not found: $tool"
    done
    if ! exec {LOCK_FD}>>"$LOCK_FILE"; then
        error_exit "Failed to open WARP operation lock"
    fi
    flock -n "$LOCK_FD" || error_exit "Another WARP operation is in progress"
}

is_installed() {
    [ -f "$WARP_CONFIG" ]
}

has_warp_state() {
    [ -e "$WARP_CONFIG" ] || [ -L "$WARP_CONFIG" ] ||
        [ -e "$WGCF_BIN" ] || [ -e "$WGCF_ACCOUNT" ] || [ -L "$WGCF_ACCOUNT" ] || [ -e "$WGCF_PROFILE" ] ||
        [ -e "$WGCF_ACCOUNT_DIR" ] || [ -L "$WGCF_ACCOUNT_DIR" ] ||
        [ -d "$DNS_BACKUP_DIR" ] ||
        [ -f "$LOG_FILE" ] || ip link show dev warp >/dev/null 2>&1 ||
        systemctl is-active --quiet "$WARP_SERVICE" >/dev/null 2>&1 ||
        systemctl is-enabled --quiet "$WARP_SERVICE" >/dev/null 2>&1
}

check_account_stage() {
    [ -e "$WGCF_ACCOUNT_DIR" ] || [ -L "$WGCF_ACCOUNT_DIR" ] || return 0
    [ -d "$WGCF_ACCOUNT_DIR" ] && [ ! -L "$WGCF_ACCOUNT_DIR" ] && [ -O "$WGCF_ACCOUNT_DIR" ] || return 1
    if [ -e "$WGCF_CANDIDATE" ] || [ -L "$WGCF_CANDIDATE" ]; then
        [ -f "$WGCF_CANDIDATE" ] && [ ! -L "$WGCF_CANDIDATE" ] && [ -O "$WGCF_CANDIDATE" ] || return 1
    fi
}

remove_account_stage() {
    [ -e "$WGCF_ACCOUNT_DIR" ] || [ -L "$WGCF_ACCOUNT_DIR" ] || return 0
    check_account_stage && rm -f -- "$WGCF_CANDIDATE" && rmdir -- "$WGCF_ACCOUNT_DIR"
}

stop_warp() {
    local load_state active_state
    load_state=$(systemctl show -p LoadState --value "$WARP_SERVICE") || return 1
    if [ "$load_state" != "not-found" ]; then
        timeout 90 systemctl stop "$WARP_SERVICE" || return 1
        active_state=$(systemctl show -p ActiveState --value "$WARP_SERVICE") || return 1
        case "$active_state" in
            inactive|failed) ;;
            *) return 1 ;;
        esac
    fi

    if ip link show dev warp >/dev/null 2>&1; then
        [ -f "$WARP_CONFIG" ] && wg show warp >/dev/null 2>&1 || return 1
        timeout 90 wg-quick down "$WARP_CONFIG" || return 1
    fi
    ! ip link show dev warp >/dev/null 2>&1
}

disable_warp_autostart() {
    local load_state enabled_state
    load_state=$(systemctl show -p LoadState --value "$WARP_SERVICE") || return 1
    [ "$load_state" = "not-found" ] && return 0

    enabled_state=$(systemctl is-enabled "$WARP_SERVICE" 2>/dev/null)
    case "$enabled_state" in
        disabled|masked|masked-runtime|static) return 0 ;;
    esac
    systemctl disable "$WARP_SERVICE" || return 1
    enabled_state=$(systemctl is-enabled "$WARP_SERVICE" 2>/dev/null)
    if [ "$enabled_state" = "enabled-runtime" ] || [ "$enabled_state" = "linked-runtime" ]; then
        systemctl disable --runtime "$WARP_SERVICE" || return 1
    fi
    [ "$(systemctl is-enabled "$WARP_SERVICE" 2>/dev/null)" = "disabled" ]
}

get_warp_status() {
    local response
    response=$(curl -4 -fsS --max-time 10 --noproxy '*' --interface 'if!warp' \
        https://www.cloudflare.com/cdn-cgi/trace) || return 1
    echo "$response" | sed -n 's/^warp=//p'
}

has_warp_handshake() {
    local handshakes
    handshakes=$(wg show warp latest-handshakes 2>/dev/null) || return 1
    awk '$2 ~ /^[0-9]+$/ && $2 > 0 {found=1} END {exit !found}' <<< "$handshakes"
}

validate_ipv4() {
    local address="$1"
    local octet octets
    [[ "$address" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    IFS=. read -r -a octets <<< "$address"
    for octet in "${octets[@]}"; do
        [ "$((10#$octet))" -le 255 ] || return 1
    done
}

#====================
# UNINSTALL FUNCTION
#====================

perform_uninstall() {
    echo
    echo -e "${PURPLE}====================${NC}"
    echo -e "${WHITE}WARP Uninstallation${NC}"
    echo -e "${PURPLE}====================${NC}"
    echo

    if [[ $EUID -ne 0 ]]; then
        error_exit "This script must be run as root"
    fi

    lock_changes
    if ! has_warp_state; then
        warn "WARP is not installed on this system."
        echo
        exit 0
    fi

    warn "Remove the warp-out outbound and its routing rules from the Xray configuration before continuing."
    echo
    echo -ne "${YELLOW}Are you sure you want to continue? (y/n): ${NC}"
    if ! read -r CONFIRM; then
        CONFIRM=""
    fi
    echo
    if [[ ! "$CONFIRM" =~ ^[Yy]$ ]]; then
        echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
        echo
        exit 0
    fi
    check_account_stage || error_exit "Invalid account recovery directory: $WGCF_ACCOUNT_DIR"
    recover_dns
    info "Stopping WARP service..."
    echo -e "${GRAY}  ${ARROW}${NC} Stopping wg-quick@warp"
    stop_warp >> "$LOG_FILE" 2>&1 || error_exit "Failed to stop WARP"
    echo -e "${GRAY}  ${ARROW}${NC} Disabling autostart"
    disable_warp_autostart >> "$LOG_FILE" 2>&1 || error_exit "Failed to disable autostart"
    ok "Service stopped and disabled"

    echo
    info "Removing configuration files..."
    echo -e "${GRAY}  ${ARROW}${NC} Removing /etc/wireguard/warp.conf"
    rm -f -- "$WARP_CONFIG" || error_exit "Failed to remove WARP configuration"
    echo -e "${GRAY}  ${ARROW}${NC} Removing wgcf binary"
    rm -f -- "$WGCF_BIN" || error_exit "Failed to remove wgcf"
    echo -e "${GRAY}  ${ARROW}${NC} Removing account files"
    rm -f -- "$WGCF_ACCOUNT" "$WGCF_PROFILE" || error_exit "Failed to remove account files"
    remove_account_stage || error_exit "Failed to remove account recovery files at $WGCF_ACCOUNT_DIR"
    echo -e "${GRAY}  ${ARROW}${NC} Removing log file"
    rm -f -- "$LOG_FILE" || error_exit "Failed to remove log file"
    ok "Configuration files removed"

    echo
    info "Keeping shared WireGuard packages..."
    echo -e "${GRAY}  ${ARROW}${NC} Leaving wireguard and wireguard-tools installed"
    ok "Shared packages retained"

    echo
    echo -e "${PURPLE}===========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Uninstallation complete"
    echo -e "${PURPLE}===========================${NC}"
    echo
    exit 0
}

#========================
# INSTALLATION FUNCTIONS
#========================

prepare_system() {
    echo -e "${GREEN}System Preparation${NC}"
    echo -e "${GREEN}==================${NC}"
    echo

    export DEBIAN_FRONTEND=noninteractive

    info "Updating package list and installing dependencies..."
    echo -e "${GRAY}  ${ARROW}${NC} Updating package repositories"
    apt-get update -qq >> "$LOG_FILE" 2>&1 || error_exit "Failed to update package list"
    
    echo -e "${GRAY}  ${ARROW}${NC} Installing WireGuard and tools"
    apt-get install -y --no-upgrade -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" \
        wireguard wireguard-tools curl wget jq >> "$LOG_FILE" 2>&1 || error_exit "Failed to install WireGuard"
    
    ok "Dependencies installed successfully"
    echo
}

setup_temp_dns() {
    echo -e "${GREEN}DNS Configuration${NC}"
    echo -e "${GREEN}=================${NC}"
    echo

    info "Setting temporary DNS servers..."
    echo -e "${GRAY}  ${ARROW}${NC} Backing up current DNS configuration"
    mkdir -- "$DNS_BACKUP_DIR" || error_exit "Failed to create DNS backup directory"
    DNS_RESTORE_PENDING=true
    if [ ! -f "$DNS_FILE" ] || ! cp -a -- "$DNS_FILE" "$DNS_BACKUP_DIR/original"; then
        error_exit "Failed to back up DNS configuration"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Setting DNS to 1.1.1.1 and 8.8.8.8"
    if ! printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > "$DNS_BACKUP_DIR/temporary" ||
       ! chmod 644 "$DNS_BACKUP_DIR/temporary" ||
       ! ln -- "$DNS_BACKUP_DIR/temporary" "$DNS_BACKUP_DIR/installed"; then
        error_exit "Failed to set temporary DNS"
    fi
    if [ -L "$DNS_BACKUP_DIR/original" ]; then
        [ -L "$DNS_FILE" ] && [ "$(readlink -- "$DNS_FILE")" = "$(readlink -- "$DNS_BACKUP_DIR/original")" ] ||
            error_exit "DNS changed while preparing temporary configuration"
    elif [ -L "$DNS_FILE" ] || ! cmp -s -- "$DNS_FILE" "$DNS_BACKUP_DIR/original"; then
        error_exit "DNS changed while preparing temporary configuration"
    fi
    mv -fT -- "$DNS_BACKUP_DIR/temporary" "$DNS_FILE" || error_exit "Failed to set temporary DNS"
    ok "Temporary DNS configured"
    echo
}

restore_dns() {
    [ "$DNS_RESTORE_PENDING" = true ] || return 0
    DNS_RESTORE_PENDING=false

    info "Restoring original DNS configuration..."
    echo -e "${GRAY}  ${ARROW}${NC} Restoring from backup"
    if [ -f "$DNS_BACKUP_DIR/installed" ] && [ ! -e "$DNS_BACKUP_DIR/temporary" ]; then
        if [ -e "$DNS_BACKUP_DIR/original" ] || [ -L "$DNS_BACKUP_DIR/original" ]; then
            if [ -L "$DNS_FILE" ] || [ ! "$DNS_FILE" -ef "$DNS_BACKUP_DIR/installed" ] ||
               ! printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' | cmp -s -- - "$DNS_FILE"; then
                local saved_backup
                if ! saved_backup=$(mktemp -d "${DNS_BACKUP_DIR}.saved.XXXXXX") ||
                   ! mv -fT -- "$DNS_BACKUP_DIR" "$saved_backup"; then
                    echo -e "${RED}${CROSS}${NC} Failed to archive DNS backup at $DNS_BACKUP_DIR/original"
                    echo
                    return 1
                fi
                warn "DNS changed independently. Original backup saved at $saved_backup/original"
                echo
                return 0
            fi
            if ! mv -fT -- "$DNS_BACKUP_DIR/original" "$DNS_FILE"; then
                echo -e "${RED}${CROSS}${NC} Failed to restore DNS. Backup saved at $DNS_BACKUP_DIR/original"
                echo
                return 1
            fi
        elif [ "$DNS_FILE" -ef "$DNS_BACKUP_DIR/installed" ]; then
            echo -e "${RED}${CROSS}${NC} DNS recovery backup is missing from $DNS_BACKUP_DIR"
            echo
            return 1
        fi
    fi
    if ! rm -f -- "$DNS_BACKUP_DIR/original" "$DNS_BACKUP_DIR/temporary" "$DNS_BACKUP_DIR/installed" ||
       ! rmdir -- "$DNS_BACKUP_DIR"; then
        echo -e "${RED}${CROSS}${NC} Failed to clean DNS recovery files at $DNS_BACKUP_DIR"
        echo
        return 1
    fi
    ok "DNS configuration restored"
    echo
}

recover_dns() {
    [ -e "$DNS_BACKUP_DIR" ] || [ -L "$DNS_BACKUP_DIR" ] || return 0
    if [ ! -d "$DNS_BACKUP_DIR" ] || [ -L "$DNS_BACKUP_DIR" ] || [ ! -O "$DNS_BACKUP_DIR" ]; then
        error_exit "Invalid DNS recovery directory: $DNS_BACKUP_DIR"
    fi
    DNS_RESTORE_PENDING=true
    restore_dns || exit 1
}

cleanup_work_dir() {
    [ -n "$WORK_DIR" ] || return 0
    if ! rm -f -- "$WORK_DIR/warp.conf" "$WORK_DIR/previous.conf" || ! rmdir -- "$WORK_DIR"; then
        echo -e "${RED}${CROSS}${NC} Failed to clean temporary files at $WORK_DIR"
        echo
        return 1
    fi
    WORK_DIR=""
}

cleanup_on_exit() {
    local result=$?
    trap - EXIT INT TERM HUP

    if [ "$DNS_RESTORE_PENDING" = true ]; then
        echo
        restore_dns || result=1
    fi
    if [ "$ROLLBACK_PENDING" = true ]; then
        rollback_installation || result=1
    fi
    if [ -n "$TEMP_BINARY" ]; then
        rm -f -- "$TEMP_BINARY" || result=1
    fi
    if [ "$ACCOUNT_STAGE_PENDING" = true ]; then
        if [ -s "$WGCF_CANDIDATE" ] && { [ -L "$WGCF_ACCOUNT" ] || [ ! "$WGCF_ACCOUNT" -ef "$WGCF_CANDIDATE" ]; }; then
            warn "Account recovery file retained at $WGCF_CANDIDATE"
            echo
        elif ! remove_account_stage; then
            echo -e "${RED}${CROSS}${NC} Failed to clean temporary account files at $WGCF_ACCOUNT_DIR"
            echo
            result=1
        fi
    fi
    if [ "$ROLLBACK_PENDING" != true ]; then
        cleanup_work_dir || result=1
    fi
    if [ -n "$SHOW_LOG_HINT" ] && [ -f "$LOG_FILE" ]; then
        echo
        echo -e "${WHITE}View log for details:${NC}"
        echo -e "${WHITE}cat $LOG_FILE${NC}"
        echo
    fi
    exit "$result"
}

DNS_RESTORE_PENDING=false
TEMP_BINARY=""
WORK_DIR=""
ACCOUNT_STAGE_PENDING=false
ROLLBACK_PENDING=false
SHOW_LOG_HINT=""

trap cleanup_on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

install_wgcf() {
    echo -e "${GREEN}wgcf Installation${NC}"
    echo -e "${GREEN}=================${NC}"
    echo

    info "Downloading and installing wgcf..."
    
    echo -e "${GRAY}  ${ARROW}${NC} Getting latest version from GitHub"
    local release version arch wgcf_arch url
    if ! release=$(curl -fsS --connect-timeout 10 --max-time 30 \
            https://api.github.com/repos/ViRb3/wgcf/releases/latest 2>> "$LOG_FILE") ||
       ! version=$(jq -er '.tag_name | strings | select(test("^v[0-9]+\\.[0-9]+\\.[0-9]+$"))' <<< "$release"); then
        error_exit "Failed to get wgcf version"
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Detecting system architecture"
    arch=$(uname -m)
    case "$arch" in
        x86_64) wgcf_arch="amd64" ;;
        i386|i486|i586|i686) wgcf_arch="386" ;;
        aarch64|arm64) wgcf_arch="arm64" ;;
        armv7l) wgcf_arch="armv7" ;;
        armv6l) wgcf_arch="armv6" ;;
        s390x) wgcf_arch="s390x" ;;
        *) error_exit "Unsupported architecture: $arch" ;;
    esac
    echo -e "${GRAY}  ${ARROW}${NC} Architecture: $arch -> $wgcf_arch"

    url="https://github.com/ViRb3/wgcf/releases/download/${version}/wgcf_${version#v}_linux_${wgcf_arch}"
    TEMP_BINARY=$(mktemp "$(dirname "$WGCF_BIN")/.wgcf.XXXXXX") || error_exit "Failed to create temporary download file"

    echo -e "${GRAY}  ${ARROW}${NC} Downloading wgcf $version"
    timeout 90 wget --timeout=20 --tries=2 "$url" -O "$TEMP_BINARY" >> "$LOG_FILE" 2>&1 || error_exit "Failed to download wgcf"
    echo -e "${GRAY}  ${ARROW}${NC} Making binary executable"
    chmod 755 "$TEMP_BINARY" || error_exit "Failed to make wgcf executable"
    timeout 10 "$TEMP_BINARY" --help >> "$LOG_FILE" 2>&1 || error_exit "Failed to run downloaded wgcf"
    echo -e "${GRAY}  ${ARROW}${NC} Installing to /usr/local/bin/wgcf"
    mv -fT -- "$TEMP_BINARY" "$WGCF_BIN" || error_exit "Failed to install wgcf"
    TEMP_BINARY=""
    
    ok "wgcf $version installed successfully"
    echo
}

publish_wgcf_account() {
    if ! check_account_stage || [ ! -s "$WGCF_CANDIDATE" ] ||
       ! chmod 600 "$WGCF_CANDIDATE" || ! ln -T -- "$WGCF_CANDIDATE" "$WGCF_ACCOUNT"; then
        error_exit "Failed to save WARP account"
    fi
    remove_account_stage || error_exit "Failed to clean temporary account files at $WGCF_ACCOUNT_DIR"
    ACCOUNT_STAGE_PENDING=false
}

register_warp() {
    echo -e "${GREEN}WARP Registration${NC}"
    echo -e "${GREEN}=================${NC}"
    echo

    cd "$HOME" || error_exit "Failed to open account directory"

    local account_file="$WGCF_ACCOUNT"
    if [ -f "$WGCF_ACCOUNT" ]; then
        info "Checking existing account..."
        echo -e "${GRAY}  ${ARROW}${NC} Account file already exists"
        ok "Using existing WARP account"
        if [ ! -L "$WGCF_ACCOUNT" ] && [ "$WGCF_ACCOUNT" -ef "$WGCF_CANDIDATE" ]; then
            remove_account_stage || error_exit "Failed to clean temporary account files at $WGCF_ACCOUNT_DIR"
        fi
    else
        if [ -e "$WGCF_ACCOUNT" ] || [ -L "$WGCF_ACCOUNT" ]; then
            error_exit "Account path is not a regular file: $WGCF_ACCOUNT"
        fi
        info "Registering new WARP account..."
        
        echo -e "${GRAY}  ${ARROW}${NC} Checking wgcf binary"
        timeout 10 "$WGCF_BIN" --help >> "$LOG_FILE" 2>&1 || error_exit "Failed to run wgcf"
        
        check_account_stage || error_exit "Invalid account recovery directory: $WGCF_ACCOUNT_DIR"
        if [ ! -d "$WGCF_ACCOUNT_DIR" ]; then
            mkdir -- "$WGCF_ACCOUNT_DIR" || error_exit "Failed to create account directory"
        fi
        chmod 700 "$WGCF_ACCOUNT_DIR" || error_exit "Failed to secure account directory"
        ACCOUNT_STAGE_PENDING=true
        account_file="$WGCF_CANDIDATE"
        if [ -f "$account_file" ]; then
            chmod 600 "$account_file" || error_exit "Failed to secure account recovery file"
        fi
        echo -e "${GRAY}  ${ARROW}${NC} Contacting Cloudflare WARP API"
        local output ret
        output=$(timeout 60 "$WGCF_BIN" register --config "$account_file" --accept-tos 2>&1)
        ret=$?
        echo "$output" >> "$LOG_FILE"
        
        if [[ $ret -ne 0 ]] && [ ! -s "$account_file" ]; then
            if [[ "$output" == *"429 Too Many Requests"* ]]; then
                error_exit "Cloudflare rate limit, try again later"
            fi
            error_exit "Registration failed (exit code $ret)"
        fi
        
        if [ "$ret" -eq 0 ]; then
            publish_wgcf_account
            account_file="$WGCF_ACCOUNT"
            ok "WARP account registered successfully"
        else
            warn "Registration returned an error (exit code $ret). Checking saved account"
        fi
    fi

    echo
    info "Generating WARP configuration..."
    echo -e "${GRAY}  ${ARROW}${NC} Running wgcf generate"
    mkdir -p "$(dirname "$WARP_CONFIG")" || error_exit "Failed to create WireGuard directory"
    WORK_DIR=$(mktemp -d "$(dirname "$WARP_CONFIG")/.warp-install.XXXXXX") || error_exit "Failed to create configuration directory"
    WGCF_CONF="$WORK_DIR/warp.conf"
    if ! timeout 60 "$WGCF_BIN" generate --config "$account_file" --profile "$WGCF_CONF" --keepalive=25 >> "$LOG_FILE" 2>&1; then
        if [ "$account_file" = "$WGCF_ACCOUNT" ]; then
            error_exit "Failed to generate config. Check the log and existing WARP account at $WGCF_ACCOUNT before retrying"
        fi
        error_exit "Failed to generate config from the new WARP account"
    fi
    if [ "$account_file" != "$WGCF_ACCOUNT" ]; then
        publish_wgcf_account
    fi
    ok "Configuration generated successfully"
    echo
}

create_warp_config() {
    echo -e "${GREEN}Configuration Setup${NC}"
    echo -e "${GREEN}===================${NC}"
    echo

    if [ ! -f "$WGCF_CONF" ]; then
        error_exit "Configuration file not found"
    fi

    info "Editing WARP configuration..."
    
    echo -e "${GRAY}  ${ARROW}${NC} Removing DNS settings"
    sed -i '/^[[:space:]]*DNS[[:space:]]*=/d' "$WGCF_CONF" || error_exit "Failed to remove DNS"
    
    echo -e "${GRAY}  ${ARROW}${NC} Adding Table = off"
    sed -i '/^[[:space:]]*Table[[:space:]]*=/d; /^\[Interface\]$/aTable = off' "$WGCF_CONF" || error_exit "Failed to disable automatic routing"
    
    echo -e "${GRAY}  ${ARROW}${NC} Checking PersistentKeepalive = 25"
    if [ "$(grep -cE '^[[:space:]]*Table[[:space:]]*=' "$WGCF_CONF")" != "1" ] ||
       ! grep -Fxq 'Table = off' "$WGCF_CONF" ||
       [ "$(grep -cE '^[[:space:]]*PersistentKeepalive[[:space:]]*=' "$WGCF_CONF")" != "1" ] ||
       ! grep -Fxq 'PersistentKeepalive = 25' "$WGCF_CONF" ||
       grep -qE '^[[:space:]]*DNS[[:space:]]*=' "$WGCF_CONF"; then
        error_exit "Generated configuration does not satisfy WARP interface settings"
    fi
    
    ok "Configuration edited successfully"

    echo
    info "Checking IPv6 support..."
    
    echo -e "${GRAY}  ${ARROW}${NC} Checking system IPv6 settings"
    if sysctl net.ipv6.conf.all.disable_ipv6 2>/dev/null | grep -q ' = 0' && \
       sysctl net.ipv6.conf.default.disable_ipv6 2>/dev/null | grep -q ' = 0' && \
       ip -6 addr show scope global 2>/dev/null | grep -q 'inet6 '; then
        echo -e "${GRAY}  ${ARROW}${NC} IPv6 is enabled, keeping IPv6 addresses in config"
        ok "IPv6 support confirmed"
    else
        echo -e "${GRAY}  ${ARROW}${NC} IPv6 is disabled, removing IPv6 addresses from config"
        sed -i 's/,\s*[0-9a-fA-F:]\+\/128//; /Address = [0-9a-fA-F:]\+\/128/d' "$WGCF_CONF" || error_exit "Failed to remove IPv6 addresses"
        ok "Configuration adjusted for IPv4 only"
    fi

    echo
    info "Validating WARP configuration..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking WireGuard profile"
    chmod 600 "$WGCF_CONF" || error_exit "Failed to secure WARP configuration"
    wg-quick strip "$WGCF_CONF" >/dev/null 2>> "$LOG_FILE" || error_exit "Failed to validate WARP configuration"
    ok "Configuration validated successfully"
    echo
}

activate_warp_config() {
    PREVIOUS_CONFIG=false
    PREVIOUS_SERVICE_ACTIVE=false
    PREVIOUS_INTERFACE_ACTIVE=false
    CONFIG_REPLACED=false
    AUTOSTART_CHANGED=false

    if [ -e "$WARP_CONFIG" ] || [ -L "$WARP_CONFIG" ]; then
        is_installed || error_exit "Existing WARP configuration is not a regular file"
        cp -a -- "$WARP_CONFIG" "$WORK_DIR/previous.conf" || error_exit "Failed to back up WARP configuration"
        PREVIOUS_CONFIG=true
    fi

    local active_state
    active_state=$(systemctl show -p ActiveState --value "$WARP_SERVICE") || error_exit "Failed to check WARP service"
    case "$active_state" in
        active) PREVIOUS_SERVICE_ACTIVE=true ;;
        inactive|failed) ;;
        *) error_exit "WARP service is changing state. Try again later" ;;
    esac

    PREVIOUS_AUTOSTART=$(systemctl is-enabled "$WARP_SERVICE" 2>/dev/null)
    case "$PREVIOUS_AUTOSTART" in
        enabled|enabled-runtime|disabled) ;;
        *) error_exit "Unsupported WARP autostart state: $PREVIOUS_AUTOSTART" ;;
    esac

    if ip link show dev warp >/dev/null 2>&1; then
        if [ "$PREVIOUS_CONFIG" != true ] || ! wg show warp >/dev/null 2>&1; then
            error_exit "Existing warp interface could not be safely managed"
        fi
        PREVIOUS_INTERFACE_ACTIVE=true
    fi

    ROLLBACK_PENDING=true
    if [ "$PREVIOUS_CONFIG" = true ] || [ "$PREVIOUS_SERVICE_ACTIVE" = true ]; then
        info "Stopping existing WARP installation..."
        echo -e "${GRAY}  ${ARROW}${NC} Stopping wg-quick@warp service"
        stop_warp >> "$LOG_FILE" 2>&1 || error_exit "Failed to stop existing WARP"
        ok "Existing installation stopped"
        echo
    fi

    info "Installing WARP configuration..."
    echo -e "${GRAY}  ${ARROW}${NC} Moving configuration to /etc/wireguard/warp.conf"
    CONFIG_REPLACED=true
    mv -fT -- "$WGCF_CONF" "$WARP_CONFIG" || error_exit "Failed to move config"
    ok "Configuration installed successfully"
    echo
}

rollback_installation() {
    local failed=false
    echo
    info "Restoring previous WARP state..."
    echo -e "${GRAY}  ${ARROW}${NC} Restoring configuration and service"
    if [ "$CONFIG_REPLACED" = true ]; then
        if ! stop_warp >> "$LOG_FILE" 2>&1; then
            echo -e "${RED}${CROSS}${NC} Failed to stop WARP during rollback. Recovery files: $WORK_DIR"
            echo
            return 1
        fi
        if [ "$PREVIOUS_CONFIG" = true ]; then
            if ! mv -fT -- "$WORK_DIR/previous.conf" "$WARP_CONFIG"; then
                echo -e "${RED}${CROSS}${NC} Failed to restore WARP configuration. Recovery files: $WORK_DIR"
                echo
                return 1
            fi
        elif ! rm -f -- "$WARP_CONFIG"; then
            echo -e "${RED}${CROSS}${NC} Failed to remove unsuccessful WARP configuration"
            echo
            return 1
        fi
    fi

    if [ "$AUTOSTART_CHANGED" = true ]; then
        if ! disable_warp_autostart >> "$LOG_FILE" 2>&1; then
            failed=true
        elif [ "$PREVIOUS_AUTOSTART" = "enabled-runtime" ] &&
             { ! systemctl enable --runtime "$WARP_SERVICE" >> "$LOG_FILE" 2>&1 ||
               [ "$(systemctl is-enabled "$WARP_SERVICE" 2>/dev/null)" != "enabled-runtime" ]; }; then
            failed=true
        fi
        if [ "$failed" = true ]; then
            echo -e "${RED}${CROSS}${NC} Failed to restore WARP autostart"
        fi
    fi

    if [ "$PREVIOUS_SERVICE_ACTIVE" = true ]; then
        if ! timeout 90 systemctl start "$WARP_SERVICE" >> "$LOG_FILE" 2>&1 ||
           ! systemctl is-active --quiet "$WARP_SERVICE" ||
           { [ "$PREVIOUS_INTERFACE_ACTIVE" = true ] && ! wg show warp >/dev/null 2>&1; }; then
            echo -e "${RED}${CROSS}${NC} Failed to restart previous WARP service"
            failed=true
        fi
    elif [ "$PREVIOUS_INTERFACE_ACTIVE" = true ]; then
        if { ! ip link show dev warp >/dev/null 2>&1 && ! timeout 90 wg-quick up "$WARP_CONFIG" >> "$LOG_FILE" 2>&1; } ||
           ! wg show warp >/dev/null 2>&1; then
            echo -e "${RED}${CROSS}${NC} Failed to restore previous warp interface"
            failed=true
        fi
    fi
    if [ "$failed" = true ]; then
        echo
        return 1
    fi
    ROLLBACK_PENDING=false
    ok "Previous WARP state restored"
    echo
}

start_warp() {
    echo -e "${GREEN}Starting WARP${NC}"
    echo -e "${GREEN}=============${NC}"
    echo

    info "Starting WARP interface..."
    echo -e "${GRAY}  ${ARROW}${NC} Running systemctl start wg-quick@warp"
    timeout 90 systemctl start "$WARP_SERVICE" >> "$LOG_FILE" 2>&1 || error_exit "Failed to start WARP"
    systemctl is-active --quiet "$WARP_SERVICE" && wg show warp >/dev/null 2>&1 || error_exit "WARP service or interface is not active"
    ok "WARP interface started successfully"

    echo
    info "Verifying WARP connection..."
    
    local handshake_ok=false
    local attempt
    echo -e "${GRAY}  ${ARROW}${NC} Waiting for WireGuard handshake"
    for attempt in {1..10}; do
        if has_warp_handshake; then
            echo -e "${GRAY}  ${ARROW}${NC} Handshake received"
            ok "WARP connection established"
            handshake_ok=true
            break
        fi
        sleep 1
    done

    if [[ "$handshake_ok" != true ]]; then
        warn "Handshake not received within timeout"
    fi

    echo
    info "Testing connection to Cloudflare..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking WARP status via API"
    local curl_result
    for attempt in {1..3}; do
        if curl_result=$(get_warp_status 2>> "$LOG_FILE") &&
           [[ "$curl_result" = "on" || "$curl_result" = "plus" ]]; then
            break
        fi
        if [ "$attempt" -lt 3 ]; then
            echo -e "${GRAY}  ${ARROW}${NC} Retrying in 2 seconds"
            sleep 2
        fi
    done
    if [ "$handshake_ok" != true ] && ! has_warp_handshake; then
        error_exit "WireGuard handshake not received"
    fi

    if [[ "$curl_result" == "plus" ]]; then
        echo -e "${GRAY}  ${ARROW}${NC} Response: warp=plus"
        ok "WARP+ is active"
    elif [[ "$curl_result" == "on" ]]; then
        echo -e "${GRAY}  ${ARROW}${NC} Response: warp=on"
        ok "WARP connection confirmed"
    else
        echo -e "${GRAY}  ${ARROW}${NC} Response: $curl_result"
        error_exit "Could not confirm WARP connection via IPv4"
    fi

    echo
    info "Enabling autostart on boot..."
    echo -e "${GRAY}  ${ARROW}${NC} Running systemctl enable wg-quick@warp"
    if [ "$PREVIOUS_AUTOSTART" != "enabled" ]; then
        AUTOSTART_CHANGED=true
        systemctl enable "$WARP_SERVICE" >> "$LOG_FILE" 2>&1 || error_exit "Failed to enable autostart"
    fi
    [ "$(systemctl is-enabled "$WARP_SERVICE" 2>/dev/null)" = "enabled" ] || error_exit "Failed to confirm autostart"
    ok "Autostart enabled successfully"
}

display_completion_info() {
    echo -e "${PURPLE}=========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Installation complete"
    echo -e "${PURPLE}=========================${NC}"
    echo
    echo -e "${CYAN}WARP Interface:${NC} ${WHITE}warp${NC}"
    echo
    echo -e "${CYAN}Management Commands:${NC}"
    echo -e "${WHITE}• systemctl status wg-quick@warp  ${GRAY}- Check status${NC}"
    echo -e "${WHITE}• systemctl stop wg-quick@warp    ${GRAY}- Stop WARP${NC}"
    echo -e "${WHITE}• systemctl start wg-quick@warp   ${GRAY}- Start WARP${NC}"
    echo -e "${WHITE}• systemctl restart wg-quick@warp ${GRAY}- Restart WARP${NC}"
    echo -e "${WHITE}• wg show warp                    ${GRAY}- Show interface info${NC}"
    echo
    echo -e "${CYAN}Test Commands:${NC}"
    echo -e "${WHITE}• curl -4 --noproxy '*' --interface 'if!warp' https://ipinfo.io${NC}"
    echo -e "${WHITE}• curl -4 --noproxy '*' --interface 'if!warp' https://www.cloudflare.com/cdn-cgi/trace${NC}"
    echo
}

#=================
# STATUS FUNCTION
#=================

show_status() {
    echo
    echo -e "${PURPLE}============${NC}"
    echo -e "${WHITE}WARP Status${NC}"
    echo -e "${PURPLE}============${NC}"
    echo

    if [[ $EUID -ne 0 ]]; then
        error_exit "This script must be run as root"
    fi

    info "Checking WARP service..."
    if systemctl is-active --quiet "$WARP_SERVICE"; then
        ok "Service is running"
    else
        warn "Service is not running"
    fi

    echo
    echo -e "${CYAN}Interface details:${NC}"
    wg show warp 2>/dev/null || warn "No interface data"

    echo
    info "Checking IP via WARP..."
    local ip_info ip country city
    if command -v jq >/dev/null 2>&1; then
        if ip_info=$(curl -4 -fsS --max-time 10 --noproxy '*' --interface 'if!warp' https://ipinfo.io 2>/dev/null) &&
           ip=$(jq -ers 'select(length == 1) | .[0].ip | strings' <<< "$ip_info" 2>/dev/null); then
            country=$(jq -r '.country // ""' <<< "$ip_info")
            city=$(jq -r '.city // ""' <<< "$ip_info")
        else
            ip=""
        fi
    else
        ip=$(curl -4 -fsS --max-time 10 --noproxy '*' --interface 'if!warp' https://ipinfo.io/ip 2>/dev/null) || ip=""
    fi
    if validate_ipv4 "$ip"; then
        if [ -n "$city$country" ]; then
            echo -e "${GRAY}  ${ARROW}${NC} IP: ${WHITE}$ip${NC} — $city, $country"
        else
            echo -e "${GRAY}  ${ARROW}${NC} IP: ${WHITE}$ip${NC}"
        fi
        ok "WARP IP received"
    else
        warn "Could not obtain a valid IPv4 address from ipinfo.io via WARP"
    fi

    echo
    info "Checking WARP status via Cloudflare..."
    local warp_status
    local result=0
    warp_status=$(get_warp_status 2>/dev/null)
    if [[ "$warp_status" == "plus" ]]; then
        ok "WARP+ is active"
    elif [[ "$warp_status" == "on" ]]; then
        ok "WARP is active"
    else
        warn "Could not confirm WARP status"
        result=1
    fi
    echo
    return "$result"
}

#================
# MENU FUNCTIONS
#================

show_main_menu() {
    echo
    echo -e "${PURPLE}==================${NC}"
    echo -e "${WHITE}WARP-WGCF MANAGER${NC}"
    echo -e "${PURPLE}==================${NC}"
    echo
    echo -e "${CYAN}Please select an option:${NC}"
    echo

    if is_installed; then
        MENU_ACTIONS=(status uninstall exit install)
        echo -e "${WHITE}1.${NC} Status"
        echo -e "${RED}2.${NC} Uninstall"
        echo -e "${YELLOW}3.${NC} Exit"
        echo -e "${GREEN}4.${NC} Reinstall"
    elif has_warp_state; then
        MENU_ACTIONS=(install uninstall exit)
        echo -e "${GREEN}1.${NC} Install"
        echo -e "${RED}2.${NC} Uninstall"
        echo -e "${YELLOW}3.${NC} Exit"
    else
        MENU_ACTIONS=(install exit)
        echo -e "${GREEN}1.${NC} Install"
        echo -e "${YELLOW}2.${NC} Exit"
    fi
    echo
}

handle_user_choice() {
    local choice
    while true; do
        echo -ne "${CYAN}Enter your choice: ${NC}"
        if ! read -r choice; then
            ACTION="exit"
            break
        fi
        if [[ "$choice" =~ ^[1-4]$ ]] && [ "$choice" -le "${#MENU_ACTIONS[@]}" ]; then
            ACTION="${MENU_ACTIONS[choice-1]}"
            break
        fi
        echo
        echo -e "${RED}${CROSS}${NC} Invalid option. Please select an option from the menu."
        echo
    done
    if [ "$ACTION" = "exit" ]; then
        echo
        echo -e "${YELLOW}${WARNING}${NC} Exiting..."
        echo
        exit 0
    fi
}

#================
# MAIN FUNCTIONS
#================

perform_installation() {
    echo
    echo -e "${PURPLE}==================${NC}"
    echo -e "${WHITE}WARP Installation${NC}"
    echo -e "${PURPLE}==================${NC}"
    echo

    if [[ $EUID -ne 0 ]]; then
        error_exit "This script must be run as root"
    fi

    lock_changes
    if is_installed; then
        warn "WARP appears to be already installed."
        echo
        echo -ne "${YELLOW}Do you want to reinstall? (y/n): ${NC}"
        if ! read -r REINSTALL; then
            REINSTALL=""
        fi
        echo
        if [[ ! "$REINSTALL" =~ ^[Yy]$ ]]; then
            echo -e "${YELLOW}${WARNING}${NC} Installation cancelled"
            echo
            exit 0
        fi
    fi

    recover_dns
    echo "WARP install log — $(date)" > "$LOG_FILE" || error_exit "Failed to create installation log"

    prepare_system
    setup_temp_dns
    install_wgcf
    register_warp
    create_warp_config
    restore_dns || exit 1
    activate_warp_config
    start_warp
    ROLLBACK_PENDING=false
    echo
    cleanup_work_dir || exit 1
    display_completion_info
}

#==================
# MAIN ENTRY POINT
#==================

main() {
    case "${1:-}" in
        uninstall|--uninstall|-u) ACTION="uninstall" ;;
        install|--install|-i) ACTION="install" ;;
        status|--status|-s) ACTION="status" ;;
        "")
            show_main_menu
            handle_user_choice
            ;;
        *) error_exit "Invalid option. Use install, status or uninstall." ;;
    esac

    if [ "$ACTION" = "uninstall" ]; then
        perform_uninstall
    elif [ "$ACTION" = "status" ]; then
        show_status
    else
        perform_installation
    fi
}

main "$@"
exit $?
