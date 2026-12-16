#!/bin/bash

#=============================
# REMNAWAVE XHTTP YA CDN NODE
#=============================

readonly RED='\033[0;31m'
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[1;33m'
readonly PURPLE='\033[0;35m'
readonly CYAN='\033[0;36m'
readonly GRAY='\033[0;90m'
readonly WHITE='\033[1;37m'
readonly NC='\033[0m'

readonly CHECK="✓"
readonly CROSS="✗"
readonly WARNING="!"
readonly INFO="*"
readonly ARROW="→"

APP_DIR="/opt/remnanode"
STATE_DIR="$APP_DIR/.bridge-xhttp-ya-cdn-edit"
NGINX_CONF="$APP_DIR/nginx.conf"

#======================
# VALIDATION FUNCTIONS
#======================

validate_domain() {
    [[ "$1" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*\.[a-zA-Z]{2,}$ ]]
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
    if [ -n "${COMMAND_LOG:-}" ] &&
        { printf '%s\n' "$message"; cat "$COMMAND_LOG"; } > "$APP_DIR/bridge-xhttp-ya-cdn-errors.log"; then
        message="$message. See $APP_DIR/bridge-xhttp-ya-cdn-errors.log"
    fi
    echo -e "${RED}${CROSS}${NC} $message"
    echo
    exit 1
}

check_node() {
    [ "$EUID" -eq 0 ] || error "Script must be run as root"
    cd "$APP_DIR" 2>/dev/null || error "Remnawave node directory not found"
    umask 077
    COMMAND_LOG=$(mktemp "$APP_DIR/.bridge-xhttp-ya-cdn-command-output.XXXXXX" 2>/dev/null) ||
        error "Failed to create the command log"
    trap 'rm -f -- "$COMMAND_LOG"' EXIT
    exec 2>"$COMMAND_LOG"
    local node_file="$APP_DIR/rm-node-config.env"
    [ -s "$node_file" ] && [ ! -L "$node_file" ] && source "$node_file" ||
        error "Expected a node installed by xhttp-ya-cdn-node.sh"
    [ "$INSTALL_STAGE" = complete ] && validate_domain "$SELFSTEAL_DOMAIN" &&
        [ "$CDN_DOMAIN" = "cdn.$SELFSTEAL_DOMAIN" ] &&
        [[ "$XHTTP_INBOUND_PORT" =~ ^[1-9][0-9]{4}$ ]] && [ "$XHTTP_INBOUND_PORT" -le 65535 ] ||
        error "Complete Yandex CDN setup on this node first"
    local ufw_status
    ufw_status=$(LC_ALL=C ufw status) || error "Failed to check UFW"
    [[ "$ufw_status" == 'Status: active'* ]] || error "UFW must be active"
    exec 9>"$APP_DIR/.bridge-xhttp-ya-cdn-edit.lock" || error "Failed to open the node lock file"
    flock -n 9 || error "Another node operation is running"
}

nginx_is_running() {
    local running_services
    running_services=$(docker compose ps --status running --services) || error "Failed to check the Nginx service"
    grep -Fxq remnawave-nginx <<< "$running_services"
}

#=====================
# MAIN MENU FUNCTIONS
#=====================

show_main_menu() {
    local operation="$1"

    echo
    echo -e "${PURPLE}=====================${NC}"
    echo -e "${WHITE}REMNAWAVE XHTTP YA CDN NODE${NC}"
    echo -e "${PURPLE}=====================${NC}"
    echo
    echo -e "${CYAN}Please select an option:${NC}"
    echo
    if [ "$operation" = restore ]; then
        echo -e "${RED}1.${NC} Restore previous configuration"
    else
        echo -e "${GREEN}1.${NC} Configure XHTTP"
    fi
    echo -e "${YELLOW}2.${NC} Exit"
    echo
    echo -ne "${CYAN}Enter your choice: ${NC}"
}

#=================
# INPUT FUNCTIONS
#=================

input_bridge_ip() {
    echo -ne "${CYAN}Bridge IP: ${NC}"
    read -r BRIDGE_IP || error "Failed to read bridge IP"
    while ! validate_ip "$BRIDGE_IP"; do
        echo -e "${RED}${CROSS}${NC} Invalid IP address! Please enter a valid IP address."
        echo
        echo -ne "${CYAN}Bridge IP: ${NC}"
        read -r BRIDGE_IP || error "Failed to read bridge IP"
    done
}

#=========================
# CONFIGURATION FUNCTIONS
#=========================

generate_nginx_config() {
    local bridge_ip="$1"
    awk -v ip="$bridge_ip" -v port="$XHTTP_INBOUND_PORT" '
        { print }
        $0 == "    location /api/v1/stream {" {
            locations++
            in_location=1
            if (ip != "") {
                print "        allow " ip ";"
                print "        deny all;"
                print ""
            }
            next
        }
        $0 == "    }" { in_location=0 }
        in_location && $0 == "        proxy_pass http://127.0.0.1:" port ";" { upstream++ }
        /^[[:space:]]*(allow|deny)[[:space:]]/ { conflict=1 }
        END { if (locations != 1 || upstream != 1 || conflict) exit 1 }
    ' "$NGINX_CONF"
}

remove_saved_state() {
    local dir="$1"
    rm -f -- "$dir/configured" "$dir/domain" "$dir/bridge-ip" "$dir/nginx-write-pending" \
        "$dir/nginx.before" "$dir/nginx.after" "$dir/ufw.before" "$dir/errors.log" &&
        rmdir -- "$dir"
}

remove_restored_state() {
    local cleanup_dir
    cleanup_dir=$(mktemp -d "$STATE_DIR.restored.XXXXXX") || return 1

    # Clear the active backup path in one rename before deleting any files.
    if ! mv -T -- "$STATE_DIR" "$cleanup_dir/state"; then
        rmdir -- "$cleanup_dir"
        return 1
    fi

    if ! remove_saved_state "$cleanup_dir/state" || ! rmdir -- "$cleanup_dir"; then
        printf 'Restored state cleanup remains in %s\n' "$cleanup_dir" >&2
        return 1
    fi
}

save_node_backup() {
    local domain="$1"
    local bridge_ip="$2"
    local rules="$3"
    local staging_dir

    staging_dir=$(mktemp -d "$STATE_DIR.tmp.XXXXXX") || error "Failed to create a temporary backup directory"
    if cp -p "$NGINX_CONF" "$staging_dir/nginx.before" &&
        printf '%s\n' "$rules" > "$staging_dir/ufw.before" &&
        printf '%s\n' "$domain" > "$staging_dir/domain" &&
        printf '%s\n' "$bridge_ip" > "$staging_dir/bridge-ip" &&
        generate_nginx_config "$bridge_ip" > "$staging_dir/nginx.after" &&
        mv -T -- "$staging_dir" "$STATE_DIR"; then
        return 0
    fi
    remove_saved_state "$staging_dir" || error "Failed to clean up the temporary backup directory"
    error "Failed to save node configuration"
}

write_nginx_config() {
    local config="$1"
    # Keep the inode used by the existing Docker bind mount.
    touch "$STATE_DIR/nginx-write-pending" && cat "$config" > "$NGINX_CONF"
}

reload_nginx() {
    docker compose exec -T remnawave-nginx nginx -t &&
        docker compose exec -T remnawave-nginx nginx -s reload
} >&2

wait_for_nginx_port() {
    local attempt listening

    for ((attempt=1; attempt<=10; attempt++)); do
        listening=$(ss -H -ltnp 'sport = :443') || return 1
        if [[ "$listening" == *'"nginx"'* ]]; then
            return 0
        fi
        sleep 1
    done
    return 1
}

check_xhttp_listener() {
    local listeners
    listeners=$(ss -H -ltn "sport = :$XHTTP_INBOUND_PORT") || error "Failed to check the XHTTP port"
    [[ "$listeners" == *"127.0.0.1:$XHTTP_INBOUND_PORT "* ]] || error "Xray must listen on 127.0.0.1:$XHTTP_INBOUND_PORT"
}

verify_original_nginx() {
    [ -s "$NGINX_CONF" ] && [ -r "$NGINX_CONF" ] &&
        grep -Fxq "    server_name $SELFSTEAL_DOMAIN $CDN_DOMAIN;" "$NGINX_CONF" &&
        grep -Fxq '    listen 443 ssl default_server;' "$NGINX_CONF" &&
        generate_nginx_config '' > /dev/null
}

check_https_rule_ownership() {
    [[ "$HTTPS_UFW_LABEL" =~ ^XHTTP-YA-[0-9a-f]{16}$ ]] ||
        error "The HTTPS rule is not managed by xhttp-ya-cdn-node.sh. Firewall unchanged"
}

read_original_firewall_rules() {
    local bridge_ip="$1"
    local rules
    rules=$(LC_ALL=C ufw show added) || return 1
    [ "$(grep -E '^ufw allow 443/tcp([[:space:]]|$)' <<< "$rules")" = "ufw allow 443/tcp comment '$HTTPS_UFW_LABEL'" ] &&
        ! grep -Fq "from $bridge_ip to any port 443" <<< "$rules" || return 1
    printf '%s\n' "$rules"
}

#=================
# NODE OPERATIONS
#=================

preflight_node() {
    local domain="$1"
    local bridge_ip="$2"

    [ "$domain" = "$SELFSTEAL_DOMAIN" ] || error "The domain does not match this CDN node"
    validate_ip "$bridge_ip" || error "Invalid bridge IP"
    echo -e "${CYAN}${INFO}${NC} Checking node compatibility..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking original firewall rules"
    check_https_rule_ownership
    [ ! -e "$STATE_DIR" ] && [ ! -L "$STATE_DIR" ] || error "An existing node configuration backup must be restored first"
    read_original_firewall_rules "$bridge_ip" > /dev/null || error "Expected the original HTTPS rule and no rule for this bridge"
    echo -e "${GRAY}  ${ARROW}${NC} Checking Nginx and the XHTTP listener"
    verify_original_nginx && nginx_is_running && wait_for_nginx_port &&
        docker compose exec -T remnawave-nginx nginx -t >&2 || error "Cannot verify the original Nginx configuration"
    check_xhttp_listener
    echo -e "${GREEN}${CHECK}${NC} Node is ready for bridge setup"
}

configure_node() {
    local domain="${1:-}"
    local bridge_ip="${2:-}"
    local rules listeners

    check_https_rule_ownership
    [ -s "$NGINX_CONF" ] || error "Nginx configuration not found"
    nginx_is_running || error "The remnawave-nginx service must be running"

    echo
    echo -e "${PURPLE}================${NC}"
    echo -e "${WHITE}Configure XHTTP${NC}"
    echo -e "${PURPLE}================${NC}"
    echo

    if [ "$#" -eq 0 ]; then
        domain="$SELFSTEAL_DOMAIN"
        echo -e "${CYAN}Node self-steal domain: ${WHITE}$domain${NC}"
        input_bridge_ip
        bridge_ip="$BRIDGE_IP"
        echo
    else
        validate_domain "$domain" || error "Invalid node domain"
        validate_ip "$bridge_ip" || error "Invalid bridge IP"
    fi

    [ "$domain" = "$SELFSTEAL_DOMAIN" ] || error "The domain does not match this CDN node"
    echo -e "${GREEN}Configuring node${NC}"
    echo -e "${GREEN}================${NC}"
    echo

    if [ -f "$STATE_DIR/configured" ]; then
        echo -e "${CYAN}${INFO}${NC} Checking XHTTP configuration..."
        echo -e "${GRAY}  ${ARROW}${NC} Comparing the saved node configuration"
        [ "$(cat "$STATE_DIR/domain")" = "$domain" ] &&
            [ "$(cat "$STATE_DIR/bridge-ip")" = "$bridge_ip" ] &&
            cmp -s "$NGINX_CONF" "$STATE_DIR/nginx.after" ||
            error "Existing XHTTP configuration differs. Restore it first."
        echo -e "${GRAY}  ${ARROW}${NC} Checking the firewall and port 443"
        rules=$(LC_ALL=C ufw show added) || error "Failed to read UFW rules"
        grep -Fxq "ufw allow from $bridge_ip to any port 443 proto tcp comment 'Bridge XHTTP YA CDN'" <<< "$rules" ||
            error "The bridge firewall rule is missing"
        if grep -Eq '^ufw allow 443/tcp([[:space:]]|$)' <<< "$rules"; then
            error "The general HTTPS firewall rule is still present"
        fi
        listeners=$(ss -H -ltnp 'sport = :443') || error "Failed to check port 443"
        [[ "$listeners" == *'"nginx"'* ]] || error "Nginx is not listening on port 443"
        check_xhttp_listener
        echo -e "${GREEN}${CHECK}${NC} XHTTP configuration already applied"
        return 0
    fi
    [ ! -e "$STATE_DIR" ] || error "An unfinished configuration exists. Run Restore first."

    check_xhttp_listener
    wait_for_nginx_port || error "Nginx must listen on port 443"
    verify_original_nginx || error "Expected the Nginx configuration generated by xhttp-ya-cdn-node.sh"
    rules=$(read_original_firewall_rules "$bridge_ip") || error "Expected the original HTTPS rule and no rule for this bridge"

    echo -e "${CYAN}${INFO}${NC} Configuring XHTTP on the node..."
    echo -e "${GRAY}  ${ARROW}${NC} Saving Nginx configuration and firewall rules"
    save_node_backup "$domain" "$bridge_ip" "$rules"

    echo -e "${GRAY}  ${ARROW}${NC} Restricting port 443 to the bridge"
    ufw allow from "$bridge_ip" to any port 443 proto tcp comment 'Bridge XHTTP YA CDN' >&2 &&
        ufw --force delete allow 443/tcp >&2 ||
        error "Failed to update UFW. Run Restore to return to the previous configuration"

    echo -e "${GRAY}  ${ARROW}${NC} Applying Nginx configuration"
    write_nginx_config "$STATE_DIR/nginx.after" &&
        reload_nginx &&
        wait_for_nginx_port ||
        error "Failed to activate XHTTP. Run Restore to return to the previous configuration"
    rm -f -- "$STATE_DIR/nginx-write-pending" && touch "$STATE_DIR/configured" ||
        error "Failed to record node configuration"
    echo -e "${GREEN}${CHECK}${NC} XHTTP configured"

    echo
    echo -e "${PURPLE}=========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Configuration complete"
    echo -e "${PURPLE}=========================${NC}"
    echo
}

restore_node() {
    local https_rule="ufw allow 443/tcp comment '$HTTPS_UFW_LABEL'"
    local confirm bridge_ip bridge_rule rules
    local interrupted_write=false
    local recovery_file

    echo
    echo -e "${PURPLE}===========================${NC}"
    echo -e "${WHITE}Restore Node Configuration${NC}"
    echo -e "${PURPLE}===========================${NC}"
    echo

    if [ -L "$STATE_DIR" ] || { [ -e "$STATE_DIR" ] && [ ! -d "$STATE_DIR" ]; }; then
        error "Invalid node backup directory. Review $STATE_DIR"
    fi

    if [ ! -e "$STATE_DIR" ]; then
        echo -e "${CYAN}${INFO}${NC} Checking node configuration..."
        echo -e "${GRAY}  ${ARROW}${NC} Checking direct HTTPS and the original Nginx configuration"
        rules=$(LC_ALL=C ufw show added) || error "Failed to read UFW rules"
        if [[ "$HTTPS_UFW_LABEL" =~ ^XHTTP-YA-[0-9a-f]{16}$ ]]; then
            grep -Fxq "$https_rule" <<< "$rules" || error "Cannot verify the original HTTPS rule"
        else
            grep -Eq '^ufw allow 443/tcp([[:space:]]|$)' <<< "$rules" || error "Cannot verify direct HTTPS access"
        fi
        ! grep -Fq "comment 'Bridge XHTTP YA CDN'" <<< "$rules" &&
            verify_original_nginx && nginx_is_running && wait_for_nginx_port &&
            docker compose exec -T remnawave-nginx nginx -t >&2 || error "Cannot verify the original node configuration"
        echo -e "${GREEN}${CHECK}${NC} Node configuration is already restored"
        echo
        return 0
    fi
    check_https_rule_ownership
    [ -s "$STATE_DIR/nginx.before" ] && [ -s "$STATE_DIR/nginx.after" ] &&
        [ "$(cat "$STATE_DIR/domain")" = "$SELFSTEAL_DOMAIN" ] &&
        grep -Fxqs "$https_rule" "$STATE_DIR/ufw.before" ||
        error "Cannot verify the node backup in $STATE_DIR"
    [ -f "$NGINX_CONF" ] || error "Nginx configuration file is missing"
    bridge_ip=$(cat "$STATE_DIR/bridge-ip")
    validate_ip "$bridge_ip" || error "Invalid bridge IP in the backup"
    bridge_rule="ufw allow from $bridge_ip to any port 443 proto tcp comment 'Bridge XHTTP YA CDN'"
    if ! cmp -s "$NGINX_CONF" "$STATE_DIR/nginx.after" &&
        ! cmp -s "$NGINX_CONF" "$STATE_DIR/nginx.before"; then
        if [ -s "$NGINX_CONF" ] && [ ! -f "$STATE_DIR/nginx-write-pending" ]; then
            error "Nginx configuration changed since setup. Review the backup in $STATE_DIR."
        fi
        interrupted_write=true
    fi

    echo -e "${YELLOW}${WARNING}${NC} Restoring the previous Nginx configuration and direct HTTPS access"
    if [ "$interrupted_write" = true ]; then
        echo -e "${YELLOW}${WARNING}${NC} The current Nginx file will be saved separately before restoring the backup"
    fi
    echo
    echo -ne "${YELLOW}Are you sure? (y/n): ${NC}"
    read -r confirm || confirm=""
    if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
        echo -e "${YELLOW}${WARNING}${NC} Cancelled"
        echo
        return 0
    fi

    rules=$(LC_ALL=C ufw show added) || error "Failed to read UFW rules"
    if grep -Fq "from $bridge_ip to any port 443" <<< "$rules" &&
        ! grep -Fxq "$bridge_rule" <<< "$rules"; then
        error "The bridge firewall rule has changed"
    fi
    if grep -Eq '^ufw allow 443/tcp([[:space:]]|$)' <<< "$rules" &&
        ! grep -Fxq "$https_rule" <<< "$rules"; then
        error "The HTTPS firewall rule has changed"
    fi

    echo
    echo -e "${GREEN}Restoring node${NC}"
    echo -e "${GREEN}==============${NC}"
    echo
    echo -e "${CYAN}${INFO}${NC} Restoring node configuration..."
    if [ "$interrupted_write" = true ]; then
        recovery_file=$(mktemp "$APP_DIR/nginx.conf.interrupted.XXXXXX") || error "Failed to create a copy of the current Nginx file"
        echo -e "${GRAY}  ${ARROW}${NC} Saving the current Nginx configuration to $recovery_file"
        cp -- "$NGINX_CONF" "$recovery_file" || error "Failed to save the current Nginx configuration"
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Restoring and validating Nginx configuration"
    write_nginx_config "$STATE_DIR/nginx.before" || error "Failed to restore the Nginx configuration file"
    if nginx_is_running; then
        reload_nginx || error "Failed to reload Nginx"
    else
        echo -e "${GRAY}  ${ARROW}${NC} Starting Nginx"
        docker compose start remnawave-nginx >&2 &&
            docker compose exec -T remnawave-nginx nginx -t >&2 ||
            error "Failed to start Nginx"
    fi
    wait_for_nginx_port || error "Nginx is not listening on port 443"

    echo -e "${GRAY}  ${ARROW}${NC} Restoring direct HTTPS access"
    if ! grep -Fxq "$https_rule" <<< "$rules"; then
        ufw allow 443/tcp comment "$HTTPS_UFW_LABEL" >&2 ||
            error "Failed to reopen port 443"
    fi
    if grep -Fxq "$bridge_rule" <<< "$rules"; then
        ufw --force delete allow from "$bridge_ip" to any port 443 proto tcp >&2 ||
            error "Failed to remove the bridge rule"
    fi
    rules=$(LC_ALL=C ufw show added) && grep -Fxq "$https_rule" <<< "$rules" &&
        ! grep -Fxq "$bridge_rule" <<< "$rules" || error "Failed to verify the restored firewall"
    remove_restored_state || error "Failed to remove saved setup state"
    rm -f -- "$APP_DIR/bridge-xhttp-ya-cdn-errors.log" || error "Failed to remove the node error log"
    echo -e "${GREEN}${CHECK}${NC} Node configuration restored"

    echo
    echo -e "${PURPLE}=======================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Restoration complete"
    echo -e "${PURPLE}=======================${NC}"
    echo
}

#==================
# MAIN ENTRY POINT
#==================

main() {
    check_node

    case "${1:-}" in
        preflight)
            [ "$#" -eq 3 ] || error "Usage: preflight NODE_DOMAIN BRIDGE_IPV4"
            preflight_node "$2" "$3"
            ;;
        configure)
            [ "$#" -eq 3 ] || error "Usage: configure NODE_DOMAIN BRIDGE_IPV4"
            configure_node "$2" "$3"
            ;;
        restore)
            restore_node
            ;;
        "")
            local choice operation=configure
            if [ -e "$STATE_DIR" ]; then
                operation=restore
            fi
            show_main_menu "$operation"
            read -r choice || error "Failed to read input"
            case "$choice" in
                1)
                    if [ "$operation" = restore ]; then
                        restore_node
                    else
                        configure_node
                    fi
                    ;;
                2)
                    echo
                    echo -e "${YELLOW}${WARNING}${NC} Exiting..."
                    echo
                    exit 0
                    ;;
                *) error "Invalid option. Please enter 1-2." ;;
            esac
            ;;
        *) error "Invalid operation" ;;
    esac
}

main "$@"
