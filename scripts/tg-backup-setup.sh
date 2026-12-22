#!/bin/bash

#===========================
# REMNAWAVE TG BACKUP SETUP
#===========================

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

SCRIPT_URL="https://raw.githubusercontent.com/supermegaelf/rm-files/main/scripts/tg-backup.sh"
SCRIPT_DIR="/root/scripts"
SCRIPT_PATH="$SCRIPT_DIR/backup.sh"
BACKUP_LOG="/root/backup-output.txt"
LOCK_FILE="/run/lock/remnawave-tg-backup.lock"
CRON_FILE="/etc/crontab"
CRON_ENTRY="0 */1 * * * root /bin/bash $SCRIPT_PATH >/dev/null 2>&1"

SCRIPT_STAGE=""
PREVIOUS_SCRIPT=""
CRON_STAGE=""
PREVIOUS_CRON=""
SCRIPT_CHANGED=false
CRON_PUBLISHING=false
CRON_WAS_ACTIVE=false
CRON_WAS_ENABLED=false
CRON_SERVICE_TOUCHED=false
TRANSACTION_COMPLETE=false

umask 077

#========
# HELPER
#========

error() {
    echo -e "${RED}${CROSS}${NC} $1"
    echo
    exit 1
}

check_environment() {
    [ "$EUID" -eq 0 ] || error "This script must be run as root"

    local tool
    for tool in flock awk cmp mktemp systemctl; do
        command -v "$tool" > /dev/null 2>&1 || error "Required command not found: $tool"
    done
    exec 9>"$LOCK_FILE" || error "Failed to open backup lock"
    flock -n 9 || error "Another backup or setup operation is running"
}

process_cron() {
    local action="$1"
    local file="${2:-$CRON_FILE}"
    awk -v action="$action" -v path="$SCRIPT_PATH" -v entry="$CRON_ENTRY" '
        function backup_job(user) {
            if ($1 ~ /^#/) return 0
            user=($1 ~ /^@/ ? 2 : 6)
            return $user == "root" &&
                ($(user+1) == path ||
                 ($(user+1) ~ /^(\/usr\/bin\/|\/bin\/)?bash$/ && $(user+2) == path))
        }
        backup_job() { count++; next }
        action != "count" { print }
        END {
            if (action == "count") print count+0
            if (action == "install") print entry
        }
    ' "$file"
}

is_installed() {
    local count
    [ -f "$SCRIPT_PATH" ] || { [ -f "$CRON_FILE" ] && count=$(process_cron count) && [ "$count" -gt 0 ]; }
}

prepare_cron() {
    local action="$1"
    if [ ! -f "$CRON_FILE" ]; then
        [ "$action" = "remove" ] && return 0
        error "Cron configuration not found"
    fi

    PREVIOUS_CRON=$(mktemp "${CRON_FILE}.backup.XXXXXX") || error "Failed to save cron configuration"
    CRON_STAGE=$(mktemp "${CRON_FILE}.new.XXXXXX") || error "Failed to prepare cron configuration"
    if ! cp -p "$CRON_FILE" "$PREVIOUS_CRON" || ! cp -p "$CRON_FILE" "$CRON_STAGE" ||
       ! process_cron "$action" "$PREVIOUS_CRON" > "$CRON_STAGE"; then
        error "Failed to prepare cron configuration"
    fi
    if [ "$action" = "install" ]; then
        grep -Fxq "$CRON_ENTRY" "$CRON_STAGE" || error "Failed to prepare cron job"
    elif [ "$(process_cron count "$CRON_STAGE")" != 0 ]; then
        error "Failed to prepare cron job removal"
    fi
}

publish_cron() {
    if [ -z "$CRON_STAGE" ]; then
        TRANSACTION_COMPLETE=true
        return 0
    fi

    local original_mtime staged_mtime
    original_mtime=$(stat -c %Y "$CRON_FILE") || error "Failed to check cron configuration timestamp"
    staged_mtime=$(stat -c %Y "$CRON_STAGE") || error "Failed to check staged cron configuration timestamp"
    if [ "$original_mtime" = "$staged_mtime" ]; then
        touch -d "@$((original_mtime + 1))" "$CRON_STAGE" || error "Failed to update cron configuration timestamp"
    fi
    if ! cmp -s "$CRON_FILE" "$PREVIOUS_CRON"; then
        error "Cron configuration changed during setup"
    fi
    if cmp -s "$PREVIOUS_CRON" "$CRON_STAGE"; then
        TRANSACTION_COMPLETE=true
        return 0
    fi

    CRON_PUBLISHING=true
    mv -fT -- "$CRON_STAGE" "$CRON_FILE" || error "Failed to update cron configuration"
    TRANSACTION_COMPLETE=true
    CRON_STAGE=""
}

cleanup_staged_files() {
    local path
    local status=0
    for path in SCRIPT_STAGE PREVIOUS_SCRIPT CRON_STAGE PREVIOUS_CRON; do
        if [ -n "${!path}" ]; then
            if rm -f -- "${!path}"; then
                printf -v "$path" '%s' ""
            else
                echo -e "${RED}${CROSS}${NC} Failed to remove temporary file: ${!path}"
                status=1
            fi
        fi
    done
    return "$status"
}

on_exit() {
    if [ "$CRON_PUBLISHING" = true ] && [ -n "$CRON_STAGE" ] && [ ! -e "$CRON_STAGE" ]; then
        TRANSACTION_COMPLETE=true
    fi
    if [ "$TRANSACTION_COMPLETE" = false ]; then
        if [ "$SCRIPT_CHANGED" = true ]; then
            if [ -n "$PREVIOUS_SCRIPT" ]; then
                if ! mv -fT -- "$PREVIOUS_SCRIPT" "$SCRIPT_PATH"; then
                    echo -e "${RED}${CROSS}${NC} Failed to restore backup script: $PREVIOUS_SCRIPT"
                fi
                PREVIOUS_SCRIPT=""
            elif ! rm -f -- "$SCRIPT_PATH"; then
                echo -e "${RED}${CROSS}${NC} Failed to remove backup script"
            fi
        fi

        if [ "$CRON_SERVICE_TOUCHED" = true ]; then
            if [ "$CRON_WAS_ACTIVE" = false ] && systemctl is-active --quiet cron; then
                if ! systemctl stop cron > /dev/null 2>&1 || systemctl is-active --quiet cron; then
                    echo -e "${RED}${CROSS}${NC} Failed to restore cron service state"
                fi
            elif [ "$CRON_WAS_ACTIVE" = true ] && ! systemctl is-active --quiet cron; then
                if ! systemctl start cron > /dev/null 2>&1 || ! systemctl is-active --quiet cron; then
                    echo -e "${RED}${CROSS}${NC} Failed to restore cron service state"
                fi
            fi
            if [ "$CRON_WAS_ENABLED" = false ] && systemctl is-enabled --quiet cron; then
                if ! systemctl disable cron > /dev/null 2>&1 || systemctl is-enabled --quiet cron; then
                    echo -e "${RED}${CROSS}${NC} Failed to restore cron service startup state"
                fi
            elif [ "$CRON_WAS_ENABLED" = true ] && ! systemctl is-enabled --quiet cron; then
                if ! systemctl enable cron > /dev/null 2>&1 || ! systemctl is-enabled --quiet cron; then
                    echo -e "${RED}${CROSS}${NC} Failed to restore cron service startup state"
                fi
            fi
        fi
    fi

    cleanup_staged_files || exit 1
}

trap on_exit EXIT
trap 'exit 1' HUP INT TERM

#===================
# INSTALL FUNCTIONS
#===================

prepare_environment() {
    echo -e "${GREEN}Environment Preparation${NC}"
    echo -e "${GREEN}=======================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Setting up backup environment..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking directory structure"
    echo -e "${GRAY}  ${ARROW}${NC} Creating scripts directory"
    echo -e "${GRAY}  ${ARROW}${NC} Validating permissions"

    if [ ! -d "$SCRIPT_DIR" ]; then
        if ! mkdir -p "$SCRIPT_DIR" > /dev/null 2>&1; then
            echo -e "${RED}${CROSS}${NC} Failed to create directory $SCRIPT_DIR"
            echo
            exit 1
        fi
        echo -e "${GRAY}  ${ARROW}${NC} Creating directory"
    else
        echo -e "${YELLOW}  ${WARNING}${NC} Directory $SCRIPT_DIR already exists"
    fi

    echo -e "${GREEN}${CHECK}${NC} Environment preparation complete"
}

download_backup_script() {
    echo
    echo -e "${GREEN}Script Download${NC}"
    echo -e "${GREEN}===============${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Downloading backup script..."
    echo -e "${GRAY}  ${ARROW}${NC} Connecting to GitHub repository"
    echo -e "${GRAY}  ${ARROW}${NC} Downloading backup.sh file"
    echo -e "${GRAY}  ${ARROW}${NC} Setting executable permissions"

    SCRIPT_STAGE=$(mktemp "$SCRIPT_DIR/.backup.sh.XXXXXX") || error "Failed to prepare backup script"
    if ! curl -q -fsSL --connect-timeout 10 --max-time 120 -o "$SCRIPT_STAGE" "$SCRIPT_URL"; then
        echo -e "${RED}${CROSS}${NC} Failed to download backup.sh"
        echo
        exit 1
    fi

    if ! chmod 700 "$SCRIPT_STAGE" > /dev/null 2>&1; then
        echo -e "${RED}${CROSS}${NC} Failed to set permissions on $SCRIPT_PATH"
        echo
        exit 1
    fi
    if ! /bin/bash -n "$SCRIPT_STAGE" ||
       ! grep -Fxq 'readonly SETUP_PROTOCOL=1' "$SCRIPT_STAGE" ||
       ! grep -Fxq 'TG_BOT_TOKEN=""' "$SCRIPT_STAGE" ||
       ! grep -Fxq 'TG_CHAT_ID=""' "$SCRIPT_STAGE"; then
        error "Downloaded backup.sh does not support staged installation"
    fi

    echo -e "${GREEN}${CHECK}${NC} Script download complete"
}

configure_backup_script() {
    if ! /bin/bash "$SCRIPT_STAGE" --setup; then
        echo -e "${RED}${CROSS}${NC} backup.sh failed to execute"
        echo
        exit 1
    fi
}

preserve_backup_script() {
    if [ -f "$SCRIPT_PATH" ]; then
        PREVIOUS_SCRIPT=$(mktemp "$SCRIPT_DIR/.backup.previous.XXXXXX") || error "Failed to preserve previous backup script"
        cp -p "$SCRIPT_PATH" "$PREVIOUS_SCRIPT" || error "Failed to preserve previous backup script"
    fi
}

activate_backup_script() {
    preserve_backup_script
    SCRIPT_CHANGED=true
    mv -fT -- "$SCRIPT_STAGE" "$SCRIPT_PATH" || error "Failed to activate backup script"
    SCRIPT_STAGE=""
}

verify_installation() {
    echo -e "${GREEN}Installation Verification${NC}"
    echo -e "${GREEN}=========================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Verifying installation status..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking cron job setup"
    echo -e "${GRAY}  ${ARROW}${NC} Checking cron service"
    echo -e "${GRAY}  ${ARROW}${NC} Validating system integration"

    prepare_cron install
    if systemctl is-active --quiet cron; then
        CRON_WAS_ACTIVE=true
    fi
    if systemctl is-enabled --quiet cron; then
        CRON_WAS_ENABLED=true
    else
        CRON_SERVICE_TOUCHED=true
        systemctl enable cron > /dev/null 2>&1 || error "Failed to enable cron service"
    fi
    if [ "$CRON_WAS_ACTIVE" = false ]; then
        CRON_SERVICE_TOUCHED=true
        systemctl start cron > /dev/null 2>&1 || error "Failed to start cron service"
    fi
    if ! systemctl is-active --quiet cron || ! systemctl is-enabled --quiet cron; then
        error "Cron service is not active and enabled"
    fi

    publish_cron
    echo -e "${GREEN}${CHECK}${NC} Installation verification complete"
}

show_completion_summary() {
    echo
    echo -e "${PURPLE}========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Installation complete"
    echo -e "${PURPLE}========================${NC}"
    echo
    echo -e "${CYAN}Installation Summary:${NC}"
    echo -e "${WHITE}• Backup script location: $SCRIPT_PATH${NC}"
    echo -e "${WHITE}• Backup schedule: Hourly execution${NC}"
    echo -e "${WHITE}• Service status: Active and configured${NC}"
}

perform_installation() {
    echo
    echo -e "${PURPLE}====================${NC}"
    echo -e "${WHITE}Backup Installation${NC}"
    echo -e "${PURPLE}====================${NC}"
    echo

    check_environment
    command -v curl > /dev/null 2>&1 || error "Required command not found: curl"

    if is_installed; then
        echo -e "${YELLOW}${WARNING}${NC} Backup appears to be already installed."
        echo
        echo -ne "${YELLOW}Do you want to reinstall? (y/n): ${NC}"
        read -r REINSTALL
        echo
        if [[ ! "$REINSTALL" =~ ^[Yy]$ ]]; then
            echo -e "${YELLOW}${WARNING}${NC} Installation cancelled"
            echo
            exit 0
        fi
    fi

    prepare_environment
    download_backup_script
    configure_backup_script
    activate_backup_script
    verify_installation
    cleanup_staged_files || error "Failed to clean up installation files"
    show_completion_summary
    echo
}

#====================
# UNINSTALL FUNCTION
#====================

perform_uninstall() {
    echo
    echo -e "${PURPLE}======================${NC}"
    echo -e "${WHITE}Backup Uninstallation${NC}"
    echo -e "${PURPLE}======================${NC}"
    echo

    check_environment

    if ! is_installed && [ ! -f "$BACKUP_LOG" ]; then
        echo -e "${YELLOW}${WARNING}${NC} Backup is not installed on this system."
        echo
        exit 0
    fi

    echo -ne "${YELLOW}Remove Telegram backup and its schedule? (y/n): ${NC}"
    read -r CONFIRM
    echo
    if [[ ! "$CONFIRM" =~ ^[Yy]$ ]]; then
        echo -e "${YELLOW}${WARNING}${NC} Removal cancelled"
        echo
        exit 0
    fi
    echo -e "${GREEN}Removing Cron Job${NC}"
    echo -e "${GREEN}=================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Removing scheduled backup..."
    echo -e "${GRAY}  ${ARROW}${NC} Removing entry from /etc/crontab"
    prepare_cron remove
    echo -e "${GRAY}  ${ARROW}${NC} Preparing backup script removal"
    preserve_backup_script
    if [ -n "$PREVIOUS_SCRIPT" ]; then
        SCRIPT_CHANGED=true
        mv -fT -- "$SCRIPT_PATH" "$PREVIOUS_SCRIPT" || error "Failed to remove backup script"
    fi
    publish_cron
    echo -e "${GREEN}${CHECK}${NC} Cron job removed"

    echo
    echo -e "${GREEN}Removing Files${NC}"
    echo -e "${GREEN}==============${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Removing backup files..."
    echo -e "${GRAY}  ${ARROW}${NC} Removing backup script"
    cleanup_staged_files || error "Failed to clean up installation files"
    echo -e "${GRAY}  ${ARROW}${NC} Removing log file"
    rm -f -- "$BACKUP_LOG" || error "Failed to remove backup log"
    echo -e "${GRAY}  ${ARROW}${NC} Removing scripts directory if empty"
    rmdir "$SCRIPT_DIR" > /dev/null 2>&1 || true
    echo -e "${GREEN}${CHECK}${NC} Backup files removed"

    echo
    echo -e "${PURPLE}=========================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Uninstallation complete"
    echo -e "${PURPLE}=========================${NC}"
    echo
    exit 0
}

#================
# MENU FUNCTIONS
#================

show_main_menu() {
    echo
    echo -e "${PURPLE}==========================${NC}"
    echo -e "${WHITE}REMNAWAVE TG BACKUP SETUP${NC}"
    echo -e "${PURPLE}==========================${NC}"
    echo
    echo -e "${CYAN}Please select an option:${NC}"
    echo

    if is_installed; then
        MENU_ACTION="uninstall"
        echo -e "${RED}1.${NC} Uninstall"
        echo -e "${YELLOW}2.${NC} Exit"
    else
        MENU_ACTION="install"
        echo -e "${GREEN}1.${NC} Install"
        echo -e "${YELLOW}2.${NC} Exit"
    fi
    echo
}

handle_user_choice() {
    while true; do
        echo -ne "${CYAN}Enter your choice: ${NC}"
        if ! read CHOICE; then
            echo
            echo -e "${YELLOW}${WARNING}${NC} Exiting..."
            echo
            exit 0
        fi
        case $CHOICE in
            1)
                ACTION="$MENU_ACTION"
                break
                ;;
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
                ;;
        esac
    done
}

#==================
# MAIN ENTRY POINT
#==================

main() {
    if [ "$1" = "uninstall" ] || [ "$1" = "--uninstall" ] || [ "$1" = "-u" ]; then
        ACTION="uninstall"
    elif [ "$1" = "install" ] || [ "$1" = "--install" ] || [ "$1" = "-i" ]; then
        ACTION="install"
    else
        show_main_menu
        handle_user_choice
    fi

    if [ "$ACTION" = "uninstall" ]; then
        perform_uninstall
    else
        perform_installation
    fi
}

main "$@"
exit 0
