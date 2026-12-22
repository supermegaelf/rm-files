#!/bin/bash

#=====================
# REMNAWAVE TG BACKUP
#=====================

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

readonly LOG_FILE="/root/backup-output.txt"
readonly LOCK_FILE="/run/lock/remnawave-tg-backup.lock"
readonly REMNAWAVE_LOCK_FILE="/run/lock/remnawave-db-migrate.lock"
readonly SHOP_LOCK_FILE="/run/lock/shop-bot-db-migrate.lock"
readonly SETUP_PROTOCOL=1
readonly POSTGRES_CONTAINER_NAME="remnawave-db"
readonly SHOP_CONTAINER_NAME="shop-bot-db-1"
readonly SHOP_VOLUME_NAME="shop-bot_mysql-data"
readonly SCRIPT_PATH="/root/scripts/backup.sh"
readonly CRON_FILE="/etc/crontab"
readonly CRON_ENTRY="0 */1 * * * root /bin/bash /root/scripts/backup.sh >/dev/null 2>&1"

POSTGRES_USER=""
POSTGRES_DB=""
TG_BOT_TOKEN=""
TG_CHAT_ID=""
TEMP_DIR=""
TIMESTAMP=""
WORK_DIR=""
MAIN_BACKUP_FILE=""
SHOP_SQL_FILE=""
SHOP_BACKUP_ERROR=""
UPLOAD_ERROR=""
SHOP_AVAILABLE=false
SAVE_CONFIGURATION=false
SETUP_MODE=false
SHOW_LOG_HINT=false
LOG_READY=false
PREVIOUS_SCRIPT=""
CRON_STAGE=""
SCRIPT_CHANGED=false
CRON_PUBLISHING=false

umask 077

#================
# ERROR HANDLING
#================

log_stderr() {
    {
        if [ "$LOG_READY" = true ]; then
            { exec 3>> "$LOG_FILE"; } 2>/dev/null || true
        fi
        "$@" 2>&3
    } 3>&2
}

error_exit() {
    echo -e "${RED}${CROSS}${NC} $1"
    if [ "$EUID" -eq 0 ] && [ "${2:-true}" = true ]; then
        if [ "$LOG_READY" = true ] && printf '%s\n' "$1" 2>/dev/null >> "$LOG_FILE"; then
            SHOW_LOG_HINT=true
        else
            LOG_READY=false
            logger -t remnawave-tg-backup -- "$1" 2>/dev/null || true
        fi
        if [[ "$TG_BOT_TOKEN" =~ ^[0-9]+:[A-Za-z0-9_-]+$ && "$TG_CHAT_ID" =~ ^-?[0-9]+$ ]] &&
           command -v curl > /dev/null 2>&1 && command -v jq > /dev/null 2>&1; then
            local response
            if response=$(telegram_request sendMessage 30 \
                --data-urlencode "chat_id=$TG_CHAT_ID" \
                --data-urlencode "text=❌ Remnawave backup failed: $1") &&
                jq -e '.ok == true' <<< "$response" > /dev/null 2>&1; then
                :
            else
                if [ "$LOG_READY" != true ] || ! printf 'Failed to send failure notification: %s\n' "$response" 2>/dev/null >> "$LOG_FILE"; then
                    logger -t remnawave-tg-backup "Failed to send failure notification" 2>/dev/null || true
                fi
            fi
        fi
    fi
    exit 1
}

on_exit() {
    local status=$?
    if [ "$SCRIPT_CHANGED" = true ] && { [ "$CRON_PUBLISHING" = false ] || [ -e "$CRON_STAGE" ]; }; then
        if log_stderr mv -fT -- "$PREVIOUS_SCRIPT" "$SCRIPT_PATH"; then
            PREVIOUS_SCRIPT=""
        else
            echo -e "${RED}${CROSS}${NC} Failed to restore previous backup script: $PREVIOUS_SCRIPT"
            if [ "$LOG_READY" != true ] || ! printf 'Failed to restore previous backup script: %s\n' "$PREVIOUS_SCRIPT" 2>/dev/null >> "$LOG_FILE"; then
                logger -t remnawave-tg-backup "Failed to restore previous backup script: $PREVIOUS_SCRIPT" 2>/dev/null || true
            fi
            PREVIOUS_SCRIPT=""
            status=1
        fi
    fi
    if [ -n "$PREVIOUS_SCRIPT" ] && ! log_stderr rm -f -- "$PREVIOUS_SCRIPT"; then
        echo -e "${RED}${CROSS}${NC} Failed to remove temporary file: $PREVIOUS_SCRIPT"
        status=1
    fi
    if [ -n "$CRON_STAGE" ] && ! log_stderr rm -f -- "$CRON_STAGE"; then
        echo -e "${RED}${CROSS}${NC} Failed to remove temporary file: $CRON_STAGE"
        status=1
    fi
    if [ -n "$TEMP_DIR" ]; then
        log_stderr rm -rf -- "$TEMP_DIR" || true
    fi
    if [ "$SHOW_LOG_HINT" = true ] && [ -f "$LOG_FILE" ]; then
        echo
        echo -e "${WHITE}View log for details:${NC}"
        echo -e "${WHITE}cat $LOG_FILE${NC}"
        echo
    fi
    exit "$status"
}

trap on_exit EXIT
trap 'exit 1' HUP INT TERM

#=====================
# CONFIGURATION SETUP
#=====================

check_environment() {
    [ "$EUID" -eq 0 ] || error_exit "This script must be run as root"

    command -v flock > /dev/null 2>&1 || error_exit "Required command not found: flock"

    if [ "${1:-}" = "--setup" ]; then
        [[ /proc/$$/fd/9 -ef "$LOCK_FILE" ]] || error_exit "Setup lock is not held"
        SETUP_MODE=true
    else
        exec 9>"$LOCK_FILE" || error_exit "Failed to open backup lock"
    fi
    if ! flock -n 9; then
        logger -t remnawave-tg-backup "Another backup or setup operation is running" 2>/dev/null || true
        error_exit "Another backup or setup operation is running" false
    fi

    if ! { printf 'Backup log — %s\n' "$(date)" > "$LOG_FILE" && chmod 600 "$LOG_FILE"; }; then
        error_exit "Failed to initialize backup log"
    fi
    LOG_READY=true

    local tool
    for tool in curl jq docker gzip tar stat mktemp sed awk grep; do
        command -v "$tool" > /dev/null 2>&1 || error_exit "Required command not found: $tool"
    done

    if ! exec 8>>"$REMNAWAVE_LOCK_FILE" || ! flock -n 8; then
        error_exit "Another Remnawave backup or restore is running, or its lock is unavailable"
    fi
}

postgres_exec() {
    docker exec "$POSTGRES_CONTAINER_NAME" sh -c '
        export PGPASSWORD="${POSTGRES_PASSWORD:-}"
        exec "$@"
    ' sh "$@"
}

load_credentials() {
    echo -e "${CYAN}${INFO}${NC} Loading credentials..."

    if [ ! -s /opt/remnawave/.env ] || [ ! -s /opt/remnawave/docker-compose.yml ]; then
        error_exit "Remnawave panel configuration not found"
    fi
    if ! POSTGRES_USER=$(docker exec "$POSTGRES_CONTAINER_NAME" printenv POSTGRES_USER 2>> "$LOG_FILE") ||
       [ -z "$POSTGRES_USER" ]; then
        error_exit "Failed to determine Remnawave database user"
    fi
    if ! POSTGRES_DB=$(docker exec "$POSTGRES_CONTAINER_NAME" sh -c 'printf "%s" "${POSTGRES_DB:-$POSTGRES_USER}"' 2>> "$LOG_FILE") ||
       [ -z "$POSTGRES_DB" ]; then
        error_exit "Failed to determine Remnawave database name"
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Remnawave DB: ${POSTGRES_USER}"

    echo -e "${GREEN}${CHECK}${NC} Credentials loaded"
}

configure_backup() {
    echo
    echo -e "${PURPLE}====================${NC}"
    echo -e "${WHITE}REMNAWAVE TG BACKUP${NC}"
    echo -e "${PURPLE}====================${NC}"
    echo

    load_credentials

    if [ -t 0 ] && ([ -z "$TG_BOT_TOKEN" ] || [ -z "$TG_CHAT_ID" ]); then

        echo
        echo -ne "${CYAN}Telegram Bot Token: ${NC}"
        if ! IFS= read -rs TG_BOT_TOKEN; then
            echo
            error_exit "Failed to read Telegram Bot Token"
        fi
        echo

        echo -ne "${CYAN}Telegram Chat ID: ${NC}"
        IFS= read -r TG_CHAT_ID || error_exit "Failed to read Telegram Chat ID"
        echo

        SAVE_CONFIGURATION=true
    fi
}

save_configuration() {
    [ "$SAVE_CONFIGURATION" = true ] || return 0

    local config_path="$0"
    local create_schedule=false
    if [ "$SETUP_MODE" = false ] && [[ "$0" -ef "$SCRIPT_PATH" ]]; then
        config_path="$SCRIPT_PATH"
        if ! awk -v path="$SCRIPT_PATH" '
            $1 !~ /^#/ {
                user=($1 ~ /^@/ ? 2 : 6)
                if ($user == "root" &&
                    ($(user+1) == path ||
                     ($(user+1) ~ /^(\/usr\/bin\/|\/bin\/)?bash$/ && $(user+2) == path))) found=1
            }
            END { exit !found }
        ' "$CRON_FILE"; then
            create_schedule=true
        fi
    fi
    echo
    echo -e "${CYAN}${INFO}${NC} Saving configuration..."

    if [ "$SETUP_MODE" = false ] && [[ "$0" -ef "$SCRIPT_PATH" ]]; then
        if ! systemctl is-active --quiet cron || ! systemctl is-enabled --quiet cron; then
            error_exit "Cron service is not active and enabled. Run tg-backup-setup.sh install to configure the schedule"
        fi
    fi

    local cron_state cron_mtime staged_mtime
    if [ "$create_schedule" = true ]; then
        if ! cron_state=$(stat -c '%d:%i:%s:%y:%z' "$CRON_FILE") ||
           ! cron_mtime=$(stat -c %Y "$CRON_FILE") ||
           ! CRON_STAGE=$(mktemp "${CRON_FILE}.new.XXXXXX") ||
           ! cp -p "$CRON_FILE" "$CRON_STAGE" ||
           ! printf '\n%s\n' "$CRON_ENTRY" >> "$CRON_STAGE" ||
           ! staged_mtime=$(stat -c %Y "$CRON_STAGE"); then
            error_exit "Failed to prepare cron schedule. Run tg-backup-setup.sh install to configure the schedule"
        fi
        if [ "$cron_mtime" = "$staged_mtime" ] && ! touch -d "@$((cron_mtime + 1))" "$CRON_STAGE"; then
            error_exit "Failed to update cron configuration timestamp"
        fi
        if ! PREVIOUS_SCRIPT=$(mktemp "${SCRIPT_PATH}.previous.XXXXXX") ||
           ! cp -p "$SCRIPT_PATH" "$PREVIOUS_SCRIPT"; then
            error_exit "Failed to preserve previous backup script"
        fi
        SCRIPT_CHANGED=true
    fi

    echo -e "${GRAY}  ${ARROW}${NC} Setting Telegram parameters"
    if ! chmod 700 "$config_path" ||
       ! printf 's|^TG_BOT_TOKEN="[^"]*"$|TG_BOT_TOKEN="%s"|\ns|^TG_CHAT_ID="[^"]*"$|TG_CHAT_ID="%s"|\n' \
           "$TG_BOT_TOKEN" "$TG_CHAT_ID" | sed -i -f - "$config_path"; then
        error_exit "Failed to save Telegram configuration"
    fi

    if [ "$create_schedule" = true ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Creating cron schedule"
        if [ "$(stat -c '%d:%i:%s:%y:%z' "$CRON_FILE")" != "$cron_state" ]; then
            error_exit "Cron configuration changed during setup"
        fi
        CRON_PUBLISHING=true
        if ! mv -fT -- "$CRON_STAGE" "$CRON_FILE"; then
            error_exit "Failed to create cron schedule. Run tg-backup-setup.sh install to configure the schedule"
        fi
        SCRIPT_CHANGED=false
        CRON_STAGE=""
    fi

    echo -e "${GREEN}${CHECK}${NC} Configuration saved successfully"
}

#======================
# VALIDATION FUNCTIONS
#======================

validate_configuration() {
    if [[ ! "$TG_BOT_TOKEN" =~ ^[0-9]+:[A-Za-z0-9_-]+$ ]]; then
        error_exit "Invalid Telegram Bot Token format"
    fi

    if [[ ! "$TG_CHAT_ID" =~ ^-?[0-9]+$ ]]; then
        error_exit "Invalid Telegram Chat ID format"
    fi
}

#================
# MAIN FUNCTIONS
#================

prepare_system() {
    echo
    echo -e "${GREEN}System Preparation${NC}"
    echo -e "${GREEN}==================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Setting up backup environment..."
    echo -e "${GRAY}  ${ARROW}${NC} Creating temporary directory"
    echo -e "${GRAY}  ${ARROW}${NC} Initializing backup variables"
    echo -e "${GRAY}  ${ARROW}${NC} Validating permissions"

    if ! TEMP_DIR=$(mktemp -d) || [ ! -d "$TEMP_DIR" ]; then
        error_exit "Failed to create temporary directory"
    fi

    TIMESTAMP=$(date +%Y-%m-%d_%H-%M-%S)
    WORK_DIR="$TEMP_DIR/work"
    mkdir "$WORK_DIR" || error_exit "Failed to create backup working directory"
    MAIN_BACKUP_FILE="$TEMP_DIR/remnawave_backup_${TIMESTAMP}.tar.gz"
    SHOP_SQL_FILE="$TEMP_DIR/shop_${TIMESTAMP}.sql"

    echo -e "${GREEN}${CHECK}${NC} System preparation complete"
}

check_containers() {
    echo
    echo -e "${GREEN}Docker Container Check${NC}"
    echo -e "${GREEN}======================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Checking Docker containers status..."
    echo -e "${GRAY}  ${ARROW}${NC} Verifying Remnawave PostgreSQL container"
    echo -e "${GRAY}  ${ARROW}${NC} Checking Shop database containers"
    echo -e "${GRAY}  ${ARROW}${NC} Validating container health"

    if [ "$(docker inspect -f '{{.State.Running}}' "$POSTGRES_CONTAINER_NAME" 2>> "$LOG_FILE")" != true ]; then
        error_exit "Container $POSTGRES_CONTAINER_NAME is not running"
    fi

    local containers
    if ! exec 7>>"$SHOP_LOCK_FILE" || ! flock -n 7; then
        SHOP_BACKUP_ERROR="Another Shop database migration is running, or its lock is unavailable"
    elif ! containers=$(docker ps -a --format '{{.Names}}' 2>> "$LOG_FILE"); then
        error_exit "Failed to list Docker containers"
    elif grep -Fxq "$SHOP_CONTAINER_NAME" <<< "$containers"; then
        if [ "$(docker inspect -f '{{.State.Running}}' "$SHOP_CONTAINER_NAME" 2>> "$LOG_FILE")" = true ]; then
            SHOP_AVAILABLE=true
            echo -e "${GRAY}  ${ARROW}${NC} Shop bot database container detected"
        else
            SHOP_BACKUP_ERROR="Shop database container is not running"
        fi
    else
        local volumes
        if ! volumes=$(docker volume ls --format '{{.Name}}' 2>> "$LOG_FILE"); then
            SHOP_BACKUP_ERROR="Failed to list Docker volumes"
        elif grep -Fxq "$SHOP_VOLUME_NAME" <<< "$volumes"; then
            SHOP_BACKUP_ERROR="Shop database container not found (retained database volume exists)"
        elif [ -f /root/shop-bot/.env ] || [ -f /root/shop-bot/docker-compose.yml ]; then
            echo -e "${YELLOW}  ${WARNING}${NC} Shop Bot configuration found without a database container or retained volume, skipping"
            printf '%s\n' "Shop Bot configuration found without a database container or retained volume, skipping" >> "$LOG_FILE"
        else
            echo -e "${GRAY}  ${ARROW}${NC} No shop database container found"
        fi
    fi

    if [ -n "$SHOP_BACKUP_ERROR" ]; then
        echo -e "${YELLOW}  ${WARNING}${NC} $SHOP_BACKUP_ERROR"
        printf '%s\n' "$SHOP_BACKUP_ERROR" >> "$LOG_FILE"
    fi
    echo -e "${GREEN}${CHECK}${NC} Docker containers validated"
}

create_database_backup() {
    echo
    echo -e "${GREEN}Database Backup Creation${NC}"
    echo -e "${GREEN}========================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Creating database backups..."
    echo -e "${GRAY}  ${ARROW}${NC} User: ${POSTGRES_USER}"

    local dump_file="$WORK_DIR/dump_${TIMESTAMP}.sql.gz"
    local schema
    if ! schema=$(postgres_exec psql -X -w -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -Atc \
        "SELECT to_regclass('public.users') IS NOT NULL AND to_regclass('public._prisma_migrations') IS NOT NULL;" 2>> "$LOG_FILE") ||
       [ "$schema" != t ]; then
        error_exit "Remnawave database schema not found"
    fi

    if ! (set -o pipefail; postgres_exec pg_dumpall -c --if-exists -w -U "$POSTGRES_USER" | gzip -9) > "$dump_file" 2>> "$LOG_FILE"; then
        error_exit "Failed to backup remnawave database"
    fi

    if ! (set -o pipefail; gzip -dc "$dump_file" | awk '
        /^CREATE TABLE (public|"public")\.(users|"users") \(/ { schema=1 }
        /^-- PostgreSQL database cluster dump complete$/ { complete=NR }
        END { exit !(schema && complete && NR-complete < 8) }
    ') 2>> "$LOG_FILE"; then
        error_exit "Remnawave database dump is damaged or incomplete"
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Remnawave database backed up"

    if [ "$SHOP_AVAILABLE" = true ]; then
        if docker exec "$SHOP_CONTAINER_NAME" sh -c '
            db_user="${MARIADB_USER:-${MYSQL_USER:-}}"
            db_name="${MARIADB_DATABASE:-${MYSQL_DATABASE:-}}"
            export MYSQL_PWD="${MARIADB_PASSWORD:-${MYSQL_PASSWORD:-}}"
            [ -n "$db_user" ] && [ -n "$db_name" ] && [ -n "$MYSQL_PWD" ] || exit 1
            exec mariadb-dump -h 127.0.0.1 --opt --single-transaction --comments --dump-date --user="$db_user" --databases -- "$db_name"
        ' > "$SHOP_SQL_FILE" 2>> "$LOG_FILE" && [ -s "$SHOP_SQL_FILE" ] && awk '
            /^CREATE TABLE (`vpnusers`|vpnusers) \(/ { users=1 }
            /^-- Dump completed on [0-9][0-9][0-9][0-9]-/ { complete=NR }
            NF { last=NR }
            END { exit !(users && complete && complete == last) }
        ' "$SHOP_SQL_FILE"; then
            echo -e "${GRAY}  ${ARROW}${NC} Shop database backed up"
        else
            SHOP_BACKUP_ERROR="Failed to backup shop database"
            echo -e "${YELLOW}  ${WARNING}${NC} $SHOP_BACKUP_ERROR"
            printf '%s\n' "$SHOP_BACKUP_ERROR" >> "$LOG_FILE"
            rm -f "$SHOP_SQL_FILE" >> "$LOG_FILE" 2>&1 || true
        fi
    elif [ -z "$SHOP_BACKUP_ERROR" ]; then
        echo -e "${GRAY}  ${ARROW}${NC} Skipping shop database (no container)"
    fi

    echo -e "${GREEN}${CHECK}${NC} Database backup creation complete"
}

create_archive() {
    echo
    echo -e "${GREEN}Archive Creation${NC}"
    echo -e "${GREEN}================${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Building backup archive..."
    echo -e "${GRAY}  ${ARROW}${NC} Validating panel configuration"
    if ! (cd /opt/remnawave && docker compose config --quiet) >> "$LOG_FILE" 2>&1; then
        error_exit "Invalid Remnawave Compose configuration"
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Archiving /opt/remnawave"

    local dir_archive="$WORK_DIR/remnawave_dir_${TIMESTAMP}.tar.gz"
    if ! tar -czf "$dir_archive" \
        --exclude="*.log" --exclude="*.tmp" --exclude=".git" --exclude="remnawave_backup_*.tar.gz" \
        -C /opt remnawave >> "$LOG_FILE" 2>&1; then
        error_exit "Failed to archive /opt/remnawave"
    fi
    if ! gzip -t "$dir_archive" >> "$LOG_FILE" 2>&1 ||
       ! tar -tzf "$dir_archive" remnawave/.env remnawave/docker-compose.yml >> "$LOG_FILE" 2>&1; then
        error_exit "Required Remnawave configuration files are missing from archive"
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Packing final archive"

    if ! tar -czf "$MAIN_BACKUP_FILE" \
        -C "$WORK_DIR" \
        "dump_${TIMESTAMP}.sql.gz" \
        "remnawave_dir_${TIMESTAMP}.tar.gz" >> "$LOG_FILE" 2>&1; then
        error_exit "Failed to create backup archive"
    fi
    if ! gzip -t "$MAIN_BACKUP_FILE" >> "$LOG_FILE" 2>&1 ||
       ! tar -tzf "$MAIN_BACKUP_FILE" "dump_${TIMESTAMP}.sql.gz" "remnawave_dir_${TIMESTAMP}.tar.gz" >> "$LOG_FILE" 2>&1; then
        error_exit "Backup archive is damaged or incomplete"
    fi

    echo -e "${GREEN}${CHECK}${NC} Backup archive created successfully"
}

telegram_request() {
    local method="$1"
    local timeout="$2"
    shift 2
    printf 'url = "https://api.telegram.org/bot%s/%s"\n' "$TG_BOT_TOKEN" "$method" |
        log_stderr curl -q -sS --connect-timeout 10 --max-time "$timeout" --config - "$@" 2>/dev/null
}

send_file_to_telegram() {
    local file="$1"
    local filename
    filename=$(basename "$file")
    UPLOAD_ERROR="Failed to send ${filename} to Telegram"

    echo -e "${GRAY}  ${ARROW}${NC} ${filename}"

    local file_size
    if ! file_size=$(stat -c%s "$file" 2>> "$LOG_FILE") || [ "$file_size" -eq 0 ]; then
        UPLOAD_ERROR="Cannot read backup: ${filename}"
        echo -e "${YELLOW}  ${WARNING}${NC} $UPLOAD_ERROR"
        printf '%s\n' "$UPLOAD_ERROR" >> "$LOG_FILE"
        return 1
    fi
    if [ "$file_size" -gt 52428800 ]; then
        UPLOAD_ERROR="${filename} exceeds the Telegram 50 MB upload limit"
        echo -e "${YELLOW}  ${WARNING}${NC} $UPLOAD_ERROR"
        printf '%s exceeds the Telegram 50 MB upload limit (%s bytes)\n' "$filename" "$file_size" >> "$LOG_FILE"
        return 1
    fi

    local attempt=1
    local max_attempts=3
    local response status delay error_desc
    while [[ $attempt -le $max_attempts ]]; do
        response=$(telegram_request sendDocument 300 \
            --form "chat_id=$TG_CHAT_ID" \
            --form "document=@$file")
        status=$?
        printf 'Upload %s, attempt %s, curl exit %s: %s\n' "$filename" "$attempt" "$status" "$response" >> "$LOG_FILE"

        if [ "$status" -eq 0 ] && jq -e '.ok == true and (.result.message_id | type == "number") and (.result.document | type == "object")' \
            <<< "$response" > /dev/null 2>&1; then
            return 0
        fi

        if jq -e '.error_code == 400 or .error_code == 401 or .error_code == 403 or .error_code == 413' \
            <<< "$response" > /dev/null 2>&1; then
            break
        fi
        delay=$(jq -r '.parameters.retry_after // 5' <<< "$response" 2>/dev/null)
        [[ "$delay" =~ ^[0-9]+$ ]] || delay=5
        if [ "$delay" -gt 60 ]; then
            break
        fi
        if [[ $attempt -lt $max_attempts ]]; then
            echo -e "${GRAY}  ${ARROW}${NC} Retrying upload in ${delay}s"
            sleep "$delay"
        fi
        ((attempt++)) || true
    done

    error_desc=$(jq -r '.description // empty' <<< "$response" 2>/dev/null)
    echo -e "${YELLOW}  ${WARNING}${NC} Failed to send ${filename}"
    [ -n "$error_desc" ] && echo -e "    ${error_desc}"
    return 1
}

send_to_telegram() {
    echo
    echo -e "${GREEN}Telegram Upload${NC}"
    echo -e "${GREEN}===============${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Sending backups to Telegram..."

    local main_error=""
    if ! send_file_to_telegram "$MAIN_BACKUP_FILE"; then
        main_error="$UPLOAD_ERROR"
    fi

    if [ "$SHOP_AVAILABLE" = true ] && [ -z "$SHOP_BACKUP_ERROR" ] && ! send_file_to_telegram "$SHOP_SQL_FILE"; then
        SHOP_BACKUP_ERROR="$UPLOAD_ERROR"
    fi

    if [ -n "$main_error" ]; then
        [ -n "$SHOP_BACKUP_ERROR" ] && main_error="$main_error. $SHOP_BACKUP_ERROR"
        error_exit "$main_error"
    fi
    if [ -n "$SHOP_BACKUP_ERROR" ]; then
        error_exit "Remnawave backup delivered. $SHOP_BACKUP_ERROR"
    fi

    echo -e "${GREEN}${CHECK}${NC} Upload complete"
}

cleanup_files() {
    echo
    echo -e "${GREEN}Cleanup Process${NC}"
    echo -e "${GREEN}===============${NC}"
    echo

    echo -e "${CYAN}${INFO}${NC} Cleaning up temporary files..."
    echo -e "${GRAY}  ${ARROW}${NC} Removing temporary directories"
    echo -e "${GRAY}  ${ARROW}${NC} Clearing backup cache"
    echo -e "${GRAY}  ${ARROW}${NC} Finalizing cleanup"

    if ! log_stderr rm -rf -- "$TEMP_DIR"; then
        error_exit "Failed to remove temporary backup files"
    fi
    TEMP_DIR=""

    echo -e "${GREEN}${CHECK}${NC} Cleanup process complete"
}

show_completion_summary() {
    echo
    echo -e "${PURPLE}==================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Backup complete"
    echo -e "${PURPLE}==================${NC}"
}

#==================
# MAIN ENTRY POINT
#==================

main() {
    check_environment "$@"
    configure_backup
    validate_configuration
    prepare_system
    check_containers
    create_database_backup
    exec 7>&-
    create_archive
    exec 8>&-
    send_to_telegram
    cleanup_files
    save_configuration
    show_completion_summary
    echo
}

main "$@"
