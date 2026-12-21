#!/bin/bash

set -e
umask 077

#======================
# REMNAWAVE DB MIGRATE
#======================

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

readonly PANEL_DIR="/opt/remnawave"
readonly DB_CONTAINER="remnawave-db"
readonly DB_VOLUME="remnawave-db-data"
readonly EXCLUDE_PATTERNS="*.log *.tmp .git remnawave_backup_*.tar.gz"

WORK_DIR=""
FINAL_TMP=""
RECOVERY_DIR=""

#==================
# HELPER FUNCTIONS
#==================

error() {
    echo -e "${RED}${CROSS}${NC} $1"
    echo
    exit 1
}

cleanup() {
    local status=$?
    if [ -n "$WORK_DIR" ]; then
        rm -rf "$WORK_DIR"
    fi
    if [ -n "$FINAL_TMP" ]; then
        rm -f "$FINAL_TMP"
    fi
    if [ "$status" -ne 0 ] && [ -n "$RECOVERY_DIR" ]; then
        echo -e "${YELLOW}${WARNING}${NC} Previous installation data retained: ${RECOVERY_DIR}"
        echo
    fi
}

check_environment() {
    [ "$EUID" -eq 0 ] || error "Run this script as root."
    command -v flock > /dev/null 2>&1 || error "flock is required."
    docker info > /dev/null 2>&1 || error "Docker is not available."
    docker compose version > /dev/null 2>&1 || error "Docker Compose is not available."

    exec 9>/run/lock/remnawave-db-migrate.lock
    flock -n 9 || error "Another backup or restore is running."
    trap cleanup EXIT
}

show_header() {
    echo
    echo -e "${PURPLE}=====================${NC}"
    echo -e "${WHITE}REMNAWAVE DB MIGRATE${NC}"
    echo -e "${PURPLE}=====================${NC}"
    echo
}

show_menu() {
    echo -e "${CYAN}Please select an option:${NC}"
    echo
    echo -e "${GREEN}1.${NC} Backup"
    echo -e "${GREEN}2.${NC} Restore"
    echo -e "${YELLOW}3.${NC} Exit"
    echo
    echo -ne "${CYAN}Enter your choice: ${NC}"
}

#=================
# BACKUP FUNCTION
#=================

get_db_user() {
    docker exec "$DB_CONTAINER" printenv POSTGRES_USER
}

get_db_name() {
    docker exec "$DB_CONTAINER" printenv POSTGRES_DB
}

check_db_schema() {
    local db_user="$1"
    local db_name="$2"
    local result
    result=$(docker exec "$DB_CONTAINER" psql -X -w -U "$db_user" -d "$db_name" \
        -v ON_ERROR_STOP=1 -Atc "SELECT to_regclass('public.users') IS NOT NULL AND to_regclass('public._prisma_migrations') IS NOT NULL;") || return 1
    [ "$result" = t ]
}

do_backup() {
    check_environment
    local timestamp
    timestamp=$(date +%Y-%m-%d_%H-%M-%S)
    local archive_name="remnawave_backup_${timestamp}.tar.gz"
    WORK_DIR=$(mktemp -d)

    echo -e "${CYAN}${INFO}${NC} Checking database container..."
    echo -e "${GRAY}  ${ARROW}${NC} Container: ${DB_CONTAINER}"
    if ! docker inspect "$DB_CONTAINER" > /dev/null 2>&1 || \
       ! docker container inspect -f '{{.State.Running}}' "$DB_CONTAINER" 2>/dev/null | grep -q "true"; then
        error "Container ${DB_CONTAINER} is not running."
    fi
    echo -e "${GREEN}${CHECK}${NC} Container is running"
    echo
    echo -e "${CYAN}${INFO}${NC} Dumping database..."
    local db_user db_name
    [[ -s "$PANEL_DIR/.env" && -s "$PANEL_DIR/docker-compose.yml" ]] || error "Panel configuration not found."
    (cd "$PANEL_DIR" && docker compose config --quiet) || error "Invalid panel Compose configuration."
    db_user=$(get_db_user) && [ -n "$db_user" ] || error "Failed to determine database user."
    db_name=$(get_db_name) && [ -n "$db_name" ] || error "Failed to determine database name."
    echo -e "${GRAY}  ${ARROW}${NC} User: ${db_user}"
    check_db_schema "$db_user" "$db_name" || error "Remnawave database schema not found."
    local db_dump="$WORK_DIR/dump_${timestamp}.sql.gz"
    local error_log="$WORK_DIR/.dump.log"

    if ! (set -o pipefail; docker exec "$DB_CONTAINER" pg_dumpall -c --if-exists -w -U "$db_user" 2>"$error_log" | gzip -9 > "$db_dump"); then
        cat "$error_log" >&2
        error "Database dump failed."
    fi
    rm -f "$error_log"
    echo -e "${GREEN}${CHECK}${NC} Database dumped"
    echo
    echo -e "${CYAN}${INFO}${NC} Archiving panel directory..."
    echo -e "${GRAY}  ${ARROW}${NC} Source: ${PANEL_DIR}"
    local dir_archive="$WORK_DIR/remnawave_dir_${timestamp}.tar.gz"
    local exclude_args=()
    for pat in $EXCLUDE_PATTERNS; do
        exclude_args+=(--exclude="$pat")
    done
    if ! tar -czf "$dir_archive" "${exclude_args[@]}" -C "$(dirname "$PANEL_DIR")" "$(basename "$PANEL_DIR")"; then
        error "Directory archiving failed."
    fi
    tar -tzf "$dir_archive" remnawave/.env remnawave/docker-compose.yml > /dev/null || error "Panel configuration not found in archive."
    echo -e "${GREEN}${CHECK}${NC} Directory archived"
    echo
    echo -e "${CYAN}${INFO}${NC} Creating final archive..."
    echo -e "${GRAY}  ${ARROW}${NC} File: ./${archive_name}"
    FINAL_TMP=$(mktemp "./.${archive_name}.XXXXXX")
    tar -czf "$FINAL_TMP" -C "$WORK_DIR" . || error "Failed to create final archive."
    mv -nT -- "$FINAL_TMP" "./$archive_name" || error "Failed to save backup archive."
    [ ! -e "$FINAL_TMP" ] || error "Backup archive already exists."
    FINAL_TMP=""

    local size
    size=$(du -sh "./$archive_name" 2>/dev/null | cut -f1)
    echo -e "${GREEN}${CHECK}${NC} Backup created"

    echo
    echo -e "${PURPLE}==================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Backup complete"
    echo -e "${PURPLE}==================${NC}"
    echo
    echo -e "${CYAN}File:${NC}"
    echo -e "${WHITE}./${archive_name} (${size})${NC}"
    echo
}

#==================
# RESTORE FUNCTION
#==================

prepare_restore() {
    local backup_file="$1"
    WORK_DIR=$(mktemp -d "$(dirname "$PANEL_DIR")/.remnawave-restore.XXXXXX")
    tar --no-same-owner --no-same-permissions -xzf "$backup_file" -C "$WORK_DIR" || error "Failed to extract backup archive."

    local dumps=("$WORK_DIR"/dump_*.sql.gz)
    local archives=("$WORK_DIR"/remnawave_dir_*.tar.gz)
    [[ ${#dumps[@]} -eq 1 && -f "${dumps[0]}" && ! -L "${dumps[0]}" ]] || error "Expected one database dump in backup."
    [[ ${#archives[@]} -eq 1 && -f "${archives[0]}" && ! -L "${archives[0]}" ]] || error "Expected one panel directory archive in backup."

    gzip -dc "${dumps[0]}" > "$WORK_DIR/dump.sql" || error "Database dump is damaged."
    if ! tail -n 8 "$WORK_DIR/dump.sql" | grep -Fxq -- '-- PostgreSQL database cluster dump complete'; then
        error "Database dump is incomplete."
    fi
    if ! grep -Eq '^CREATE TABLE (public|"public")\.(users|"users") \(' "$WORK_DIR/dump.sql"; then
        error "Remnawave database schema not found in dump."
    fi

    mkdir "$WORK_DIR/dir_extract"
    tar --numeric-owner -xzf "${archives[0]}" -C "$WORK_DIR/dir_extract" || error "Panel directory archive is damaged."
    local panel_dir="$WORK_DIR/dir_extract/remnawave"
    [[ -d "$panel_dir" && ! -L "$panel_dir" && -f "$panel_dir/.env" && -f "$panel_dir/docker-compose.yml" ]] || error "Panel configuration not found in backup."

    local config
    config=$(cd "$panel_dir" && docker compose config --format json) || error "Invalid panel Compose configuration."
    if ! jq -e --arg container "$DB_CONTAINER" --arg volume "$DB_VOLUME" '
        .services[$container].container_name == $container and
        .volumes[$volume].name == $volume and
        (.volumes[$volume].driver // "local") == "local" and
        .volumes[$volume].external != true and
        (.services[$container].volumes | any(.type == "volume" and .source == $volume))
    ' <<< "$config" > /dev/null; then
        error "Unexpected database service or volume in backup."
    fi

    local cert_path
    local certificate_paths
    certificate_paths=$(jq -r '.services[].volumes[]? | select(.type == "bind" and ((.source | startswith("/etc/letsencrypt/")) or (.target | startswith("/etc/nginx/ssl/")))) | .source' <<< "$config") || error "Failed to check certificate paths."
    while IFS= read -r cert_path; do
        [ -z "$cert_path" ] && continue
        [ -s "$cert_path" ] && [ -f "$cert_path" ] || error "Required certificate file is missing: ${cert_path}"
    done <<< "$certificate_paths"

    local db_user
    db_user=$(jq -er --arg container "$DB_CONTAINER" '.services[$container].environment.POSTGRES_USER | select(type == "string" and length > 0)' <<< "$config") || error "Database user not found in backup configuration."
    jq -e --arg container "$DB_CONTAINER" '.services[$container].environment.POSTGRES_DB | select(type == "string" and length > 0)' <<< "$config" > /dev/null || error "Database name not found in backup configuration."

    BOOTSTRAP_ROLE="$db_user" awk '
        BEGIN {
            role = ENVIRON["BOOTSTRAP_ROLE"]
            quoted = role
            gsub(/"/, "\"\"", quoted)
            quoted = "\"" quoted "\""
            globals = 1
        }
        globals && /^-- Databases$/ { globals = 0 }
        globals && ($0 == "DROP ROLE " role ";" || $0 == "DROP ROLE " quoted ";" ||
            $0 == "DROP ROLE IF EXISTS " role ";" || $0 == "DROP ROLE IF EXISTS " quoted ";" ||
            $0 == "CREATE ROLE " role ";" || $0 == "CREATE ROLE " quoted ";") { next }
        globals && /^DROP (DATABASE|ROLE|TABLESPACE) / && !/^DROP (DATABASE|ROLE|TABLESPACE) IF EXISTS / {
            sub(/^DROP [A-Z]+ /, "&IF EXISTS ")
        }
        { print }
    ' "$WORK_DIR/dump.sql" > "$WORK_DIR/restore.sql" || error "Failed to prepare database dump."
    rm -f "$WORK_DIR/dump.sql"
}

preserve_installation() {
    local volume_names
    volume_names=$(docker volume ls --format '{{.Name}}') || error "Failed to check database volume."
    local volume_exists=false
    if grep -Fxq "$DB_VOLUME" <<< "$volume_names"; then
        volume_exists=true
    fi

    if [[ -d "$PANEL_DIR" || "$volume_exists" = true ]]; then
        RECOVERY_DIR=$(mktemp -d "${PANEL_DIR}.previous.XXXXXX")
        echo -e "${GRAY}  ${ARROW}${NC} Previous installation: ${RECOVERY_DIR}"
    fi

    if [ "$volume_exists" = true ]; then
        local running_containers
        running_containers=$(docker ps -q --filter "volume=$DB_VOLUME") || error "Failed to check database volume usage."
        [ -z "$running_containers" ] || error "Database volume is still in use."
        local driver mountpoint options
        driver=$(docker volume inspect -f '{{.Driver}}' "$DB_VOLUME") || error "Failed to inspect database volume."
        mountpoint=$(docker volume inspect -f '{{.Mountpoint}}' "$DB_VOLUME") || error "Failed to locate database volume."
        options=$(docker volume inspect -f '{{len .Options}}' "$DB_VOLUME") || error "Failed to inspect database volume options."
        [[ "$driver" = local && "$options" = 0 && "$mountpoint" = /* && "$mountpoint" != / && -d "$mountpoint" ]] || error "Cannot preserve database volume."
        echo -e "${GRAY}  ${ARROW}${NC} Saving existing database volume"
        tar -czf "$RECOVERY_DIR/${DB_VOLUME}.tar.gz.tmp" -C "$mountpoint" . || error "Failed to preserve database volume."
        mv -- "$RECOVERY_DIR/${DB_VOLUME}.tar.gz.tmp" "$RECOVERY_DIR/${DB_VOLUME}.tar.gz" || error "Failed to save database volume archive."
        docker volume rm "$DB_VOLUME" > /dev/null || error "Failed to remove old database volume."
    fi

    if [ -d "$PANEL_DIR" ]; then
        mv -T -- "$PANEL_DIR" "$RECOVERY_DIR/remnawave" || error "Failed to preserve panel directory."
    fi
}

do_restore() {
    check_environment
    command -v jq > /dev/null 2>&1 || error "jq is required."
    local backup_file="${1:-}"

    if [[ -z "$backup_file" ]]; then
        backup_file=$(find . -maxdepth 1 -type f -name "remnawave_backup_*.tar.gz" | sort -r | head -n 1)
        if [[ -z "$backup_file" ]]; then
            error "No backup files found in current directory."
        fi
    fi

    [[ -f "$backup_file" ]] || error "File not found: ${backup_file}"

    local size
    size=$(du -sh -- "$backup_file" 2>/dev/null | cut -f1)

    echo -e "${YELLOW}${WARNING}${NC} This will DESTROY the current installation!"
    echo -e "${GRAY}  ${ARROW}${NC} File: ${backup_file} (${size})"
    echo
    echo -ne "${YELLOW}Are you sure you want to continue? (y/n): ${NC}"
    read -r confirm < /dev/tty
    echo
    if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
        echo -e "${YELLOW}${WARNING}${NC} Restoration cancelled"
        echo
        exit 1
    fi

    echo -e "${CYAN}${INFO}${NC} Extracting backup archive..."
    echo -e "${GRAY}  ${ARROW}${NC} Source: ${backup_file}"
    prepare_restore "$backup_file"
    echo -e "${GREEN}${CHECK}${NC} Archive extracted"
    echo
    echo -e "${CYAN}${INFO}${NC} Stopping containers..."
    if [[ -d "$PANEL_DIR" ]]; then
        echo -e "${GRAY}  ${ARROW}${NC} Running docker compose down"
        (cd "$PANEL_DIR" && docker compose down) || error "Failed to stop containers."
    fi
    echo -e "${GREEN}${CHECK}${NC} Containers stopped"
    echo
    echo -e "${CYAN}${INFO}${NC} Preserving previous installation..."
    preserve_installation
    if [ -n "$RECOVERY_DIR" ]; then
        echo -e "${GREEN}${CHECK}${NC} Previous installation preserved"
    else
        echo -e "${GREEN}${CHECK}${NC} No previous installation found"
    fi
    echo
    echo -e "${CYAN}${INFO}${NC} Replacing panel directory..."
    echo -e "${GRAY}  ${ARROW}${NC} Target: ${PANEL_DIR}"
    cd /
    mv -T -- "$WORK_DIR/dir_extract/remnawave" "$PANEL_DIR" || error "Failed to restore panel directory."
    echo -e "${GREEN}${CHECK}${NC} Directory restored"
    echo
    echo -e "${CYAN}${INFO}${NC} Starting database container..."
    echo -e "${GRAY}  ${ARROW}${NC} Container: ${DB_CONTAINER}"
    cd "$PANEL_DIR"
    local up_log="$WORK_DIR/.compose.log"
    if ! docker compose up -d "$DB_CONTAINER" > /dev/null 2>"$up_log"; then
        cat "$up_log" >&2
        rm -f "$up_log"
        error "Failed to start database container."
    fi
    rm -f "$up_log"
    echo -e "${GREEN}${CHECK}${NC} Database container started"
    echo
    echo -e "${CYAN}${INFO}${NC} Waiting for database to become healthy..."
    echo -e "${GRAY}  ${ARROW}${NC} Container: ${DB_CONTAINER}"
    local attempts=0
    until [[ "$(docker inspect --format='{{.State.Health.Status}}' "$DB_CONTAINER" 2>/dev/null)" == "healthy" ]] &&
        docker exec "$DB_CONTAINER" pg_isready -q -h 127.0.0.1; do
        sleep 2
        attempts=$((attempts + 1))
        if (( attempts > 60 )); then
            error "Database did not become healthy after 2 minutes."
        fi
    done
    echo -e "${GREEN}${CHECK}${NC} Database is healthy"
    echo
    echo -e "${CYAN}${INFO}${NC} Restoring database dump..."
    local db_user db_name
    db_user=$(get_db_user) && [ -n "$db_user" ] || error "Failed to determine database user."
    db_name=$(get_db_name) && [ -n "$db_name" ] || error "Failed to determine database name."
    echo -e "${GRAY}  ${ARROW}${NC} User: ${db_user}, DB: ${db_name}"
    local restore_log="$WORK_DIR/.restore.log"
    if ! docker exec -i "$DB_CONTAINER" psql -X -w -q -v ON_ERROR_STOP=1 -U "$db_user" -d postgres > /dev/null 2>"$restore_log" < "$WORK_DIR/restore.sql"; then
        echo -e "${RED}${CROSS}${NC} Restore errors:"
        cat "$restore_log"
        rm -f "$restore_log"
        echo
        error "Database restore failed."
    fi
    check_db_schema "$db_user" "$db_name" || error "Restored Remnawave database schema not found."
    rm -f "$restore_log"
    echo -e "${GREEN}${CHECK}${NC} Database restored"
    echo
    echo -e "${CYAN}${INFO}${NC} Starting all containers..."
    echo -e "${GRAY}  ${ARROW}${NC} Directory: ${PANEL_DIR}"
    if ! docker compose up -d --wait --wait-timeout 240 > /dev/null 2>"$up_log"; then
        cat "$up_log" >&2
        rm -f "$up_log"
        error "Failed to start containers."
    fi
    rm -f "$up_log"
    echo -e "${GREEN}${CHECK}${NC} All containers started"

    echo
    echo -e "${PURPLE}===================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Restore complete"
    echo -e "${PURPLE}===================${NC}"
    echo
    echo -e "${CYAN}Panel directory:${NC}"
    echo -e "${WHITE}${PANEL_DIR}${NC}"
    if [ -n "$RECOVERY_DIR" ]; then
        echo
        echo -e "${CYAN}Previous installation data:${NC}"
        echo -e "${WHITE}${RECOVERY_DIR}${NC}"
    fi
    echo
}

#======
# MAIN
#======

show_header

case "${1:-}" in
    backup)
        do_backup
        ;;
    restore)
        do_restore "${2:-}"
        ;;
    "")
        show_menu
        read -r choice
        echo
        case "$choice" in
            1) do_backup ;;
            2) do_restore ;;
            3)
                echo -e "${YELLOW}${WARNING}${NC} Exiting..."
                echo
                exit 0
                ;;
            *)
                echo -e "${RED}${CROSS}${NC} Invalid option. Please select an option from the menu."
                echo
                exit 1
                ;;
        esac
        ;;
    *)
        echo -e "${RED}${CROSS}${NC} Unknown command: $1"
        echo -e "${CYAN}Usage:${NC} $0 {backup|restore [file]}"
        echo
        exit 1
        ;;
esac
