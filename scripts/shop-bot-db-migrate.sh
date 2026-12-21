#!/bin/bash

#=====================
# SHOP-BOT DB MIGRATE
#=====================

set -euo pipefail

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

umask 077

ENV_FILE="/root/shop-bot/.env"
SHOP_DIR="/root/shop-bot"
TMP_OUTPUT_FILE=""
INPUT_SNAPSHOT=""
IMPORT_ERROR_LOG=""
BACKUP_FILE=""
IMPORT_IN_PROGRESS=false
declare -A UNRESOLVED_DEFAULTS=()

#===========================
# ENVIRONMENT CONFIGURATION
#===========================

load_database_defaults() {
    [ -f "$ENV_FILE" ] || return 0

    local line key value database_key
    local single_quoted="^'([^']*)'[[:space:]]*(#.*)?$"
    local double_quoted='^"([^"]*)"[[:space:]]*(#.*)?$'
    local single_line="^'([^'\\\\]|\\\\.)*'[[:space:]]*(#.*)?$"
    local double_line='^"([^"\\]|\\.)*"[[:space:]]*(#.*)?$'
    local inline_comment='[[:space:]]+#.*$'
    local interpolation='\$([a-zA-Z_]|\{|\$)'

    while IFS= read -r line || [ -n "$line" ]; do
        if ! [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?([a-zA-Z_][a-zA-Z0-9_]*)[[:space:]]*[:=](.*)$ ]]; then
            continue
        fi
        key="${BASH_REMATCH[2]}"
        value="${BASH_REMATCH[3]}"
        if [[ "$value" =~ ^[[:space:]]+# ]]; then
            value=""
        fi
        value="${value#"${value%%[![:space:]]*}"}"
        if [[ "$value" = \"* || "$value" = \'* ]] && ! [[ "$value" =~ $single_line || "$value" =~ $double_line ]]; then
            for database_key in DB_ADDRESS DB_PORT DB_USER DB_PASS DB_NAME; do
                unset "$database_key"
                UNRESOLVED_DEFAULTS["$database_key"]=true
            done
            break
        fi
        if ! [[ "$key" =~ ^(DB_ADDRESS|DB_PORT|DB_USER|DB_PASS|DB_NAME)$ ]]; then
            continue
        fi
        if [[ "$value" =~ $single_quoted ]]; then
            value="${BASH_REMATCH[1]}"
        elif [[ "$value" =~ $double_quoted ]]; then
            value="${BASH_REMATCH[1]}"
            if [[ "$value" =~ $interpolation ]] || [[ "$value" = *\\* ]]; then
                unset "$key"
                UNRESOLVED_DEFAULTS["$key"]=true
                continue
            fi
        elif [[ "$value" = \"* || "$value" = \'* ]]; then
            unset "$key"
            UNRESOLVED_DEFAULTS["$key"]=true
            continue
        else
            if [[ "$value" =~ $inline_comment ]]; then
                value="${value%"${BASH_REMATCH[0]}"}"
            fi
            value="${value%"${value##*[![:space:]]}"}"
            if [[ "$value" =~ $interpolation ]]; then
                unset "$key"
                UNRESOLVED_DEFAULTS["$key"]=true
                continue
            fi
        fi
        printf -v "$key" '%s' "$value"
        unset 'UNRESOLVED_DEFAULTS[$key]'
    done < "$ENV_FILE"

    for key in "${!UNRESOLVED_DEFAULTS[@]}"; do
        echo
        echo -e "${YELLOW}${WARNING}${NC} Cannot interpret $key in .env. Enter it manually."
    done
}

get_database_default() {
    local key="$1"
    local fallback="$2"
    if [ "${UNRESOLVED_DEFAULTS[$key]:-false}" = false ]; then
        printf '%s' "${!key:-$fallback}"
    fi
}

#======================
# VALIDATION FUNCTIONS
#======================

normalize_port() {
    local port="$1"
    if [[ "$port" =~ ^0*([1-9][0-9]{0,4})$ ]] && [ "${BASH_REMATCH[1]}" -le 65535 ]; then
        printf '%s' "${BASH_REMATCH[1]}"
        return 0
    fi
    return 1
}

read_dump_tables() {
    local file="$1"
    local require_users="$2"
    local allow_unknown_revision="$3"

    LC_ALL=C awk -v require_users="$require_users" -v allow_unknown_revision="$allow_unknown_revision" '
        function table_name(value) {
            sub(/\r$/, "", value)
            if (value ~ /^`[A-Za-z0-9_$-]+`$/) return substr(value, 2, length(value) - 2)
            if (value ~ /^[A-Za-z0-9_$-]+$/) return value
            invalid = 1
            return ""
        }
        function valid_revision(value) {
            if (value == "36159a9e6985") return structure["crypto_payments"] && structure["yookassa_payments"]
            if (value == "127b57700f44") return structure["payments"]
            if (value == "d82216707921" || value == "6051f2ee522f" || value == "7a3c4d5e6f78" ||
                value == "add_referral_system" || value == "8b4c5d6e7f89" ||
                value == "9c5d6e7f8a90" || value == "f1a2b3c4d5e6") {
                if (!structure["payments"] || !structure["promo_codes"] || !structure["user_promo_codes"]) return 0
                if ((value == "add_referral_system" || value == "f1a2b3c4d5e6") && !structure["referral_bonuses"]) return 0
                if ((value == "8b4c5d6e7f89" || value == "9c5d6e7f8a90" || value == "f1a2b3c4d5e6") &&
                    !structure["traffic_notifications"]) return 0
                if ((value == "9c5d6e7f8a90" || value == "f1a2b3c4d5e6") && !structure["user_messages"]) return 0
                return 1
            }
            unknown_revision = 1
            return allow_unknown_revision == "true"
        }
        function read_revision_rows(value, rows, row_count, i) {
            sub(/^[[:space:]]+/, "", value)
            sub(/[[:space:]]+$/, "", value)
            if (value == "") return
            if (sub(/;$/, "", value)) reading_revision = 0
            else if (!sub(/,$/, "", value)) {
                invalid = 1
                exit 1
            }
            row_count = split(value, rows, /,[[:space:]]*/)
            for (i = 1; i <= row_count; i++) {
                if (rows[i] !~ /^\([[:space:]]*\047[A-Za-z0-9_-]+\047[[:space:]]*\)$/) {
                    invalid = 1
                    exit 1
                }
                gsub(/[()[:space:]\047]/, "", rows[i])
                if (++revisions[rows[i]] != 1) invalid = 1
                revision_count++
            }
        }
        reading_revision {
            read_revision_rows($0)
            next
        }
        /^-- WHERE:/ { invalid = 1 }
        /^-- Table structure for table / {
            sub(/^-- Table structure for table /, "")
            current_table = table_name($0)
            current_data = ""
            structure[current_table]++
        }
        /^-- Dumping data for table / {
            sub(/^-- Dumping data for table /, "")
            current_data = table_name($0)
            current_table = ""
            data[current_data]++
        }
        /^CREATE TABLE / && current_table != "" {
            if (table_name($3) == current_table) created[current_table]++
            else invalid = 1
        }
        /^-- Temporary (table|view) structure for view / {
            sub(/^-- Temporary (table|view) structure for view /, "")
            current_table = ""
            current_data = ""
            temporary_view[table_name($0)]++
        }
        /^-- Final view structure for view / {
            sub(/^-- Final view structure for view /, "")
            current_table = ""
            current_data = ""
            final_view[table_name($0)]++
        }
        /^INSERT INTO (`alembic_version`|alembic_version) / && current_data == "alembic_version" && require_users == "true" {
            if (!sub(/^INSERT INTO (`alembic_version`|alembic_version)( \(`?version_num`?\))? VALUES[[:space:]]*/, "")) {
                invalid = 1
                exit 1
            }
            reading_revision = 1
            read_revision_rows($0)
        }
        END {
            for (table in structure) {
                if (structure[table] != 1 || created[table] != 1 || data[table] != 1) invalid = 1
            }
            for (table in data) {
                if (!(table in structure)) invalid = 1
            }
            for (table in temporary_view) {
                if (temporary_view[table] != 1 || final_view[table] != 1) invalid = 1
            }
            for (table in final_view) {
                if (!(table in temporary_view)) invalid = 1
            }
            if (require_users == "true") {
                if (!structure["vpnusers"] || !structure["alembic_version"] || !revision_count || reading_revision ||
                    (!structure["payments"] && !(structure["crypto_payments"] && structure["yookassa_payments"]))) invalid = 1
                for (revision in revisions) if (!valid_revision(revision)) invalid = 1
                if (!unknown_revision && revision_count > 1 && (revision_count != 2 || !revisions["add_referral_system"] ||
                    (!revisions["8b4c5d6e7f89"] && !revisions["9c5d6e7f8a90"]))) invalid = 1
            }
            if (invalid) exit 1
            for (table in structure) if (structure[table]) print table
            for (table in final_view) if (final_view[table]) print table
        }
    ' "$file" | LC_ALL=C sort
}

validate_dump() {
    local file="$1"
    local require_users="${2:-true}"
    local allow_unknown_revision="${3:-false}"
    local footer last_line
    local inventory=""

    DUMP_TABLES=""
    DUMP_USER_COUNT=""

    [ -s "$file" ] && [ -r "$file" ] || return 1
    if ! head -n 8 -- "$file" | grep -E '^-- (MariaDB|MySQL) dump ' >/dev/null; then
        return 1
    fi
    if ! footer=$(tail -n 16 -- "$file" | sed -e 's/\r$//' -e '/^[[:space:]]*$/d'); then
        return 1
    fi
    last_line="${footer##*$'\n'}"
    if [[ "$last_line" =~ ^--\ Shop-bot\ user\ count:\ ([0-9]+)$ ]]; then
        DUMP_USER_COUNT="${BASH_REMATCH[1]}"
        footer="${footer%$'\n'*}"
        last_line="${footer##*$'\n'}"
    fi
    if [[ "$last_line" =~ ^--\ Shop-bot\ table\ inventory:\ ([A-Za-z0-9_$,-]+)$ ]]; then
        [ -n "$DUMP_USER_COUNT" ] || return 1
        inventory="${BASH_REMATCH[1]}"
        allow_unknown_revision=true
        footer="${footer%$'\n'*}"
        last_line="${footer##*$'\n'}"
    fi
    [[ "$last_line" = '-- Dump completed on '* ]] || return 1

    if grep -Eiq '^[[:space:]]*((/\*M?![0-9]*)[[:space:]]*)?(USE([[:space:]]|`)|((CREATE|DROP)[[:space:]]+(DATABASE|SCHEMA))([[:space:]]|`))' -- "$file"; then
        return 1
    elif [ "$?" -ne 1 ]; then
        return 1
    fi

    if ! DUMP_TABLES=$(read_dump_tables "$file" "$require_users" "$allow_unknown_revision"); then
        return 1
    fi
    [ -z "$inventory" ] || [ "$inventory" = "${DUMP_TABLES//$'\n'/,}" ]
}

#================
# MENU FUNCTIONS
#================
show_main_menu() {
    echo
    echo -e "${PURPLE}====================${NC}"
    echo -e "${WHITE}SHOP-BOT DB MIGRATE${NC}"
    echo -e "${PURPLE}====================${NC}"
    echo
    echo -e "${CYAN}Please select an option:${NC}"
    echo
    echo -e "${GREEN}1.${NC} Export"
    echo -e "${GREEN}2.${NC} Import"
    echo -e "${YELLOW}3.${NC} Exit"
    echo
    echo -ne "${CYAN}Enter your choice: ${NC}"
}

#===================
# UTILITY FUNCTIONS
#===================

cleanup() {
    [ -z "$TMP_OUTPUT_FILE" ] || rm -f -- "$TMP_OUTPUT_FILE"
    [ -z "$INPUT_SNAPSHOT" ] || rm -f -- "$INPUT_SNAPSHOT"
    [ -z "$IMPORT_ERROR_LOG" ] || rm -f -- "$IMPORT_ERROR_LOG"
}

show_import_recovery() {
    echo -e "${YELLOW}${WARNING}${NC} Target database may be partially restored. Keep writers stopped."
    echo -e "${GRAY}  ${ARROW}${NC} Previous database backup: ${WHITE}$BACKUP_FILE${NC}"
    echo -e "${GRAY}  ${ARROW}${NC} Restore the backup into an empty database using a matching database client."
}

interrupt_migration() {
    local status="$1"
    echo
    echo -e "${RED}${CROSS}${NC} Migration interrupted"
    if [ "$IMPORT_IN_PROGRESS" = true ]; then
        show_import_recovery
    fi
    echo
    exit "$status"
}

confirm_action() {
    local answer
    echo -ne "${YELLOW}$1 (y/n): ${NC}"
    if ! read -r answer; then
        echo
        return 1
    fi
    echo
    [ "$answer" = y ] || [ "$answer" = Y ]
}

acquire_migration_lock() {
    if ! command -v flock >/dev/null 2>&1 || ! exec {MIGRATION_LOCK_FD}>>/run/lock/shop-bot-db-migrate.lock; then
        echo -e "${RED}${CROSS}${NC} Cannot create migration lock"
        echo
        return 1
    fi
    if ! flock -n "$MIGRATION_LOCK_FD"; then
        echo -e "${RED}${CROSS}${NC} Another migration is running on this server"
        echo
        return 1
    fi
}

#==============================
# DATABASE CONNECTION FUNCTIONS
#==============================

configure_database_connection() {
    local host="$1"
    local port="$2"
    local user="$3"
    local client_host="$host"
    local client_port="$port"
    local container=""
    local candidate=""
    local mappings
    local version
    local context endpoint
    local docker_command=()

    DB_CLIENT=()
    DB_DUMP=()
    if { [ "$host" = db ] || [ "$host" = localhost ] || [ "$host" = 127.0.0.1 ] || [ "$host" = ::1 ]; } && [ -d "$SHOP_DIR" ] && command -v docker >/dev/null 2>&1; then
        if ! context=$(docker context show 2>/dev/null) || ! endpoint=$(docker context inspect "$context" --format '{{.Endpoints.docker.Host}}' 2>/dev/null); then
            echo -e "${RED}${CROSS}${NC} Cannot identify the current Docker endpoint"
            echo
            return 1
        fi
        if [ -z "${DOCKER_CONTEXT:-}" ] && [ -n "${DOCKER_HOST:-}" ]; then
            endpoint="$DOCKER_HOST"
        fi
        if ! [[ "$endpoint" = unix:///* ]]; then
            echo -e "${RED}${CROSS}${NC} Select a local Docker context before migrating the database"
            echo
            return 1
        fi
        docker_command=(env -u DOCKER_HOST -u DOCKER_CONTEXT docker --host "$endpoint")
        if candidate=$(cd "$SHOP_DIR" && "${docker_command[@]}" compose ps -q db 2>/dev/null) && [ -n "$candidate" ] && [[ "$candidate" != *$'\n'* ]]; then
            if [ "$host" = db ]; then
                container="$candidate"
            elif mappings=$("${docker_command[@]}" port "$candidate" 3306/tcp 2>/dev/null); then
                if { [ "$host" = localhost ] || [ "$host" = 127.0.0.1 ]; } && { grep -Fxq "127.0.0.1:$port" <<< "$mappings" || grep -Fxq "0.0.0.0:$port" <<< "$mappings"; }; then
                    container="$candidate"
                    client_port=3306
                elif [ "$host" = ::1 ] && { grep -Fxq "[::1]:$port" <<< "$mappings" || grep -Fxq "[::]:$port" <<< "$mappings"; }; then
                    container="$candidate"
                    client_port=3306
                fi
            fi
        fi
        if [ "$host" = db ] && [ -z "$container" ]; then
            echo -e "${RED}${CROSS}${NC} Cannot identify the running shop-bot database container"
            echo -e "${GRAY}  ${ARROW}${NC} Check with: ${WHITE}cd $SHOP_DIR && docker compose ps db${NC}"
            echo
            return 1
        fi
    fi

    if [ -n "$container" ]; then
        client_host="127.0.0.1"
        echo -e "${GRAY}  ${ARROW}${NC} Found database container: ${WHITE}$container${NC}"
        echo -e "${GRAY}  ${ARROW}${NC} Using docker exec for connection"
        DB_CLIENT=("${docker_command[@]}" exec -i -e MYSQL_PWD "$container" mariadb)
        DB_DUMP=("${docker_command[@]}" exec -e MYSQL_PWD "$container" mariadb-dump)
    else
        if command -v mariadb >/dev/null 2>&1; then
            DB_CLIENT=(mariadb)
        elif command -v mysql >/dev/null 2>&1; then
            DB_CLIENT=(mysql)
        else
            echo -e "${RED}${CROSS}${NC} Neither mariadb nor mysql client is installed"
            echo -e "${GRAY}  ${ARROW}${NC} Install with: ${WHITE}apt-get install mariadb-client${NC}"
            echo
            return 1
        fi
        if command -v mariadb-dump >/dev/null 2>&1; then
            DB_DUMP=(mariadb-dump)
        elif command -v mysqldump >/dev/null 2>&1; then
            DB_DUMP=(mysqldump)
        else
            echo -e "${RED}${CROSS}${NC} Neither mariadb-dump nor mysqldump is installed"
            echo -e "${GRAY}  ${ARROW}${NC} Install with: ${WHITE}apt-get install mariadb-client${NC}"
            echo
            return 1
        fi
    fi

    DUMP_OPTIONS=(--single-transaction --quick --routines --triggers --events --add-drop-table --hex-blob --comments --dump-date)
    if [ "${DB_DUMP[0]}" = mysqldump ]; then
        if ! version=$(mysqldump --no-defaults --version); then
            echo -e "${RED}${CROSS}${NC} Cannot determine mysqldump version"
            echo
            return 1
        fi
        if [[ "$version" != *MariaDB* ]]; then
            DUMP_OPTIONS+=(--no-tablespaces --set-gtid-purged=OFF)
        fi
    fi

    local connection_args=(--no-defaults --protocol=TCP "--host=$client_host" "--port=$client_port" "--user=$user" --connect-timeout=5)
    if [ -z "$DATABASE_PASSWORD" ]; then
        connection_args+=(--password=)
    fi
    DB_CLIENT+=("${connection_args[@]}" --skip-reconnect)
    DB_DUMP+=("${connection_args[@]}")
    return 0
}

check_database_connection() {
    local host="$1"
    local port="$2"
    local user="$3"
    local database="$4"
    local connection_output

    if [ "$host" != localhost ] && [ "$host" != 127.0.0.1 ] && [ "$host" != ::1 ] &&
        ! { [ "$host" = db ] && [ -d "$SHOP_DIR" ] && command -v docker >/dev/null 2>&1; }; then
        echo -e "${YELLOW}${WARNING}${NC} Standard client option files, including TLS settings, are ignored."
        echo -e "${GRAY}  ${ARROW}${NC} Use an encrypted, trusted connection or a local SSH tunnel for migration."
        echo
        if ! confirm_action "Is this database connection protected?"; then
            echo -e "${YELLOW}${WARNING}${NC} Connection cancelled"
            echo
            return 1
        fi
    fi
    echo -e "${CYAN}${INFO}${NC} Checking database connection..."
    if ! configure_database_connection "$host" "$port" "$user"; then
        return 1
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Testing database connection..."
    if ! connection_output=$(MYSQL_PWD="$DATABASE_PASSWORD" timeout 5 "${DB_CLIENT[@]}" -e 'SELECT 1' -- "$database" 2>&1); then
        echo -e "${RED}${CROSS}${NC} Database connection error"
        echo -e "${GRAY}  ${ARROW}${NC} Error: ${WHITE}${connection_output}${NC}"
        echo -e "${GRAY}  ${ARROW}${NC} Verify database address, port and credentials in ${WHITE}$ENV_FILE${NC}"
        echo
        return 1
    fi
    echo -e "${GREEN}${CHECK}${NC} Connection successful"
    echo
}

count_users() {
    local database="$1"
    local count
    if ! count=$(MYSQL_PWD="$DATABASE_PASSWORD" "${DB_CLIENT[@]}" -sN -e 'SELECT COUNT(*) FROM vpnusers' -- "$database"); then
        return 1
    fi
    [[ "$count" =~ ^[0-9]+$ ]] || return 1
    printf '%s' "$count"
}

list_database_tables() {
    local database="$1"
    MYSQL_PWD="$DATABASE_PASSWORD" timeout 5 "${DB_CLIENT[@]}" -sN --raw -e 'SHOW TABLES' -- "$database" | LC_ALL=C sort
}

create_dump() {
    local database="$1"
    local file="$2"
    local require_users="${3:-true}"
    local tables
    if ! tables=$(list_database_tables "$database"); then
        return 1
    fi
    if ! MYSQL_PWD="$DATABASE_PASSWORD" "${DB_DUMP[@]}" "${DUMP_OPTIONS[@]}" -- "$database" > "$file"; then
        return 1
    fi
    validate_dump "$file" "$require_users" true && [ "$tables" = "$DUMP_TABLES" ]
}

check_dump_compatibility() {
    local database="$1"
    local first_line
    local output
    local sandbox_header='^/\*M?!999999\\- enable the sandbox mode \*/[[:space:]]*$'
    IFS= read -r first_line < "$INPUT_SNAPSHOT" || return 1
    if [[ "$first_line" = *'\-'*'enable the sandbox mode'* ]]; then
        echo -e "${GRAY}  ${ARROW}${NC} Checking dump format compatibility"
        if ! [[ "$first_line" =~ $sandbox_header ]]; then
            echo -e "${RED}${CROSS}${NC} Invalid MariaDB sandbox header"
            echo
            return 1
        fi
        if ! output=$(printf '%s\nSELECT 1;\n' "$first_line" | MYSQL_PWD="$DATABASE_PASSWORD" timeout 5 "${DB_CLIENT[@]}" --binary-mode -sN -- "$database" 2>&1); then
            echo -e "${RED}${CROSS}${NC} The database client cannot read the MariaDB sandbox header"
            echo -e "${GRAY}  ${ARROW}${NC} Use an updated MariaDB client: ${WHITE}$output${NC}"
            echo
            return 1
        fi
    fi
    return 0
}

#=======================
# SOURCE DATABASE INPUT
#=======================

input_source_db_host() {
    local default_host
    default_host=$(get_database_default DB_ADDRESS localhost)
    echo -ne "${CYAN}Database host (default: $default_host, press ENTER to use it): ${NC}"
    read -r input_host
    SOURCE_DB_HOST="${input_host:-$default_host}"
    while [ -z "$SOURCE_DB_HOST" ]; do
        echo
        echo -e "${RED}${CROSS}${NC} Database host cannot be empty!"
        echo
        echo -ne "${CYAN}Database host: ${NC}"
        read -r SOURCE_DB_HOST
    done
}

input_source_db_port() {
    local default_port
    default_port=$(get_database_default DB_PORT 3306)
    echo -ne "${CYAN}Database port (default: $default_port, press ENTER to use it): ${NC}"
    read -r input_port
    SOURCE_DB_PORT="${input_port:-$default_port}"
    if ! SOURCE_DB_PORT=$(normalize_port "$SOURCE_DB_PORT"); then
        echo
        echo -e "${RED}${CROSS}${NC} Invalid port number! Port must be between 1 and 65535."
        echo
        return 1
    fi
}

input_source_db_user() {
    echo -ne "${CYAN}Database user (default: ${DB_USER:-}, press ENTER to use it): ${NC}"
    read -r input_user
    SOURCE_DB_USER="${input_user:-${DB_USER:-}}"
    while [[ -z "$SOURCE_DB_USER" ]]; do
        echo
        echo -e "${RED}${CROSS}${NC} Database user cannot be empty!"
        echo
        echo -ne "${CYAN}Database user: ${NC}"
        read -r SOURCE_DB_USER
    done
}

input_source_db_pass() {
    if [ -n "${DB_PASS:-}" ]; then
        echo -ne "${CYAN}Database password (default available, press ENTER to use it): ${NC}"
    else
        echo -ne "${CYAN}Database password: ${NC}"
    fi
    IFS= read -r -s SOURCE_DB_PASS
    echo
    if [ -z "$SOURCE_DB_PASS" ] && [ -n "${DB_PASS:-}" ]; then
        SOURCE_DB_PASS="$DB_PASS"
    fi
}

input_source_db_name() {
    local default_name
    default_name=$(get_database_default DB_NAME shop)
    echo -ne "${CYAN}Database name (default: $default_name, press ENTER to use it): ${NC}"
    read -r input_name
    SOURCE_DB_NAME="${input_name:-$default_name}"
    while [[ -z "$SOURCE_DB_NAME" ]]; do
        echo
        echo -e "${RED}${CROSS}${NC} Database name cannot be empty!"
        echo
        echo -ne "${CYAN}Database name: ${NC}"
        read -r SOURCE_DB_NAME
    done
}

#=================
# DATABASE EXPORT
#=================

export_database() {
    echo -e "${CYAN}Enter source database connection details:${NC}"
    echo

    input_source_db_host
    if ! input_source_db_port; then
        return 1
    fi
    input_source_db_user
    input_source_db_pass
    input_source_db_name

    OUTPUT_FILE="${OUTPUT_FILE:-/root/shop.sql}"
    DATABASE_PASSWORD="$SOURCE_DB_PASS"

    echo
    echo -e "${GREEN}Checking source database${NC}"
    echo -e "${GREEN}========================${NC}"
    echo
    if ! check_database_connection "$SOURCE_DB_HOST" "$SOURCE_DB_PORT" "$SOURCE_DB_USER" "$SOURCE_DB_NAME"; then
        return 1
    fi
    if ! acquire_migration_lock; then
        return 1
    fi

    echo -e "${YELLOW}${WARNING}${NC} Stop all source database writers before the final migration export."
    if [ -e "$OUTPUT_FILE" ] || [ -L "$OUTPUT_FILE" ]; then
        echo -e "${YELLOW}${WARNING}${NC} Existing dump will be replaced: ${WHITE}$OUTPUT_FILE${NC}"
    fi
    echo
    if ! confirm_action "Have database writers been stopped? Export to $OUTPUT_FILE?"; then
        echo -e "${YELLOW}${WARNING}${NC} Export cancelled"
        echo
        return 0
    fi

    echo -e "${CYAN}${INFO}${NC} Counting users in source database..."
    if ! USER_COUNT=$(count_users "$SOURCE_DB_NAME"); then
        echo -e "${RED}${CROSS}${NC} Failed to count users in source database"
        echo
        return 1
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Found ${WHITE}$USER_COUNT${NC} users in database"
    echo -e "${GREEN}${CHECK}${NC} Counting completed"
    echo

    echo -e "${CYAN}${INFO}${NC} Creating database dump..."
    echo -e "${GRAY}  ${ARROW}${NC} Exporting data..."
    if ! TMP_OUTPUT_FILE=$(mktemp -- "${OUTPUT_FILE}.tmp.XXXXXX"); then
        echo -e "${RED}${CROSS}${NC} Failed to create temporary dump file"
        echo
        return 1
    fi
    if ! create_dump "$SOURCE_DB_NAME" "$TMP_OUTPUT_FILE"; then
        echo -e "${RED}${CROSS}${NC} Error creating a complete database dump"
        echo
        return 1
    fi
    if ! printf '%s\n' "-- Shop-bot table inventory: ${DUMP_TABLES//$'\n'/,}" "-- Shop-bot user count: $USER_COUNT" >> "$TMP_OUTPUT_FILE"; then
        echo -e "${RED}${CROSS}${NC} Failed to write the source database inventory"
        echo
        return 1
    fi
    if ! mv -T -- "$TMP_OUTPUT_FILE" "$OUTPUT_FILE"; then
        echo -e "${RED}${CROSS}${NC} Error finalizing dump file"
        echo
        return 1
    fi
    TMP_OUTPUT_FILE=""

    DUMP_SIZE=$(du -h -- "$OUTPUT_FILE" | cut -f1)
    DUMP_LINES=$(wc -l < "$OUTPUT_FILE")
    echo -e "${GREEN}${CHECK}${NC} Export completed"
    echo
    echo -e "${PURPLE}============================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Dump created successfully"
    echo -e "${PURPLE}============================${NC}"
    echo
    echo -e "${CYAN}Dump Information:${NC}"
    echo
    echo -e "${GRAY}•${NC} File: ${WHITE}$OUTPUT_FILE${NC}"
    echo -e "${GRAY}•${NC} Size: ${WHITE}$DUMP_SIZE${NC}"
    echo -e "${GRAY}•${NC} Lines: ${WHITE}$DUMP_LINES${NC}"
    echo -e "${GRAY}•${NC} Users before export: ${WHITE}$USER_COUNT${NC}"
    echo
    echo -e "${CYAN}Next Steps:${NC}"
    echo
    echo -e "${GRAY}1.${NC} Transfer file ${WHITE}$OUTPUT_FILE${NC} to the target server."
    echo -e "${GRAY}2.${NC} Run ${WHITE}shop-bot-db-migrate.sh${NC} and select option 2."
    echo
}

#=======================
# TARGET DATABASE INPUT
#=======================

input_target_db_host() {
    local default_host
    default_host=$(get_database_default DB_ADDRESS localhost)
    echo -ne "${CYAN}Database host (default: $default_host): ${NC}"
    read -r input_host
    TARGET_DB_HOST="${input_host:-$default_host}"
    while [ -z "$TARGET_DB_HOST" ]; do
        echo
        echo -e "${RED}${CROSS}${NC} Database host cannot be empty!"
        echo
        echo -ne "${CYAN}Database host: ${NC}"
        read -r TARGET_DB_HOST
    done
}

input_target_db_port() {
    local default_port
    default_port=$(get_database_default DB_PORT 3306)
    echo -ne "${CYAN}Database port (default: $default_port): ${NC}"
    read -r input_port
    TARGET_DB_PORT="${input_port:-$default_port}"
    if ! TARGET_DB_PORT=$(normalize_port "$TARGET_DB_PORT"); then
        echo
        echo -e "${RED}${CROSS}${NC} Invalid port number! Port must be between 1 and 65535."
        echo
        return 1
    fi
}

input_target_db_user() {
    echo -ne "${CYAN}Database user (default: ${DB_USER:-}): ${NC}"
    read -r input_user
    TARGET_DB_USER="${input_user:-${DB_USER:-}}"
    while [[ -z "$TARGET_DB_USER" ]]; do
        echo
        echo -e "${RED}${CROSS}${NC} Database user cannot be empty!"
        echo
        echo -ne "${CYAN}Database user: ${NC}"
        read -r TARGET_DB_USER
    done
}

input_target_db_pass() {
    if [ -n "${DB_PASS:-}" ]; then
        echo -ne "${CYAN}Database password (default available): ${NC}"
    else
        echo -ne "${CYAN}Database password: ${NC}"
    fi
    IFS= read -r -s TARGET_DB_PASS
    echo
    if [ -z "$TARGET_DB_PASS" ] && [ -n "${DB_PASS:-}" ]; then
        TARGET_DB_PASS="$DB_PASS"
    fi
}

input_target_db_name() {
    local default_name
    default_name=$(get_database_default DB_NAME shop)
    echo -ne "${CYAN}Database name (default: $default_name): ${NC}"
    read -r input_name
    TARGET_DB_NAME="${input_name:-$default_name}"
    while [[ -z "$TARGET_DB_NAME" ]]; do
        echo
        echo -e "${RED}${CROSS}${NC} Database name cannot be empty!"
        echo
        echo -ne "${CYAN}Database name: ${NC}"
        read -r TARGET_DB_NAME
    done
}

input_dump_file() {
    echo -ne "${CYAN}Dump file path (default: /root/shop.sql): ${NC}"
    read -r input_file
    INPUT_FILE="${input_file:-/root/shop.sql}"
    while [[ -z "$INPUT_FILE" ]]; do
        echo
        echo -e "${RED}${CROSS}${NC} Dump file path cannot be empty!"
        echo
        echo -ne "${CYAN}Dump file path: ${NC}"
        read -r INPUT_FILE
    done
    if [ ! -f "$INPUT_FILE" ]; then
        echo
        echo -e "${RED}${CROSS}${NC} Dump file not found: ${WHITE}$INPUT_FILE${NC}"
        echo
        return 1
    fi
    return 0
}

#=================
# DATABASE IMPORT
#=================

prepare_import_dump() {
    local original_state current_state

    echo -e "${CYAN}${INFO}${NC} Checking input dump..."
    echo -e "${GRAY}  ${ARROW}${NC} Copying dump for import"
    if ! INPUT_SNAPSHOT=$(mktemp) || ! original_state=$(stat -Lc '%d:%i:%s:%y:%z' -- "$INPUT_FILE") || ! cp -- "$INPUT_FILE" "$INPUT_SNAPSHOT"; then
        echo -e "${RED}${CROSS}${NC} Failed to create a private copy of the input dump"
        echo
        return 1
    fi
    if ! current_state=$(stat -Lc '%d:%i:%s:%y:%z' -- "$INPUT_FILE") || [ "$original_state" != "$current_state" ]; then
        echo -e "${RED}${CROSS}${NC} Input dump changed during copying. Finish the file transfer and try again."
        echo
        return 1
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Checking dump contents"
    if ! validate_dump "$INPUT_SNAPSHOT"; then
        echo -e "${RED}${CROSS}${NC} Invalid or incomplete shop-bot SQL dump."
        echo -e "${GRAY}  ${ARROW}${NC} Export the entire source database using this script and try again."
        echo
        return 1
    fi
    INPUT_TABLES="$DUMP_TABLES"
    EXPECTED_USER_COUNT="$DUMP_USER_COUNT"
    echo -e "${GREEN}${CHECK}${NC} Input dump checked"
    echo
}

check_target_tables() {
    local tables table
    if ! tables=$(list_database_tables "$TARGET_DB_NAME"); then
        echo -e "${RED}${CROSS}${NC} Failed to list target database tables"
        echo
        return 1
    fi
    if [ "$#" -gt 0 ] && [ "$tables" != "$1" ]; then
        echo -e "${RED}${CROSS}${NC} Target database tables changed after backup. Stop writers and try again."
        echo
        return 1
    fi
    while IFS= read -r table; do
        [ -n "$table" ] || continue
        if ! grep -Fxq -- "$table" <<< "$INPUT_TABLES"; then
            echo -e "${RED}${CROSS}${NC} Target database contains a table or view absent from the input dump: ${WHITE}$table${NC}"
            echo -e "${GRAY}  ${ARROW}${NC} Use an empty target database or a target with a compatible table set."
            echo
            return 1
        fi
    done <<< "$tables"
    return 0
}

import_database() {
    local restored_tables

    echo -e "${CYAN}Enter target database connection details:${NC}"
    echo

    input_target_db_host
    if ! input_target_db_port; then
        return 1
    fi
    input_target_db_user
    input_target_db_pass
    input_target_db_name

    if ! input_dump_file; then
        return 1
    fi
    DATABASE_PASSWORD="$TARGET_DB_PASS"

    echo
    echo -e "${GREEN}Checking target database${NC}"
    echo -e "${GREEN}========================${NC}"
    echo
    if ! prepare_import_dump; then
        return 1
    fi
    if ! check_database_connection "$TARGET_DB_HOST" "$TARGET_DB_PORT" "$TARGET_DB_USER" "$TARGET_DB_NAME"; then
        return 1
    fi

    echo -e "${CYAN}${INFO}${NC} Checking dump compatibility..."
    if ! check_dump_compatibility "$TARGET_DB_NAME"; then
        return 1
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Checking target database tables"
    if ! check_target_tables; then
        return 1
    fi
    echo -e "${GREEN}${CHECK}${NC} Dump format checked"
    echo

    echo -e "${YELLOW}${WARNING}${NC} Existing tables in ${WHITE}$TARGET_DB_HOST:$TARGET_DB_PORT/$TARGET_DB_NAME${NC} will be replaced."
    echo -e "${GRAY}  ${ARROW}${NC} Dump: ${WHITE}$INPUT_FILE${NC}"
    echo -e "${GRAY}  ${ARROW}${NC} Use a trusted dump and a database account with access limited to the target database."
    echo -e "${GRAY}  ${ARROW}${NC} Stop all target database writers and other migrations before continuing."
    echo
    if ! confirm_action "Have database writers been stopped? Overwrite the target database?"; then
        echo -e "${YELLOW}${WARNING}${NC} Import cancelled"
        echo
        return 0
    fi

    if ! acquire_migration_lock; then
        return 1
    fi

    echo -e "${CYAN}${INFO}${NC} Backing up target database..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking target database tables"
    if ! check_target_tables; then
        return 1
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Creating backup before import..."
    if ! TMP_OUTPUT_FILE=$(mktemp --suffix=.sql -- "${INPUT_FILE}.before-import.XXXXXX"); then
        echo -e "${RED}${CROSS}${NC} Failed to create target backup file"
        echo
        return 1
    fi
    if ! create_dump "$TARGET_DB_NAME" "$TMP_OUTPUT_FILE" false; then
        echo -e "${RED}${CROSS}${NC} Failed to create a complete target backup"
        echo
        return 1
    fi
    BACKUP_FILE="$TMP_OUTPUT_FILE"
    TMP_OUTPUT_FILE=""
    echo -e "${GRAY}  ${ARROW}${NC} Backup: ${WHITE}$BACKUP_FILE${NC}"
    echo -e "${GREEN}${CHECK}${NC} Target database backed up"
    echo

    echo -e "${CYAN}${INFO}${NC} Importing data into database..."
    echo -e "${GRAY}  ${ARROW}${NC} Checking target database tables"
    if ! check_target_tables "$DUMP_TABLES"; then
        return 1
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Importing data..."
    if ! IMPORT_ERROR_LOG=$(mktemp); then
        echo -e "${RED}${CROSS}${NC} Failed to create import error log"
        echo
        return 1
    fi
    IMPORT_IN_PROGRESS=true
    if ! MYSQL_PWD="$DATABASE_PASSWORD" "${DB_CLIENT[@]}" --binary-mode -- "$TARGET_DB_NAME" < "$INPUT_SNAPSHOT" 2> "$IMPORT_ERROR_LOG"; then
        echo -e "${RED}${CROSS}${NC} Error importing data"
        if [ -s "$IMPORT_ERROR_LOG" ]; then
            echo -e "${GRAY}  ${ARROW}${NC} Error details:"
            cat -- "$IMPORT_ERROR_LOG"
        fi
        show_import_recovery
        echo
        return 1
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Verifying imported database tables"
    if ! restored_tables=$(list_database_tables "$TARGET_DB_NAME") || [ "$restored_tables" != "$INPUT_TABLES" ]; then
        echo -e "${RED}${CROSS}${NC} Imported database tables do not match the input dump"
        show_import_recovery
        echo
        return 1
    fi
    echo -e "${GREEN}${CHECK}${NC} Import completed"
    echo

    echo -e "${CYAN}${INFO}${NC} Counting imported users..."
    if ! IMPORTED_COUNT=$(count_users "$TARGET_DB_NAME"); then
        echo -e "${RED}${CROSS}${NC} Failed to verify imported users"
        show_import_recovery
        echo
        return 1
    fi
    echo -e "${GRAY}  ${ARROW}${NC} Users imported: ${WHITE}$IMPORTED_COUNT${NC}"
    if [ -n "$EXPECTED_USER_COUNT" ] && [ "$IMPORTED_COUNT" != "$EXPECTED_USER_COUNT" ]; then
        echo -e "${RED}${CROSS}${NC} Imported user count does not match the source count: ${WHITE}$EXPECTED_USER_COUNT${NC}"
        show_import_recovery
        echo
        return 1
    fi
    IMPORT_IN_PROGRESS=false
    echo -e "${GREEN}${CHECK}${NC} Counting completed"
    echo
    echo -e "${PURPLE}================================${NC}"
    echo -e "${GREEN}${CHECK}${NC} Import completed successfully"
    echo -e "${PURPLE}================================${NC}"
    echo
    echo -e "${CYAN}Next Steps:${NC}"
    echo
    if [ -n "$EXPECTED_USER_COUNT" ]; then
        echo -e "${GRAY}1.${NC} Verify the restored data before starting the bot."
    else
        echo -e "${GRAY}1.${NC} Compare the imported user count with the source count and verify the data."
    fi
    echo -e "${GRAY}2.${NC} Start the bot: ${WHITE}cd /root/shop-bot && docker compose up -d bot${NC}"
    echo
}

#==================
# MAIN ENTRY POINT
#==================

main() {
    trap cleanup EXIT
    trap 'interrupt_migration 130' INT
    trap 'interrupt_migration 143' TERM
    load_database_defaults
    show_main_menu
    read CHOICE
    
    case $CHOICE in
        1)
            echo
            echo -e "${PURPLE}================${NC}"
            echo -e "${WHITE}Export Database${NC}"
            echo -e "${PURPLE}================${NC}"
            echo
            export_database
            ;;
        2)
            echo
            echo -e "${PURPLE}================${NC}"
            echo -e "${WHITE}Import Database${NC}"
            echo -e "${PURPLE}================${NC}"
            echo
            import_database
            ;;
        3)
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
}

main
exit 0
