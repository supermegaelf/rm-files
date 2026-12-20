## Project Overview

Infrastructure management toolkit for deploying and managing a Remnawave-based VPN/proxy service. Primary language is Bash. No build or test pipeline — changes are validated by running scripts on target Linux servers (Debian 11/12, Ubuntu 22.04/24.04).

**Documentation:**
- Remnawave: https://docs.rw/docs/overview/introduction/ | API: https://docs.rw/api/#description/introduction
- X-ray core: https://xtls.github.io/en/

## Architecture

The infrastructure consists of several tiers:

- **Panel** (`scripts/install.sh` → `install_panel` flow) — Remnawave panel + PostgreSQL + Valkey + Nginx. Generates `remnawave-vars.sh` with admin credentials, JWT secrets, and DB password.
- **Nodes** (`scripts/install.sh` → `install_node` flow) — Remnawave node + Nginx + X-ray core. Registers itself against the panel API and writes credentials to `remnawave-node-vars.sh`.
- **Bridge** (`scripts/bridge.sh`) — HAProxy TCP SNI router that forwards client traffic directly to nodes (`node_ip:443`).
- **Subscription page** (`scripts/sub.sh`, `pages/sub/index.html`) — Nginx + separate domain serving user subscription links with Telegram WebApp support.

All services run as Docker Compose stacks. Nginx handles TLS via Let's Encrypt (Cloudflare DNS plugin for wildcard certs).

## Key Scripts

| Script | Purpose |
|---|---|
| `scripts/install.sh` | Main installer — panel or node setup (~3000 lines) |
| `scripts/bridge.sh` | Bridge/HAProxy setup: SNI forwarding to nodes, add/remove nodes, updates hosts via panel API |
| `scripts/warp.sh` | Cloudflare WARP (wgcf + `wg-quick@warp`, interface `warp`, `Table = off`) as a separate egress interface; install/status/uninstall |
| `scripts/sub.sh` | Subscription page proxy setup |
| `scripts/beszel.sh` | Beszel monitoring agent setup |
| `scripts/backup.sh` / `backup-setup.sh` | Backup configuration and execution |
| `scripts/db-migrate.sh` | Database schema migrations |

## Version Tracking

Remnawave component versions are hardcoded at the top of `scripts/install.sh`. When updating versions, change them there — they propagate into generated `docker-compose.yml` files.

## Config Files

- `routing.json` — X-ray routing rules (global, with Russian domain bypass rules)
- `routing-ru.json` — Alternative routing for Russian-exit traffic
- These are pushed to nodes during install and referenced in the X-ray config template

## Subscription Page

`pages/sub/index.html` — Bootstrap 5 template with Telegram WebApp support. Hover states use `@media (hover: hover) and (pointer: fine)` to avoid tap-sticking in Telegram's WebView — do not replace with JS or `:active` workarounds.

---

## 1. Think Before Coding

**Don't assume. Don't hide confusion. Surface tradeoffs.**

Before implementing:
- State your assumptions explicitly. If uncertain, ask.
- If multiple interpretations exist, present them - don't pick silently.
- If a simpler approach exists, say so. Push back when warranted.
- If something is unclear, stop. Name what's confusing. Ask.

## 2. Simplicity First

**Minimum code that solves the problem. Nothing speculative.**

- No features beyond what was asked.
- No abstractions for single-use code.
- No "flexibility" or "configurability" that wasn't requested.
- No error handling for impossible scenarios.
- If you write 200 lines and it could be 50, rewrite it.

Ask yourself: "Would a senior engineer say this is overcomplicated?" If yes, simplify.

## 3. Surgical Changes

**Touch only what you must. Clean up only your own mess.**

When editing existing code:
- Don't "improve" adjacent code, comments, or formatting.
- Don't refactor things that aren't broken.
- Match existing style, even if you'd do it differently.
- If you notice unrelated dead code, mention it - don't delete it.

When your changes create orphans:
- Remove imports/variables/functions that YOUR changes made unused.
- Don't remove pre-existing dead code unless asked.

The test: Every changed line should trace directly to the user's request.

## 4. Goal-Driven Execution

**Define success criteria. Loop until verified.**

For multi-step tasks, state a brief plan:

```
1. [Step] → verify: [check]
2. [Step] → verify: [check]
3. [Step] → verify: [check]
```

---

## 5. Mandatory Shell Script Conventions

`scripts/install.sh` is the reference for the conventions below. Apply them when creating, modifying, or refactoring any other shell script in this project. The examples here are sufficient to reproduce the shared style; the reference functions named below explain their origin.

These rules govern new and changed code. Follow section 3 for untouched code: do not reformat an entire script, rename its existing interfaces, or change its terminal output merely to adopt these conventions. Where the reference has multiple forms, the permitted alternatives and their contexts are stated explicitly below. Installation-specific behavior is separated in section 5.11.

### 5.1 File Structure and Section Order

- When creating any file, do not add explanatory or narrative comments unless the user explicitly requests them. For Bash scripts, the required script title and section headings below are the exception; use them for navigation and do not add other comments by default.

- Write executable scripts for Bash, starting with `#!/bin/bash`, followed by a blank line and a three-line script title. Use uppercase English titles and `#` immediately followed by `=` for the surrounding rules:

  ```bash
  #====================
  # SERVICE MANAGEMENT
  #====================
  ```

- Put shared color and symbol definitions immediately after the title, then script-level paths, versions, and configuration defaults. Define a setting needed only by one feature next to that feature's functions, as `NODE_CREDS_FILE` is defined next to credential persistence.
- Group related functions under three-line section comments in the same format. Use descriptive English uppercase names such as `VALIDATION FUNCTIONS`, `SYSTEM CHECK FUNCTIONS`, `UTILITY FUNCTIONS`, and `API REQUEST FUNCTIONS`. Separator lengths vary in the reference; retain equal upper and lower rules within a heading and match nearby headings rather than imposing one file-wide width.
- When creating a Bash script, add a three-line section heading for each logical section of the script, using this format even when neighboring scripts have omitted headings. Do not leave a logical section unheaded.
- For a new script, retain this relative order for the groups it actually needs: validators → system checks and fatal-error helper → menu rendering → utilities → input functions → configuration generation → system preparation → domain/certificate checks → API helpers → feature operations → top-level scenario functions → `main`.
- Omit irrelevant groups. Feature-specific helpers may stay with their feature; do not move every helper to the beginning solely to enforce definition-before-use. The reference defines some helpers after their callers, but calls `main` only after all function definitions.
- Keep orchestration in named scenario functions, such as `install_node()` or `delete_node()`. These call the individual steps in execution order and print phase headings. Keep detailed configuration, API calls, and service operations in the corresponding step functions.
- Finish a standalone script with a `MAIN ENTRY POINT` section, `main()`, and its invocation. The reference ends with `main` followed by `exit 0`; preserve the script's failure behavior when using this ending. A sourced helper file does not need a menu, automatic invocation, or process exit.

### 5.2 Bash Layout and Expressions

- Declare functions as `function_name() {`, with the opening brace on the declaration line and the closing `}` on its own line. Do not introduce the `function` keyword.
- Indent shell block bodies by four spaces per level. Keep `if ...; then`, `elif ...; then`, `for ...; do`, `while ...; do`, and `until ...; do` on their respective opening lines. Put `else`, `fi`, `done`, and `esac` on separate lines aligned with their opening construct.
- Format a `case` with patterns one level inside `case`, commands one level inside the pattern, and `;;` aligned with those commands. Include a `*)` branch when handling arbitrary user choices.
- Separate functions and logical stages inside a function with a blank line. Keep related declarations and related commands together. Do not copy isolated missing indentation, repeated blank lines, or trailing whitespace from the reference as deliberate style.
- Assign with no spaces around `=`, as in `local attempt=1` or `APP_DIR="$INSTALL_DIR/$APP_NAME"`. Use `$(command)` for command substitution; do not introduce backtick substitution. Use `$((expression))` for arithmetic expansion and `((expression))` for a standalone arithmetic command, as in `((attempt++))`. Account for arithmetic command exit statuses under `set -e`, as described in section 5.6.
- Quote string and path expansions passed as individual arguments: `source "$NODE_CREDS_FILE"`, `mkdir -p "$APP_DIR"`, `echo "$response"`. Single quotes suit literal regex arguments to external commands, `jq` filters, and strings without interpolation; double quotes suit interpolated strings. Do not quote the entire regex on the right-hand side of `=~` when its metacharacters must retain their regex meaning: use `[[ "$value" =~ ^[0-9]+$ ]]`. Existing unquoted expansions in the reference do not establish a requirement to leave arguments unquoted.
- Both `$name` and `${name}` are used. Use braces when separating a variable from adjacent text or composing values, as in `${PANEL_VERSION}`, `${url#http://}`, and `${3:-}`. Always use the braced color/symbol form shown in section 5.4.
- Use `[ ... ]` for the reference's common file, string, boolean, and numeric tests: `[ -f "$file" ]`, `[ -d "$dir" ]`, `[ -z "$value" ]`, `[ -n "$value" ]`, `[ "$enabled" = true ]`, and `[ "$attempt" -le "$max_attempts" ]`. Use `[[ ... ]]` for regex matching (`=~`), patterns, or compound Bash conditions. The reference also uses `[[ ... ]]` for simple tests and both `=` and `==`; keep a changed block's existing form rather than normalizing all tests.
- Connect separate tests with `&&` or `||`, as in `[ -z "$uuid" ] || [ "$uuid" = "null" ]`. Use an explicit multiline `if` for branches containing several actions. Short guarded assignments and compact failure blocks are also present, for example `[ -d /opt/remnanode ] && NODE_INSTALLED=true` and `cd /opt/ || { echo "Error unpacking archive"; exit 1; }`.
- Long option-heavy commands use a trailing `\` and indented continuation lines. Keep one option or related option/value pair per line when expanding a command such as `curl`, `certbot`, or `jq`; put the final redirection and `; then` on the final command line when applicable. The reference has long single-line commands too, so no fixed line-length limit is implied.

### 5.3 Names, Variables, and Function Interfaces

- Name new functions in English `lower_snake_case`, normally with a verb describing the action: `validate_domain`, `check_root`, `show_main_menu`, `input_node_name`, `generate_configuration`, `save_node_credentials`, `make_panel_api_request`, `create_node`, `start_node_services`, and `delete_node`. `is_wildcard_cert` illustrates an `is_` predicate. The existing `randomhtml` name is an exception, not a naming template.
- Use descriptive `UPPER_SNAKE_CASE` names for shared configuration and state consumed by several functions: `APP_DIR`, `PANEL_NODE_URL`, `NODE_UUID`, and `NODE_LIST_JSON`. Keep API/JSON field names unchanged; they belong to the external format.
- Use `local lower_snake_case` for new function arguments and temporary values, such as `local domain="$1"`, `local max_attempts=3`, and `local node_response`. Existing uppercase locals and lowercase globals (`token`, `cookies_random1`, etc.) are not a strict scope convention; preserve them where changing names would affect existing callers or generated files.
- Bind positional arguments to descriptive locals at the start of a helper. Defaults use `${position:-default}`, as in `local show_warning="${2:-true}"`. Do not introduce named-argument parsing for a small helper that otherwise follows the positional interface.
- Use `readonly` for the shared color and symbol constants. The reference's paths and version settings use ordinary assignments; uppercase spelling alone does not require `readonly` or `export`.
- Represent shell state flags as the strings `true` and `false`, tested explicitly, for example `[ "$NODE_INSTALLED" = true ]`. Do not confuse these with JSON booleans, which remain JSON values.
- Arrays use Bash syntax: `local files=("cert.pem" "chain.pem")`, `files+=("$file")`, and `for file in "${files[@]}"; do`. Keep command arguments in an array when they form a reusable argument list, as the API helper does with `headers` and `"${headers[@]}"`. Associative arrays (`declare -A`) and name references (`local -n`) are available when the operation actually needs keyed deduplication or an array reference.
- `local response=$(command)` and a separate `local response` followed by `response=$(command)` both occur. Neither is a mandatory universal form. When branching on the assignment command's exit status, use the separate declaration so that `local` does not replace that status.
- Helpers returning generated strings, tokens, UUIDs, or numeric values use stdout and command substitution: `password=$(generate_password)`. Keep the successful result in the format expected by the caller, with no added progress text. Operation functions instead report progress and share named state where the workflow requires it. The reference does not establish one consistent stdout/stderr policy for all diagnostics; do not claim that it does.

### 5.4 Terminal Messages and Visual Grammar

Use English for new prompts, headings, progress messages, and diagnostics. User-provided values may contain other languages, as host remarks do. Do not translate existing UI text as an incidental change.

For a new interactive script, reuse these definitions and names; retain the subset needed by a smaller script:

```bash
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
```

- Use `echo -e` for styled message lines, `echo -ne` for a prompt that leaves input on the same line, and plain `echo` for a blank line. Use `printf` for formatted data or controlled literal output, as in `printf '%s' "$confirm"`; do not replace existing styled output wholesale with another output framework.
- An operation block starts with a cyan `INFO` line, reports its substeps with gray indented arrows, and ends with a green `CHECK` line. The two spaces belong **before** `${ARROW}`. Reset the symbol's color before the message text. Use the following exact construction:

  ```bash
  echo -e "${CYAN}${INFO}${NC} Updating configuration..."
  echo -e "${GRAY}  ${ARROW}${NC} Writing configuration file"
  # Perform the step here.
  echo -e "${GREEN}${CHECK}${NC} Configuration updated"
  ```

- Separate consecutive operation blocks with exactly one blank output line (`echo`), including when different functions print the blocks. Add the separator only when the next block is actually printed, so skipped blocks do not add extra blank lines.
- Failure lines use `echo -e "${RED}${CROSS}${NC} Failed to ..."`; nonfatal warnings use `echo -e "${YELLOW}${WARNING}${NC} ..."`. Use `...` on the introduction to ongoing work; use a completed statement on the result line. Keep success within its own operation block and after its successful work or accepted no-op. When skipping, say so (`Host step skipped`, `StealConfig unchanged`).
- Keep validation errors and reprompts adjacent. Use cyan for ordinary prompts and yellow for confirmations requiring attention. Put `${NC}` before reading input. The standard inline prompt is `echo -ne "${CYAN}Enter your choice: ${NC}"` followed by a separate `read`.
- Surround standalone confirmations and standalone status messages with exactly one blank output line before and after each line. This includes the warning describing a deletion, `Are you sure? (y/n):`, cancellation, `! Exiting...`, and invalid menu-option messages. Use one shared separator between consecutive messages. Use `${YELLOW}` for the confirmation prompt, `${YELLOW}${WARNING}${NC}` for a standalone warning or cancellation/exit message, and `${RED}${CROSS}${NC}` for an invalid option. The confirmation separator after user input must be present on both the confirmation and cancellation paths. Account for separators already emitted by the following operation or heading so there is exactly one blank line. For example:

  ```text
  ! Hysteria2 will be removed from DE-1 (example.com)

  Are you sure? (y/n): n

  ! Removal cancelled

  ```

- Major phase headings use a green title and a green line of `=` below it, with blank lines before and after. Menu/scenario titles use purple `=` rules surrounding a white title. Overall completion uses purple rules surrounding a green check-mark result. Do not frame each substep as a major heading.
- After the initial setup input block, print the first major phase heading before any operation block or progress message. The heading follows the last input with exactly one blank line, and the first operation block follows the heading with exactly one blank line. Use the existing green heading format, for example:

  ```text
  Host remark (e.g., 🇩🇪 Германия резерв): 🇩🇪 Германия резерв

  Preparing node
  ==============

  * Checking node configuration...
    → Fetching node and config profile
  ✓ Node configuration checked
  ```

- Numbered menus use a colored number followed by a dot, then `${NC}` and the action label: `echo -e "${GREEN}1.${NC} Install Panel"`. The reference uses green for ordinary actions, red for deletion, and yellow for exit. Render only choices available in the current state, and validate against that same set.
- Final informational labels use cyan; URLs, file locations, credentials when intentionally displayed by the workflow, and useful commands use white. Keep separate groups separated by a blank `echo`; the reference's useful-command lines begin with `•`.
- Show automatically detected values within the initial input block using cyan labels and white values, for example `echo -e "${CYAN}Bridge IP: ${WHITE}${BRIDGE_IP}${NC}"`.
- Use a cyan heading for a numbered list of objects such as configured nodes. Separate the heading, list, and selection prompt with one blank line. Use white numbers and the default text color for the entries. Include the valid range in the cyan selection prompt.
- Finish the current operation block before asking the user to perform a manual action. Print `! Action required` with `${YELLOW}${WARNING}${NC}` and exactly one blank line above and below it. Print the instruction identifying the server or action in cyan, and display any command to run in white with one blank line before it. If confirmation is needed, place the yellow prompt after one blank line and begin the next operation after the confirmation separator. For example:

  ```text
  ✓ Exit profile activated

  ! Action required

  On 1.2.3.4 node (example.com), run:

  bash <(curl -fsSL ...)

  Is the node configuration applied? (y/n): y

  * Checking XHTTP connection...
  ```

- Keep `✓`, `✗`, `→`, and `•` as the actual characters shown here; preserve their encoding when editing. Do not substitute emoji variants or escaped text that would change the rendered output.
- Preserve an existing script's heading text, colors, symbols, indentation, blank lines, operation order, and prompt placement outside the requested change. Some older reference messages lack symbols; that variation does not justify restyling unrelated output.
- When the user names a reference script for terminal output, use its full terminal flow as the template for the new script. Preserve shared prompt wording and order, phase headings, and blank lines.

### 5.5 Input and Validation

- Collect setup values in one initial block before installation begins. Reuse values already entered or detected automatically. During installation, prompt only when the user must perform or confirm a manual step.
- Keep reusable format checks in `validate_*` functions. Return `0` for valid input and `1` for invalid input without printing UI messages, as `validate_domain` and `validate_ip` do. Let the input function own the error message and retry prompt.
- For a required field, show the prompt and read it, then loop while it is empty or fails its validator. Each failed iteration prints the red cross-mark explanation, a blank line, and the next prompt before reading again:

  ```bash
  input_service_domain() {
      echo -ne "${CYAN}Service domain (e.g., example.com): ${NC}"
      read SERVICE_DOMAIN
      while [[ -z "$SERVICE_DOMAIN" ]] || ! validate_domain "$SERVICE_DOMAIN"; do
          echo -e "${RED}${CROSS}${NC} Invalid domain! Please enter a valid domain."
          echo
          echo -ne "${CYAN}Service domain: ${NC}"
          read SERVICE_DOMAIN
      done
  }
  ```

- Give a format example in the initial prompt when one helps the user (domain, IPv4, node name, token). For numeric selection, first test `^[0-9]+$`, then the lower and upper bounds; do not perform arithmetic comparisons on an unchecked arbitrary string. See `select_node_to_delete`.
- Plain `read VARIABLE` is used for ordinary single-line prompts. `read -r` is also used; the reference does not mandate one form for every prompt. For literal line-oriented data use `while IFS= read -r line; do ...; done`, as in Cloudflare ranges, JSON rows, and the multiline Secret Key. Use `<<< "$value"` or process substitution `< <(command)` where those loops need data rather than another user prompt.
- For interactive input that needs editing of UTF-8 text or long values, use the Readline prompt pattern in `scripts/bridge-xhttp.sh`. With a supported UTF-8 locale such as `C.UTF-8`, use local `LC_ALL`, `IFS= read -r -e -p`, and `printf -v prompt '\001%b\002%s\001%b\002' "$prompt_color" "$prompt" "$NC"` to mark the color sequences as nonprinting. Trim only leading and trailing whitespace when appropriate, preserve internal spaces, and handle failed reads or EOF. Keep stream and file reads literal.
- For yes/no confirmations, trim leading and trailing whitespace and accept only exact `y` or `Y`. Take the cancellation path for other values. Preserve punctuation and other characters when checking the answer, so values such as `y!` are rejected. Before destructive work, show the selected object and the concrete effect, then ask for confirmation, as `delete_node` does.
- Do not treat the exact reference regexes as a specification of complete domain or IPv4 validity. In particular, `validate_ip` checks dotted numeric shape, not octet limits. Choose validation strength for the actual requested operation without silently changing unrelated validation behavior.

### 5.6 Errors, Exit Status, and Preconditions

- Use the reference's fatal helper when a check must terminate the script:

  ```bash
  error() {
      echo -e "${RED}${CROSS}${NC} $1"
      exit 1
  }
  ```

- Check required privileges and supported environment before starting the selected workflow, following `main` → `check_root` → `check_os`. Include these checks only when the script's operations require them; use the script's actual supported platforms rather than blindly copying installer OS names or its error text.
- Check external commands whose failure determines whether a step succeeded. The repeated form in `install_system_packages` is `if ! command ...; then`, a contextual red failure message, and `return 1`. Operation functions with process-fatal errors may print the failure and `exit 1`, as node integration functions do. Preserve whether an existing function returns to its caller or terminates the process.
- Utility/predicate failure normally returns `1`, success returns `0` or the successful final command status. Use early returns for missing prerequisites and accepted no-op cases. A fatal workflow failure exits `1`; normal menu exit and a cancelled deletion exit `0`. The installer also treats some user aborts as failures, so cancellation status is specific to the workflow.
- If a function has a meaningful extra status, handle it explicitly. For example, `check_domain` uses `2` for user refusal. Capture a needed `$?` immediately, before an `echo` or another command replaces it. With `set -e` active, handle expected nonzero statuses in a conditional construct such as `if ...; then ...; else ...; fi`, capturing the original status at the start of `else`. The reference's separate `check_domain` call followed by `$?` capture can terminate the shell before capture under `set -e`; do not copy that sequence as a general working template.
- Do not assume that printing an error stops execution. Follow the relevant branch with the intended `return`, `exit`, or fallback; emit the normal completion line only on the corresponding success path.
- The reference enables `set -e` at the start of `install_panel`, `install_node`, and `delete_node`, not at file scope. It does not establish `set -u`, `set -o pipefail`, or a trap framework as project requirements. Do not add global strict mode as a formatting change. If using `set -e` in a scenario, account for its effect on subsequent commands in that shell, including explicit nonzero statuses and arithmetic commands.
- `|| true` is used for an intentionally tolerated failure, such as cleanup of an absent rule or a failed pull followed by an actual Compose start check. Preserve that reason and the later decisive check; do not append `|| true` to required steps to make the script appear successful.

### 5.7 External Commands, State Checks, and Repetition

- Call system tools directly in task-specific functions. The reference uses `apt-get`/`dpkg` for packages, `systemctl` for services, `ufw` for firewall rules, and `docker compose` for Compose. Use those forms when working on the same integrations; do not introduce a generic command-execution wrapper merely for style.
- Use `command -v tool >/dev/null 2>&1` for executable availability, `systemctl is-active --quiet` and `is-enabled --quiet` for service state, file tests for paths, and `grep -q` for existence checks. Use `grep -F` for fixed strings and `-x` when a full-line match is required, as cron deduplication does.
- Where repeated execution should preserve an existing resource, check its current state before adding it. Reference examples include existing hosts, server names, certificate files, services, and cron entries. Reuse the existing object or report a skip when appropriate. This does not mean the installer as a whole is proven idempotent.
- Suppress routine verbose output with `> /dev/null 2>&1` (the reference also spells it `>/dev/null 2>&1`). Suppress only stderr with `2>/dev/null` when stdout is still needed for parsing. Keep the script's own progress and failure messages visible.
- When command output is needed to diagnose a failure, redirect it to a log. `docker_compose_up` writes the first command with `>` and appends subsequent output with `>>`; callers display `/tmp/.compose.log` if startup fails. If the detailed diagnostic log is retained, as in `scripts/bridge-xhttp.sh`, display a concise red-cross error with the path to the saved log and one blank line after the message. Keep the low-level diagnostics in the saved file. The exact log pathname is specific to the script.
- Where a workflow requires a working directory, enter it explicitly. Use `cd ... && command` or check `cd` failure before a dependent command. Use `(cd ... && command)` for an isolated directory change when the caller must keep its current directory, as in `cleanup_node_server`.
- For a bounded automatic retry of a network operation or service readiness check, use descriptive local counters (`max_attempts`, `attempt`, and optionally `delay`), an explicit loop, `sleep` between retries, a success return/break, and failure at exhaustion. Show the attempt or retry delay. Reuse the structure of `docker_compose_up` or the node connection check, not their exact counts or timing. Retrying interactive input does not require a delay, as `check_api` demonstrates.
- Apply timeouts/retries to the relevant network operation using tool options, as `curl --max-time` and `wget --timeout/--tries` do. The reference also has open-ended download/readiness loops; neither a universal timeout nor universal infinite retry is established. Do not add sleeps unrelated to an actual wait solely to imitate the installer.
- If whole-session logging is needed, the reference pattern is a dedicated `log_entry()` using `exec > >(tee -a "$LOGFILE") 2>&1` to retain console output and append it to a file. It is conditional on the script needing such logging, not a requirement for every helper script.

### 5.8 HTTP and JSON

- Keep repeated HTTP mechanics in a small API helper, with resource-specific parsing and behavior in the calling functions. Pass the method, URL/path, token, and optional body through positional arguments or the script's existing shared configuration. Send a body only when it is nonempty. See `make_api_request` and `make_panel_api_request`.
- Follow the reference's `curl -s -X "$method" ...` structure, with authorization and JSON content headers where required. Integration-specific headers, forwarded headers, schemes, ports, and authentication remain API requirements, not generic headers to add to every HTTP call.
- Parse structured responses with `jq`: `-r` for a scalar string, `-c` for compact JSON retained for another request, `-e` for a condition checked by the shell, and `// empty` or a suitable explicit fallback for absent optional fields. Test required extracted values for both empty string and `null` where the response may produce either.
- For structured request bodies, use the repeated `jq -n --arg ... --argjson ... '{ ... }'` pattern. Pass strings with `--arg`; use `--argjson` for JSON objects/arrays already held in variables. Use `--arg` for variable-dependent filters too, as in `select(.uuid == $uuid)`. Keep `jq` programs single-quoted so Bash does not expand their `$variables`.
- A nonempty HTTP response alone is not proof of success. Check the expected response shape/field, such as `.response.uuid` or `.response.isDeleted`, and handle API error fields where the integration exposes them. The reference contains less thorough older checks and string-built JSON; those are not a requirement to bypass the repeated `jq` approach in new code.
- Keep request/response work within its operation block: introduction → request-building/sending arrows → response validation → completion or failure. Preserve unrelated response fields when patching configuration, as the server-name and squad updates do.

### 5.9 Generated Files and Persisted Configuration

- Generate a multiline file with `cat > "$file" <<EOF` or `<<EOL`; keep the body readable in its target format. The reference uses `EOF` and `EOL` without a space as well as `<< EOF`; retain nearby spelling. Put the closing delimiter at column one, with no surrounding spaces. Do not indent the generated body merely because the heredoc is inside a Bash function.
- Use an unquoted delimiter when Bash must substitute current values. Use a quoted delimiter, as in `<< 'EOF'` in `configure_tcp_optimizations`, when the content must stay literal. In an expanding heredoc, escape dollar signs that belong to the generated consumer: `\$host` for Nginx, `\${POSTGRES_USER}` for later Compose interpolation, and `\$\${POSTGRES_USER}` to emit Compose's `$${POSTGRES_USER}` form.
- Preserve the target format's own layout: Compose YAML uses two-space service nesting; Nginx and JSON use their own block indentation; `.env` uses `KEY=value`. Shell indentation rules apply to shell code, not to embedded configuration. Comments inside generated files belong to that file's format and may use headings such as `### APP ###`.
- For short structured text, `printf` with a fixed format and separate values is also an established form, as in `save_node_credentials`. Use `>` to write a complete file and `>>` for an intentional addition. Do not turn a complete multiline template into a long series of `echo` calls.
- Persist shell variables as quoted assignments (with `export` where the consuming environment requires it) and load the intended saved configuration using `source`, as the variable-file and credential helpers do. Keep names and paths compatible with their consumers.
- Create required parent directories with `mkdir -p`. For a file dedicated to credentials, the reference's `save_node_credentials` and Cloudflare credential creation explicitly apply `chmod 600`; private certificate keys also use `600`, while public certificate files use `644`. Do not infer that every file written by the installer has one uniform permission policy.
- When editing an existing key in place, target that key rather than rebuilding unrelated settings. The reference uses anchored `sed` replacements, selects a convenient delimiter for paths, and escapes replacement-sensitive characters where needed (`escaped_token`). For cron, check for an existing entry before appending and preserve the rest of the crontab.

### 5.10 Comments and Scope of Abstraction

- Write new source comments in English. Use the uppercase section headings for navigation and short `# ...` comments for configuration groups, constraints, or non-obvious intent. The reference does not use mandatory function docstrings or per-command narration; descriptive function names and progress text carry most of that explanation.
- Preserve relevant upstream comments and documentation links inside generated templates. Do not copy a whole installer's configuration commentary into an unrelated script.
- Keep shared validators, generators, API mechanics, persistence, and scenario orchestration as focused functions, following the existing groups. Do not introduce a common library, class-like namespace, logging framework, configuration system, or extra files solely to enforce this style. Sections 2 and 3 continue to control abstraction and change scope.

### 5.11 Installer-Specific Behavior and Non-Standards

The following describe `install.sh`; they are **not universal requirements** for other shell scripts:

- The panel/node/delete menu, its two `case` stages, and its exact option numbers. Reuse the separation of rendering, input, and execution only where a script actually has an interactive menu.
- Root-only operation, a Debian/Ubuntu allowlist, installing packages and Docker, enabling UFW/security updates, configuring locales or sysctl, and assigning network ports. Include only the preparation required by the requested script.
- `/opt/remnawave`, `/opt/remnanode`, `DIR_REMNAWAVE`, saved variable files, component versions, credentials, certificate renewal schedules, generated Compose services, and startup delays. Shared style does not require creating these resources or duplicating their defaults.
- Cloudflare validation/wildcard issuance, certificate repair, extracting a base domain, camouflage-site randomization, Reality/Xray settings, and creation of specific panel objects. These belong to the corresponding installation features.
- Exactly 8-character usernames, 24-character passwords, selected secret lengths, and particular random-generation pipelines. Use the relevant consumer's requirements rather than treating those lengths as shell style.
- A universal strict-mode/trap policy, mandatory stderr diagnostics, one spelling of every test/expansion, a fixed maximum line length, a complete rollback framework, or guaranteed idempotency. None is consistently established by the reference. Do not turn an isolated occurrence or omission into a mandatory standard.

### 5.12 Review Checklist for Shell Changes

Before completing a shell-script change, check the applicable items below. This checklist applies the conventions above and the verification requirement in section 4; it does not imply an existing automated test pipeline.

- The changed code has the section placement, four-space shell indentation, naming, quoting, and control-flow forms described here. Existing interfaces and unrelated formatting remain intact.
- Read the affected terminal output in display order, including success, failure, retry, skip, and cancellation paths. Check colors/resets, exact symbols, the two spaces before arrows, blank lines, heading hierarchy, and where user input appears.
- When changing an interactive flow, capture the full successful terminal output with sample inputs and mocked external commands. Compare it with the named reference before committing.
- Required input is checked before use, important failures reach the correct return/exit path, and command-substitution callers receive the expected data. Recheck `$?` capture and any affected `set -e` behavior.
- Check heredoc delimiters, target-format indentation, and which variables expand now versus when the generated configuration is consumed. Review persisted names, paths, and relevant file permissions.
- Run Bash syntax validation (`bash -n path/to/script.sh`) when Bash is available. For behavioral validation, use the relevant supported Linux environment and the requested scope; do not execute a provisioning or deletion workflow on a real server merely for a style check. State clearly when only static checks were possible.
- Review the final diff: each change serves the request, and installer-specific operations have not been added solely for stylistic consistency.

---

## Git workflow

* After implementing each significant feature, state the branch and commit name **in English**
* Format: `Branch: feature/feature-name` / `Commit: Add feature name`
* Branch prefixes: `feature/`, `fix/`, `refactor/`, `docs/`
* Commits: English only, imperative mood (**Add, Fix, Update, Refactor, Remove**), no `Co-Authored-By`
* Push after every commit to the current branch
* **Never push directly to `main` or `dev`** — only the user pushes there
* Before pushing: always ask whether to push to a new branch or an existing one; new branches are created from `dev`
* **Never commit or push CLAUDE.md**

### Мердж

Команды слияния ветки в `dev`/`main` и её удаления писать **ТОЛЬКО** в этом формате — без `--no-ff`, без своих `-m`, без лишних флагов. `--no-edit` на `main` обязателен (там создаётся merge-коммит), на `dev` его нет (мердж идёт fast-forward):

```bash
git checkout dev
git pull
git merge <ветка>
git push origin dev

git checkout main
git pull
git merge <ветка> --no-edit
git push origin main

git branch -d <ветка>
git push origin --delete <ветка>
```
