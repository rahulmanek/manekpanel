#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
#  ManekPanel (by iDevelop Pro · Rahul Manek) — Production Idempotent Installer (Ubuntu 22.04+/Debian 12+)
#
#  Provisions:
#    - System packages, PHP-FPM runtime, dedicated unprivileged users & FHS perms
#    - PostgreSQL 14+ (superuser root role + manekpanel DB/role + extensions) & MariaDB
#    - Isolated /etc/manekpanel/{manekpanel,agent,sftp,stalwart,install}.env files (0600)
#    - Stalwart Mail Server v1.x (RocksDB + JMAP listeners, tracer, MTA hook)
#    - ManekPanel Go daemons (manekpanel-api, manekpanel-agent, manekpanel-sftp, manekpanel CLI)
#    - Nginx reverse proxy (blocking external /internal/, unbuffered SSE/WS) + TLS
#    - Public landing page (/) and admin panel (/manekpanel by default)
#    - Bulwark Lite static JMAP webmail (/mail/)
#    - Fail2ban (sshd + stalwart) & nftables anti-lockout firewall
#    - End-to-end verification (manekpanel doctor + HTTP/JMAP/port assertions)
# ==============================================================================

SCRIPT_PATH="${BASH_SOURCE[0]:-$0}"
REPO_ROOT="$(cd "$(dirname "${SCRIPT_PATH}")/.." 2>/dev/null && pwd || pwd)"
ENV_DIR="/etc/manekpanel"
CERTS_DIR="/etc/manekpanel/certs"
WEB_ROOT="/var/www"
ACME_WEBROOT="/var/www/_acme"
BULWARK_ROOT="/var/www/bulwark-webmail"
WEBMAIL_DEST="${BULWARK_ROOT}/mail"
STALWART_CONF_DIR="/etc/stalwart-mail"
STALWART_DATA_DIR="/var/lib/stalwart-mail/data"
STALWART_INIT_MARKER="${STALWART_DATA_DIR}/.panel-stalwart-initialized"
STALWART_LOG_DIR="/var/log/stalwart"
SFTP_STATE_DIR="/var/lib/manekpanel-sftp"
QUARANTINE_DIR="/var/lib/manekpanel/quarantine"

# ------------------------------------------------------------------------------
# Verified Release Bill of Materials (ManekPanel v1.0.0)
# Pin exact tested upstream versions; bump deliberately per ManekPanel release.
# ------------------------------------------------------------------------------
MANEKPANEL_RELEASE="1.0.0"
STALWART_VERSION="${STALWART_VERSION:-v1.3.0}"
BULWARK_TAG="${BULWARK_TAG:-1.22.2}"
GO_VERSION="${GO_VERSION:-go1.27.5}"
NODE_VERSION="${NODE_VERSION:-v26.15.0}"
PNPM_VERSION="${PNPM_VERSION:-12.29.0}"

PANEL_HOSTNAME=""
ADMIN_EMAIL=""
ADMIN_PASSWORD=""
DB_PASS_ARG=""
PANEL_BRAND_NAME=""
DEFAULT_DKIM_SELECTOR=""
PANEL_BASE_PATH=""
REPO_URL=""
REPO_BRANCH="main"
FAVICON_SVG_PATH=""
LOGO_LIGHT_SVG_PATH=""
LOGO_DARK_SVG_PATH=""
NO_SSL=0
STRICT_SSL=0
SKIP_WEBMAIL=0
REQUIRE_WEBMAIL=0
SKIP_FIREWALL=0
SKIP_PHP=0
BUILD_FROM_SOURCE=0
UPDATE_CHANNEL="stable"
NON_INTERACTIVE=0
SOURCE_REFRESHED=0

SET_HOSTNAME=0
SET_EMAIL=0
SET_BRAND=0
SET_DKIM_SEL=0
SET_PANEL_PATH=0
SET_ADMIN_PASS=0
SET_SSL=0
SET_PHP=0
SET_WEBMAIL=0
SET_FIREWALL=0

SW_ARCH=""
NODE_ARCH=""
GO_ARCH=""
SSH_PORT="22"
BIND_WILDCARD="[::]"
ROLLBACK_DIR=""
INSTALL_DONE=0
STALWART_RECOVERY_ACTIVE=0
ADMIN_CREATED_NOW=0
SSL_MODE_RESULT="selfsigned"

PANEL_MASTER_KEY=""
PANEL_HOOK_SECRET=""
PANEL_DB_PASS=""
STALWART_ADMIN_PASS=""
STALWART_ADMIN_KEY=""
PANEL_DATABASE_URL=""

INSTALL_LOG="/var/log/manekpanel-install.log"
INSTALL_START_EPOCH="$(date +%s)"
PUBLIC_IPV4=""
PUBLIC_IPV6=""
DETECTED_PTR=""
TOTAL_STAGES=9
CURRENT_STAGE=0
SPINNER_PID=""
CURSOR_HIDDEN=0
FAILED_LOG_SHOWN=0
UI_TTY=0
UI_COLOR=0
UI_INTERACTIVE=0

C_GOLD=""
C_AMBER=""
C_ORANGE=""
C_GREEN=""
C_RED=""
C_CYAN=""
C_DIM=""
C_WHITE=""
C_BOLD=""
C_RST=""

# ------------------------------------------------------------------------------
# Terminal output helpers (256-color support, no external dependencies)
# ------------------------------------------------------------------------------
ui_init() {
  UI_TTY=0
  UI_COLOR=0
  UI_INTERACTIVE=0
  if [[ -t 1 ]]; then
    UI_TTY=1
  fi
  if [[ -t 0 && -t 1 && "${NON_INTERACTIVE}" -eq 0 ]]; then
    UI_INTERACTIVE=1
  fi
  if [[ "${UI_TTY}" -eq 1 && -z "${NO_COLOR:-}" && "${TERM:-dumb}" != "dumb" ]]; then
    UI_COLOR=1
    C_GOLD=$'\033[38;5;220m'
    C_AMBER=$'\033[38;5;214m'
    C_ORANGE=$'\033[38;5;208m'
    C_GREEN=$'\033[38;5;42m'
    C_RED=$'\033[38;5;196m'
    C_CYAN=$'\033[38;5;39m'
    C_DIM=$'\033[38;5;244m'
    C_WHITE=$'\033[38;5;255m'
    C_BOLD=$'\033[1m'
    C_RST=$'\033[0m'
  fi
}

ui_init_log() {
  mkdir -p /var/log
  : > "${INSTALL_LOG}" 2>/dev/null || INSTALL_LOG="/var/tmp/manekpanel-install.log"
  touch "${INSTALL_LOG}"
  chmod 0600 "${INSTALL_LOG}"
  printf '=== ManekPanel v%s install started at %s ===\n' "${MANEKPANEL_RELEASE}" "$(date -Is)" >> "${INSTALL_LOG}"
}

restore_tty() {
  if [[ -n "${SPINNER_PID}" ]]; then
    kill "${SPINNER_PID}" >/dev/null 2>&1 || true
    wait "${SPINNER_PID}" 2>/dev/null || true
    SPINNER_PID=""
  fi
  if [[ "${CURSOR_HIDDEN}" -eq 1 && -t 1 ]]; then
    printf '\033[?25h'
  fi
  CURSOR_HIDDEN=0
}

log()  { printf '%s[INFO]%s %s\n' "${C_CYAN}" "${C_RST}" "$*"; }
ok()   { printf '%s[OK]%s   %s\n' "${C_GREEN}" "${C_RST}" "$*"; }
warn() { printf '%s[WARN]%s %s\n' "${C_AMBER}" "${C_RST}" "$*" >&2; }
err()  { printf '%s[ERR]%s  %s\n' "${C_RED}" "${C_RST}" "$*" >&2; }
die()  { restore_tty; err "$*"; exit 1; }

ui_splash_banner() {
  [[ "${NON_INTERACTIVE}" -eq 0 || "${UI_TTY}" -eq 1 ]] || return 0
  if [[ "${UI_TTY}" -eq 1 ]]; then
    printf '\n'
  fi
  printf '%s' "${C_GOLD}${C_BOLD}"
  cat << 'EOF'
  ███╗   ███╗ █████╗ ███╗   ██╗███████╗██╗  ██╗██████╗  █████╗ ███╗   ██╗███████╗██╗
  ████╗ ████║██╔══██╗████╗  ██║██╔════╝██║ ██╔╝██╔══██╗██╔══██╗████╗  ██║██╔════╝██║
  ██╔████╔██║███████║██╔██╗ ██║█████╗  █████╔╝ ██████╔╝███████║██╔██╗ ██║█████╗  ██║
  ██║╚██╔╝██║██╔══██║██║╚██╗██║██╔══╝  ██╔═██╗ ██╔═══╝ ██╔══██║██║╚██╗██║██╔══╝  ██║
  ██║ ╚═╝ ██║██║  ██║██║ ╚████║███████╗██║  ██╗██║     ██║  ██║██║ ╚████║███████╗███████╗
  ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝  ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
EOF
  printf '%s' "${C_RST}"
  printf '  %sManekPanel v%s%s %s— Mail & Web Hosting Panel (by iDevelop Pro / Rahul Manek)%s\n\n' \
    "${C_AMBER}${C_BOLD}" "${MANEKPANEL_RELEASE}" "${C_RST}" "${C_DIM}" "${C_RST}"
}

ui_box_top() {
  local title="$1"
  local pad=$((72 - ${#title}))
  [[ ${pad} -lt 1 ]] && pad=1
  local line=""
  local i=0
  while [[ ${i} -lt ${pad} ]]; do
    line="${line}─"
    i=$((i + 1))
  done
  printf '%s┌─ %s%s %s%s┐%s\n' "${C_GOLD}" "${C_BOLD}${C_WHITE}" "${title}" "${C_GOLD}" "${line}" "${C_RST}"
}

ui_box_kv() {
  local k="$1"
  local v="$2"
  local badge_col="${3:-$C_WHITE}"
  printf '%s│%s  %s%-18s%s %s%-54s%s%s│%s\n' \
    "${C_GOLD}" "${C_RST}" "${C_DIM}" "${k}" "${C_RST}" "${badge_col}" "${v:0:54}" "${C_RST}" "${C_GOLD}" "${C_RST}"
}

ui_box_bottom() {
  printf '%s└───────────────────────────────────────────────────────────────────────────┘%s\n' "${C_GOLD}" "${C_RST}"
}

ui_stage() {
  CURRENT_STAGE="$1"
  local title="$2"
  local pct=$(( (CURRENT_STAGE * 100) / TOTAL_STAGES ))
  local filled=$(( (CURRENT_STAGE * 20) / TOTAL_STAGES ))
  local empty=$((20 - filled))
  local bar="" f=0 e=0
  while [[ ${f} -lt ${filled} ]]; do bar="${bar}█"; f=$((f + 1)); done
  while [[ ${e} -lt ${empty} ]]; do bar="${bar}░"; e=$((e + 1)); done
  local elapsed=$(( $(date +%s) - INSTALL_START_EPOCH ))
  local mm=$((elapsed / 60))
  local ss=$((elapsed % 60))
  printf '\n%s[%d/%d]%s %s[%s]%s %s%3d%%%s %s· %02d:%02d%s  %s%s%s\n' \
    "${C_GOLD}${C_BOLD}" "${CURRENT_STAGE}" "${TOTAL_STAGES}" "${C_RST}" \
    "${C_AMBER}" "${bar}" "${C_RST}" \
    "${C_GOLD}" "${pct}" "${C_RST}" \
    "${C_DIM}" "${mm}" "${ss}" "${C_RST}" \
    "${C_BOLD}${C_WHITE}" "${title}" "${C_RST}"
}

ui_show_log_tail() {
  local title="${1:-Installer Log Tail}"
  [[ -s "${INSTALL_LOG}" ]] || return 0
  FAILED_LOG_SHOWN=1
  local pad=$((70 - ${#title}))
  [[ ${pad} -lt 1 ]] && pad=1
  local line="" i=0
  while [[ ${i} -lt ${pad} ]]; do line="${line}─"; i=$((i + 1)); done
  printf '\n%s┌─ ✗ %s %s┐%s\n' "${C_RED}${C_BOLD}" "${title:0:68}" "${line}" "${C_RST}" >&2
  local raw_line
  while IFS= read -r raw_line; do
    printf '%s│%s %s\n' "${C_RED}" "${C_RST}" "${raw_line:0:110}" >&2
  done < <(tail -n 22 "${INSTALL_LOG}" | tr '\r' '\n' | sed -E 's/\x1b\[[0-9;]*[a-zA-Z]//g')
  printf '%s└───────────────────────────────────────────────────────────────────────────┘%s\n' "${C_RED}" "${C_RST}" >&2
}

_ui_exec_logged() {
  local show_fail_box="$1"
  local label="$2"
  shift 2

  local was_e=0
  [[ $- == *e* ]] && was_e=1

  local t_start t_end dt rc=0
  t_start="$(date +%s)"
  printf '\n>>> [%s] %s\n' "$(date -Is)" "${label}" >> "${INSTALL_LOG}"

  if [[ "${UI_TTY}" -eq 0 ]]; then
    set +e
    "$@" >>"${INSTALL_LOG}" 2>&1
    rc=$?
    [[ ${was_e} -eq 1 ]] && set -e
    t_end="$(date +%s)"
    dt=$((t_end - t_start))
    if [[ ${rc} -eq 0 ]]; then
      printf '  [OK] %s (%ds)\n' "${label}" "${dt}"
    elif [[ "${show_fail_box}" -eq 1 ]]; then
      printf '  [FAIL] %s (exit %d)\n' "${label}" "${rc}" >&2
      ui_show_log_tail "${label} failed"
    fi
    return "${rc}"
  fi

  set +e
  "$@" >>"${INSTALL_LOG}" 2>&1 &
  local cmd_pid=$!

  printf '\033[?25l'
  CURSOR_HIDDEN=1
  local frames=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
  local fi=0
  local snippet=""
  while kill -0 "${cmd_pid}" 2>/dev/null; do
    local now dt_live frame
    now="$(date +%s)"
    dt_live=$((now - t_start))
    frame="${frames[${fi}]}"
    fi=$(( (fi + 1) % 10 ))
    snippet="$(tail -n 12 "${INSTALL_LOG}" 2>/dev/null | tr '\r' '\n' | sed -E 's/\x1b\[[0-9;]*[a-zA-Z]//g' | awk 'NF && $0 !~ /^>>>/ {line=$0} END{gsub(/[[:space:]]+/, " ", line); sub(/^ /, "", line); print substr(line, 1, 44)}' || true)"
    printf '\r\033[2K  %s%s%s %s%s%s %s(%ds)%s' \
      "${C_GOLD}" "${frame}" "${C_RST}" \
      "${C_WHITE}" "${label}" "${C_RST}" \
      "${C_DIM}" "${dt_live}" "${C_RST}"
    if [[ -n "${snippet}" ]]; then
      printf ' %s▸ %s%s' "${C_DIM}" "${snippet}" "${C_RST}"
    fi
    sleep 0.15
  done

  wait "${cmd_pid}" 2>/dev/null
  rc=$?
  restore_tty
  [[ ${was_e} -eq 1 ]] && set -e
  t_end="$(date +%s)"
  dt=$((t_end - t_start))

  printf '\r\033[2K'
  if [[ ${rc} -eq 0 ]]; then
    printf '  %s✓%s %s %s(%ds)%s\n' "${C_GREEN}${C_BOLD}" "${C_RST}" "${label}" "${C_DIM}" "${dt}" "${C_RST}"
  else
    if [[ "${show_fail_box}" -eq 1 ]]; then
      printf '  %s✗%s %s %s(exit %d · %ds)%s\n' "${C_RED}${C_BOLD}" "${C_RST}" "${label}" "${C_RED}" "${rc}" "${dt}" "${C_RST}" >&2
      ui_show_log_tail "${label} failed"
    else
      printf '  %s!%s %s %s(needs fallback · %ds)%s\n' "${C_AMBER}${C_BOLD}" "${C_RST}" "${label}" "${C_DIM}" "${dt}" "${C_RST}"
    fi
  fi
  return "${rc}"
}

ui_run_cmd() {
  _ui_exec_logged 1 "$@"
}

ui_try_cmd() {
  _ui_exec_logged 0 "$@"
}

ui_select_menu() {
  local title="$1"
  local out_var="$2"
  shift 2
  local opts=("$@")
  local count=${#opts[@]}
  local selected=0
  local lines=$((count + 4))

  printf '\033[?25l'
  CURSOR_HIDDEN=1
  local first=1
  while true; do
    if [[ "${first}" -eq 0 ]]; then
      printf '\033[%dA' "${lines}"
    fi
    first=0
    local pad=$((72 - ${#title}))
    [[ ${pad} -lt 1 ]] && pad=1
    local tbar="" p=0
    while [[ ${p} -lt ${pad} ]]; do tbar="${tbar}─"; p=$((p + 1)); done
    printf '\r\033[2K%s┌─ %s%s %s%s┐%s\n' \
      "${C_GOLD}" "${C_BOLD}${C_WHITE}" "${title}" "${C_GOLD}" "${tbar}" "${C_RST}"
    local i=0
    while [[ ${i} -lt ${count} ]]; do
      if [[ ${i} -eq ${selected} ]]; then
        printf '\r\033[2K%s│%s  %s❯%s %s%-71s%s%s│%s\n' \
          "${C_GOLD}" "${C_RST}" "${C_GOLD}${C_BOLD}" "${C_RST}" \
          "${C_BOLD}${C_GOLD}" "${opts[${i}]:0:71}" "${C_RST}" "${C_GOLD}" "${C_RST}"
      else
        printf '\r\033[2K%s│%s    %s%-71s%s%s│%s\n' \
          "${C_GOLD}" "${C_RST}" "${C_DIM}" "${opts[${i}]:0:71}" "${C_RST}" "${C_GOLD}" "${C_RST}"
      fi
      i=$((i + 1))
    done
    printf '\r\033[2K%s├───────────────────────────────────────────────────────────────────────────┤%s\n' "${C_GOLD}" "${C_RST}"
    printf '\r\033[2K%s│%s  %s%-73s%s%s│%s\n' \
      "${C_GOLD}" "${C_RST}" "${C_DIM}" "↑/↓ Move   1-${count} Quick Pick   Enter Confirm" "${C_RST}" "${C_GOLD}" "${C_RST}"
    printf '\r\033[2K%s└───────────────────────────────────────────────────────────────────────────┘%s\n' "${C_GOLD}" "${C_RST}"

    local key="" rest=""
    IFS= read -rsn1 key || break
    if [[ "${key}" == $'\x1b' ]]; then
      IFS= read -rsn2 -t 0.1 rest || rest=""
      key="${key}${rest}"
    fi
    case "${key}" in
      $'\x1b[A'|$'\x1bOA'|k|K)
        if [[ ${selected} -gt 0 ]]; then selected=$((selected - 1)); else selected=$((count - 1)); fi
        ;;
      $'\x1b[B'|$'\x1bOB'|j|J)
        if [[ ${selected} -lt $((count - 1)) ]]; then selected=$((selected + 1)); else selected=0; fi
        ;;
      [1-9])
        local num=$((key - 1))
        if [[ ${num} -ge 0 && ${num} -lt ${count} ]]; then
          selected=${num}
        fi
        ;;
      ""|$'\n'|$'\r')
        break
        ;;
    esac
  done
  restore_tty
  printf -v "${out_var}" '%s' "${selected}"
}

ui_checklist_menu() {
  local title="$1"
  local -n _labels_ref="$2"
  local -n _states_ref="$3"
  local count=${#_labels_ref[@]}
  local cursor=0
  local lines=$((count + 4))

  printf '\033[?25l'
  CURSOR_HIDDEN=1
  local first=1
  while true; do
    if [[ "${first}" -eq 0 ]]; then
      printf '\033[%dA' "${lines}"
    fi
    first=0
    local pad=$((72 - ${#title}))
    [[ ${pad} -lt 1 ]] && pad=1
    local tbar="" p=0
    while [[ ${p} -lt ${pad} ]]; do tbar="${tbar}─"; p=$((p + 1)); done
    printf '\r\033[2K%s┌─ %s%s %s%s┐%s\n' \
      "${C_GOLD}" "${C_BOLD}${C_WHITE}" "${title}" "${C_GOLD}" "${tbar}" "${C_RST}"
    local i=0
    while [[ ${i} -lt ${count} ]]; do
      local mark="${C_DIM}[ ]${C_RST}"
      if [[ "${_states_ref[${i}]}" -eq 1 ]]; then
        mark="${C_GREEN}${C_BOLD}[✓]${C_RST}"
      fi
      if [[ ${i} -eq ${cursor} ]]; then
        printf '\r\033[2K%s│%s  %s❯%s %s %s%-67s%s%s│%s\n' \
          "${C_GOLD}" "${C_RST}" "${C_GOLD}${C_BOLD}" "${C_RST}" "${mark}" \
          "${C_BOLD}${C_WHITE}" "${_labels_ref[${i}]:0:67}" "${C_RST}" "${C_GOLD}" "${C_RST}"
      else
        printf '\r\033[2K%s│%s    %s %s%-67s%s%s│%s\n' \
          "${C_GOLD}" "${C_RST}" "${mark}" "${C_DIM}" "${_labels_ref[${i}]:0:67}" "${C_RST}" "${C_GOLD}" "${C_RST}"
      fi
      i=$((i + 1))
    done
    printf '\r\033[2K%s├───────────────────────────────────────────────────────────────────────────┤%s\n' "${C_GOLD}" "${C_RST}"
    printf '\r\033[2K%s│%s  %s%-73s%s%s│%s\n' \
      "${C_GOLD}" "${C_RST}" "${C_DIM}" "↑/↓ Move   Space Toggle   Enter Continue" "${C_RST}" "${C_GOLD}" "${C_RST}"
    printf '\r\033[2K%s└───────────────────────────────────────────────────────────────────────────┘%s\n' "${C_GOLD}" "${C_RST}"

    local key="" rest=""
    IFS= read -rsn1 key || break
    if [[ "${key}" == $'\x1b' ]]; then
      IFS= read -rsn2 -t 0.1 rest || rest=""
      key="${key}${rest}"
    fi
    case "${key}" in
      $'\x1b[A'|$'\x1bOA'|k|K)
        if [[ ${cursor} -gt 0 ]]; then cursor=$((cursor - 1)); else cursor=$((count - 1)); fi
        ;;
      $'\x1b[B'|$'\x1bOB'|j|J)
        if [[ ${cursor} -lt $((count - 1)) ]]; then cursor=$((cursor + 1)); else cursor=0; fi
        ;;
      " "|y|Y|n|N)
        if [[ "${_states_ref[${cursor}]}" -eq 1 ]]; then _states_ref[${cursor}]=0; else _states_ref[${cursor}]=1; fi
        ;;
      ""|$'\n'|$'\r')
        break
        ;;
    esac
  done
  restore_tty
}

usage() {
  cat << 'EOF'
Usage: sudo bash deploy/install.sh [OPTIONS]

Options:
  --hostname <fqdn>         Panel & mail primary FQDN (e.g. post.example.com)
  --email <email>           Admin / Let's Encrypt notification email
  --admin-email <email>     Alias for --email
  --admin-password <pass>   Initial panel owner password (auto-generated if omitted)
  --brand <name>            Panel & Webmail brand name (default: "ManekPanel")
  --panel-path <slug>       Admin panel URL path (default: "/manekpanel")
  --dkim-selector <sel>     Default DKIM DNS selector (default: "manekpanel")
  --repo-url <url>          Git repo or .tar.gz URL if running install.sh standalone
  --repo-branch <branch>    Branch to clone when --repo-url is a git repo (default: main)
  --favicon <file.svg>      Optional custom Favicon SVG file path (< 128 KB)
  --logo-light <file.svg>   Optional custom Light-background Logo SVG file path
  --logo-dark <file.svg>    Optional custom Dark-background Logo SVG file path
  --db-pass <pass>          Set or update the PostgreSQL 'manekpanel' password
  --stalwart-version <tag>  Stalwart release tag (default: v1.3.0)
  --bulwark-tag <tag>       Bulwark Webmail git tag (default: 1.22.2)
  --no-ssl                  Skip Let's Encrypt HTTP-01 and issue self-signed HTTPS cert
  --strict-ssl              Fail installation if Let's Encrypt HTTP-01 fails
  --skip-php                Skip installing distro PHP-FPM package
  --skip-webmail            Skip Bulwark Lite static webmail build/deployment
  --require-webmail         Fail if Bulwark Webmail cannot be built/deployed
  --skip-firewall           Skip installing/applying nftables rules
  --build-from-source       Force compiling Go & frontend even if ./bin/* exist
  --channel <stable|edge>   Default release update channel (default: stable)
  -y, --non-interactive     Do not prompt for missing values (fail instead)
  -h, --help                Show this help text
EOF
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --hostname)
        [[ $# -ge 2 ]] || die "--hostname requires a value"
        PANEL_HOSTNAME="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]' | sed 's/\.$//')"
        SET_HOSTNAME=1
        shift 2
        ;;
      --email|--admin-email)
        [[ $# -ge 2 ]] || die "$1 requires a value"
        ADMIN_EMAIL="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
        SET_EMAIL=1
        shift 2
        ;;
      --admin-password)
        [[ $# -ge 2 ]] || die "--admin-password requires a value"
        ADMIN_PASSWORD="$2"
        SET_ADMIN_PASS=1
        shift 2
        ;;
      --brand)
        [[ $# -ge 2 ]] || die "--brand requires a value"
        PANEL_BRAND_NAME="$2"
        SET_BRAND=1
        shift 2
        ;;
      --panel-path)
        [[ $# -ge 2 ]] || die "--panel-path requires a value"
        PANEL_BASE_PATH="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]' | sed 's:/*$::')"
        [[ "${PANEL_BASE_PATH}" == /* ]] || PANEL_BASE_PATH="/${PANEL_BASE_PATH}"
        SET_PANEL_PATH=1
        shift 2
        ;;
      --repo-url)
        [[ $# -ge 2 ]] || die "--repo-url requires a URL"
        REPO_URL="$2"
        shift 2
        ;;
      --repo-branch)
        [[ $# -ge 2 ]] || die "--repo-branch requires a branch name"
        REPO_BRANCH="$2"
        shift 2
        ;;
      --dkim-selector)
        [[ $# -ge 2 ]] || die "--dkim-selector requires a value"
        DEFAULT_DKIM_SELECTOR="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
        SET_DKIM_SEL=1
        shift 2
        ;;
      --favicon)
        [[ $# -ge 2 ]] || die "--favicon requires a file path"
        FAVICON_SVG_PATH="$2"
        shift 2
        ;;
      --logo-light)
        [[ $# -ge 2 ]] || die "--logo-light requires a file path"
        LOGO_LIGHT_SVG_PATH="$2"
        shift 2
        ;;
      --logo-dark)
        [[ $# -ge 2 ]] || die "--logo-dark requires a file path"
        LOGO_DARK_SVG_PATH="$2"
        shift 2
        ;;
      --db-pass)
        [[ $# -ge 2 ]] || die "--db-pass requires a value"
        DB_PASS_ARG="$2"
        shift 2
        ;;
      --stalwart-version)
        [[ $# -ge 2 ]] || die "--stalwart-version requires a value"
        STALWART_VERSION="$2"
        shift 2
        ;;
      --bulwark-tag)
        [[ $# -ge 2 ]] || die "--bulwark-tag requires a value"
        BULWARK_TAG="$2"
        shift 2
        ;;
      --no-ssl)
        NO_SSL=1
        SET_SSL=1
        shift
        ;;
      --strict-ssl)
        STRICT_SSL=1
        SET_SSL=1
        shift
        ;;
      --skip-php)
        SKIP_PHP=1
        SET_PHP=1
        shift
        ;;
      --skip-webmail)
        SKIP_WEBMAIL=1
        SET_WEBMAIL=1
        shift
        ;;
      --require-webmail)
        REQUIRE_WEBMAIL=1
        SET_WEBMAIL=1
        shift
        ;;
      --skip-firewall)
        SKIP_FIREWALL=1
        SET_FIREWALL=1
        shift
        ;;
      --build-from-source)
        BUILD_FROM_SOURCE=1
        shift
        ;;
      --channel)
        [[ $# -ge 2 ]] || die "--channel requires stable or edge"
        case "$2" in
          stable|edge) UPDATE_CHANNEL="$2" ;;
          *) die "Invalid --channel '$2'. Expected 'stable' or 'edge'." ;;
        esac
        shift 2
        ;;
      -y|--yes|--non-interactive)
        NON_INTERACTIVE=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "Unknown argument: $1 (see --help)"
        ;;
    esac
  done
}

# ------------------------------------------------------------------------------
# Rollback & Cleanup Safety
# ------------------------------------------------------------------------------
strip_stalwart_recovery_env() {
  local env_file="${ENV_DIR}/stalwart.env"
  [[ -f "${env_file}" ]] || return 0
  local tmp_file
  tmp_file="$(mktemp)"
  grep -v -E '^STALWART_RECOVERY_(MODE|MODE_BIND|MODE_PORT|ADMIN)=' "${env_file}" > "${tmp_file}" || true
  chmod 0600 "${tmp_file}"
  mv "${tmp_file}" "${env_file}"
  if id -u stalwart-mail >/dev/null 2>&1; then
    chown stalwart-mail:stalwart-mail "${env_file}"
  fi
  STALWART_RECOVERY_ACTIVE=0
}

snapshot_existing_configs() {
  ROLLBACK_DIR="/var/backups/manekpanel/install-$(date +%Y%m%d-%H%M%S)"
  mkdir -p "${ROLLBACK_DIR}/env" "${ROLLBACK_DIR}/nginx" "${ROLLBACK_DIR}/nftables"
  chmod 0700 /var/backups/manekpanel "${ROLLBACK_DIR}"

  local f
  for f in manekpanel.env agent.env sftp.env stalwart.env install.env; do
    if [[ -f "${ENV_DIR}/${f}" ]]; then
      cp -a "${ENV_DIR}/${f}" "${ROLLBACK_DIR}/env/${f}"
    fi
  done
  if [[ -f /etc/nginx/sites-available/manekpanel.conf ]]; then
    cp -a /etc/nginx/sites-available/manekpanel.conf "${ROLLBACK_DIR}/nginx/manekpanel.conf"
  fi
  if [[ -f /etc/nftables.d/manekpanel.nft ]]; then
    cp -a /etc/nftables.d/manekpanel.nft "${ROLLBACK_DIR}/nftables/manekpanel.nft"
  fi
}

on_error() {
  local exit_code="$1"
  local line_no="$2"
  restore_tty
  err "Installation aborted unexpectedly at line ${line_no} (exit status ${exit_code})."
  if [[ "${FAILED_LOG_SHOWN}" -eq 0 ]]; then
    ui_show_log_tail "Failure Diagnostics (${INSTALL_LOG})"
  fi
  if [[ "${STALWART_RECOVERY_ACTIVE}" -eq 1 ]]; then
    warn "Disabling temporary Stalwart recovery credentials..."
    strip_stalwart_recovery_env || true
    systemctl restart stalwart-mail >/dev/null 2>&1 || true
  fi
  if [[ -n "${ROLLBACK_DIR}" && -d "${ROLLBACK_DIR}" ]]; then
    warn "Restoring prior configuration files from ${ROLLBACK_DIR} (user mail & DB data untouched)..."
    local f
    for f in manekpanel.env agent.env sftp.env stalwart.env install.env; do
      if [[ -f "${ROLLBACK_DIR}/env/${f}" ]]; then
        cp -a "${ROLLBACK_DIR}/env/${f}" "${ENV_DIR}/${f}"
      fi
    done
    if [[ -f "${ROLLBACK_DIR}/nginx/manekpanel.conf" ]]; then
      cp -a "${ROLLBACK_DIR}/nginx/manekpanel.conf" /etc/nginx/sites-available/manekpanel.conf
      nginx -t >/dev/null 2>&1 && systemctl reload nginx >/dev/null 2>&1 || true
    fi
    if [[ -f "${ROLLBACK_DIR}/nftables/manekpanel.nft" ]]; then
      cp -a "${ROLLBACK_DIR}/nftables/manekpanel.nft" /etc/nftables.d/manekpanel.nft
      nft -f /etc/nftables.d/manekpanel.nft >/dev/null 2>&1 || true
    fi
  fi
  err "Full installer log : ${INSTALL_LOG}"
  err "Service logs       : journalctl -u manekpanel-api -u manekpanel-agent -u stalwart-mail -u manekpanel-sftp -n 80 --no-pager"
  exit "${exit_code}"
}

on_signal() {
  restore_tty
  warn "Interrupted by user."
  exit 130
}

cleanup() {
  restore_tty
  if [[ "${INSTALL_DONE}" -eq 1 ]]; then
    return 0
  fi
}

trap 'on_error $? $LINENO' ERR
trap 'on_signal' INT TERM
trap 'cleanup' EXIT

# ------------------------------------------------------------------------------
# Generic Helpers
# ------------------------------------------------------------------------------
read_env_var() {
  local file="$1"
  local key="$2"
  [[ -f "${file}" ]] || return 0
  awk -v k="${key}" '
    BEGIN { FS="=" }
    /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
    {
      line = $0
      sub(/^[[:space:]]+/, "", line)
      idx = index(line, "=")
      if (idx == 0) next
      name = substr(line, 1, idx - 1)
      sub(/[[:space:]]+$/, "", name)
      if (name == k) {
        val = substr(line, idx + 1)
        sub(/^[[:space:]]+/, "", val)
        sub(/[[:space:]]+$/, "", val)
        if ((val ~ /^".*"$/) || (val ~ /^'\''.*'\''$/)) {
          val = substr(val, 2, length(val) - 2)
        }
        print val
        exit
      }
    }
  ' "${file}"
}

extract_custom_env_lines() {
  local old_file="$1"
  local exclude_regex="$2"
  [[ -f "${old_file}" ]] || return 0
  awk -v excl="${exclude_regex}" '
    /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
    {
      line = $0
      sub(/^[[:space:]]+/, "", line)
      idx = index(line, "=")
      if (idx == 0) next
      name = substr(line, 1, idx - 1)
      gsub(/[[:space:]]/, "", name)
      if (name !~ excl) {
        print line
      }
    }
  ' "${old_file}"
}

write_atomic_env() {
  local dest="$1"
  local owner="$2"
  local content="$3"
  local tmp_file
  tmp_file="$(mktemp "${dest}.tmp.XXXXXX")"
  printf '%s' "${content}" > "${tmp_file}"
  chmod 0600 "${tmp_file}"
  chown "${owner}" "${tmp_file}"
  mv "${tmp_file}" "${dest}"
}

render_template() {
  local src="$1"
  local dest="$2"
  local key="$3"
  local val="$4"
  shift 4
  local content
  content="$(cat "${src}")"
  content="${content//\{\{${key}\}\}/${val}}"
  while [[ $# -ge 2 ]]; do
    key="$1"
    val="$2"
    shift 2
    content="${content//\{\{${key}\}\}/${val}}"
  done
  local tmp_file
  tmp_file="$(mktemp "${dest}.tmp.XXXXXX")"
  printf '%s' "${content}" > "${tmp_file}"
  if [[ "${content}" != *$'\n' ]]; then
    printf '\n' >> "${tmp_file}"
  fi
  chmod 0644 "${tmp_file}"
  mv "${tmp_file}" "${dest}"
}

is_valid_fqdn() {
  local h="$1"
  [[ "${h}" != "localhost" && "${h}" != *.localdomain && "${h}" != *.local ]] || return 1
  [[ "${h}" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]] || return 1
  return 0
}

is_valid_email() {
  local e="$1"
  [[ "${e}" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]]
}

is_valid_dkim_selector() {
  local s="$1"
  [[ "${s}" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]
}

is_valid_panel_path() {
  local p="$1"
  [[ "${p}" =~ ^/[a-z0-9][a-z0-9_-]{1,31}$ ]] || return 1
  case "${p}" in
    /api|/internal|/webhooks|/mail|/webmail|/jmap|/dav|/auth|/docs|/openapi|/metrics|/assets|/branding|/autodiscover)
      return 1
      ;;
  esac
  return 0
}

ensure_source_tree() {
  if { [[ -f "${REPO_ROOT}/go.work" ]] || [[ -x "${REPO_ROOT}/bin/manekpanel-api" ]]; } && [[ -d "${REPO_ROOT}/deploy" ]]; then
    return 0
  fi
  local dest="/opt/manekpanel"
  if [[ -d "${dest}/.git" && -z "${REPO_URL}" ]]; then
    if command -v git >/dev/null 2>&1; then
      log "Refreshing ManekPanel source in ${dest} (${REPO_BRANCH})..."
      if git -C "${dest}" fetch --depth 1 origin "${REPO_BRANCH}" >/dev/null 2>&1 \
        && git -C "${dest}" reset --hard "origin/${REPO_BRANCH}" >/dev/null 2>&1; then
        SOURCE_REFRESHED=1
      fi
    fi
    REPO_ROOT="${dest}"
    return 0
  fi
  if { [[ -f "${dest}/go.work" ]] || [[ -x "${dest}/bin/manekpanel-api" ]]; } && [[ -d "${dest}/deploy" ]] && [[ -z "${REPO_URL}" ]]; then
    REPO_ROOT="${dest}"
    return 0
  fi
  if [[ -z "${REPO_URL}" ]]; then
    REPO_URL="https://github.com/rahulmanek/manekpanel.git"
  fi
  log "Fetching ManekPanel source bundle (${REPO_BRANCH}) into ${dest}..."
  export DEBIAN_FRONTEND=noninteractive
  wait_for_apt_locks
  ui_run_cmd "Updating APT index for source fetch" apt-get update -qq
  ui_run_cmd "Installing git, curl & ca-certificates" apt-get install -y -qq git curl ca-certificates tar
  rm -rf "${dest}"
  if [[ "${REPO_URL}" == *.tar.gz || "${REPO_URL}" == *.tgz ]]; then
    mkdir -p "${dest}"
    ui_run_cmd "Downloading & extracting ManekPanel tarball" bash -c "curl -fsSL \"${REPO_URL}\" | tar -xz -C \"${dest}\" --strip-components=1"
  else
    ui_run_cmd "Cloning ManekPanel (${REPO_BRANCH})" git clone --depth 1 --branch "${REPO_BRANCH}" "${REPO_URL}" "${dest}"
  fi
  { [[ -f "${dest}/go.work" ]] || [[ -x "${dest}/bin/manekpanel-api" ]]; } && [[ -d "${dest}/deploy" ]] \
    || die "Downloaded package at ${dest} must contain deploy/ and either go.work or prebuilt bin/ binaries."
  REPO_ROOT="${dest}"
  ok "Fetched package to ${REPO_ROOT}"
}

validate_svg_file() {
  local path="$1"
  [[ -f "${path}" ]] || die "SVG file not found: ${path}"
  local size
  size="$(wc -c < "${path}")"
  [[ "${size}" -gt 0 && "${size}" -le 131072 ]] || die "SVG file ${path} must be between 1 and 131072 bytes."
  local low
  low="$(tr '[:upper:]' '[:lower:]' < "${path}")"
  if [[ "${low}" != *"<svg"* ]] || [[ "${low}" == *"<script"* ]] || [[ "${low}" == *"<foreignobject"* ]] || [[ "${low}" == *"javascript:"* ]]; then
    die "SVG file ${path} failed safety validation (must contain <svg and no <script>/<foreignObject>/javascript:)."
  fi
}

prompt_yn() {
  local prompt="$1"
  local def="$2"
  local ans=""
  read -r -p "${prompt} " ans || ans=""
  ans="${ans:-$def}"
  case "$(printf '%s' "${ans}" | tr '[:upper:]' '[:lower:]')" in
    y|yes) return 0 ;;
    *) return 1 ;;
  esac
}

sql_escape_literal() {
  printf '%s' "$1" | sed "s/'/''/g"
}

run_as_postgres() {
  (cd /tmp && su -s /bin/bash postgres -c "$1")
}

ensure_build_swap() {
  local mem_kb swap_kb free_mb
  mem_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
  swap_kb="$(awk '/^SwapTotal:/ {print $2}' /proc/meminfo)"
  free_mb="$(df -Pm / | awk 'NR==2 {print $4}')"
  if [[ $((mem_kb / 1024)) -ge 2048 ]] || [[ $((swap_kb / 1024)) -ge 1024 ]]; then
    return 0
  fi
  if [[ -f /swapfile ]] || [[ "${free_mb}" -lt 4096 ]]; then
    return 0
  fi
  log "Low RAM ($((mem_kb / 1024)) MB) with minimal swap; provisioning 2 GB /swapfile for safe frontend/Go compilation..."
  if fallocate -l 2G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none; then
    chmod 0600 /swapfile
    if mkswap /swapfile >/dev/null 2>&1 && swapon /swapfile >/dev/null 2>&1; then
      if ! grep -q '^/swapfile[[:space:]]' /etc/fstab; then
        printf '/swapfile none swap sw 0 0\n' >> /etc/fstab
      fi
      ok "Activated 2 GB /swapfile"
    else
      rm -f /swapfile
      warn "Could not activate /swapfile in this virtualization environment; continuing."
    fi
  fi
}

wait_for_apt_locks() {
  local waited=0
  while fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1 \
     || fuser /var/lib/apt/lists/lock >/dev/null 2>&1 \
     || fuser /var/cache/apt/archives/lock >/dev/null 2>&1; do
    if [[ ${waited} -ge 60 ]]; then
      die "Timed out waiting for apt/dpkg lock to be released."
    fi
    log "Waiting for unattended-upgrades / apt lock (${waited}s)..."
    sleep 3
    waited=$((waited + 3))
  done
}

# ------------------------------------------------------------------------------
# Pillar 1: Pre-flight Checks
# ------------------------------------------------------------------------------
preflight_checks() {
  ui_stage 1 "Pre-Flight Checks, Network Detection & Setup"
  rm -rf /tmp/bulwark-build-* /tmp/go-dl-* /tmp/node-dl-* /tmp/stalwart-dl-* /var/tmp/bulwark-* 2>/dev/null || true

  if [[ ${EUID:-0} -ne 0 ]]; then
    die "Installer must run as root. Run: sudo bash deploy/install.sh"
  fi

  if ! command -v systemctl >/dev/null 2>&1 || [[ ! -d /run/systemd/system ]]; then
    die "systemd is required (PID 1 must be systemd)."
  fi

  [[ -r /etc/os-release ]] || die "Cannot detect OS (/etc/os-release missing)."
  # shellcheck disable=SC1091
  . /etc/os-release
  local os_id="${ID:-unknown}"
  local os_ver="${VERSION_ID:-0}"
  local os_major="${os_ver%%.*}"
  case "${os_id}" in
    ubuntu)
      if [[ "${os_major}" -lt 22 ]]; then
        die "Ubuntu ${os_ver} is unsupported. Ubuntu 22.04 LTS or 24.04 LTS is required."
      fi
      ;;
    debian)
      if [[ "${os_major}" -lt 12 ]]; then
        die "Debian ${os_ver} is unsupported. Debian 12 (Bookworm) or newer is required."
      fi
      ;;
    *)
      die "Unsupported OS '${os_id}' (${os_ver}). ManekPanel supports Ubuntu 22.04+ and Debian 12+."
      ;;
  esac

  local arch cpu_cores
  arch="$(uname -m)"
  cpu_cores="$(nproc 2>/dev/null || echo 1)"
  case "${arch}" in
    x86_64|amd64)
      SW_ARCH="x86_64-unknown-linux-gnu"
      NODE_ARCH="x64"
      GO_ARCH="amd64"
      ;;
    aarch64|arm64)
      SW_ARCH="aarch64-unknown-linux-gnu"
      NODE_ARCH="arm64"
      GO_ARCH="arm64"
      ;;
    *)
      die "Unsupported CPU architecture '${arch}'. Supported: x86_64, aarch64."
      ;;
  esac

  local mem_kb mem_mb swap_kb swap_mb
  mem_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
  swap_kb="$(awk '/^SwapTotal:/ {print $2}' /proc/meminfo)"
  mem_mb=$((mem_kb / 1024))
  swap_mb=$((swap_kb / 1024))
  if [[ "${mem_mb}" -lt 512 ]]; then
    die "Insufficient RAM (${mem_mb} MB). At least 512 MB (1536+ MB recommended) is required."
  fi

  local disk_mb
  disk_mb="$(df -Pm / | awk 'NR==2 {print $4}')"
  if [[ "${disk_mb}" -lt 2048 ]]; then
    die "Insufficient disk space on / (${disk_mb} MB free). At least 2048 MB is required."
  fi

  if [[ ! -f /proc/net/if_inet6 ]]; then
    BIND_WILDCARD="0.0.0.0"
  fi

  # Detect active SSH port so nftables never locks out custom SSH configs
  local detected_ssh
  detected_ssh="$(awk 'tolower($1)=="port" {print $2; exit}' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true)"
  if [[ "${detected_ssh}" =~ ^[0-9]+$ ]] && [[ "${detected_ssh}" -ge 1 && "${detected_ssh}" -le 65535 ]]; then
    SSH_PORT="${detected_ssh}"
  fi

  # Check for conflicting foreign daemons bound on required ports
  local port_status="ALL 11 PORTS CLEAR (25,80,443,465,587,993,995,2022,4190,8080,8085)"
  if command -v ss >/dev/null 2>&1; then
    local ss_out conflicts=""
    ss_out="$(ss -tulpnH 2>/dev/null || true)"
    local p matches
    for p in 25 80 443 465 587 993 995 2022 4190 8080 8085; do
      matches="$(printf '%s\n' "${ss_out}" | awk -v port=":${p}" '$5 ~ port"$" {print}' || true)"
      if [[ -n "${matches}" ]]; then
        if printf '%s\n' "${matches}" | grep -qvE 'nginx|stalwart|manekpanel-api|manekpanel-sftp'; then
          conflicts="${conflicts}\n  Port ${p}: ${matches}"
        fi
      fi
    done
    if [[ -n "${conflicts}" ]]; then
      die "Conflicting service(s) already bound to required ports:${conflicts}
Stop conflicting services (e.g. apache2, postfix, exim4, dovecot, caddy) before installing."
    fi
  fi

  # Detect public IPv4/IPv6 addresses and reverse DNS (PTR)
  PUBLIC_IPV4="$(curl -fsS -4 --max-time 2 https://api.ipify.org 2>/dev/null || curl -fsS -4 --max-time 2 https://ifconfig.me/ip 2>/dev/null || true)"
  if [[ "${BIND_WILDCARD}" == "[::]" ]]; then
    PUBLIC_IPV6="$(curl -fsS -6 --max-time 2 https://api6.ipify.org 2>/dev/null || true)"
  fi
  if [[ -n "${PUBLIC_IPV4}" ]]; then
    DETECTED_PTR="$(getent hosts "${PUBLIC_IPV4}" 2>/dev/null | awk '{print $2}' | head -n 1 || true)"
  fi

  local swap_note="${swap_mb} MB active"
  if [[ "${mem_mb}" -lt 2048 && "${swap_mb}" -lt 1024 ]]; then
    swap_note="${swap_mb} MB (will auto-add 2 GB /swapfile)"
  fi
  local net_radar="${PUBLIC_IPV4:-unavailable}"
  if [[ -n "${DETECTED_PTR}" ]]; then
    net_radar="${net_radar} (PTR: ${DETECTED_PTR})"
  fi

  ui_box_top "Pre-Flight System & Network Check"
  ui_box_kv "Operating System" "${PRETTY_NAME:-${os_id} ${os_ver}}" "${C_GREEN}"
  ui_box_kv "CPU / Arch" "${cpu_cores} vCPU (${arch}) · SSH port ${SSH_PORT}" "${C_WHITE}"
  ui_box_kv "Memory / Swap" "${mem_mb} MB RAM · ${swap_note}" "$([[ ${mem_mb} -lt 1536 ]] && printf '%s' "${C_AMBER}" || printf '%s' "${C_GREEN}")"
  ui_box_kv "Disk Free (/)" "${disk_mb} MB available" "$([[ ${disk_mb} -lt 5120 ]] && printf '%s' "${C_AMBER}" || printf '%s' "${C_GREEN}")"
  ui_box_kv "Public IPv4/PTR" "${net_radar}" "${C_CYAN}"
  ui_box_kv "Required Ports" "${port_status}" "${C_GREEN}"
  ui_box_bottom

  if [[ "${BIND_WILDCARD}" == "0.0.0.0" ]]; then
    warn "Kernel IPv6 disabled; listeners will bind IPv4 (0.0.0.0)."
  fi

  ensure_source_tree

  local existing_host="" existing_email="" existing_brand="" existing_dkim="" existing_panel_path="" detected_host=""
  if [[ -f "${ENV_DIR}/manekpanel.env" ]]; then
    existing_host="$(read_env_var "${ENV_DIR}/manekpanel.env" "PANEL_HOSTNAME" | tr '[:upper:]' '[:lower:]')"
  fi
  if [[ -f "${ENV_DIR}/install.env" ]]; then
    existing_email="$(read_env_var "${ENV_DIR}/install.env" "PANEL_ADMIN_EMAIL" | tr '[:upper:]' '[:lower:]')"
    existing_brand="$(read_env_var "${ENV_DIR}/install.env" "PANEL_BRAND_NAME")"
    existing_dkim="$(read_env_var "${ENV_DIR}/install.env" "DEFAULT_DKIM_SELECTOR" | tr '[:upper:]' '[:lower:]')"
    existing_panel_path="$(read_env_var "${ENV_DIR}/install.env" "PANEL_BASE_PATH" | tr '[:upper:]' '[:lower:]')"
  fi
  detected_host="$(hostname -f 2>/dev/null || hostname || true)"
  detected_host="$(printf '%s' "${detected_host}" | tr '[:upper:]' '[:lower:]' | sed 's/\.$//')"
  if ! is_valid_fqdn "${detected_host}"; then
    detected_host=""
  fi

  local host_default="${existing_host:-${detected_host}}"
  if [[ "${SET_HOSTNAME}" -eq 0 ]]; then
    if [[ "${UI_INTERACTIVE}" -eq 1 ]]; then
      printf '\n%s[1/4]%s %sHostname, Email & Branding%s %s(press Enter for [default])%s\n' \
        "${C_GOLD}${C_BOLD}" "${C_RST}" "${C_BOLD}${C_WHITE}" "${C_RST}" "${C_DIM}" "${C_RST}"
      while true; do
        local h_prompt="  Primary panel/mail FQDN (e.g. post.example.com)"
        [[ -n "${host_default}" ]] && h_prompt="${h_prompt} [${host_default}]"
        read -r -p "${h_prompt}: " PANEL_HOSTNAME || PANEL_HOSTNAME=""
        PANEL_HOSTNAME="$(printf '%s' "${PANEL_HOSTNAME:-${host_default}}" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s/\.$//')"
        if is_valid_fqdn "${PANEL_HOSTNAME}"; then
          break
        fi
        warn "Please enter a valid public FQDN such as mail.example.com"
      done
    else
      PANEL_HOSTNAME="${host_default}"
    fi
  fi
  is_valid_fqdn "${PANEL_HOSTNAME}" || die "Invalid or missing panel FQDN '${PANEL_HOSTNAME}'. Pass --hostname post.example.com"

  local email_default="${existing_email:-admin@${PANEL_HOSTNAME}}"
  if [[ "${SET_EMAIL}" -eq 0 ]]; then
    if [[ "${UI_INTERACTIVE}" -eq 1 ]]; then
      while true; do
        read -r -p "  Admin & Let's Encrypt email [${email_default}]: " ADMIN_EMAIL || ADMIN_EMAIL=""
        ADMIN_EMAIL="$(printf '%s' "${ADMIN_EMAIL:-${email_default}}" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        if is_valid_email "${ADMIN_EMAIL}"; then
          break
        fi
        warn "Please enter a valid email address."
      done
    else
      ADMIN_EMAIL="${email_default}"
    fi
  fi
  is_valid_email "${ADMIN_EMAIL}" || die "Invalid admin email '${ADMIN_EMAIL}'."

  local brand_default="${existing_brand:-ManekPanel}"
  if [[ "${SET_BRAND}" -eq 0 && -z "${PANEL_BRAND_NAME}" ]]; then
    if [[ "${UI_INTERACTIVE}" -eq 1 ]]; then
      read -r -p "  White-label Brand Name [${brand_default}]: " PANEL_BRAND_NAME || PANEL_BRAND_NAME=""
      PANEL_BRAND_NAME="$(printf '%s' "${PANEL_BRAND_NAME}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
    fi
    PANEL_BRAND_NAME="${PANEL_BRAND_NAME:-${brand_default}}"
  fi

  local dkim_default="${existing_dkim:-manekpanel}"
  if [[ "${SET_DKIM_SEL}" -eq 0 && -z "${DEFAULT_DKIM_SELECTOR}" ]]; then
    if [[ "${UI_INTERACTIVE}" -eq 1 ]]; then
      while true; do
        read -r -p "  Default DKIM selector [${dkim_default}]: " DEFAULT_DKIM_SELECTOR || DEFAULT_DKIM_SELECTOR=""
        DEFAULT_DKIM_SELECTOR="$(printf '%s' "${DEFAULT_DKIM_SELECTOR:-${dkim_default}}" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        if is_valid_dkim_selector "${DEFAULT_DKIM_SELECTOR}"; then
          break
        fi
        warn "DKIM selector must use lowercase letters, digits, or hyphens."
      done
    else
      DEFAULT_DKIM_SELECTOR="${dkim_default}"
    fi
  elif [[ -n "${DEFAULT_DKIM_SELECTOR}" ]]; then
    is_valid_dkim_selector "${DEFAULT_DKIM_SELECTOR}" || die "Invalid --dkim-selector '${DEFAULT_DKIM_SELECTOR}'. Use lowercase letters, digits, or hyphens."
  fi

  local panel_path_default="${existing_panel_path:-/manekpanel}"
  if [[ "${SET_PANEL_PATH}" -eq 0 && -z "${PANEL_BASE_PATH}" ]]; then
    if [[ "${UI_INTERACTIVE}" -eq 1 ]]; then
      while true; do
        read -r -p "  Admin panel URL path [${panel_path_default}]: " PANEL_BASE_PATH || PANEL_BASE_PATH=""
        PANEL_BASE_PATH="$(printf '%s' "${PANEL_BASE_PATH:-${panel_path_default}}" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s:/*$::')"
        [[ "${PANEL_BASE_PATH}" == /* ]] || PANEL_BASE_PATH="/${PANEL_BASE_PATH}"
        if is_valid_panel_path "${PANEL_BASE_PATH}"; then
          break
        fi
        warn "Invalid panel path. Use 2-32 chars like /manekpanel, /admin-desk (cannot be /mail, /api, /internal, /auth, /jmap, /dav)."
      done
    else
      PANEL_BASE_PATH="${panel_path_default}"
    fi
  elif [[ -n "${PANEL_BASE_PATH}" ]]; then
    is_valid_panel_path "${PANEL_BASE_PATH}" || die "Invalid --panel-path '${PANEL_BASE_PATH}'. Use e.g. /manekpanel or /console."
  fi

  if [[ "${UI_INTERACTIVE}" -eq 1 ]]; then
    printf '  %sRoute Map:%s %shttps://%s/%s %s·%s %shttps://%s%s/%s %s·%s %shttps://%s/mail/%s\n' \
      "${C_DIM}" "${C_RST}" "${C_CYAN}" "${PANEL_HOSTNAME}" "${C_RST}" "${C_DIM}" "${C_RST}" \
      "${C_GOLD}" "${PANEL_HOSTNAME}" "${PANEL_BASE_PATH}" "${C_RST}" "${C_DIM}" "${C_RST}" \
      "${C_GREEN}" "${PANEL_HOSTNAME}" "${C_RST}"
  fi

  if [[ "${UI_INTERACTIVE}" -eq 1 ]]; then
    printf '\n%s[2/4]%s %sAdmin Password & Custom Branding%s\n' \
      "${C_GOLD}${C_BOLD}" "${C_RST}" "${C_BOLD}${C_WHITE}" "${C_RST}"
  fi

  if [[ "${SET_ADMIN_PASS}" -eq 0 && "${UI_INTERACTIVE}" -eq 1 ]]; then
    local pw1="" pw2=""
    read -r -s -p "  Initial admin password [Enter to auto-generate strong password]: " pw1 || pw1=""
    echo ""
    if [[ -n "${pw1}" ]]; then
      read -r -s -p "  Confirm admin password: " pw2 || pw2=""
      echo ""
      [[ "${pw1}" == "${pw2}" ]] || die "Passwords do not match."
      [[ ${#pw1} -ge 10 ]] || die "Admin password must be at least 10 characters."
      ADMIN_PASSWORD="${pw1}"
      local pw_len=${#pw1}
      if [[ ${pw_len} -ge 16 ]]; then
        printf '  %sPassword Strength:%s %sVery strong (%d chars)%s\n' "${C_DIM}" "${C_RST}" "${C_GREEN}${C_BOLD}" "${pw_len}" "${C_RST}"
      else
        printf '  %sPassword Strength:%s %sStrong (%d chars)%s\n' "${C_DIM}" "${C_RST}" "${C_CYAN}${C_BOLD}" "${pw_len}" "${C_RST}"
      fi
    else
      printf '  %sPassword Mode:%s %sAuto-generated 22-character random password%s\n' "${C_DIM}" "${C_RST}" "${C_GREEN}" "${C_RST}"
    fi
  fi

  if [[ "${UI_INTERACTIVE}" -eq 1 ]]; then
    if [[ -z "${FAVICON_SVG_PATH}" && -z "${LOGO_LIGHT_SVG_PATH}" && -z "${LOGO_DARK_SVG_PATH}" ]]; then
      if prompt_yn "  Customize Favicon/Logo SVGs now (otherwise upload in UI)? [y/N]" "n"; then
        read -r -p "    Custom Favicon .svg path (Enter for default): " FAVICON_SVG_PATH || FAVICON_SVG_PATH=""
        read -r -p "    Custom Logo Light .svg path (Enter for default): " LOGO_LIGHT_SVG_PATH || LOGO_LIGHT_SVG_PATH=""
        read -r -p "    Custom Logo Dark .svg path (Enter for default): " LOGO_DARK_SVG_PATH || LOGO_DARK_SVG_PATH=""
      fi
    fi

    if [[ "${SET_SSL}" -eq 0 || "${SET_PHP}" -eq 0 || "${SET_WEBMAIL}" -eq 0 || "${SET_FIREWALL}" -eq 0 ]]; then
      printf '\n%s[3/4]%s %sStack Profile%s\n' \
        "${C_GOLD}${C_BOLD}" "${C_RST}" "${C_BOLD}${C_WHITE}" "${C_RST}"
      local profile_choice=0
      ui_select_menu "Select Deployment Stack Profile" profile_choice \
        "[1] Full Mail + Web Stack (SSL + PHP-FPM + Webmail /mail/ + Firewall)" \
        "[2] Mail Engine & Panel Only (SSL + Stalwart + Webmail + Firewall)" \
        "[3] Custom Component Selection (Interactive Toggle Checklist)"
      case "${profile_choice}" in
        0)
          [[ "${SET_SSL}" -eq 0 ]] && NO_SSL=0
          [[ "${SET_PHP}" -eq 0 ]] && SKIP_PHP=0
          [[ "${SET_WEBMAIL}" -eq 0 ]] && SKIP_WEBMAIL=0
          [[ "${SET_FIREWALL}" -eq 0 ]] && SKIP_FIREWALL=0
          ;;
        1)
          [[ "${SET_SSL}" -eq 0 ]] && NO_SSL=0
          [[ "${SET_PHP}" -eq 0 ]] && SKIP_PHP=1
          [[ "${SET_WEBMAIL}" -eq 0 ]] && SKIP_WEBMAIL=0
          [[ "${SET_FIREWALL}" -eq 0 ]] && SKIP_FIREWALL=0
          ;;
        2)
          local chk_labels=(
            "Let's Encrypt HTTPS Certificate (ACME HTTP-01)"
            "Distro PHP-FPM Runtime for PHP Websites"
            "Bulwark Lite Static JMAP Webmail (/mail/)"
            "Anti-Lockout nftables Firewall Ruleset"
          )
          local chk_states=(
            "$([[ ${NO_SSL} -eq 0 ]] && echo 1 || echo 0)"
            "$([[ ${SKIP_PHP} -eq 0 ]] && echo 1 || echo 0)"
            "$([[ ${SKIP_WEBMAIL} -eq 0 ]] && echo 1 || echo 0)"
            "$([[ ${SKIP_FIREWALL} -eq 0 ]] && echo 1 || echo 0)"
          )
          ui_checklist_menu "Toggle Optional Components (Space to Toggle)" chk_labels chk_states
          [[ "${SET_SSL}" -eq 0 ]] && { if [[ "${chk_states[0]}" -eq 1 ]]; then NO_SSL=0; else NO_SSL=1; fi; }
          [[ "${SET_PHP}" -eq 0 ]] && { if [[ "${chk_states[1]}" -eq 1 ]]; then SKIP_PHP=0; else SKIP_PHP=1; fi; }
          [[ "${SET_WEBMAIL}" -eq 0 ]] && { if [[ "${chk_states[2]}" -eq 1 ]]; then SKIP_WEBMAIL=0; else SKIP_WEBMAIL=1; fi; }
          [[ "${SET_FIREWALL}" -eq 0 ]] && { if [[ "${chk_states[3]}" -eq 1 ]]; then SKIP_FIREWALL=0; else SKIP_FIREWALL=1; fi; }
          ;;
      esac
    fi

    printf '\n%s[4/4]%s %sReview Configuration%s\n' \
      "${C_GOLD}${C_BOLD}" "${C_RST}" "${C_BOLD}${C_WHITE}" "${C_RST}"
    ui_box_top "Deployment Configuration Summary"
    ui_box_kv "Primary FQDN" "${PANEL_HOSTNAME}" "${C_WHITE}"
    ui_box_kv "Admin / ACME Email" "${ADMIN_EMAIL}" "${C_WHITE}"
    ui_box_kv "Brand / DKIM Sel." "${PANEL_BRAND_NAME} / ${DEFAULT_DKIM_SELECTOR}" "${C_WHITE}"
    ui_box_kv "Console / Webmail" "${PANEL_BASE_PATH}/   |   $([[ ${SKIP_WEBMAIL} -eq 0 ]] && echo '/mail/ (Bulwark)' || echo 'skipped')" "${C_GOLD}"
    ui_box_kv "TLS / PHP / FW" "$([[ ${NO_SSL} -eq 0 ]] && echo 'ACME HTTPS' || echo 'Self-signed') · $([[ ${SKIP_PHP} -eq 0 ]] && echo 'PHP-FPM' || echo 'No PHP') · $([[ ${SKIP_FIREWALL} -eq 0 ]] && echo 'nftables' || echo 'No FW')" "${C_CYAN}"
    ui_box_bottom

    if ! prompt_yn "  Start automated installation now? [Y/n]" "y"; then
      log "Installation cancelled before applying changes."
      exit 0
    fi
  fi

  [[ -n "${FAVICON_SVG_PATH}" ]] && validate_svg_file "${FAVICON_SVG_PATH}"
  [[ -n "${LOGO_LIGHT_SVG_PATH}" ]] && validate_svg_file "${LOGO_LIGHT_SVG_PATH}"
  [[ -n "${LOGO_DARK_SVG_PATH}" ]] && validate_svg_file "${LOGO_DARK_SVG_PATH}"

  ok "Pre-flight passed (hostname=${PANEL_HOSTNAME}, email=${ADMIN_EMAIL}, arch=${SW_ARCH})"
}

# ------------------------------------------------------------------------------
# System Packages, Users & FHS Directories
# ------------------------------------------------------------------------------
install_packages_and_users() {
  ui_stage 2 "System Packages, Database Engines & Unprivileged FHS Users"
  export DEBIAN_FRONTEND=noninteractive
  export NEEDRESTART_MODE=l
  wait_for_apt_locks
  dpkg --configure -a >/dev/null 2>&1 || true
  ui_run_cmd "Refreshing APT package repositories" apt-get update -qq

  # Upgrade libc6/systemd and ensure dbus is live before DB/mail daemons run postinst systemd triggers
  ui_try_cmd "Preparing D-Bus & systemd triggers" bash -c '
    apt-get install -y -qq dbus >/dev/null 2>&1 || true
    apt-get install -y -qq --only-upgrade libc6 systemd systemd-sysv >/dev/null 2>&1 || true
    systemctl daemon-reexec >/dev/null 2>&1 || true
    sleep 1
    systemctl start dbus.socket dbus.service >/dev/null 2>&1 || true
  ' || true

  local core_pkgs=(
    git curl make ca-certificates gnupg lsb-release jq openssl unzip tar xz-utils
    iproute2 dnsutils cron restic
    postgresql postgresql-contrib mariadb-server
    nginx fail2ban python3-systemd nftables
  )
  if ! ui_try_cmd "Installing PostgreSQL, MariaDB, Nginx, Fail2ban & nftables" apt-get install -y -qq "${core_pkgs[@]}"; then
    warn "Transient dpkg/systemd bus error during package triggers; re-execing systemd and retrying..."
    systemctl daemon-reexec >/dev/null 2>&1 || true
    sleep 2
    systemctl start dbus.socket dbus.service >/dev/null 2>&1 || true
    ui_run_cmd "Completing dpkg package configuration" dpkg --configure -a
    ui_run_cmd "Resolving package dependencies" apt-get install -f -y -qq
    ui_run_cmd "Installing core ManekPanel packages (retry)" apt-get install -y -qq "${core_pkgs[@]}"
  fi

  if [[ "${SKIP_PHP}" -eq 0 ]]; then
    if ui_try_cmd "Installing distro PHP-FPM runtime & common extensions" apt-get install -y -qq php-fpm php-cli php-mysql php-pgsql php-curl php-mbstring php-xml php-zip php-gd php-intl \
       || ui_try_cmd "Installing minimal php-fpm package" apt-get install -y -qq php-fpm; then
      local unit
      for unit in /lib/systemd/system/php*-fpm.service /usr/lib/systemd/system/php*-fpm.service; do
        if [[ -e "${unit}" ]]; then
          systemctl enable --now "$(basename "${unit}")" >>"${INSTALL_LOG}" 2>&1 || true
        fi
      done
    else
      warn "Could not install php-fpm; PHP hosting will be unavailable until installed manually."
    fi
  fi

  log "Creating dedicated system users & directory structure..."
  id -u manekpanel >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/manekpanel --create-home --shell /usr/sbin/nologin manekpanel
  id -u manekpanel-sftp >/dev/null 2>&1 || useradd --system --no-create-home --gid www-data --shell /usr/sbin/nologin manekpanel-sftp
  id -u stalwart-mail >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin stalwart-mail

  mkdir -p \
    "${ENV_DIR}" "${CERTS_DIR}" "${QUARANTINE_DIR}" /var/lib/manekpanel/exports "${SFTP_STATE_DIR}" \
    "${STALWART_CONF_DIR}" "${STALWART_DATA_DIR}" "${STALWART_LOG_DIR}" \
    "${WEB_ROOT}" "${ACME_WEBROOT}" "${BULWARK_ROOT}" \
    /etc/nginx/sites-available /etc/nginx/sites-enabled /etc/nginx/conf.d \
    /etc/nftables.d /etc/fail2ban/filter.d /etc/fail2ban/jail.d

  chmod 0751 "${ENV_DIR}"
  chown root:root "${ENV_DIR}"
  chmod 0750 "${CERTS_DIR}"
  chown root:root "${CERTS_DIR}"

  chown -R manekpanel:manekpanel /var/lib/manekpanel
  chmod 0750 /var/lib/manekpanel "${QUARANTINE_DIR}" /var/lib/manekpanel/exports

  chown -R manekpanel-sftp:www-data "${SFTP_STATE_DIR}"
  chmod 0750 "${SFTP_STATE_DIR}"

  chown -R stalwart-mail:stalwart-mail /etc/stalwart-mail /var/lib/stalwart-mail "${STALWART_LOG_DIR}"
  chmod 0750 /etc/stalwart-mail /var/lib/stalwart-mail "${STALWART_DATA_DIR}" "${STALWART_LOG_DIR}"
  touch "${STALWART_LOG_DIR}/stalwart.log"
  chown stalwart-mail:stalwart-mail "${STALWART_LOG_DIR}/stalwart.log"
  chmod 0640 "${STALWART_LOG_DIR}/stalwart.log"

  chown root:www-data "${WEB_ROOT}"
  chmod 0755 "${WEB_ROOT}" "${ACME_WEBROOT}"
  chown www-data:www-data "${BULWARK_ROOT}"

  if command -v hostnamectl >/dev/null 2>&1; then
    hostnamectl set-hostname "${PANEL_HOSTNAME}" || true
  fi
  if ! grep -qE "[[:space:]]${PANEL_HOSTNAME}([[:space:]]|$)" /etc/hosts; then
    printf '127.0.1.1 %s\n' "${PANEL_HOSTNAME}" >> /etc/hosts
  fi

  ok "System users and directories configured"
}

# ------------------------------------------------------------------------------
# Binaries & Systemd Units
# ------------------------------------------------------------------------------
ensure_go_toolchain() {
  export PATH="/usr/local/go/bin:${HOME}/.local/go/bin:${HOME}/go/bin:${PATH}"
  export GOTOOLCHAIN=auto
  if command -v go >/dev/null 2>&1; then
    local gver gmaj gmin
    gver="$(go version | awk '{print $3}' | sed 's/^go//')"
    gmaj="${gver%%.*}"
    gmin="$(printf '%s' "${gver#*.}" | cut -d. -f1)"
    if [[ "${gmaj:-0}" -ge 2 ]] || { [[ "${gmaj:-0}" -eq 1 && "${gmin:-0}" -ge 27 ]]; }; then
      return 0
    fi
  fi

  log "Bootstrapping ${GO_VERSION} toolchain for source build..."
  local go_ver dl_dir go_tgz go_sha=""
  go_ver="${GO_VERSION}"
  [[ "${go_ver}" =~ ^go[0-9]+\.[0-9]+ ]] || die "Invalid GO_VERSION '${go_ver}'."
  mkdir -p /var/tmp
  export TMPDIR=/var/tmp GOTMPDIR=/var/tmp
  dl_dir="$(mktemp -d /var/tmp/go-dl-XXXXXX)"
  go_tgz="${go_ver}.linux-${GO_ARCH}.tar.gz"
  ui_run_cmd "Downloading ${go_tgz}" curl -fsSL --retry 3 "https://go.dev/dl/${go_tgz}" -o "${dl_dir}/${go_tgz}"
  case "${go_tgz}" in
    go1.27.5.linux-amd64.tar.gz) go_sha="174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91" ;;
    go1.27.5.linux-arm64.tar.gz) go_sha="6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb" ;;
  esac
  if [[ -z "${go_sha}" ]]; then
    go_sha="$(curl -fsSL --retry 3 'https://go.dev/dl/?mode=json&include=all' | jq -r --arg tgz "${go_tgz}" '.[].files[] | select(.filename == $tgz and .kind == "archive") | .sha256' 2>/dev/null | head -n 1 | tr -d '[:space:]' || true)"
  fi
  if [[ ! "${go_sha}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    go_sha="$(curl -fsSL "https://dl.google.com/go/${go_tgz}.sha256" 2>/dev/null | awk '{print $1}' | tr -d '[:space:]' || true)"
  fi
  [[ "${go_sha}" =~ ^[0-9a-fA-F]{64}$ ]] || { rm -rf "${dl_dir}"; die "Failed resolving valid SHA256 checksum for ${go_tgz}."; }
  printf '%s  %s\n' "${go_sha}" "${dl_dir}/${go_tgz}" | sha256sum -c - >/dev/null 2>&1 || { rm -rf "${dl_dir}"; die "Go tarball checksum mismatch."; }
  rm -rf /usr/local/go
  ui_run_cmd "Extracting ${go_tgz} into /usr/local/go" tar -C /usr/local -xzf "${dl_dir}/${go_tgz}"
  rm -rf "${dl_dir}"
  hash -r
  ok "Installed $(go version)"
}

install_binaries_and_units() {
  ui_stage 3 "Toolchains, Source Compilation & Stalwart Mail Engine"
  mkdir -p /var/tmp
  export TMPDIR=/var/tmp GOTMPDIR=/var/tmp

  local goarch="amd64"
  [[ "$(uname -m)" =~ ^(aarch64|arm64)$ ]] && goarch="arm64"

  local need_build="${BUILD_FROM_SOURCE}"
  if [[ "${SOURCE_REFRESHED}" -eq 1 ]]; then
    need_build=1
  elif [[ -d "${REPO_ROOT}/.git" && -x "${REPO_ROOT}/bin/manekpanel" ]] && command -v git >/dev/null 2>&1; then
    local git_sha bin_sha
    git_sha="$(git -C "${REPO_ROOT}" rev-parse --short=7 HEAD 2>/dev/null || true)"
    bin_sha="$("${REPO_ROOT}/bin/manekpanel" version --json 2>/dev/null | jq -r '.commit // empty' 2>/dev/null || true)"
    if [[ -n "${git_sha}" && -n "${bin_sha}" && "${git_sha}" != "${bin_sha}" ]]; then
      need_build=1
    fi
  fi
  local bin_name
  for bin_name in manekpanel-api manekpanel-agent manekpanel manekpanel-sftp; do
    if [[ ! -x "${REPO_ROOT}/bin/${bin_name}" ]]; then
      need_build=1
    fi
  done

  if [[ "${need_build}" -eq 1 && "${BUILD_FROM_SOURCE}" -eq 0 ]]; then
    local rel_stage rel_tar="manekpanel-linux-${goarch}.tar.gz"
    rel_stage="$(mktemp -d /var/tmp/manekpanel-rel-XXXXXX)"
    local rel_urls=()
    if [[ "${REPO_BRANCH}" == "main" || "${UPDATE_CHANNEL}" == "edge" ]]; then
      rel_urls+=("https://github.com/rahulmanek/manekpanel/releases/download/edge:edge")
      rel_urls+=("https://github.com/rahulmanek/manekpanel/releases/latest/download:stable")
    else
      rel_urls+=("https://github.com/rahulmanek/manekpanel/releases/latest/download:stable")
      rel_urls+=("https://github.com/rahulmanek/manekpanel/releases/download/edge:edge")
    fi
    local entry base_url chan_tag
    for entry in "${rel_urls[@]}"; do
      base_url="${entry%:*}"
      chan_tag="${entry##*:}"
      rm -f "${rel_stage}/${rel_tar}" "${rel_stage}/SHA256SUMS"
      if curl -fsSL --retry 2 --connect-timeout 8 "${base_url}/${rel_tar}" -o "${rel_stage}/${rel_tar}" 2>/dev/null &&
         curl -fsSL --retry 2 --connect-timeout 8 "${base_url}/SHA256SUMS" -o "${rel_stage}/SHA256SUMS" 2>/dev/null &&
         (cd "${rel_stage}" && grep -E "[[:space:]]${rel_tar}$" SHA256SUMS | sha256sum -c - >/dev/null 2>&1); then
        mkdir -p "${REPO_ROOT}/bin"
        tar -xzf "${rel_stage}/${rel_tar}" -C "${rel_stage}"
        cp -f "${rel_stage}/bin/"* "${REPO_ROOT}/bin/"
        UPDATE_CHANNEL="${chan_tag}"
        need_build=0
        ok "Downloaded verified prebuilt ManekPanel binaries (${goarch} · ${chan_tag})"
        break
      fi
    done
    rm -rf "${rel_stage}"
  fi

  if [[ "${need_build}" -eq 1 ]]; then
    ensure_build_swap
    ensure_go_toolchain
    local has_webdist=0
    if [[ -f "${REPO_ROOT}/apps/manekpanel-api/webdist/index.html" ]] && compgen -G "${REPO_ROOT}/apps/manekpanel-api/webdist/assets/*.js" >/dev/null; then
      has_webdist=1
    fi
    if [[ "${has_webdist}" -eq 0 || "${BUILD_FROM_SOURCE}" -eq 1 ]]; then
      ensure_node_lts_for_webmail || die "Node.js >= 20.9 (v26 Lithium LTS) is required to build the frontend UI."
      local npm_bin
      npm_bin="$(npm prefix -g 2>/dev/null)/bin"
      [[ -n "${npm_bin}" ]] && export PATH="${npm_bin}:${PATH}"
      if ! command -v pnpm >/dev/null 2>&1; then
        ui_run_cmd "Installing pinned pnpm@${PNPM_VERSION}" npm install -g "pnpm@${PNPM_VERSION}"
        hash -r
      fi
      ui_run_cmd "Compiling React UI & all 4 ManekPanel Go binaries" make -C "${REPO_ROOT}" build-all
    else
      ui_run_cmd "Compiling ManekPanel Go daemons & CLI" make -C "${REPO_ROOT}" build-api build-agent build-cli build-sftp
    fi
  else
    ok "Using existing compiled ManekPanel binaries in ${REPO_ROOT}/bin"
  fi

  for bin_name in manekpanel-api manekpanel-agent manekpanel manekpanel-sftp; do
    install -m 0755 "${REPO_ROOT}/bin/${bin_name}" "/usr/local/bin/${bin_name}"
  done
  if [[ -f "${REPO_ROOT}/deploy/update.sh" ]]; then
    install -m 0755 "${REPO_ROOT}/deploy/update.sh" /usr/local/bin/manekpanel-update
  fi

  # Install or normalize Stalwart Mail binary (/usr/local/bin/stalwart-mail + symlink stalwart)
  if [[ -x /usr/local/bin/stalwart && ! -x /usr/local/bin/stalwart-mail ]]; then
    ln -sf /usr/local/bin/stalwart /usr/local/bin/stalwart-mail
  fi
  if [[ ! -x /usr/local/bin/stalwart-mail ]]; then
    local dl_dir dl_url sw_sha=""
    dl_dir="$(mktemp -d /var/tmp/stalwart-dl-XXXXXX)"
    if [[ "${STALWART_VERSION}" == "latest" ]]; then
      dl_url="https://github.com/stalwartlabs/stalwart/releases/latest/download/stalwart-${SW_ARCH}.tar.gz"
    else
      dl_url="https://github.com/stalwartlabs/stalwart/releases/download/${STALWART_VERSION}/stalwart-${SW_ARCH}.tar.gz"
    fi
    ui_run_cmd "Downloading Stalwart Mail (${STALWART_VERSION})" curl -fsSL --retry 3 --retry-delay 2 "${dl_url}" -o "${dl_dir}/stalwart.tar.gz"
    case "${STALWART_VERSION}:${SW_ARCH}" in
      v1.3.0:x86_64-unknown-linux-gnu) sw_sha="e5c275d312c36d213248d1c68227424a7eb4d2dc533c93e44c41913097fcdcdb" ;;
      v1.3.0:aarch64-unknown-linux-gnu) sw_sha="b72dc7bcea3b6a2cd1a35f4ab8af766f5bd76260e218c98c8a42da312fc7e078" ;;
    esac
    if [[ -n "${sw_sha}" ]]; then
      printf '%s  %s\n' "${sw_sha}" "${dl_dir}/stalwart.tar.gz" | sha256sum -c - >/dev/null 2>&1 || { rm -rf "${dl_dir}"; die "Stalwart archive checksum mismatch."; }
    fi
    tar -tzf "${dl_dir}/stalwart.tar.gz" >/dev/null || { rm -rf "${dl_dir}"; die "Invalid Stalwart release archive."; }
    tar -xzf "${dl_dir}/stalwart.tar.gz" -C "${dl_dir}" || { rm -rf "${dl_dir}"; die "Failed extracting Stalwart archive."; }

    local found_bin
    found_bin="$(find "${dl_dir}" -maxdepth 3 -type f \( -name 'stalwart-mail' -o -name 'stalwart' \) | head -n 1 || true)"
    [[ -n "${found_bin}" ]] || { rm -rf "${dl_dir}"; die "Stalwart binary not found inside release archive."; }
    install -m 0755 "${found_bin}" /usr/local/bin/stalwart-mail
    ln -sf /usr/local/bin/stalwart-mail /usr/local/bin/stalwart

    local found_cli
    found_cli="$(find "${dl_dir}" -maxdepth 3 -type f -name 'stalwart-cli' | head -n 1 || true)"
    if [[ -n "${found_cli}" ]]; then
      install -m 0755 "${found_cli}" /usr/local/bin/stalwart-cli
    fi
    rm -rf "${dl_dir}"
  fi

  install -m 0644 "${REPO_ROOT}/deploy/systemd/manekpanel-agent.service" /etc/systemd/system/manekpanel-agent.service
  install -m 0644 "${REPO_ROOT}/deploy/systemd/manekpanel-api.service" /etc/systemd/system/manekpanel-api.service
  install -m 0644 "${REPO_ROOT}/deploy/systemd/manekpanel-sftp.service" /etc/systemd/system/manekpanel-sftp.service
  install -m 0644 "${REPO_ROOT}/deploy/systemd/stalwart-mail.service" /etc/systemd/system/stalwart-mail.service
  install -m 0644 "${REPO_ROOT}/deploy/systemd/manekpanel-cert-renew.service" /etc/systemd/system/manekpanel-cert-renew.service
  install -m 0644 "${REPO_ROOT}/deploy/systemd/manekpanel-cert-renew.timer" /etc/systemd/system/manekpanel-cert-renew.timer
  systemctl daemon-reload

  ok "Binaries & systemd units installed"
}

# ------------------------------------------------------------------------------
# Pillar 2: Isolated Secrets & Env Generation (Preserving Existing Secrets)
# ------------------------------------------------------------------------------
resolve_or_generate_secrets() {
  local old_panel="${ENV_DIR}/manekpanel.env"

  PANEL_MASTER_KEY="$(read_env_var "${old_panel}" "PANEL_MASTER_KEY")"
  if [[ ! "${PANEL_MASTER_KEY}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    PANEL_MASTER_KEY="$(openssl rand -hex 32)"
  fi

  PANEL_HOOK_SECRET="$(read_env_var "${old_panel}" "PANEL_HOOK_SECRET")"
  if [[ -z "${PANEL_HOOK_SECRET}" ]]; then
    PANEL_HOOK_SECRET="$(openssl rand -hex 32)"
  fi

  local old_db_url
  old_db_url="$(read_env_var "${old_panel}" "PANEL_DATABASE_URL")"
  if [[ -n "${DB_PASS_ARG}" ]]; then
    if [[ "${DB_PASS_ARG}" == *[@:/?#]* ]]; then
      die "--db-pass must be URL-safe (avoid @ : / ? #); omit flag to auto-generate a 192-bit hex password."
    fi
    PANEL_DB_PASS="${DB_PASS_ARG}"
    if [[ "${old_db_url}" =~ ^(postgres|postgresql)://([^:@]+):([^@]+)@(.+)$ ]]; then
      PANEL_DATABASE_URL="${BASH_REMATCH[1]}://${BASH_REMATCH[2]}:${PANEL_DB_PASS}@${BASH_REMATCH[4]}"
    else
      PANEL_DATABASE_URL="postgres://manekpanel:${PANEL_DB_PASS}@127.0.0.1:5432/manekpanel?sslmode=disable"
    fi
  elif [[ -n "${old_db_url}" && "${old_db_url}" =~ ^(postgres|postgresql)://([^:@]+):([^@]+)@(.+)$ ]]; then
    PANEL_DB_PASS="${BASH_REMATCH[3]}"
    PANEL_DATABASE_URL="${old_db_url}"
  else
    PANEL_DB_PASS="$(openssl rand -hex 24)"
    PANEL_DATABASE_URL="postgres://manekpanel:${PANEL_DB_PASS}@127.0.0.1:5432/manekpanel?sslmode=disable"
  fi

  STALWART_ADMIN_KEY="$(read_env_var "${old_panel}" "STALWART_ADMIN_KEY")"
  if [[ "${STALWART_ADMIN_KEY}" == *:* ]]; then
    STALWART_ADMIN_PASS="${STALWART_ADMIN_KEY#*:}"
  else
    STALWART_ADMIN_PASS="$(openssl rand -hex 18)"
    STALWART_ADMIN_KEY="admin:${STALWART_ADMIN_PASS}"
  fi
}

write_isolated_env_files() {
  log "Writing isolated 0600 environment files under ${ENV_DIR}..."

  local custom_panel custom_agent custom_sftp
  custom_panel="$(extract_custom_env_lines "${ENV_DIR}/manekpanel.env" '^(PANEL_ALLOW_DEV_DEFAULTS|PANEL_DEV_INSECURE_COOKIE|PANEL_LISTEN_ADDR|PANEL_HOSTNAME|PANEL_DATABASE_URL|PANEL_MASTER_KEY|PANEL_AGENT_SOCKET|STALWART_BASE_URL|STALWART_ADMIN_KEY|STALWART_SMTP_HOST|STALWART_LMTP_HOST|PANEL_HOOK_SECRET|PANEL_QUARANTINE_DIR|PANEL_TRUSTED_PROXIES)$')"
  custom_agent="$(extract_custom_env_lines "${ENV_DIR}/agent.env" '^(PANEL_ALLOW_DEV_DEFAULTS|PANEL_AGENT_SOCKET|PANEL_AGENT_PTY_SOCKET|PANEL_AGENT_SOCKET_GROUP|PANEL_QUARANTINE_DIR|PANEL_PG_ADMIN_DSN|PANEL_MARIADB_ADMIN_DSN|PANEL_LISTEN_ADDR|STALWART_BASE_URL|PANEL_HOSTNAME)$')"
  custom_sftp="$(extract_custom_env_lines "${ENV_DIR}/sftp.env" '^(PANEL_DATABASE_URL|PANEL_SFTP_ADDR|PANEL_SFTP_HOST_KEY)$')"

  local panel_content agent_content sftp_content stalwart_content install_content
  panel_content="# Managed by deploy/install.sh (User=manekpanel only)
PANEL_ALLOW_DEV_DEFAULTS=0
PANEL_DEV_INSECURE_COOKIE=0
PANEL_LISTEN_ADDR=127.0.0.1:8080
PANEL_HOSTNAME=${PANEL_HOSTNAME}
PANEL_DATABASE_URL=${PANEL_DATABASE_URL}
PANEL_MASTER_KEY=${PANEL_MASTER_KEY}
PANEL_AGENT_SOCKET=/run/manekpanel-agent/agent.sock
STALWART_BASE_URL=http://127.0.0.1:8085
STALWART_ADMIN_KEY=${STALWART_ADMIN_KEY}
STALWART_SMTP_HOST=127.0.0.1:587
STALWART_LMTP_HOST=127.0.0.1:24
PANEL_HOOK_SECRET=${PANEL_HOOK_SECRET}
PANEL_QUARANTINE_DIR=${QUARANTINE_DIR}
PANEL_TRUSTED_PROXIES=127.0.0.1/32,::1/128
"
  if [[ -n "${custom_panel}" ]]; then
    panel_content="${panel_content}${custom_panel}"$'\n'
  fi
  write_atomic_env "${ENV_DIR}/manekpanel.env" "manekpanel:manekpanel" "${panel_content}"

  agent_content="# Managed by deploy/install.sh (User=root host agent only — no app/mail secrets)
PANEL_ALLOW_DEV_DEFAULTS=0
PANEL_AGENT_SOCKET=/run/manekpanel-agent/agent.sock
PANEL_AGENT_PTY_SOCKET=/run/manekpanel-agent/pty.sock
PANEL_AGENT_SOCKET_GROUP=manekpanel
PANEL_QUARANTINE_DIR=${QUARANTINE_DIR}
PANEL_PG_ADMIN_DSN=postgres:///postgres?host=/var/run/postgresql
PANEL_MARIADB_ADMIN_DSN=root@unix(/run/mysqld/mysqld.sock)/
PANEL_LISTEN_ADDR=127.0.0.1:8080
STALWART_BASE_URL=http://127.0.0.1:8085
PANEL_HOSTNAME=${PANEL_HOSTNAME}
"
  if [[ -n "${custom_agent}" ]]; then
    agent_content="${agent_content}${custom_agent}"$'\n'
  fi
  write_atomic_env "${ENV_DIR}/agent.env" "root:root" "${agent_content}"

  sftp_content="# Managed by deploy/install.sh (User=manekpanel-sftp only)
PANEL_DATABASE_URL=${PANEL_DATABASE_URL}
PANEL_SFTP_ADDR=0.0.0.0:2022
PANEL_SFTP_HOST_KEY=${SFTP_STATE_DIR}/sftp_host_ed25519
"
  if [[ -n "${custom_sftp}" ]]; then
    sftp_content="${sftp_content}${custom_sftp}"$'\n'
  fi
  write_atomic_env "${ENV_DIR}/sftp.env" "manekpanel-sftp:www-data" "${sftp_content}"

  stalwart_content="# Managed by deploy/install.sh (User=stalwart-mail only)
PANEL_HOOK_SECRET=${PANEL_HOOK_SECRET}
"
  write_atomic_env "${ENV_DIR}/stalwart.env" "stalwart-mail:stalwart-mail" "${stalwart_content}"

  write_install_metadata_env

  ok "Isolated env files written with strict 0600 ownership"
}

write_install_metadata_env() {
  local safe_brand="${PANEL_BRAND_NAME//\"/}"
  local install_content="# Installer metadata for automated TLS renewal & upgrades
PANEL_ADMIN_EMAIL=${ADMIN_EMAIL}
PANEL_SSL_MODE=${SSL_MODE_RESULT}
PANEL_BRAND_NAME=\"${safe_brand}\"
DEFAULT_DKIM_SELECTOR=${DEFAULT_DKIM_SELECTOR}
PANEL_BASE_PATH=${PANEL_BASE_PATH}
PANEL_UPDATE_CHANNEL=${UPDATE_CHANNEL}
"
  write_atomic_env "${ENV_DIR}/install.env" "root:root" "${install_content}"
}

# ------------------------------------------------------------------------------
# Databases & Schema Migrations
# ------------------------------------------------------------------------------
setup_databases() {
  ui_stage 4 "Isolated Secrets, PostgreSQL & MariaDB Schema Sync"
  ui_run_cmd "Enabling PostgreSQL & MariaDB services" systemctl enable --now postgresql mariadb

  local tries=0
  until run_as_postgres "pg_isready -q" >/dev/null 2>&1; do
    tries=$((tries + 1))
    [[ ${tries} -le 20 ]] || die "PostgreSQL failed to become ready."
    sleep 1
  done

  tries=0
  until mysqladmin --socket=/run/mysqld/mysqld.sock ping --silent >/dev/null 2>&1; do
    tries=$((tries + 1))
    [[ ${tries} -le 20 ]] || die "MariaDB failed to become ready."
    sleep 1
  done

  local db_pass_sql
  db_pass_sql="$(sql_escape_literal "${PANEL_DB_PASS}")"
  run_as_postgres "psql -v ON_ERROR_STOP=1" >>"${INSTALL_LOG}" 2>&1 << EOSQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'root') THEN
    CREATE ROLE root WITH SUPERUSER LOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'manekpanel') THEN
    CREATE ROLE manekpanel WITH LOGIN PASSWORD '${db_pass_sql}';
  ELSE
    ALTER ROLE manekpanel WITH LOGIN PASSWORD '${db_pass_sql}';
  END IF;
END
\$\$;
EOSQL

  if ! run_as_postgres "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='manekpanel'\"" | grep -q '^1$'; then
    run_as_postgres "createdb -O manekpanel manekpanel" >>"${INSTALL_LOG}" 2>&1
  fi
  run_as_postgres "psql -d manekpanel -v ON_ERROR_STOP=1 -c 'CREATE EXTENSION IF NOT EXISTS pgcrypto; CREATE EXTENSION IF NOT EXISTS pg_trgm;'" >>"${INSTALL_LOG}" 2>&1

  # Explicitly verify TCP connectivity as 'manekpanel' before migrating
  if ! PGPASSWORD="${PANEL_DB_PASS}" psql -h 127.0.0.1 -U manekpanel -d manekpanel -tAc "SELECT 1" >/dev/null 2>&1; then
    die "PostgreSQL TCP authentication failed for role 'manekpanel' on 127.0.0.1:5432. Check pg_hba.conf / postgresql.conf listen_addresses."
  fi

  local db_has_settings
  db_has_settings="$(run_as_postgres "psql -d manekpanel -tAc \"SELECT count(*) FROM system_settings WHERE id = 1\"" 2>/dev/null | tr -d '[:space:]' || echo "0")"

  ui_run_cmd "Applying ManekPanel PostgreSQL schema migrations" /usr/local/bin/manekpanel migrate

  # Sync host, email, brand, and DKIM selector on fresh install, or only when explicitly passed via CLI on re-runs
  local host_sql email_sql brand_sql dkim_sql
  host_sql="$(sql_escape_literal "${PANEL_HOSTNAME}")"
  email_sql="$(sql_escape_literal "${ADMIN_EMAIL}")"
  run_as_postgres "psql -d manekpanel -v ON_ERROR_STOP=1" >>"${INSTALL_LOG}" 2>&1 << EOSQL
INSERT INTO system_settings (id, panel_hostname, panel_admin_email)
VALUES (1, '${host_sql}', '${email_sql}')
ON CONFLICT (id) DO NOTHING;
EOSQL

  if [[ "${db_has_settings}" == "0" || "${SET_HOSTNAME}" -eq 1 ]]; then
    run_as_postgres "psql -d manekpanel -v ON_ERROR_STOP=1 -c \"UPDATE system_settings SET panel_hostname = '${host_sql}' WHERE id = 1;\"" >>"${INSTALL_LOG}" 2>&1
  fi
  if [[ "${db_has_settings}" == "0" || "${SET_EMAIL}" -eq 1 ]]; then
    run_as_postgres "psql -d manekpanel -v ON_ERROR_STOP=1 -c \"UPDATE system_settings SET panel_admin_email = '${email_sql}' WHERE id = 1;\"" >>"${INSTALL_LOG}" 2>&1
  fi
  if [[ -n "${PANEL_BRAND_NAME}" ]] && [[ "${db_has_settings}" == "0" || "${SET_BRAND}" -eq 1 ]]; then
    brand_sql="$(sql_escape_literal "${PANEL_BRAND_NAME}")"
    run_as_postgres "psql -d manekpanel -v ON_ERROR_STOP=1 -c \"UPDATE system_settings SET panel_brand_name = '${brand_sql}' WHERE id = 1;\"" >>"${INSTALL_LOG}" 2>&1
  fi
  if [[ -n "${DEFAULT_DKIM_SELECTOR}" ]] && [[ "${db_has_settings}" == "0" || "${SET_DKIM_SEL}" -eq 1 ]]; then
    dkim_sql="$(sql_escape_literal "${DEFAULT_DKIM_SELECTOR}")"
    run_as_postgres "psql -d manekpanel -v ON_ERROR_STOP=1 -c \"UPDATE system_settings SET default_dkim_selector = '${dkim_sql}' WHERE id = 1;\"" >>"${INSTALL_LOG}" 2>&1
  fi
  if [[ -n "${PANEL_BASE_PATH}" ]] && [[ "${db_has_settings}" == "0" || "${SET_PANEL_PATH}" -eq 1 ]]; then
    local path_sql
    path_sql="$(sql_escape_literal "${PANEL_BASE_PATH}")"
    run_as_postgres "psql -d manekpanel -v ON_ERROR_STOP=1 -c \"UPDATE system_settings SET panel_base_path = '${path_sql}', webmail_base_path = '/mail' WHERE id = 1;\"" >>"${INSTALL_LOG}" 2>&1
  fi

  PANEL_BRAND_NAME="$(run_as_postgres "psql -d manekpanel -tAc \"SELECT panel_brand_name FROM system_settings WHERE id = 1\"" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  DEFAULT_DKIM_SELECTOR="$(run_as_postgres "psql -d manekpanel -tAc \"SELECT default_dkim_selector FROM system_settings WHERE id = 1\"" | tr -d '[:space:]')"
  PANEL_BASE_PATH="$(run_as_postgres "psql -d manekpanel -tAc \"SELECT panel_base_path FROM system_settings WHERE id = 1\"" | tr -d '[:space:]')"
  PANEL_BRAND_NAME="${PANEL_BRAND_NAME:-ManekPanel}"
  DEFAULT_DKIM_SELECTOR="${DEFAULT_DKIM_SELECTOR:-manekpanel}"
  PANEL_BASE_PATH="${PANEL_BASE_PATH:-/manekpanel}"

  local fav_b64="" light_b64="" dark_b64=""
  if [[ -n "${FAVICON_SVG_PATH}" ]]; then
    fav_b64="$(base64 -w 0 "${FAVICON_SVG_PATH}")"
    run_as_postgres "psql -d manekpanel -v ON_ERROR_STOP=1 -c \"UPDATE system_settings SET brand_favicon_svg = convert_from(decode('${fav_b64}', 'base64'), 'UTF8') WHERE id = 1;\"" >>"${INSTALL_LOG}" 2>&1
  fi
  if [[ -n "${LOGO_LIGHT_SVG_PATH}" ]]; then
    light_b64="$(base64 -w 0 "${LOGO_LIGHT_SVG_PATH}")"
    run_as_postgres "psql -d manekpanel -v ON_ERROR_STOP=1 -c \"UPDATE system_settings SET brand_logo_light_svg = convert_from(decode('${light_b64}', 'base64'), 'UTF8') WHERE id = 1;\"" >>"${INSTALL_LOG}" 2>&1
  fi
  if [[ -n "${LOGO_DARK_SVG_PATH}" ]]; then
    dark_b64="$(base64 -w 0 "${LOGO_DARK_SVG_PATH}")"
    run_as_postgres "psql -d manekpanel -v ON_ERROR_STOP=1 -c \"UPDATE system_settings SET brand_logo_dark_svg = convert_from(decode('${dark_b64}', 'base64'), 'UTF8') WHERE id = 1;\"" >>"${INSTALL_LOG}" 2>&1
  fi

  local owner_count
  owner_count="$(run_as_postgres "psql -d manekpanel -tAc \"SELECT count(*) FROM users WHERE role = 'owner' AND deleted_at IS NULL\"" | tr -d '[:space:]')"
  if [[ "${owner_count:-0}" -eq 0 ]]; then
    if [[ -z "${ADMIN_PASSWORD}" ]]; then
      ADMIN_PASSWORD="$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9@#%+=_' | head -c 22)"
    fi
    /usr/local/bin/manekpanel bootstrap-admin "${ADMIN_EMAIL}" "${ADMIN_PASSWORD}" >>"${INSTALL_LOG}" 2>&1
    ADMIN_CREATED_NOW=1
  else
    log "Existing owner account(s) detected in PostgreSQL; preserving password."
  fi

  ok "Databases initialized, migrated, and system settings synchronized"
}

# ------------------------------------------------------------------------------
# Stalwart Mail v1.x Setup (Recovery Bootstrap -> JMAP Provisioning -> Normal)
# ------------------------------------------------------------------------------
jmap_call() {
  local base_url="$1"
  local auth_pair="$2"
  local payload="$3"
  local raw http_code body
  raw="$(curl -sS -u "${auth_pair}" -H 'Content-Type: application/json' -d "${payload}" -w $'\n%{http_code}' "${base_url}/jmap/")" || {
    err "Failed contacting Stalwart JMAP endpoint ${base_url}/jmap/"
    return 1
  }
  http_code="${raw##*$'\n'}"
  body="${raw%$'\n'*}"
  if [[ ! "${http_code}" =~ ^2[0-9][0-9]$ ]]; then
    err "Stalwart JMAP HTTP ${http_code}: ${body}"
    return 1
  fi
  if ! printf '%s' "${body}" | jq -e '
    (.methodResponses | length > 0) and
    ([.methodResponses[] | .[0] == "error"] | any | not) and
    ([.methodResponses[] | .[1].notCreated? // {} | length > 0] | any | not) and
    ([.methodResponses[] | .[1].notUpdated? // {} | length > 0] | any | not)
  ' >/dev/null 2>&1; then
    err "Stalwart JMAP method error: ${body}"
    return 1
  fi
  printf '%s' "${body}"
}

wait_stalwart_jmap() {
  local auth_pair="$1"
  local tries=0
  while ! curl -fsS -u "${auth_pair}" "http://127.0.0.1:8085/jmap/session" >/dev/null 2>&1; do
    tries=$((tries + 1))
    [[ ${tries} -le 30 ]] || return 1
    sleep 1
  done
  return 0
}

provision_stalwart_v1() {
  ui_stage 5 "Stalwart Mail Server (${STALWART_VERSION} · RocksDB + JMAP + Policy Hook)"
  local need_recovery=0
  if [[ ! -f "${STALWART_INIT_MARKER}" ]]; then
    need_recovery=1
  fi

  if [[ ! -f "${STALWART_CONF_DIR}/config.json" ]]; then
    cp "${REPO_ROOT}/deploy/stalwart/config.json.tmpl" "${STALWART_CONF_DIR}/config.json"
    chown stalwart-mail:stalwart-mail "${STALWART_CONF_DIR}/config.json"
    chmod 0640 "${STALWART_CONF_DIR}/config.json"
  fi

  local auth_pair="admin:${STALWART_ADMIN_PASS}"
  if [[ "${need_recovery}" -eq 1 ]]; then
    log "Initializing Stalwart via loopback-only recovery mode on 127.0.0.1:8085..."
    local rec_content
    rec_content="# Temporary bootstrap environment (stripped automatically after setup)
PANEL_HOOK_SECRET=${PANEL_HOOK_SECRET}
STALWART_RECOVERY_MODE=1
STALWART_RECOVERY_MODE_BIND=127.0.0.1
STALWART_RECOVERY_MODE_PORT=8085
STALWART_RECOVERY_ADMIN=${auth_pair}
"
    write_atomic_env "${ENV_DIR}/stalwart.env" "stalwart-mail:stalwart-mail" "${rec_content}"
    STALWART_RECOVERY_ACTIVE=1
    systemctl enable stalwart-mail
    systemctl restart stalwart-mail
    wait_stalwart_jmap "${auth_pair}" || die "Stalwart recovery JMAP endpoint did not come up on 127.0.0.1:8085."
  else
    systemctl enable stalwart-mail
    systemctl restart stalwart-mail
    if ! wait_stalwart_jmap "${STALWART_ADMIN_KEY}"; then
      die "Existing Stalwart instance failed to answer JMAP on 127.0.0.1:8085 using configured STALWART_ADMIN_KEY."
    fi
    auth_pair="${STALWART_ADMIN_KEY}"
  fi

  local acct_id
  acct_id="$(curl -fsS -u "${auth_pair}" "http://127.0.0.1:8085/jmap/session" | jq -r '.primaryAccounts["urn:stalwart:jmap"] // "d333333"')"

  # Configure required listeners (loopback JMAP HTTP on 8085 + standard mail ports; remove 443/8080 conflicts)
  local existing_listeners destroy_json listeners_payload
  existing_listeners="$(jmap_call "http://127.0.0.1:8085" "${auth_pair}" "$(jq -n --arg acct "${acct_id}" '{using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:[["x:NetworkListener/get",{accountId:$acct},"0"]]}')")"
  destroy_json="$(printf '%s' "${existing_listeners}" | jq -c '[.methodResponses[0][1].list[]? | select(.name == "https" or (.protocol == "http" and .name != "http")) | .id]')"
  local existing_names
  existing_names="$(printf '%s' "${existing_listeners}" | jq -c '[.methodResponses[0][1].list[]? | {(.name): .id}] | add // {}')"

  listeners_payload="$(jq -n \
    --arg acct "${acct_id}" \
    --arg b "${BIND_WILDCARD}" \
    --argjson destroy_ids "${destroy_json}" \
    --argjson by_name "${existing_names}" '
    def upsert(name; spec):
      if ($by_name[name] // "") != "" then {update: {($by_name[name]): (spec | del(.name))}}
      else {create: {(name): spec}} end;
    (upsert("http"; {"name":"http","bind":{"127.0.0.1:8085":true},"protocol":"http","useTls":false,"implicitTls":false}) *
     upsert("smtp"; {"name":"smtp","bind":{($b + ":25"):true},"protocol":"smtp","useTls":true,"implicitTls":false}) *
     upsert("submissions"; {"name":"submissions","bind":{($b + ":465"):true},"protocol":"smtp","useTls":true,"implicitTls":true}) *
     upsert("submission"; {"name":"submission","bind":{($b + ":587"):true},"protocol":"smtp","useTls":true,"implicitTls":false}) *
     upsert("imaps"; {"name":"imaps","bind":{($b + ":993"):true},"protocol":"imap","useTls":true,"implicitTls":true}) *
     upsert("pop3s"; {"name":"pop3s","bind":{($b + ":995"):true},"protocol":"pop3","useTls":true,"implicitTls":true}) *
     upsert("sieve"; {"name":"sieve","bind":{($b + ":4190"):true},"protocol":"manageSieve","useTls":true,"implicitTls":false}))
    + {accountId: $acct}
    + (if ($destroy_ids | length) > 0 then {destroy: $destroy_ids} else {} end)
    | {using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:[["x:NetworkListener/set", ., "0"]]}
  ')"
  jmap_call "http://127.0.0.1:8085" "${auth_pair}" "${listeners_payload}" >/dev/null

  # Configure plain-text Log tracer for Fail2ban
  local tracers_resp tracer_id tracer_payload
  tracers_resp="$(jmap_call "http://127.0.0.1:8085" "${auth_pair}" "$(jq -n --arg acct "${acct_id}" '{using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:[["x:Tracer/get",{accountId:$acct},"0"]]}')")"
  tracer_id="$(printf '%s' "${tracers_resp}" | jq -r '.methodResponses[0][1].list[]? | select(.["@type"]=="Log") | .id' | head -n 1 || true)"
  if [[ -n "${tracer_id}" ]]; then
    tracer_payload="$(jq -n --arg acct "${acct_id}" --arg id "${tracer_id}" '{
      using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],
      methodCalls:[["x:Tracer/set",{accountId:$acct,update:{($id):{"@type":"Log","enable":true,"level":"info","path":"/var/log/stalwart","prefix":"stalwart.log","rotate":"daily","ansi":false}}},"0"]]
    }')"
  else
    tracer_payload="$(jq -n --arg acct "${acct_id}" '{
      using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],
      methodCalls:[["x:Tracer/set",{accountId:$acct,create:{"file_log":{"@type":"Log","enable":true,"level":"info","path":"/var/log/stalwart","prefix":"stalwart.log","rotate":"daily","ansi":false}}},"0"]]
    }')"
  fi
  jmap_call "http://127.0.0.1:8085" "${auth_pair}" "${tracer_payload}" >/dev/null

  # Configure panel_policy MTA hook (HTTP-to-manekpanel-api /internal/hooks/stalwart)
  local hooks_resp hook_id hook_payload
  hooks_resp="$(jmap_call "http://127.0.0.1:8085" "${auth_pair}" "$(jq -n --arg acct "${acct_id}" '{using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:[["x:MtaHook/get",{accountId:$acct},"0"]]}')")"
  hook_id="$(printf '%s' "${hooks_resp}" | jq -r '.methodResponses[0][1].list[]? | select(.url? | contains("/internal/hooks/stalwart")) | .id' | head -n 1 || true)"
  local hook_obj
  hook_obj="$(jq -n --arg sec "${PANEL_HOOK_SECRET}" '{
    enable: {"match":{}, "else":"true"},
    url: "http://127.0.0.1:8080/internal/hooks/stalwart",
    stages: {mail:true, rcpt:true, data:true},
    timeout: 10000,
    tempFailOnError: true,
    allowInvalidCerts: false,
    httpAuth: {"@type":"Bearer", bearerToken: {"@type":"Value", secret: $sec}}
  }')"
  if [[ -n "${hook_id}" ]]; then
    hook_payload="$(jq -n --arg acct "${acct_id}" --arg id "${hook_id}" --argjson obj "${hook_obj}" '{using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:[["x:MtaHook/set",{accountId:$acct,update:{($id):$obj}},"0"]]}')"
  else
    hook_payload="$(jq -n --arg acct "${acct_id}" --argjson obj "${hook_obj}" '{using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:[["x:MtaHook/set",{accountId:$acct,create:{panel_policy:$obj}},"0"]]}')"
  fi
  jmap_call "http://127.0.0.1:8085" "${auth_pair}" "${hook_payload}" >/dev/null

  # Built-in RocksDB internal directory is active when Authentication.directoryId is null; ensure primary domain & admin account exist
  local doms_resp dom_id
  doms_resp="$(jmap_call "http://127.0.0.1:8085" "${auth_pair}" "$(jq -n --arg acct "${acct_id}" '{using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:[["x:Domain/get",{accountId:$acct},"0"]]}')")"
  dom_id="$(printf '%s' "${doms_resp}" | jq -r --arg d "${PANEL_HOSTNAME}" '.methodResponses[0][1].list[]? | select(.name == $d) | .id' | head -n 1 || true)"
  if [[ -z "${dom_id}" ]]; then
    local dom_create
    dom_create="$(jmap_call "http://127.0.0.1:8085" "${auth_pair}" "$(jq -n --arg acct "${acct_id}" --arg d "${PANEL_HOSTNAME}" '{using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:[["x:Domain/set",{accountId:$acct,create:{dom:{name:$d}}},"0"]]}')")"
    dom_id="$(printf '%s' "${dom_create}" | jq -r '.methodResponses[0][1].created.dom.id // ""')"
  fi

  if [[ -n "${dom_id}" ]]; then
    jmap_call "http://127.0.0.1:8085" "${auth_pair}" "$(jq -n --arg acct "${acct_id}" --arg dom "${dom_id}" --arg h "${PANEL_HOSTNAME}" '{using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:[["x:SystemSettings/set",{accountId:$acct,update:{singleton:{defaultDomainId:$dom,defaultHostname:$h}}},"0"]]}')" >/dev/null || true
  fi

  local accts_resp admin_acct_id
  accts_resp="$(jmap_call "http://127.0.0.1:8085" "${auth_pair}" "$(jq -n --arg acct "${acct_id}" '{using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:[["x:Account/get",{accountId:$acct,ids:null},"0"]]}')")"
  admin_acct_id="$(printf '%s' "${accts_resp}" | jq -r --arg dom "${dom_id}" '.methodResponses[0][1].list[]? | select(.name == "admin" and (.domainId == $dom or .domainId == null)) | .id' | head -n 1 || true)"
  if [[ -z "${admin_acct_id}" ]]; then
    jmap_call "http://127.0.0.1:8085" "${auth_pair}" "$(jq -n \
      --arg acct "${acct_id}" \
      --arg dom "${dom_id}" \
      --arg pass "${STALWART_ADMIN_PASS}" '{
      using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],
      methodCalls:[["x:Account/set",{accountId:$acct,create:{admin_acct:{"@type":"User",name:"admin",domainId:$dom,roles:{"@type":"Admin"},credentials:{"0":{"@type":"Password",secret:$pass}}}}},"0"]]
    }')" >/dev/null
  fi

  # Strip temporary recovery variables and restart into normal mode
  strip_stalwart_recovery_env
  systemctl restart stalwart-mail

  local tries=0
  while ! curl -sS -o /dev/null "http://127.0.0.1:8085/.well-known/jmap" 2>/dev/null; do
    tries=$((tries + 1))
    [[ ${tries} -le 30 ]] || die "Stalwart HTTP endpoint did not come back up on 127.0.0.1:8085."
    sleep 1
  done

  if curl -fsS -u "admin:${STALWART_ADMIN_PASS}" "http://127.0.0.1:8085/jmap/session" >/dev/null 2>&1; then
    STALWART_ADMIN_KEY="admin:${STALWART_ADMIN_PASS}"
  elif curl -fsS -u "admin@${PANEL_HOSTNAME}:${STALWART_ADMIN_PASS}" "http://127.0.0.1:8085/jmap/session" >/dev/null 2>&1; then
    STALWART_ADMIN_KEY="admin@${PANEL_HOSTNAME}:${STALWART_ADMIN_PASS}"
    write_isolated_env_files
  else
    die "Stalwart failed normal-mode JMAP authentication after provisioning."
  fi

  if [[ -n "${dom_id}" ]]; then
    acct_id="$(curl -fsS -u "${STALWART_ADMIN_KEY}" "http://127.0.0.1:8085/jmap/session" | jq -r '.primaryAccounts["urn:stalwart:jmap"] // "d333333"')"
    jmap_call "http://127.0.0.1:8085" "${STALWART_ADMIN_KEY}" "$(jq -n --arg acct "${acct_id}" --arg dom "${dom_id}" --arg h "${PANEL_HOSTNAME}" '{using:["urn:ietf:params:jmap:core","urn:stalwart:jmap"],methodCalls:[["x:SystemSettings/set",{accountId:$acct,update:{singleton:{defaultDomainId:$dom,defaultHostname:$h}}},"0"]]}')" >/dev/null || true
  fi

  touch "${STALWART_INIT_MARKER}"
  chown stalwart-mail:stalwart-mail "${STALWART_INIT_MARKER}"
  chmod 0640 "${STALWART_INIT_MARKER}"
  ok "Stalwart v1.x configured on 127.0.0.1:8085 and mail ports (25, 465, 587, 993, 995, 4190)"
}

# ------------------------------------------------------------------------------
# Bulwark Webmail, Nginx, TLS & Panel Daemons
# ------------------------------------------------------------------------------
ensure_node_lts_for_webmail() {
  export PATH="${HOME}/.local/node/bin:/usr/local/bin:${PATH}"
  if command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then
    local nver nmajor nminor
    nver="$(node -v | sed 's/^v//')"
    nmajor="${nver%%.*}"
    nminor="$(printf '%s' "${nver}" | cut -d. -f2)"
    if [[ "${nmajor}" -gt 20 ]] || { [[ "${nmajor}" -eq 20 && "${nminor}" -ge 9 ]]; }; then
      return 0
    fi
  fi

  log "Bootstrapping Node.js ${NODE_VERSION} (Lithium LTS) for frontend/Bulwark build..."
  local dl_dir sums tar_name node_sha=""
  mkdir -p /var/tmp
  dl_dir="$(mktemp -d /var/tmp/node-dl-XXXXXX)"
  sums="$(curl -fsSL "https://nodejs.org/dist/${NODE_VERSION}/SHASUMS256.txt")" || { rm -rf "${dl_dir}"; return 1; }
  tar_name="$(printf '%s\n' "${sums}" | awk -v suf="linux-${NODE_ARCH}.tar.xz" 'length($2) >= length(suf) && substr($2, length($2) - length(suf) + 1) == suf {print $2; exit}')"
  if [[ -z "${tar_name}" ]]; then
    rm -rf "${dl_dir}"
    return 1
  fi
  ui_run_cmd "Downloading Node.js ${NODE_VERSION} (Lithium LTS)" curl -fsSL "https://nodejs.org/dist/${NODE_VERSION}/${tar_name}" -o "${dl_dir}/${tar_name}"
  case "${tar_name}" in
    node-v26.15.0-linux-x64.tar.xz) node_sha="8cca2e7a67e8e7d21ba7929638b18c5ad1c77a3229c1105b687dd1522b7c3fc6" ;;
    node-v26.15.0-linux-arm64.tar.xz) node_sha="9e5b85bcf94d014fa1790a3215f9d72974ad5832fa9f9b9459fa01d415fd30af" ;;
  esac
  if [[ -n "${node_sha}" ]]; then
    if ! printf '%s  %s\n' "${node_sha}" "${dl_dir}/${tar_name}" | sha256sum -c - >/dev/null 2>&1; then
      rm -rf "${dl_dir}"
      return 1
    fi
  elif ! (cd "${dl_dir}" && printf '%s\n' "${sums}" | grep -F "  ${tar_name}" | sha256sum -c - >/dev/null 2>&1); then
    rm -rf "${dl_dir}"
    return 1
  fi
  ui_run_cmd "Extracting Node.js ${NODE_VERSION} into /usr/local" tar -xJf "${dl_dir}/${tar_name}" --strip-components=1 -C /usr/local
  rm -rf "${dl_dir}"
  hash -r
  ok "Installed Node.js $(node -v) (Lithium LTS)"
}

sync_bulwark_config_branding() {
  local cfg_path="${WEBMAIL_DEST}/config.json"
  [[ -f "${cfg_path}" ]] || return 0
  local branding_dir="${WEBMAIL_DEST}/branding"
  mkdir -p "${branding_dir}"
  if [[ -n "${FAVICON_SVG_PATH}" && -f "${FAVICON_SVG_PATH}" ]]; then
    cp "${FAVICON_SVG_PATH}" "${branding_dir}/favicon.svg"
    cp "${FAVICON_SVG_PATH}" "${branding_dir}/Bulwark_Favicon.svg"
  fi
  if [[ -n "${LOGO_LIGHT_SVG_PATH}" && -f "${LOGO_LIGHT_SVG_PATH}" ]]; then
    cp "${LOGO_LIGHT_SVG_PATH}" "${branding_dir}/logo-light.svg"
    cp "${LOGO_LIGHT_SVG_PATH}" "${branding_dir}/Bulwark_Logo_Color.svg"
  fi
  if [[ -n "${LOGO_DARK_SVG_PATH}" && -f "${LOGO_DARK_SVG_PATH}" ]]; then
    cp "${LOGO_DARK_SVG_PATH}" "${branding_dir}/logo-dark.svg"
    cp "${LOGO_DARK_SVG_PATH}" "${branding_dir}/Bulwark_Logo_White.svg"
  fi
  chown -R www-data:www-data "${branding_dir}"
  chmod 0644 "${branding_dir}"/*.svg 2>/dev/null || true

  local tmp_cfg
  tmp_cfg="$(mktemp)"
  jq --arg brand "${PANEL_BRAND_NAME}" --arg host "${PANEL_HOSTNAME}" \
    '.appName = ($brand + " — Webmail") | .loginCompanyName = ($brand + " Webmail") | .jmapServerUrl = (if $host != "" then ("https://" + $host) else "" end) | .faviconUrl = "/mail/branding/favicon.svg" | .appLogoLightUrl = "/mail/branding/logo-light.svg" | .appLogoDarkUrl = "/mail/branding/logo-dark.svg" | .loginLogoLightUrl = "/mail/branding/logo-light.svg" | .loginLogoDarkUrl = "/mail/branding/logo-dark.svg"' \
    "${cfg_path}" > "${tmp_cfg}"
  mv "${tmp_cfg}" "${cfg_path}"
  chown www-data:www-data "${cfg_path}"
  chmod 0644 "${cfg_path}"
}

deploy_bulwark_webmail() {
  ui_stage 6 "Bulwark Lite JMAP Webmail (/mail/ · ${BULWARK_TAG})"
  if [[ "${SKIP_WEBMAIL}" -eq 1 ]]; then
    log "Skipping Bulwark Lite Webmail (--skip-webmail)."
    return 0
  fi

  if [[ -d "${REPO_ROOT}/deploy/bulwark/dist" && -f "${REPO_ROOT}/deploy/bulwark/dist/index.html" ]]; then
    log "Installing pre-staged Bulwark Lite bundle..."
    rm -rf "${WEBMAIL_DEST}"
    mkdir -p "${WEBMAIL_DEST}"
    cp -a "${REPO_ROOT}/deploy/bulwark/dist/." "${WEBMAIL_DEST}/"
    cp "${REPO_ROOT}/deploy/bulwark/config.json" "${REPO_ROOT}/deploy/bulwark/policy.json" "${WEBMAIL_DEST}/"
    sync_bulwark_config_branding
    chown -R www-data:www-data "${BULWARK_ROOT}"
    ok "Bulwark Webmail installed into ${WEBMAIL_DEST}"
    return 0
  fi

  if [[ ! -f "${WEBMAIL_DEST}/index.html" ]]; then
    local wm_stage wm_tar="bulwark-lite-${BULWARK_TAG}.tar.gz"
    wm_stage="$(mktemp -d /var/tmp/bulwark-dl-XXXXXX)"
    for dl_prefix in "https://github.com/rahulmanek/manekpanel/releases/download/edge" "https://github.com/rahulmanek/manekpanel/releases/latest/download"; do
      rm -f "${wm_stage}/${wm_tar}" "${wm_stage}/SHA256SUMS"
      if curl -fsSL --retry 2 --connect-timeout 8 "${dl_prefix}/${wm_tar}" -o "${wm_stage}/${wm_tar}" 2>/dev/null &&
         curl -fsSL --retry 2 --connect-timeout 8 "${dl_prefix}/SHA256SUMS" -o "${wm_stage}/SHA256SUMS" 2>/dev/null &&
         (cd "${wm_stage}" && grep -E "[[:space:]]${wm_tar}$" SHA256SUMS | sha256sum -c - >/dev/null 2>&1); then
        mkdir -p "${BULWARK_ROOT}"
        tar -xzf "${wm_stage}/${wm_tar}" -C "${BULWARK_ROOT}"
        if [[ -f "${WEBMAIL_DEST}/index.html" ]]; then
          cp "${REPO_ROOT}/deploy/bulwark/config.json" "${REPO_ROOT}/deploy/bulwark/policy.json" "${WEBMAIL_DEST}/"
          sync_bulwark_config_branding
          chown -R www-data:www-data "${BULWARK_ROOT}"
          rm -rf "${wm_stage}"
          ok "Installed prebuilt Bulwark Webmail into ${WEBMAIL_DEST}"
          return 0
        fi
      fi
    done
    rm -rf "${wm_stage}"

    ensure_build_swap
    if ensure_node_lts_for_webmail; then
      if [[ "${REQUIRE_WEBMAIL}" -eq 1 ]]; then
        ui_run_cmd "Building Bulwark Lite static webmail (/mail/)" bash "${REPO_ROOT}/deploy/bulwark/build-lite.sh" "${BULWARK_TAG}" "${WEBMAIL_DEST}" "${PANEL_BRAND_NAME}" "${PANEL_HOSTNAME}"
        sync_bulwark_config_branding
        ok "Bulwark Webmail built in ${WEBMAIL_DEST}"
        return 0
      elif ui_try_cmd "Building Bulwark Lite static webmail (/mail/)" bash "${REPO_ROOT}/deploy/bulwark/build-lite.sh" "${BULWARK_TAG}" "${WEBMAIL_DEST}" "${PANEL_BRAND_NAME}" "${PANEL_HOSTNAME}"; then
        sync_bulwark_config_branding
        ok "Bulwark Webmail built in ${WEBMAIL_DEST}"
        return 0
      fi
    fi
  else
    if [[ "${SET_BRAND}" -eq 1 || -n "${FAVICON_SVG_PATH}${LOGO_LIGHT_SVG_PATH}${LOGO_DARK_SVG_PATH}" ]]; then
      sync_bulwark_config_branding
    fi
    ok "Preserved existing Bulwark Webmail in ${WEBMAIL_DEST}"
    return 0
  fi

  if [[ "${REQUIRE_WEBMAIL}" -eq 1 ]]; then
    die "Failed to build/deploy Bulwark Webmail (requires git + Node.js >= 20.9 + npm)."
  fi
  warn "Bulwark Webmail skipped (build failed). Install later with: sudo bash deploy/bulwark/build-lite.sh"
}

ensure_selfsigned_cert() {
  local dom="$1"
  local dir="${CERTS_DIR}/${dom}"
  local cert="${dir}/fullchain.pem"
  local key="${dir}/privkey.pem"
  mkdir -p "${dir}"
  chmod 0750 "${dir}"
  if [[ -f "${cert}" && -f "${key}" ]]; then
    return 0
  fi
  openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
    -keyout "${key}" -out "${cert}" \
    -subj "/CN=${dom}" \
    -addext "subjectAltName=DNS:${dom}" >/dev/null 2>&1
  chmod 0644 "${cert}"
  chmod 0600 "${key}"
}

configure_nginx_and_tls() {
  ui_stage 7 "Nginx Reverse Proxy, Let's Encrypt ACME & Panel Daemons"
  rm -f /etc/nginx/sites-enabled/default

  if [[ "${SKIP_FIREWALL}" -eq 0 ]] && command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
    log "Detected active UFW firewall; allowing ManekPanel & ACME ports before TLS issuance..."
    local ufw_p
    for ufw_p in 22 "${SSH_PORT}" 80 443 25 465 587 993 995 2022 4190; do
      ufw allow "${ufw_p}/tcp" >/dev/null 2>&1 || true
    done
  fi

  local listen_v6_80="# IPv6 disabled on host"
  local listen_v6_443="# IPv6 disabled on host"
  local listen_v6_80_def="# IPv6 disabled on host"
  local listen_v6_443_def="# IPv6 disabled on host"
  if [[ "${BIND_WILDCARD}" == "[::]" ]]; then
    listen_v6_80="listen [::]:80;"
    listen_v6_443="listen [::]:443 ssl;"
    listen_v6_80_def="listen [::]:80 default_server;"
    listen_v6_443_def="listen [::]:443 ssl default_server;"
  fi

  local ssl_reject_block
  local ng_ver
  ng_ver="$(nginx -v 2>&1 | sed -n 's/.*nginx\/\([0-9.]*\).*/\1/p' | head -n1)"
  if [[ -n "${ng_ver}" ]] && dpkg --compare-versions "${ng_ver}" ge "1.19.4" 2>/dev/null; then
    ssl_reject_block="server {
    listen 443 ssl default_server;
    ${listen_v6_443_def}
    server_name _;
    ssl_reject_handshake on;
}"
  else
    ssl_reject_block="server {
    listen 443 ssl default_server;
    ${listen_v6_443_def}
    server_name _;
    ssl_certificate     /etc/manekpanel/certs/${PANEL_HOSTNAME}/fullchain.pem;
    ssl_certificate_key /etc/manekpanel/certs/${PANEL_HOSTNAME}/privkey.pem;
    server_tokens off;
    return 444;
}"
  fi

  # Start HTTP listener first so ACME HTTP-01 challenges work immediately
  render_template "${REPO_ROOT}/deploy/nginx/panel-http.conf.tmpl" /etc/nginx/sites-available/manekpanel.conf \
    "PANEL_HOSTNAME" "${PANEL_HOSTNAME}" \
    "LISTEN_V6_80" "${listen_v6_80}" \
    "LISTEN_V6_80_DEFAULT" "${listen_v6_80_def}"
  ln -sf /etc/nginx/sites-available/manekpanel.conf /etc/nginx/sites-enabled/manekpanel.conf
  nginx -t >>"${INSTALL_LOG}" 2>&1 || { ui_show_log_tail "Nginx HTTP bootstrap config failed"; die "nginx -t failed."; }
  systemctl enable --now nginx >>"${INSTALL_LOG}" 2>&1
  systemctl reload nginx >>"${INSTALL_LOG}" 2>&1

  if [[ "${NO_SSL}" -eq 0 ]]; then
    if ui_try_cmd "Issuing Let's Encrypt HTTPS certificate (${PANEL_HOSTNAME})" /usr/local/bin/manekpanel issue-ssl "${PANEL_HOSTNAME}" "${ADMIN_EMAIL}"; then
      SSL_MODE_RESULT="acme"
      ok "Let's Encrypt certificate issued for ${PANEL_HOSTNAME}"
    else
      if [[ "${STRICT_SSL}" -eq 1 ]]; then
        die "Let's Encrypt HTTP-01 failed for ${PANEL_HOSTNAME} (--strict-ssl enabled)."
      fi
      warn "Let's Encrypt HTTP-01 failed (verify DNS A record points here). Falling back to self-signed HTTPS."
      ensure_selfsigned_cert "${PANEL_HOSTNAME}"
      SSL_MODE_RESULT="selfsigned"
    fi
  else
    log "Skipping Let's Encrypt (--no-ssl); ensuring self-signed TLS certificate for HTTPS..."
    ensure_selfsigned_cert "${PANEL_HOSTNAME}"
    SSL_MODE_RESULT="selfsigned"
  fi

  render_template "${REPO_ROOT}/deploy/nginx/panel.conf.tmpl" /etc/nginx/sites-available/manekpanel.conf \
    "PANEL_HOSTNAME" "${PANEL_HOSTNAME}" \
    "LISTEN_V6_80" "${listen_v6_80}" \
    "LISTEN_V6_443" "${listen_v6_443}" \
    "LISTEN_V6_80_DEFAULT" "${listen_v6_80_def}" \
    "SSL_REJECT_BLOCK" "${ssl_reject_block}"
  nginx -t >>"${INSTALL_LOG}" 2>&1 || { ui_show_log_tail "Nginx TLS config failed"; die "nginx -t failed."; }
  systemctl reload nginx >>"${INSTALL_LOG}" 2>&1

  ui_run_cmd "Syncing TLS certificate & port 587 into Stalwart" /usr/local/bin/manekpanel sync-stalwart-cert "${PANEL_HOSTNAME}"
  write_install_metadata_env
  ok "Nginx HTTPS & Stalwart TLS configured (mode=${SSL_MODE_RESULT})"
}

start_panel_services() {
  log "Starting manekpanel-agent, manekpanel-api, manekpanel-sftp & TLS renewal timer..."
  systemctl enable manekpanel-agent manekpanel-api manekpanel-sftp manekpanel-cert-renew.timer
  systemctl restart manekpanel-agent
  local tries=0
  until [[ -S /run/manekpanel-agent/agent.sock ]]; do
    tries=$((tries + 1))
    [[ ${tries} -le 20 ]] || die "manekpanel-agent Unix socket /run/manekpanel-agent/agent.sock did not appear."
    sleep 1
  done

  systemctl restart manekpanel-api manekpanel-sftp
  systemctl start manekpanel-cert-renew.timer

  tries=0
  until curl -fsS "http://127.0.0.1:8080/api/v1/auth/status" >/dev/null 2>&1; do
    tries=$((tries + 1))
    [[ ${tries} -le 30 ]] || die "manekpanel-api did not become healthy on 127.0.0.1:8080."
    sleep 1
  done
  ok "All ManekPanel services are running"
}

# ------------------------------------------------------------------------------
# Security Stack: Fail2ban + nftables
# ------------------------------------------------------------------------------
configure_fail2ban_and_firewall() {
  ui_stage 8 "Security Hardening (Fail2ban Jails + Anti-Lockout nftables)"
  install -m 0644 "${REPO_ROOT}/deploy/fail2ban/stalwart-filter.conf" /etc/fail2ban/filter.d/stalwart.conf
  install -m 0644 "${REPO_ROOT}/deploy/fail2ban/stalwart-jail.conf" /etc/fail2ban/jail.d/stalwart.conf

  # Use native nftables banaction so Ubuntu/Debian minimal without legacy iptables works out-of-the-box
  if [[ -f /etc/fail2ban/action.d/nftables-multiport.conf ]]; then
    cat << 'EOF' > /etc/fail2ban/jail.d/00-manekpanel-nftables.conf
[DEFAULT]
banaction = nftables-multiport
banaction_allports = nftables-allports
EOF
    chmod 0644 /etc/fail2ban/jail.d/00-manekpanel-nftables.conf
  fi

  # Ubuntu 24.04 omits /var/log/auth.log by default; ensure sshd uses systemd backend if missing
  if [[ ! -f /var/log/auth.log && ! -f /etc/fail2ban/jail.d/sshd-systemd.conf ]]; then
    cat << 'EOF' > /etc/fail2ban/jail.d/sshd-systemd.conf
[sshd]
enabled = true
backend = systemd
EOF
    chmod 0644 /etc/fail2ban/jail.d/sshd-systemd.conf
  fi

  fail2ban-client -t >/dev/null
  systemctl enable --now fail2ban
  systemctl restart fail2ban
  ok "Fail2ban active with sshd and stalwart jails"

  if [[ "${SKIP_FIREWALL}" -eq 1 ]]; then
    log "Skipping nftables firewall configuration (--skip-firewall)."
    return 0
  fi

  log "Configuring nftables firewall (anti-lockout ports + SSH port ${SSH_PORT})..."
  local ports_csv="22, 2222, 80, 443, 25, 465, 587, 993, 995, 2022, 4190"
  if [[ "${SSH_PORT}" != "22" && "${SSH_PORT}" != "2222" ]]; then
    ports_csv="22, ${SSH_PORT}, 2222, 80, 443, 25, 465, 587, 993, 995, 2022, 4190"
  fi
  render_template "${REPO_ROOT}/deploy/nftables/manekpanel.nft.tmpl" /etc/nftables.d/manekpanel.nft \
    "ANTI_LOCKOUT_PORTS" "${ports_csv}" \
    "SSH_PORT_COMMENT" "Detected active SSH port: ${SSH_PORT}"

  if [[ ! -f /etc/nftables.conf ]]; then
    printf '#!/usr/sbin/nft -f\ninclude "/etc/nftables.d/*.nft"\n' > /etc/nftables.conf
  elif ! grep -q '/etc/nftables\.d/\*\.nft' /etc/nftables.conf; then
    printf '\ninclude "/etc/nftables.d/*.nft"\n' >> /etc/nftables.conf
  fi

  nft -c -f /etc/nftables.d/manekpanel.nft
  nft -f /etc/nftables.d/manekpanel.nft
  systemctl enable nftables >/dev/null 2>&1 || true
  ok "nftables firewall rules applied"
}

# ------------------------------------------------------------------------------
# Pillar 5: Final End-to-End Verification & Summary Banner
# ------------------------------------------------------------------------------
verify_installation() {
  ui_stage 9 "Post-Install Verification & Health Checks"

  local -a check_names=()
  local -a check_states=()
  local -a check_details=()
  local fail_count=0

  local svc svc_label
  for svc in postgresql mariadb stalwart-mail manekpanel-agent manekpanel-api manekpanel-sftp nginx fail2ban; do
    case "${svc}" in
      postgresql)    svc_label="PostgreSQL DB" ;;
      mariadb)       svc_label="MariaDB Server" ;;
      stalwart-mail) svc_label="Stalwart Mail" ;;
      manekpanel-agent) svc_label="ManekPanel Agent" ;;
      manekpanel-api)  svc_label="ManekPanel API" ;;
      manekpanel-sftp) svc_label="ManekPanel SFTP" ;;
      nginx)         svc_label="Nginx Reverse" ;;
      fail2ban)      svc_label="Fail2ban Jails" ;;
      *)             svc_label="${svc}" ;;
    esac
    check_names+=("${svc_label}")
    if systemctl is-active --quiet "${svc}"; then
      check_states+=("PASS")
      check_details+=("active")
    else
      check_states+=("FAIL")
      check_details+=("inactive")
      fail_count=$((fail_count + 1))
    fi
  done

  local doc_tries=0 doc_out=""
  until doc_out="$(/usr/local/bin/manekpanel doctor 2>&1)" && printf '%s' "${doc_out}" | grep -qi "\[OK\].*Stalwart telemetry webhook"; do
    doc_tries=$((doc_tries + 1))
    if [[ ${doc_tries} -ge 45 ]]; then
      break
    fi
    sleep 1
  done
  printf '%s\n' "${doc_out}" >> "${INSTALL_LOG}"

  check_names+=("Telemetry Hook")
  if printf '%s' "${doc_out}" | grep -qi "\[OK\].*Stalwart telemetry webhook"; then
    local ev_detail
    ev_detail="$(printf '%s\n' "${doc_out}" | grep -i "Stalwart telemetry webhook" | head -n 1 | grep -oE '[0-9]+ events' || true)"
    check_states+=("PASS")
    check_details+=("${ev_detail:-signed}")
  else
    check_states+=("WARN")
    check_details+=("syncing/pending")
  fi

  check_names+=("API /auth/status")
  if curl -fsS "http://127.0.0.1:8080/api/v1/auth/status" >/dev/null 2>&1; then
    check_states+=("PASS")
    check_details+=("HTTP 200")
  else
    check_states+=("FAIL")
    check_details+=("down")
    fail_count=$((fail_count + 1))
  fi

  local internal_code landing_code panel_code
  internal_code="$(curl -ksS -o /dev/null -w '%{http_code}' --resolve "${PANEL_HOSTNAME}:443:127.0.0.1" "https://${PANEL_HOSTNAME}/internal/hooks/stalwart" 2>/dev/null || echo "000")"
  check_names+=("Guard /internal/")
  if [[ "${internal_code}" == "403" ]]; then
    check_states+=("PASS")
    check_details+=("HTTP 403")
  else
    check_states+=("FAIL")
    check_details+=("HTTP ${internal_code}")
    fail_count=$((fail_count + 1))
  fi

  landing_code="$(curl -ksS -o /dev/null -w '%{http_code}' --resolve "${PANEL_HOSTNAME}:443:127.0.0.1" "https://${PANEL_HOSTNAME}/" 2>/dev/null || echo "000")"
  check_names+=("Public Landing /")
  if [[ "${landing_code}" == "200" ]]; then
    check_states+=("PASS")
    check_details+=("HTTP 200")
  else
    check_states+=("FAIL")
    check_details+=("HTTP ${landing_code}")
    fail_count=$((fail_count + 1))
  fi

  panel_code="$(curl -ksS -o /dev/null -w '%{http_code}' --resolve "${PANEL_HOSTNAME}:443:127.0.0.1" "https://${PANEL_HOSTNAME}${PANEL_BASE_PATH}/" 2>/dev/null || echo "000")"
  check_names+=("Admin ${PANEL_BASE_PATH}/")
  if [[ "${panel_code}" == "200" ]]; then
    check_states+=("PASS")
    check_details+=("HTTP 200")
  else
    check_states+=("FAIL")
    check_details+=("HTTP ${panel_code}")
    fail_count=$((fail_count + 1))
  fi

  if [[ -f "${WEBMAIL_DEST}/index.html" ]]; then
    local wm_code
    wm_code="$(curl -ksS -o /dev/null -w '%{http_code}' --resolve "${PANEL_HOSTNAME}:443:127.0.0.1" "https://${PANEL_HOSTNAME}/mail/" 2>/dev/null || echo "000")"
    check_names+=("Bulwark /mail/")
    if [[ "${wm_code}" == "200" ]]; then
      check_states+=("PASS")
      check_details+=("HTTP 200")
    else
      check_states+=("WARN")
      check_details+=("HTTP ${wm_code}")
    fi
  fi

  ui_box_top "Service Verification"
  local idx=0 total=${#check_names[@]}
  while [[ ${idx} -lt ${total} ]]; do
    local n1="${check_names[${idx}]}" s1="${check_states[${idx}]}" d1="${check_details[${idx}]}"
    local c1="${C_GREEN}"
    [[ "${s1}" == "WARN" ]] && c1="${C_AMBER}"
    [[ "${s1}" == "FAIL" ]] && c1="${C_RED}"
    local cell1
    cell1="$(printf '%-16s %-9s' "${n1:0:16}" "${d1:0:9}")"
    if [[ $((idx + 1)) -lt ${total} ]]; then
      local n2="${check_names[$((idx + 1))]}" s2="${check_states[$((idx + 1))]}" d2="${check_details[$((idx + 1))]}"
      local c2="${C_GREEN}"
      [[ "${s2}" == "WARN" ]] && c2="${C_AMBER}"
      [[ "${s2}" == "FAIL" ]] && c2="${C_RED}"
      local cell2
      cell2="$(printf '%-16s %-9s' "${n2:0:16}" "${d2:0:9}")"
      printf '%s│%s  %s[%4s]%s %s   %s[%4s]%s %s    %s│%s\n' \
        "${C_GOLD}" "${C_RST}" \
        "${c1}${C_BOLD}" "${s1}" "${C_RST}" "${cell1}" \
        "${c2}${C_BOLD}" "${s2}" "${C_RST}" "${cell2}" \
        "${C_GOLD}" "${C_RST}"
    else
      printf '%s│%s  %s[%4s]%s %-66s%s│%s\n' \
        "${C_GOLD}" "${C_RST}" \
        "${c1}${C_BOLD}" "${s1}" "${C_RST}" "${cell1}" \
        "${C_GOLD}" "${C_RST}"
    fi
    idx=$((idx + 2))
  done
  ui_box_bottom

  if [[ ${fail_count} -gt 0 ]]; then
    die "${fail_count} verification check(s) failed. See ${INSTALL_LOG} or run: manekpanel doctor"
  fi
  ok "All verification checks passed"
}

print_summary_banner() {
  local admin_pass_display="(preserved existing owner password)"
  if [[ "${ADMIN_CREATED_NOW}" -eq 1 ]]; then
    admin_pass_display="${ADMIN_PASSWORD}"
  fi
  local php_detected
  php_detected="$(find /run/php -maxdepth 1 -name 'php*-fpm.sock' -printf '%f ' 2>/dev/null | sed 's/php//g; s/-fpm\.sock//g; s/ *$//' || true)"
  php_detected="${php_detected:-none}"
  local webmail_display="https://${PANEL_HOSTNAME}/mail/"
  if [[ ! -f "${WEBMAIL_DEST}/index.html" ]]; then
    webmail_display="(skipped/not installed)"
  fi

  local total_secs=$(( $(date +%s) - INSTALL_START_EPOCH ))
  local total_fmt
  total_fmt="$(printf '%02dm %02ds' "$((total_secs / 60))" "$((total_secs % 60))")"

  # Live non-blocking DNS & PTR readiness snapshot
  local dns_a="MISSING" dns_ptr="NEEDS PTR" dns_mx="MISSING" dns_dmarc="MISSING"
  if command -v dig >/dev/null 2>&1; then
    local q_a q_ptr q_mx q_dmarc
    q_a="$(dig +short +time=2 +tries=1 A "${PANEL_HOSTNAME}" 2>/dev/null | head -n 1 || true)"
    if [[ -n "${q_a}" && -n "${PUBLIC_IPV4}" && "${q_a}" == "${PUBLIC_IPV4}" ]]; then
      dns_a="OK (${q_a})"
    elif [[ -n "${q_a}" ]]; then
      dns_a="SET (${q_a})"
    fi
    if [[ -n "${PUBLIC_IPV4}" ]]; then
      q_ptr="$(dig +short +time=2 +tries=1 -x "${PUBLIC_IPV4}" 2>/dev/null | sed 's/\.$//' | head -n 1 || true)"
      [[ -n "${q_ptr}" ]] && dns_ptr="OK (${q_ptr})"
    fi
    q_mx="$(dig +short +time=2 +tries=1 MX "${PANEL_HOSTNAME}" 2>/dev/null | head -n 1 || true)"
    [[ -n "${q_mx}" ]] && dns_mx="OK"
    q_dmarc="$(dig +short +time=2 +tries=1 TXT "_dmarc.${PANEL_HOSTNAME}" 2>/dev/null | grep -i 'v=DMARC1' | head -n 1 || true)"
    [[ -n "${q_dmarc}" ]] && dns_dmarc="OK"
  fi

  printf '\n'
  ui_box_top "ManekPanel (${PANEL_BRAND_NAME}) v${MANEKPANEL_RELEASE} — Installed in ${total_fmt}"
  ui_box_kv "Landing Page" "https://${PANEL_HOSTNAME}/" "${C_CYAN}${C_BOLD}"
  ui_box_kv "Admin Console" "https://${PANEL_HOSTNAME}${PANEL_BASE_PATH}/" "${C_GOLD}${C_BOLD}"
  ui_box_kv "Webmail URL" "${webmail_display}" "${C_GREEN}${C_BOLD}"
  ui_box_kv "Admin Email" "${ADMIN_EMAIL}" "${C_WHITE}"
  ui_box_kv "Admin Password" "${admin_pass_display}" "${C_AMBER}${C_BOLD}"
  printf '%s├───────────────────────────────────────────────────────────────────────────┤%s\n' "${C_GOLD}" "${C_RST}"
  ui_box_kv "TLS Mode" "${SSL_MODE_RESULT} (/etc/manekpanel/certs/${PANEL_HOSTNAME}/)" "${C_GREEN}"
  ui_box_kv "Mail / PHP" "Stalwart ${STALWART_VERSION} (DKIM: ${DEFAULT_DKIM_SELECTOR}) · PHP-FPM ${php_detected}" "${C_WHITE}"
  ui_box_kv "Active Ports" "80,443,25,465,587,993,995,2022,4190 (8080/8085 local)" "${C_DIM}"
  ui_box_kv "DNS Readiness" "A:${dns_a%% *} | PTR:${dns_ptr%% *} | MX:${dns_mx} | DMARC:${dns_dmarc}" "${C_CYAN}"
  ui_box_kv "Env Secrets" "${ENV_DIR}/{manekpanel,agent,sftp,stalwart}.env (0600)" "${C_DIM}"
  ui_box_kv "Diagnostics" "manekpanel doctor  |  Log: ${INSTALL_LOG}" "${C_DIM}"
  if [[ "${SSL_MODE_RESULT}" == "selfsigned" ]]; then
    ui_box_kv "Enable ACME" "manekpanel issue-ssl ${PANEL_HOSTNAME} ${ADMIN_EMAIL}" "${C_AMBER}"
  fi
  ui_box_bottom
  printf '\n'
}

main() {
  parse_args "$@"
  ui_init
  ui_init_log
  ui_splash_banner
  preflight_checks
  snapshot_existing_configs
  install_packages_and_users
  install_binaries_and_units
  resolve_or_generate_secrets
  write_isolated_env_files
  setup_databases
  provision_stalwart_v1
  deploy_bulwark_webmail
  configure_nginx_and_tls
  start_panel_services
  configure_fail2ban_and_firewall
  verify_installation
  INSTALL_DONE=1
  print_summary_banner
}

main "$@"
