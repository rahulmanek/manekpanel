#!/usr/bin/env bash
set -euo pipefail

# ManekPanel Safe Updater (/usr/local/bin/manekpanel-update)
# Supports prebuilt GitHub Release bundles (stable / edge) and --from-source builds.

REPO_SLUG="${PANEL_REPO:-rahulmanek/manekpanel}"
INSTALL_ENV="/etc/manekpanel/install.env"
PANEL_ENV="/etc/manekpanel/manekpanel.env"
BIN_DIR="/usr/local/bin"
BACKUP_BIN_DIR="/var/backups/manekpanel/prev-bin"
SRC_DIR="/opt/manekpanel"
LOG_FILE="/var/log/manekpanel-update.log"
LOCK_FILE="/run/manekpanel-update.lock"
UPDATE_START_EPOCH="$(date +%s)"
TOTAL_STAGES=5

CHANNEL=""
CHECK_ONLY=0
FROM_SOURCE=0
FORCE=0
YES=0
WITH_WEBMAIL=0
WITH_STALWART=0

UI_TTY=0
UI_COLOR=0
C_GOLD=""
C_AMBER=""
C_GREEN=""
C_RED=""
C_CYAN=""
C_DIM=""
C_WHITE=""
C_BOLD=""
C_RST=""

usage() {
  cat << 'EOF'
ManekPanel Updater (by iDevelop Pro)

Usage:
  manekpanel update [options]

Options:
  --channel <stable|edge>   Release channel (default: saved channel or stable)
  --check                   Check for updates without making any changes
  --from-source             Build from Git source in /opt/manekpanel instead of release bundle
  --force                   Run even if already at the latest version or a job is active
  --yes                     Non-interactive mode (used by UI / cron)
  --with-webmail            Also rebuild/update Bulwark Lite webmail if configured
  --with-stalwart           Also check/update Stalwart binary note
  -h, --help                Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --channel)
      [[ $# -ge 2 ]] || { echo "[ERR] --channel requires stable or edge" >&2; exit 1; }
      CHANNEL="$2"
      shift 2
      ;;
    --check)
      CHECK_ONLY=1
      shift
      ;;
    --from-source)
      FROM_SOURCE=1
      shift
      ;;
    --force)
      FORCE=1
      shift
      ;;
    --yes|-y)
      YES=1
      shift
      ;;
    --with-webmail)
      WITH_WEBMAIL=1
      shift
      ;;
    --with-stalwart)
      WITH_STALWART=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[ERR] Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
done

ui_init() {
  if [[ -t 1 && "${YES}" -eq 0 ]]; then
    UI_TTY=1
    if [[ -z "${NO_COLOR:-}" && "${TERM:-dumb}" != "dumb" ]]; then
      UI_COLOR=1
      C_GOLD=$'\033[38;5;220m'
      C_AMBER=$'\033[38;5;214m'
      C_GREEN=$'\033[38;5;42m'
      C_RED=$'\033[38;5;196m'
      C_CYAN=$'\033[38;5;39m'
      C_DIM=$'\033[38;5;244m'
      C_WHITE=$'\033[38;5;255m'
      C_BOLD=$'\033[1m'
      C_RST=$'\033[0m'
    fi
  fi
}

log()  { printf '%s[INFO]%s %s\n' "${C_CYAN}" "${C_RST}" "$*"; }
ok()   { printf '%s[OK]%s   %s\n' "${C_GREEN}" "${C_RST}" "$*"; }
warn() { printf '%s[WARN]%s %s\n' "${C_AMBER}" "${C_RST}" "$*" >&2; }
err()  { printf '%s[ERR]%s  %s\n' "${C_RED}" "${C_RST}" "$*" >&2; }
die()  { err "$*"; exit 1; }

ui_box_top() {
  local title="$1"
  local pad=$((72 - ${#title}))
  [[ ${pad} -lt 1 ]] && pad=1
  local line="" i=0
  while [[ ${i} -lt ${pad} ]]; do
    line="${line}─"
    i=$((i + 1))
  done
  printf '%s┌─ %s%s %s%s┐%s\n' "${C_GOLD}" "${C_BOLD}${C_WHITE}" "${title}" "${C_GOLD}" "${line}" "${C_RST}"
}

ui_box_kv() {
  local k="$1" v="$2" col="${3:-$C_WHITE}"
  printf '%s│%s  %s%-18s%s %s%-54s%s%s│%s\n' \
    "${C_GOLD}" "${C_RST}" "${C_DIM}" "${k}" "${C_RST}" "${col}" "${v:0:54}" "${C_RST}" "${C_GOLD}" "${C_RST}"
}

ui_box_bottom() {
  printf '%s└───────────────────────────────────────────────────────────────────────────┘%s\n' "${C_GOLD}" "${C_RST}"
}

ui_banner() {
  local cur_v="$1" cur_c="$2"
  [[ "${UI_TTY}" -eq 1 ]] || return 0
  printf '\n'
  printf '%s  ManekPanel Updater%s %s(current: v%s · %s · channel: %s)%s\n' \
    "${C_GOLD}${C_BOLD}" "${C_RST}" "${C_DIM}" "${cur_v}" "${cur_c:-dev}" "${CHANNEL}" "${C_RST}"
}

ui_stage() {
  local idx="$1" title="$2"
  local pct=$(( (idx * 100) / TOTAL_STAGES ))
  local filled=$(( (idx * 20) / TOTAL_STAGES ))
  local empty=$((20 - filled))
  local bar="" f=0 e=0
  while [[ ${f} -lt ${filled} ]]; do bar="${bar}█"; f=$((f + 1)); done
  while [[ ${e} -lt ${empty} ]]; do bar="${bar}░"; e=$((e + 1)); done
  local elapsed=$(( $(date +%s) - UPDATE_START_EPOCH ))
  local mm=$((elapsed / 60)) ss=$((elapsed % 60))
  printf '\n%s[%d/%d]%s %s[%s]%s %s%3d%%%s %s· %02d:%02d%s  %s%s%s\n' \
    "${C_GOLD}${C_BOLD}" "${idx}" "${TOTAL_STAGES}" "${C_RST}" \
    "${C_AMBER}" "${bar}" "${C_RST}" \
    "${C_GOLD}" "${pct}" "${C_RST}" \
    "${C_DIM}" "${mm}" "${ss}" "${C_RST}" \
    "${C_BOLD}${C_WHITE}" "${title}" "${C_RST}"
}

read_env_val() {
  local file="$1" key="$2"
  [[ -f "${file}" ]] || return 0
  awk -F= -v k="${key}" '$1 == k {sub(/^[^=]*=/, "", $0); gsub(/^"|"$/, "", $0); print $0; exit}' "${file}" 2>/dev/null || true
}

if [[ -z "${CHANNEL}" ]]; then
  CHANNEL="$(read_env_val "${INSTALL_ENV}" "PANEL_UPDATE_CHANNEL")"
  CHANNEL="${CHANNEL:-stable}"
fi
case "${CHANNEL}" in
  stable|edge) ;;
  *) die "Invalid channel '${CHANNEL}'. Expected 'stable' or 'edge'." ;;
esac

ui_init

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) die "Unsupported CPU architecture: $(uname -m)" ;;
  esac
}

installed_commit() {
  if [[ -x "${BIN_DIR}/manekpanel" ]]; then
    local info
    info="$("${BIN_DIR}/manekpanel" version --json 2>/dev/null || true)"
    if [[ -n "${info}" ]] && command -v jq >/dev/null 2>&1; then
      printf '%s' "${info}" | jq -r '.commit // empty' 2>/dev/null || true
      return 0
    fi
  fi
  echo ""
}

installed_version() {
  if [[ -x "${BIN_DIR}/manekpanel" ]]; then
    local info
    info="$("${BIN_DIR}/manekpanel" version --json 2>/dev/null || true)"
    if [[ -n "${info}" ]] && command -v jq >/dev/null 2>&1; then
      printf '%s' "${info}" | jq -r '.version // "1.0.0"' 2>/dev/null || echo "1.0.0"
      return 0
    fi
  fi
  echo "unknown"
}

fetch_remote_release_meta() {
  local chan="$1" api_url rel_json tag target_commit meta_url
  if [[ "${chan}" == "edge" ]]; then
    api_url="https://api.github.com/repos/${REPO_SLUG}/releases/tags/edge"
  else
    api_url="https://api.github.com/repos/${REPO_SLUG}/releases/latest"
  fi
  rel_json="$(curl -fsSL -H 'Accept: application/vnd.github+json' --connect-timeout 10 --max-time 25 "${api_url}" 2>/dev/null || true)"
  if [[ -z "${rel_json}" ]]; then
    return 1
  fi
  if command -v jq >/dev/null 2>&1; then
    tag="$(printf '%s' "${rel_json}" | jq -r '.tag_name // empty')"
    target_commit="$(printf '%s' "${rel_json}" | jq -r '.target_commitish // empty')"
    meta_url="$(printf '%s' "${rel_json}" | jq -r '.assets[]? | select(.name=="metadata.json") | .browser_download_url' | head -n1)"
    if [[ -n "${meta_url}" ]]; then
      local meta_json
      meta_json="$(curl -fsSL --connect-timeout 10 --max-time 20 "${meta_url}" 2>/dev/null || true)"
      if [[ -n "${meta_json}" ]]; then
        REMOTE_VERSION="$(printf '%s' "${meta_json}" | jq -r '.version // empty')"
        REMOTE_COMMIT="$(printf '%s' "${meta_json}" | jq -r '.commit // empty')"
      fi
    fi
    REMOTE_TAG="${tag}"
    [[ -z "${REMOTE_VERSION:-}" ]] && REMOTE_VERSION="${tag#v}"
    [[ -z "${REMOTE_COMMIT:-}" ]] && REMOTE_COMMIT="${target_commit:0:7}"
    return 0
  fi
  return 1
}

if [[ "${CHECK_ONLY}" -eq 1 ]]; then
  cur_ver="$(installed_version)"
  cur_commit="$(installed_commit)"
  if [[ "${FROM_SOURCE}" -eq 1 ]]; then
    REMOTE_COMMIT="$(git ls-remote "https://github.com/${REPO_SLUG}.git" refs/heads/main 2>/dev/null | awk '{print substr($1,1,7)}' || true)"
    [[ -n "${REMOTE_COMMIT}" ]] || die "Unable to query git repository https://github.com/${REPO_SLUG}.git."
    REMOTE_VERSION="main-${REMOTE_COMMIT}"
    REMOTE_TAG="main"
  else
    fetch_remote_release_meta "${CHANNEL}" || die "Could not check GitHub releases for ${REPO_SLUG} (${CHANNEL}). Pass --from-source to check git source directly."
  fi
  printf '\n'
  ui_box_top "ManekPanel Update Check (channel: ${CHANNEL})"
  ui_box_kv "Installed" "v${cur_ver} (${cur_commit:-unknown})" "${C_WHITE}"
  ui_box_kv "Latest Available" "v${REMOTE_VERSION:-unknown} (${REMOTE_COMMIT:-unknown})" "${C_CYAN}"
  if [[ -n "${cur_commit}" && -n "${REMOTE_COMMIT}" && "${cur_commit}" == "${REMOTE_COMMIT}" ]]; then
    ui_box_kv "Status" "Up to date" "${C_GREEN}${C_BOLD}"
    ui_box_bottom
  else
    ui_box_kv "Status" "Update available" "${C_AMBER}${C_BOLD}"
    ui_box_kv "Run Command" "sudo manekpanel update --channel ${CHANNEL}" "${C_GOLD}"
    ui_box_bottom
  fi
  printf '\n'
  exit 0
fi

[[ "$(id -u)" -eq 0 ]] || die "manekpanel update must run as root (use: sudo manekpanel update)."

mkdir -p "$(dirname "${LOG_FILE}")" /var/tmp /var/backups/manekpanel
if [[ "${YES}" -eq 1 ]]; then
  : > "${LOG_FILE}"
fi
# Write clean plain text to LOG_FILE unbuffered while showing color UI on terminal
exec > >(tee >(sed -u -E 's/\x1b\[[0-9;]*[a-zA-Z]//g' >> "${LOG_FILE}")) 2>&1

exec 200>"${LOCK_FILE}"
flock -n 200 || die "Another manekpanel update is already running (${LOCK_FILE})."

ARCH="$(detect_arch)"
cur_ver="$(installed_version)"
cur_commit="$(installed_commit)"
ui_banner "${cur_ver}" "${cur_commit}"

# ── Stage 1: Pre-Flight & Release Check ───────────────────────────────────────
ui_stage 1 "Pre-Flight Checks & Release Lookup (${CHANNEL})"

for check_dir in /usr/local/bin /var/tmp; do
  avail_mb="$(df -Pm "${check_dir}" | awk 'NR==2 {print $4}')"
  [[ -n "${avail_mb}" && "${avail_mb}" -ge 300 ]] || die "Insufficient free disk space on ${check_dir} (${avail_mb:-0} MB free; need >= 300 MB)."
done
ok "Disk space sufficient"

if [[ "${FORCE}" -ne 1 ]]; then
  db_url="$(read_env_val "${PANEL_ENV}" "PANEL_DATABASE_URL")"
  if [[ -n "${db_url}" ]] && command -v psql >/dev/null 2>&1; then
    active_migs="$(psql "${db_url}" -tAc "SELECT count(*) FROM migration_runs WHERE status IN ('discovering', 'queued', 'running', 'delta_queued', 'delta_running');" 2>/dev/null | tr -d '[:space:]' || echo "0")"
    if [[ "${active_migs}" =~ ^[0-9]+$ ]] && [[ "${active_migs}" -gt 0 ]]; then
      die "Cannot update while ${active_migs} cPanel migration(s) are running. Wait until finished or pass --force."
    fi
  fi
fi
ok "No active migrations blocking update"

STAGE_DIR="$(mktemp -d /var/tmp/manekpanel-update-XXXXXX)"
cleanup_stage() { rm -rf "${STAGE_DIR}"; }
trap cleanup_stage EXIT

# ── Stage 2: Download / Build & Verify ────────────────────────────────────────
ui_stage 2 "Fetch & Verify ManekPanel Bundle (linux/${ARCH})"

BUNDLE_READY=0
if [[ "${FROM_SOURCE}" -eq 0 ]]; then
  if fetch_remote_release_meta "${CHANNEL}" && [[ -n "${REMOTE_TAG:-}" ]]; then
    if [[ "${FORCE}" -ne 1 && -n "${cur_commit}" && -n "${REMOTE_COMMIT:-}" && "${cur_commit}" == "${REMOTE_COMMIT}" ]]; then
      printf '\n'
      ui_box_top "ManekPanel Is Already Up To Date"
      ui_box_kv "Installed" "v${cur_ver} (${cur_commit})" "${C_GREEN}${C_BOLD}"
      ui_box_kv "Channel" "${CHANNEL}" "${C_CYAN}"
      ui_box_kv "Force Reinstall" "sudo manekpanel update --channel ${CHANNEL} --force" "${C_DIM}"
      ui_box_bottom
      printf '\n'
      exit 0
    fi
    if [[ "${CHANNEL}" == "edge" ]]; then
      BASE_DL="https://github.com/${REPO_SLUG}/releases/download/edge"
    else
      BASE_DL="https://github.com/${REPO_SLUG}/releases/latest/download"
    fi
    TAR_NAME="manekpanel-linux-${ARCH}.tar.gz"
    log "Downloading ${TAR_NAME} (${REMOTE_VERSION:-${REMOTE_TAG}})..."
    if curl -fsSL --retry 3 --retry-delay 2 "${BASE_DL}/${TAR_NAME}" -o "${STAGE_DIR}/${TAR_NAME}" &&
       curl -fsSL --retry 3 --retry-delay 2 "${BASE_DL}/SHA256SUMS" -o "${STAGE_DIR}/SHA256SUMS"; then
      (cd "${STAGE_DIR}" && grep -E "[[:space:]]${TAR_NAME}$" SHA256SUMS | sha256sum -c - >/dev/null) \
        || die "SHA256 checksum verification failed for ${TAR_NAME}."
      tar -xzf "${STAGE_DIR}/${TAR_NAME}" -C "${STAGE_DIR}"
      BUNDLE_READY=1
      ok "Downloaded & verified SHA256 checksum"
    else
      if command -v go >/dev/null 2>&1 && { command -v pnpm >/dev/null 2>&1 || command -v npm >/dev/null 2>&1; }; then
        warn "Prebuilt release asset unavailable for ${CHANNEL}/${ARCH}; falling back to source build."
      else
        die "Prebuilt release asset unavailable for ${CHANNEL}/${ARCH}. Try --channel edge or run --from-source with Go & Node installed."
      fi
    fi
  else
    if command -v go >/dev/null 2>&1 && { command -v pnpm >/dev/null 2>&1 || command -v npm >/dev/null 2>&1; }; then
      warn "No published ${CHANNEL} release found yet; falling back to source build."
    else
      die "No ${CHANNEL} release is published on GitHub yet. Run: sudo manekpanel update --channel edge"
    fi
  fi
fi

if [[ "${BUNDLE_READY}" -eq 0 ]]; then
  command -v git >/dev/null 2>&1 || die "git is required for source build."
  export TMPDIR=/var/tmp GOTMPDIR=/var/tmp
  export PATH="${HOME}/.local/go/bin:${HOME}/.local/node/bin:/usr/local/go/bin:/usr/local/bin:${PATH}"
  if [[ ! -d "${SRC_DIR}/.git" ]]; then
    rm -rf "${SRC_DIR}"
    log "Cloning ${REPO_SLUG} into ${SRC_DIR}..."
    git clone --depth 1 --branch main "https://github.com/${REPO_SLUG}.git" "${SRC_DIR}" >/dev/null
  else
    log "Fetching latest main in ${SRC_DIR}..."
    git -C "${SRC_DIR}" fetch --depth 1 origin main >/dev/null
    git -C "${SRC_DIR}" reset --hard origin/main >/dev/null
  fi
  remote_git_commit="$(git -C "${SRC_DIR}" rev-parse --short=7 HEAD)"
  if [[ "${FORCE}" -ne 1 && -n "${cur_commit}" && "${cur_commit}" == "${remote_git_commit}" ]]; then
    ok "Source checkout already matches running commit (${cur_commit})."
    exit 0
  fi
  command -v go >/dev/null 2>&1 || die "Go compiler not found for --from-source build."
  command -v pnpm >/dev/null 2>&1 || command -v npm >/dev/null 2>&1 || die "Node.js/pnpm not found for --from-source build."

  mem_mb="$(awk '/MemTotal:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)"
  swap_mb="$(awk '/SwapTotal:/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 0)"
  if [[ "${mem_mb}" -lt 2600 && "${swap_mb}" -lt 1024 && ! -f /swapfile ]]; then
    log "Adding temporary 2 GB swapfile for source compilation..."
    if (fallocate -l 2G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none) && chmod 0600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile; then
      ok "Activated 2 GB swapfile"
    else
      rm -f /swapfile
      warn "Could not enable /swapfile (kernel/container limit); continuing build..."
    fi
  fi

  log "Compiling frontend UI and static Go binaries..."
  make -C "${SRC_DIR}" build-all PANEL_COMMIT="${remote_git_commit}"
  mkdir -p "${STAGE_DIR}/bin" "${STAGE_DIR}/deploy" "${STAGE_DIR}/apps/manekpanel-api/branding"
  cp -a "${SRC_DIR}/bin/." "${STAGE_DIR}/bin/"
  cp -r "${SRC_DIR}/deploy/." "${STAGE_DIR}/deploy/"
  cp -r "${SRC_DIR}/apps/manekpanel-api/branding/." "${STAGE_DIR}/apps/manekpanel-api/branding/"
  ok "Compiled static binaries from source (${remote_git_commit})"
fi

for b in manekpanel-api manekpanel-agent manekpanel manekpanel-sftp; do
  [[ -x "${STAGE_DIR}/bin/${b}" ]] || die "Staged binary missing: ${b}"
done
"${STAGE_DIR}/bin/manekpanel" version >/dev/null || die "Staged manekpanel binary failed execution test."
"${STAGE_DIR}/bin/manekpanel-api" --dump-openapi "${STAGE_DIR}/openapi-smoke.json" >/dev/null 2>&1 \
  || die "Staged manekpanel-api binary failed startup smoke test."
rm -f "${STAGE_DIR}/openapi-smoke.json"
ok "Staged binaries passed execution smoke test"

# ── Stage 3: Backup & Database Migrations ─────────────────────────────────────
ui_stage 3 "Backup Previous Binaries & Apply DB Migrations"

mkdir -p "${BACKUP_BIN_DIR}"
for b in manekpanel-api manekpanel-agent manekpanel manekpanel-sftp; do
  if [[ -x "${BIN_DIR}/${b}" ]]; then
    cp -f "${BIN_DIR}/${b}" "${BACKUP_BIN_DIR}/${b}"
  fi
done
ok "Previous binaries backed up to ${BACKUP_BIN_DIR}"

log "Pausing manekpanel-api & manekpanel-sftp (Stalwart Mail & Nginx stay online)..."
systemctl stop manekpanel-api manekpanel-sftp 2>/dev/null || true

if [[ -f "${PANEL_ENV}" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "${PANEL_ENV}"
  set +a
fi

BACKUP_DB_FILE=""
if [[ -n "${PANEL_DATABASE_URL:-}" ]] && command -v pg_dump >/dev/null 2>&1; then
  BACKUP_DB_FILE="/var/backups/manekpanel/pre-update-db-$(date +%Y%m%d-%H%M%S).dump"
  log "Taking pre-migration PostgreSQL backup -> ${BACKUP_DB_FILE}..."
  if pg_dump --format=custom --no-owner --no-privileges --file="${BACKUP_DB_FILE}" "${PANEL_DATABASE_URL}" >>"${LOG_FILE}" 2>&1; then
    chmod 0600 "${BACKUP_DB_FILE}"
    # Retain only the 5 most recent pre-update DB dumps
    ls -t /var/backups/manekpanel/pre-update-db-*.dump 2>/dev/null | tail -n +6 | xargs -r rm -f || true
    ok "Pre-migration database snapshot saved (${BACKUP_DB_FILE})"
  else
    warn "Pre-migration pg_dump failed; restarting previous services before aborting..."
    systemctl start manekpanel-sftp manekpanel-api || true
    die "Pre-migration PostgreSQL backup failed. Check ${LOG_FILE}."
  fi
fi

"${STAGE_DIR}/bin/manekpanel" migrate || {
  warn "Migration failed; restarting previous services..."
  systemctl start manekpanel-sftp manekpanel-api || true
  if [[ -n "${BACKUP_DB_FILE}" && -f "${BACKUP_DB_FILE}" ]]; then
    die "Database migration failed. Pre-migration dump preserved at ${BACKUP_DB_FILE}. Check ${LOG_FILE}."
  fi
  die "Database migration failed. Check ${LOG_FILE}."
}

# ── Stage 4: Atomic Binary Swap & Service Restart ─────────────────────────────
ui_stage 4 "Install New Binaries & Restart Services"

for b in manekpanel-api manekpanel-agent manekpanel manekpanel-sftp; do
  install -m 0755 "${STAGE_DIR}/bin/${b}" "${BIN_DIR}/${b}.new"
  mv -Tf "${BIN_DIR}/${b}.new" "${BIN_DIR}/${b}"
done
if [[ -f "${STAGE_DIR}/deploy/update.sh" ]]; then
  install -m 0755 "${STAGE_DIR}/deploy/update.sh" "${BIN_DIR}/manekpanel-update.new"
  mv -Tf "${BIN_DIR}/manekpanel-update.new" "${BIN_DIR}/manekpanel-update"
fi

for unit in manekpanel-agent.service manekpanel-api.service manekpanel-sftp.service stalwart-mail.service manekpanel-cert-renew.service manekpanel-cert-renew.timer; do
  if [[ -f "${STAGE_DIR}/deploy/systemd/${unit}" ]]; then
    install -m 0644 "${STAGE_DIR}/deploy/systemd/${unit}" "/etc/systemd/system/${unit}"
  fi
done
systemctl daemon-reload
systemctl restart manekpanel-cert-renew.timer 2>/dev/null || true

if [[ -f "${INSTALL_ENV}" ]]; then
  if grep -q '^PANEL_UPDATE_CHANNEL=' "${INSTALL_ENV}"; then
    sed -i "s/^PANEL_UPDATE_CHANNEL=.*/PANEL_UPDATE_CHANNEL=${CHANNEL}/" "${INSTALL_ENV}"
  else
    printf 'PANEL_UPDATE_CHANNEL=%s\n' "${CHANNEL}" >> "${INSTALL_ENV}"
  fi
fi

listen_addr="$(read_env_val "${PANEL_ENV}" "PANEL_LISTEN_ADDR")"
listen_addr="${listen_addr:-127.0.0.1:8080}"
[[ "${listen_addr}" == :* ]] && listen_addr="127.0.0.1${listen_addr}"

log "Restarting manekpanel-agent -> manekpanel-sftp -> manekpanel-api..."
systemctl restart manekpanel-agent
tries=0
until [[ -S /run/manekpanel-agent/agent.sock ]]; do
  tries=$((tries + 1))
  if [[ ${tries} -gt 20 ]]; then
    systemctl start manekpanel-sftp manekpanel-api 2>/dev/null || true
    die "manekpanel-agent socket did not come up. Previous binaries are in ${BACKUP_BIN_DIR}."
  fi
  sleep 1
done

systemctl restart manekpanel-sftp manekpanel-api
tries=0
until curl -fsS "http://${listen_addr}/api/v1/auth/status" >/dev/null 2>&1; do
  tries=$((tries + 1))
  if [[ ${tries} -gt 30 ]]; then
    if [[ -n "${BACKUP_DB_FILE}" && -f "${BACKUP_DB_FILE}" ]]; then
      die "manekpanel-api failed health check on http://${listen_addr}. Rollback BOTH DB (migrations may alter column scans) & binaries: pg_restore --clean --if-exists -d \"\$PANEL_DATABASE_URL\" \"${BACKUP_DB_FILE}\" && cp -f ${BACKUP_BIN_DIR}/* ${BIN_DIR}/ && systemctl restart manekpanel-agent manekpanel-sftp manekpanel-api"
    fi
    die "manekpanel-api failed health check on http://${listen_addr}. Restore backup: cp -f ${BACKUP_BIN_DIR}/* ${BIN_DIR}/ && systemctl restart manekpanel-agent manekpanel-sftp manekpanel-api"
  fi
  sleep 1
done
ok "All core daemons restarted cleanly"

"${BIN_DIR}/manekpanel" sync-nginx || warn "Nginx vhost sync skipped (check panel hostname if /mail/ SSO fails)."

if [[ "${WITH_WEBMAIL}" -eq 1 || -d /var/www/bulwark-webmail/mail ]]; then
  brand_name="$(read_env_val "${INSTALL_ENV}" "PANEL_BRAND_NAME")"
  host_fqdn="$(read_env_val "${PANEL_ENV}" "PANEL_HOSTNAME")"
  b_tag="${BULWARK_TAG:-1.22.2}"
  log "Updating Bulwark Lite webmail (${b_tag})..."
  wm_done=0
  saved_wm_cfg=""
  if [[ -f /var/www/bulwark-webmail/mail/config.json ]]; then
    saved_wm_cfg="${STAGE_DIR}/saved-bulwark-config.json"
    cp -f /var/www/bulwark-webmail/mail/config.json "${saved_wm_cfg}"
  fi
  if [[ -n "${BASE_DL:-}" ]]; then
    wm_tar="bulwark-lite-${b_tag}.tar.gz"
    if curl -fsSL --retry 2 --connect-timeout 8 "${BASE_DL}/${wm_tar}" -o "${STAGE_DIR}/${wm_tar}" &&
       [[ -f "${STAGE_DIR}/SHA256SUMS" ]] &&
       (cd "${STAGE_DIR}" && grep -E "[[:space:]]${wm_tar}$" SHA256SUMS | sha256sum -c - >/dev/null 2>&1); then
      wm_stage="${STAGE_DIR}/webmail-extract"
      mkdir -p "${wm_stage}" /var/www/bulwark-webmail
      tar -xzf "${STAGE_DIR}/${wm_tar}" -C "${wm_stage}"
      if [[ -d "${wm_stage}/mail" && -f "${wm_stage}/mail/index.html" ]]; then
        if [[ -d /var/www/bulwark-webmail/mail/branding ]]; then
          mkdir -p "${wm_stage}/mail/branding"
          cp -af /var/www/bulwark-webmail/mail/branding/. "${wm_stage}/mail/branding/"
        fi
        if [[ -n "${saved_wm_cfg}" && -f "${saved_wm_cfg}" ]]; then
          if command -v jq >/dev/null 2>&1; then
            jq --arg host "${host_fqdn:-}" '
              (if (.jmapServerUrl == null or .jmapServerUrl == "" or .jmapServerUrl == "same-origin")
               then .jmapServerUrl = (if $host != "" then ("https://" + $host) else "" end)
               else . end)
              | (if ((._panelHostname == null or ._panelHostname == "") and $host != "")
                 then ._panelHostname = $host
                 else . end)
            ' "${saved_wm_cfg}" > "${wm_stage}/mail/config.json" || cp -f "${saved_wm_cfg}" "${wm_stage}/mail/config.json"
          else
            cp -f "${saved_wm_cfg}" "${wm_stage}/mail/config.json"
          fi
        fi
        rm -rf /var/www/bulwark-webmail/mail.prev
        if [[ -d /var/www/bulwark-webmail/mail ]]; then
          mv /var/www/bulwark-webmail/mail /var/www/bulwark-webmail/mail.prev
        fi
        mv "${wm_stage}/mail" /var/www/bulwark-webmail/mail
        rm -rf /var/www/bulwark-webmail/mail.prev
        chown -R www-data:www-data /var/www/bulwark-webmail 2>/dev/null || true
        wm_done=1
        ok "Updated prebuilt Bulwark Webmail"
      fi
    fi
  fi
  if [[ "${wm_done}" -eq 0 && "${WITH_WEBMAIL}" -eq 1 && -f "${STAGE_DIR}/deploy/bulwark/build-lite.sh" ]]; then
    bash "${STAGE_DIR}/deploy/bulwark/build-lite.sh" "${b_tag}" "/var/www/bulwark-webmail/mail" "${brand_name:-ManekPanel}" "${host_fqdn:-}" || warn "Bulwark refresh failed (non-fatal)."
  fi
fi

if [[ "${WITH_STALWART}" -eq 1 ]]; then
  log "Note: --with-stalwart requested; Stalwart mail store and config preserved."
fi

# ── Stage 5: Doctor Verification & Summary ────────────────────────────────────
ui_stage 5 "Post-Update Verification"

"${BIN_DIR}/manekpanel" doctor || warn "manekpanel doctor returned warnings — review output above."

new_ver="$(installed_version)"
new_commit="$(installed_commit)"
total_secs=$(( $(date +%s) - UPDATE_START_EPOCH ))
total_fmt="$(printf '%02dm %02ds' "$((total_secs / 60))" "$((total_secs % 60))")"

printf '\n'
ui_box_top "ManekPanel Updated Successfully in ${total_fmt}"
ui_box_kv "Previous Build" "v${cur_ver} (${cur_commit:-unknown})" "${C_DIM}"
ui_box_kv "Current Build" "v${new_ver} (${new_commit:-unknown})" "${C_GREEN}${C_BOLD}"
ui_box_kv "Channel" "${CHANNEL}" "${C_CYAN}"
ui_box_kv "Binary Backup" "${BACKUP_BIN_DIR}" "${C_DIM}"
ui_box_kv "Update Log" "${LOG_FILE}" "${C_DIM}"
ui_box_bottom
printf '\n'
