#!/usr/bin/env bash
set -euo pipefail

# Builds Bulwark Lite static export under /mail/ with white-label branding and SEO metadata.
# Usage: ./deploy/bulwark/build-lite.sh [bulwark-tag] [output-dir] [brand-name] [hostname]
TAG="${1:-1.22.2}"
OUT_DEST="${2:-/var/www/bulwark-webmail/mail}"
BRAND_NAME="${3:-ManekPanel}"
HOST_FQDN="${4:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

for cmd in git node npm; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "[ERROR] Missing required build tool '${cmd}' for Bulwark Lite webmail." >&2
    exit 1
  fi
done

NODE_VER="$(node -v | sed 's/^v//')"
NODE_MAJOR="$(printf '%s' "${NODE_VER}" | cut -d. -f1)"
NODE_MINOR="$(printf '%s' "${NODE_VER}" | cut -d. -f2)"
if [ "${NODE_MAJOR}" -lt 20 ] || { [ "${NODE_MAJOR}" -eq 20 ] && [ "${NODE_MINOR}" -lt 9 ]; }; then
  echo "[ERROR] Bulwark Lite requires Node.js >= 20.9.0 (found v${NODE_VER})." >&2
  exit 1
fi

mkdir -p /var/tmp
WORK_DIR="$(mktemp -d /var/tmp/bulwark-build-XXXXXX)"
NPM_CACHE_DIR="$(mktemp -d /var/tmp/bulwark-npm-XXXXXX)"
export TMPDIR=/var/tmp
export npm_config_cache="${NPM_CACHE_DIR}"
export HUSKY=0
trap 'rm -rf "${WORK_DIR}" "${NPM_CACHE_DIR}"' EXIT

BRAND_SRC="${SCRIPT_DIR}/../../apps/manekpanel-api/branding"
if [ ! -f "${BRAND_SRC}/favicon.svg" ] || [ ! -f "${BRAND_SRC}/logo-light.svg" ] || [ ! -f "${BRAND_SRC}/logo-dark.svg" ]; then
  echo "[ERROR] Canonical branding SVGs missing under ${BRAND_SRC}" >&2
  exit 1
fi

echo "[INFO] Cloning bulwarkmail/webmail (${TAG})..."
git clone --depth 1 --branch "${TAG}" https://github.com/bulwarkmail/webmail.git "${WORK_DIR}"
mkdir -p "${WORK_DIR}/public/branding"
cp "${BRAND_SRC}/favicon.svg" "${WORK_DIR}/public/branding/favicon.svg"
cp "${BRAND_SRC}/logo-light.svg" "${WORK_DIR}/public/branding/logo-light.svg"
cp "${BRAND_SRC}/logo-dark.svg" "${WORK_DIR}/public/branding/logo-dark.svg"
cp "${BRAND_SRC}/favicon.svg" "${WORK_DIR}/public/branding/Bulwark_Favicon.svg"
cp "${BRAND_SRC}/logo-light.svg" "${WORK_DIR}/public/branding/Bulwark_Logo_Color.svg"
cp "${BRAND_SRC}/logo-dark.svg" "${WORK_DIR}/public/branding/Bulwark_Logo_White.svg"
cp "${SCRIPT_DIR}/manekpanel-server-ui.tsx" "${WORK_DIR}/lib/manekpanel-server-ui.tsx"

(
  cd "${WORK_DIR}"
  if ! command -v python3 >/dev/null 2>&1; then
    echo "[ERROR] python3 is required to apply ManekPanel patches to Bulwark Lite." >&2
    exit 1
  fi
  python3 "${SCRIPT_DIR}/patch-lite.py" "${WORK_DIR}"
  export NODE_OPTIONS="--max-old-space-size=2048 ${NODE_OPTIONS:-}"
  npm ci
  NEXT_PUBLIC_BASE_PATH=/mail \
  NEXT_PUBLIC_DEFAULT_LOCALE=en \
  LITE_LOCALES=en \
  LITE_APP_NAME="${BRAND_NAME} Webmail" \
  LITE_ALLOW_CUSTOM_ENDPOINT=false \
  LITE_REMEMBER_ME=true \
    npm run build:lite -- --in-place
)

PARENT_DIR="$(dirname "${OUT_DEST}")"
STAGE_DIR="${PARENT_DIR}/.webmail-stage-$$"
BACKUP_DIR="${PARENT_DIR}/.webmail-prev-$$"
mkdir -p "${PARENT_DIR}"
rm -rf "${STAGE_DIR}" "${BACKUP_DIR}"
mkdir -p "${STAGE_DIR}"
cp -a "${WORK_DIR}/out/." "${STAGE_DIR}/"
cp "${SCRIPT_DIR}/policy.json" "${STAGE_DIR}/policy.json"
if command -v jq >/dev/null 2>&1; then
  jq --arg brand "${BRAND_NAME}" --arg host "${HOST_FQDN}" \
    '.appName = ($brand + " — Webmail") | .loginCompanyName = ($brand + " Webmail") | .jmapServerUrl = (if $host != "" then ("https://" + $host) else "" end) | (if $host != "" then (._panelHostname = $host) else . end)' \
    "${SCRIPT_DIR}/config.json" > "${STAGE_DIR}/config.json"
else
  cp "${SCRIPT_DIR}/config.json" "${STAGE_DIR}/config.json"
fi

if command -v python3 >/dev/null 2>&1; then
  BRAND_NAME="${BRAND_NAME}" HOST_FQDN="${HOST_FQDN}" STAGE_DIR="${STAGE_DIR}" python3 - << 'PYEOF'
import html, os, pathlib

stage = pathlib.Path(os.environ["STAGE_DIR"])
brand = html.escape(os.environ.get("BRAND_NAME", "ManekPanel").strip() or "ManekPanel", quote=True)
host = os.environ.get("HOST_FQDN", "").strip()
canonical_base = f"https://{host}" if host else ""
desc = html.escape(
    f"{brand} Webmail — JMAP webmail client with IMAP, CalDAV calendar, CardDAV contacts, and DKIM-signed mail delivery.",
    quote=True,
)
keywords = html.escape(
    f"{brand}, webmail, JMAP webmail, email login, IMAP, CalDAV, CardDAV",
    quote=True,
)

for html_file in stage.rglob("*.html"):
    raw = html_file.read_text(encoding="utf-8", errors="ignore")
    if "</head>" not in raw:
        continue
    if html_file.name == "404.html":
        if 'name="robots"' not in raw:
            raw = raw.replace("</head>", '<meta name="robots" content="noindex, nofollow"/>\n</head>', 1)
            html_file.write_text(raw, encoding="utf-8")
        continue
    rel = "/" + str(html_file.relative_to(stage)).replace("index.html", "")
    canon = f'<link rel="canonical" href="{html.escape(canonical_base + "/mail" + rel, quote=True)}"/>\n' if canonical_base else ""
    og_url = f'<meta property="og:url" content="{html.escape(canonical_base + "/mail" + rel, quote=True)}"/>\n' if canonical_base else ""
    seo = (
        f'<meta name="description" content="{desc}"/>\n'
        f'<meta name="keywords" content="{keywords}"/>\n'
        f'<meta name="robots" content="index, follow, max-image-preview:large, max-snippet:-1"/>\n'
        f'{canon}'
        f'<meta property="og:type" content="website"/>\n'
        f'<meta property="og:site_name" content="{brand}"/>\n'
        f'<meta property="og:title" content="{brand} Webmail — Fast JMAP Email Client"/>\n'
        f'<meta property="og:description" content="{desc}"/>\n'
        f'{og_url}'
        f'<meta name="twitter:card" content="summary"/>\n'
        f'<meta name="twitter:title" content="{brand} Webmail — Fast JMAP Email Client"/>\n'
        f'<meta name="twitter:description" content="{desc}"/>\n'
    )
    raw = raw.replace("</head>", seo + "</head>", 1)
    html_file.write_text(raw, encoding="utf-8")
PYEOF
fi

if [ -d "${OUT_DEST}" ]; then
  mv "${OUT_DEST}" "${BACKUP_DIR}"
fi
mv "${STAGE_DIR}" "${OUT_DEST}"
rm -rf "${BACKUP_DIR}"

if [ "$(id -u)" -eq 0 ] && id -u www-data >/dev/null 2>&1; then
  chown -R www-data:www-data "${PARENT_DIR}"
fi
chmod -R a+rX "${OUT_DEST}"

echo "[OK] Bulwark Lite ${TAG} exported to ${OUT_DEST}"
