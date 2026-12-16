#!/usr/bin/env bash
# teams-for-linux: single-file wrapper that updates an AppImage (best-effort) then runs it.
# - If update detection fails for ANY reason, it just tries to run the currently cached AppImage.
# - On first run (no cached AppImage), it attempts a download; if that fails, you'll see an error.
# - With --profile=<slug>, emit --user-data-dir=<abs path> and --class=<name>.
#   At launch, rewrite --class to --window.class for Teams >= 2.29.0.

set -Eeuo pipefail

########## configurable bits (edit in-place) ##########
GITHUB_REPO="IsmaelMartinez/teams-for-linux"
PINNED_VERSION="2.35.0"
SYSTEM_INSTALL_DIR="/opt/teams-for-linux"
: "${TEAMSL_APP_DIR:=}"
: "${GITHUB_TOKEN:=}"
# export MSAL_USE_BROKER=1
#######################################################

APP_BASENAME="Teams-for-Linux"

# Teams 2.7.2 introduced auth.intune.enabled and deprecated ssoInTuneEnabled.
# https://github.com/IsmaelMartinez/teams-for-linux/blob/v2.7.2/app/config/index.js#L433-L438
readonly NESTED_INTUNE_SINCE="2.7.2"

# Teams 2.29.0 began honoring nested CLI options. Flat names are due for removal in 2.36.0.
# https://github.com/IsmaelMartinez/teams-for-linux/releases/tag/v2.29.0
readonly NESTED_LAUNCH_OPTIONS_SINCE="2.29.0"

CURL_BIN="${CURL_BIN:-curl}"
SHA512SUM_BIN="${SHA512SUM_BIN:-sha512sum}"

log() { printf '[teams-wrapper] %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

choose_dir() {
  if [[ -n "$TEAMSL_APP_DIR" ]]; then
    TARGET_DIR="$TEAMSL_APP_DIR"
  else
    if [[ -d "$SYSTEM_INSTALL_DIR" && -w "$SYSTEM_INSTALL_DIR" ]] || \
       [[ ! -e "$SYSTEM_INSTALL_DIR" && -w "$(dirname "$SYSTEM_INSTALL_DIR")" ]]; then
      TARGET_DIR="$SYSTEM_INSTALL_DIR"
    else
      local base="${XDG_DATA_HOME:-$HOME/.local/share}"
      TARGET_DIR="$base/teams-for-linux"
    fi
  fi
  mkdir -p "$TARGET_DIR"
  echo "$TARGET_DIR"
}

have_cmd() { command -v "$1" >/dev/null 2>&1; }

fetch_release_info() {
  # Uses GitHub redirect instead of rate-limited API
  local releases_url="https://github.com/${GITHUB_REPO}/releases" machine_arch
  machine_arch="$(uname -m)"

  case "$machine_arch" in
    x86_64|amd64)
      ASSET_SUFFIX=""
      ;;
    aarch64|arm64)
      ASSET_SUFFIX="-arm64"
      ;;
    *)
      log "Unsupported architecture: $machine_arch"
      return 1
      ;;
  esac
  
  if [[ -n "$PINNED_VERSION" ]]; then
    # Pinned version: normalize by stripping an optional leading 'v'
    REMOTE_TAG="${PINNED_VERSION#v}"
  else
    # Get latest version by following the /releases/latest redirect
    # The redirect URL contains the version: .../releases/tag/v2.6.18
    local redirect_url
    redirect_url="$("$CURL_BIN" -fsSL -o /dev/null -w '%{url_effective}' "$releases_url/latest" 2>/dev/null)" || {
      log "Failed to fetch latest release info"
      return 1
    }
    # Extract version from URL like: https://github.com/.../releases/tag/v2.6.18
    REMOTE_TAG="$(printf '%s' "$redirect_url" | sed -n 's|.*/tag/v\{0,1\}\([^/?#]*\).*|\1|p')"
  fi
  
  if [[ -z "$REMOTE_TAG" ]]; then
    log "Could not determine latest version"
    return 1
  fi
  
  # Construct download URLs directly (no API needed)
  # ARM64 assets and their checksum manifest use a matching -arm64 suffix.
  ASSET_URL="https://github.com/${GITHUB_REPO}/releases/download/v${REMOTE_TAG}/teams-for-linux-${REMOTE_TAG}${ASSET_SUFFIX}.AppImage"
  YML_URL="https://github.com/${GITHUB_REPO}/releases/download/v${REMOTE_TAG}/latest-linux${ASSET_SUFFIX}.yml"
  
  # Verify the AppImage URL exists (HEAD request, no download)
  if ! "$CURL_BIN" -fsSL --head "$ASSET_URL" >/dev/null 2>&1; then
    log "AppImage not found at $ASSET_URL"
    return 1
  fi
  
  log "Found version $REMOTE_TAG"
  return 0
}

need_update() {
  local app="$TARGET_DIR/$APP_BASENAME.AppImage"
  local expected="$APP_BASENAME-${REMOTE_TAG}${ASSET_SUFFIX}.AppImage"
  [[ -x "$app" ]] || return 0
  [[ "$(basename "$(readlink -f "$app")")" != "$expected" ]]
}

appimage_older_than() {
  local name="${1##*/}" version="$2"
  [[ "$name" =~ ^"$APP_BASENAME"-([0-9]+\.[0-9]+\.[0-9]+)(-arm64)?\.AppImage$ ]] || return 1

  # With -u, sort -C requires strictly increasing versions.
  printf '%s\n' "${BASH_REMATCH[1]}" "$version" | sort -V -C -u
}

# Desktop entries and the URL handler use the same o365 interface for all versions.
# Upstream mapping: https://github.com/IsmaelMartinez/teams-for-linux/blob/v2.35.0/app/config/renames.js
use_nested_launch_options() {
  local -n args="$1"
  local i key replacement
  for i in "${!args[@]}"; do
    key="${args[i]%%=*}"
    case "$key" in
      --appIcon)           replacement=--tray.icon ;;
      --appTitle)          replacement=--app.title ;;
      --class)             replacement=--window.class ;;
      --closeAppOnCross)   replacement=--window.closeOnCross ;;
      --defaultURLHandler) replacement=--urlHandling.defaultHandler ;;
      --trayIconEnabled)   replacement=--tray.enabled ;;
      --url)               replacement=--app.url ;;
      --) break ;;
      *) continue ;;
    esac
    args[i]="$replacement${args[i]#"$key"}"
  done
}

download_and_switch() {
  local version="${REMOTE_TAG:-$(date -u +%Y%m%d%H%M%S)}${ASSET_SUFFIX:-}"
  local target="$TARGET_DIR/${APP_BASENAME}-${version}.AppImage"
  local temp="${target}.part"

  log "Downloading $ASSET_URL"
  "$CURL_BIN" -fL --retry 3 --retry-delay 2 -o "$temp" "$ASSET_URL"
  chmod +x "$temp"

  # Optional sha512 verification if manifest is present (electron-builder uses base64)
  if [[ -n "${YML_URL:-}" ]]; then
    log "Fetching checksum manifest (latest-linux.yml)"
    local yml sha_b64 file_b64
    yml="$("$CURL_BIN" -fsSL "$YML_URL" || true)"
    sha_b64="$(printf '%s\n' "$yml" | sed -n 's/^[[:space:]]*sha512:[[:space:]]*//p' | head -n1 | tr -d '\r"\' )"

    if [[ -n "$sha_b64" ]]; then
      if command -v openssl >/dev/null 2>&1; then
        # Compute base64 sha512 of the file and compare to manifest value
        file_b64="$(openssl dgst -sha512 -binary "$temp" | base64 -w0 2>/dev/null || openssl dgst -sha512 -binary "$temp" | base64)"
        if [[ "$file_b64" == "$sha_b64" ]]; then
          log "Checksum OK (base64 sha512)."
        else
          log "Checksum mismatch; discarding."
          rm -f "$temp"
          return 1
        fi
      else
        log "openssl not available; skipping checksum verification."
      fi
    else
      log "No sha512 found in manifest; skipping verification."
    fi
  fi

  mv -f "$temp" "$target"
  ln -sfn "$target" "$TARGET_DIR/$APP_BASENAME.AppImage"
  log "Updated to $APP_BASENAME-$version.AppImage"
}

# -------- profile handling --------
PROFILE_SLUG=""
PASSTHRU=()
for arg in "$@"; do
  case "$arg" in
    --profile=*)
      PROFILE_SLUG="${arg#--profile=}"
      ;;
    *)
      PASSTHRU+=("$arg")
      ;;
  esac
done

make_profile_flags() {
  local slug="$1"
  [[ -z "$slug" ]] && return 0

  local dir="$HOME/.config/o365-profiles/$slug"
  mkdir -p "$dir"

  # Derive a class slug without a trailing "-<number>" (e.g., "Word-2" -> "Word")
  local class_slug="$slug"
  if [[ "$class_slug" =~ ^(.+)-([0-9]+)$ ]]; then
    class_slug="${BASH_REMATCH[1]}"
  fi

  printf -- "--user-data-dir=%s\n--class=%s\n" "$dir" "o365-$class_slug"
}

apparmor_blocks_userns() {
  # Ubuntu 23.10+ exposes this switch; 1 means AppArmor blocks unprivileged user namespaces
  local f="/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
  [[ -r "$f" && "$(cat "$f" 2>/dev/null)" = "1" ]]
}

userns_clone_enabled() {
  local f="/proc/sys/kernel/unprivileged_userns_clone"
  [[ -r "$f" && "$(cat "$f" 2>/dev/null)" = "1" ]]
}

find_system_chrome_sandbox() {
  # Common locations for the setuid sandbox helper
  local candidates=(
    /usr/lib/chromium/chrome-sandbox
    /usr/lib64/chromium/chrome-sandbox
    /opt/google/chrome/chrome-sandbox
    /usr/lib/chrome-sandbox
  )
  for p in "${candidates[@]}"; do
    [[ -f "$p" ]] || continue
    # Needs to be root:root and 4755 to be valid
    local mode owner group
    mode=$(stat -c '%a' "$p" 2>/dev/null || echo "")
    owner=$(stat -c '%U' "$p" 2>/dev/null || echo "")
    group=$(stat -c '%G' "$p" 2>/dev/null || echo "")
    if [[ "$owner" = "root" && "$group" = "root" && "$mode" = 4755 ]]; then
      printf '%s' "$p"
      return 0
    fi
  done
  return 1
}

maybe_update_then_run() {
  local app="$TARGET_DIR/$APP_BASENAME.AppImage"

  (
    set -Eeuo pipefail
    exec 9>"$TARGET_DIR/.update.lock"
    flock -n 9 || exit 0
    if fetch_release_info; then
      if need_update; then
        download_and_switch || true
      fi
    fi
  ) || log "Update check failed; proceeding without updating."

  if [[ ! -e /dev/fuse || ! -r /dev/fuse ]]; then
    export APPIMAGE_EXTRACT_AND_RUN=1
  fi

  # Build extra flags (if any)
  EXTRA_ELECTRON_ARGS=( --ozone-platform=x11 )
  if [[ -n "$PROFILE_SLUG" ]]; then
    while IFS= read -r f; do
      [[ -n "$f" ]] && EXTRA_ELECTRON_ARGS+=( "$f" )
    done < <( make_profile_flags "$PROFILE_SLUG" )
  fi

  # Decide which Chromium sandbox to use
  if apparmor_blocks_userns; then
    # AppArmor blocks userns: try setuid sandbox helper; else no-sandbox
    if SANDBOX_BIN="$(find_system_chrome_sandbox)"; then
      export CHROME_DEVEL_SANDBOX="$SANDBOX_BIN"
      # No extra flags needed; Chromium will use setuid sandbox via CHROME_DEVEL_SANDBOX
      log "Using setuid sandbox helper at $SANDBOX_BIN"
    else
      log "AppArmor blocks userns and no setuid helper found; adding --no-sandbox (reduced security)."
      EXTRA_ELECTRON_ARGS+=( "--no-sandbox" )
    fi
  else
    # AppArmor not blocking: if userns allowed, prefer userns sandbox; else fallback to no-sandbox
    if userns_clone_enabled; then
      # Tell Chromium to NOT try setuid; use userns sandbox
      EXTRA_ELECTRON_ARGS+=( "--disable-setuid-sandbox" )
    else
      log "kernel.unprivileged_userns_clone=0; adding --no-sandbox (reduced security)."
      EXTRA_ELECTRON_ARGS+=( "--no-sandbox" )
    fi
  fi

  local target intune_arg="--auth.intune.enabled=true"
  if ! target="$(readlink -f -- "$app")" || [[ ! -x "$target" ]]; then
    die "No cached AppImage found at $app and update attempt failed."
  fi
  # A failed or skipped update can leave us running an older cached AppImage.
  local -a launch_args=("${EXTRA_ELECTRON_ARGS[@]}" "${PASSTHRU[@]}")
  if ! appimage_older_than "$target" "$NESTED_LAUNCH_OPTIONS_SINCE"; then
    use_nested_launch_options launch_args
  elif appimage_older_than "$target" "$NESTED_INTUNE_SINCE"; then
    intune_arg="--ssoInTuneEnabled=true"
  fi
  exec "$target" "$intune_arg" "${launch_args[@]}"
}

main() {
  for need in "$CURL_BIN" sort; do
    have_cmd "$need" || die "Required tool missing: $need"
  done
  choose_dir
  maybe_update_then_run
}

main
