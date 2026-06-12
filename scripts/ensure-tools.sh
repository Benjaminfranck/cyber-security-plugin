#!/usr/bin/env bash
# Install pinned security scanners into the plugin data dir. Idempotent.
# Usage: ensure-tools.sh [tool ...]   (no args = all). Prints the bin dir on stdout.
set -uo pipefail

DATA="${CLAUDE_PLUGIN_DATA:-$HOME/.claude/plugins/data/sec}"
BIN="$DATA/bin"
mkdir -p "$BIN"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"   # darwin | linux
ARCH="$(uname -m)"                               # arm64 | x86_64 | aarch64
case "$ARCH" in arm64|aarch64) ARCH_GO="arm64";; x86_64|amd64) ARCH_GO="amd64";; *) ARCH_GO="amd64";; esac

# Pins (spec §4.11). Bump deliberately.
GITLEAKS_V="8.30.1"
OSV_V="2.0.2"
TRIVY_V="0.70.0"
TRUFFLEHOG_V="3.90.8"
OPENGREP_V="1.22.0"

log(){ echo "[ensure-tools] $*" >&2; }
have(){ [ -x "$BIN/$1" ]; }

# gitleaks — GitHub release tarball
ensure_gitleaks(){
  have gitleaks && return 0
  local os="$OS"; [ "$os" = "darwin" ] && os="darwin" || os="linux"
  local url="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_V}/gitleaks_${GITLEAKS_V}_${os}_${ARCH_GO}.tar.gz"
  log "installing gitleaks ${GITLEAKS_V}"
  curl -fsSL "$url" | tar -xz -C "$BIN" gitleaks 2>/dev/null && chmod +x "$BIN/gitleaks" || { log "gitleaks install FAILED"; return 1; }
}

# osv-scanner — single binary asset
ensure_osv(){
  have osv-scanner && return 0
  local url="https://github.com/google/osv-scanner/releases/download/v${OSV_V}/osv-scanner_${OS}_${ARCH_GO}"
  log "installing osv-scanner ${OSV_V}"
  curl -fsSL -o "$BIN/osv-scanner" "$url" && chmod +x "$BIN/osv-scanner" || { log "osv-scanner install FAILED"; return 1; }
}

# trivy — GitHub release tarball (naming uses macOS/Linux + 64bit/ARM64)
ensure_trivy(){
  have trivy && return 0
  local os="Linux"; [ "$OS" = "darwin" ] && os="macOS"
  local arch="64bit"; [ "$ARCH_GO" = "arm64" ] && arch="ARM64"
  local url="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_V}/trivy_${TRIVY_V}_${os}-${arch}.tar.gz"
  log "installing trivy ${TRIVY_V}"
  curl -fsSL "$url" | tar -xz -C "$BIN" trivy 2>/dev/null && chmod +x "$BIN/trivy" || { log "trivy install FAILED"; return 1; }
}

# trufflehog — GitHub release tarball
ensure_trufflehog(){
  have trufflehog && return 0
  local os="$OS"
  local arch="$ARCH_GO"
  local url="https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_V}/trufflehog_${TRUFFLEHOG_V}_${os}_${arch}.tar.gz"
  log "installing trufflehog ${TRUFFLEHOG_V}"
  curl -fsSL "$url" | tar -xz -C "$BIN" trufflehog 2>/dev/null && chmod +x "$BIN/trufflehog" || { log "trufflehog install FAILED"; return 1; }
}

# opengrep — direct single-binary release asset (more reliable than the piped install.sh)
ensure_opengrep(){
  have opengrep && return 0
  local os arch
  case "$OS" in
    darwin) os="osx"; [ "$ARCH_GO" = "arm64" ] && arch="arm64" || arch="x86";;
    *)      os="manylinux"; [ "$ARCH_GO" = "arm64" ] && arch="aarch64" || arch="x86";;
  esac
  local url="https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_V}/opengrep_${os}_${arch}"
  log "installing opengrep ${OPENGREP_V}"
  curl -fsSL -o "$BIN/opengrep" "$url" && chmod +x "$BIN/opengrep" || { log "opengrep install FAILED (continuing)"; return 1; }
}

TOOLS=("$@"); [ ${#TOOLS[@]} -eq 0 ] && TOOLS=(opengrep gitleaks trufflehog osv trivy)
rc=0
for t in "${TOOLS[@]}"; do
  case "$t" in
    opengrep) ensure_opengrep || rc=1;;
    gitleaks) ensure_gitleaks || rc=1;;
    trufflehog) ensure_trufflehog || rc=1;;
    osv|osv-scanner) ensure_osv || rc=1;;
    trivy) ensure_trivy || rc=1;;
    *) log "unknown tool: $t"; rc=1;;
  esac
done

echo "$BIN"
exit $rc
