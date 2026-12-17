#!/usr/bin/env sh
# Easy one-command installer for zipia (ffuf-ai alias).
# Usage:
#   ./install.sh                       # install to /usr/local/bin (or ~/.local/bin fallback)
#   PREFIX=$HOME/.local/bin ./install.sh
#   ./install.sh --prefix /custom/bin
#   ./install.sh /custom/bin
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"

BIN_DIR="${PREFIX:-/usr/local/bin}"
if [ "${1:-}" = "--prefix" ] && [ -n "${2:-}" ]; then
  BIN_DIR="$2"
elif [ -n "${1:-}" ]; then
  BIN_DIR="$1"
fi

say() { printf '%s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

say "==> zipia installer (ffuf + AI brain; installs zipia + ffuf-ai alias)"

# 1) Python
command -v python3 >/dev/null 2>&1 || fail "python3 not found. Install Python 3.9+ first (e.g. sudo apt-get install -y python3)."
python3 - <<'PY'
import sys
if sys.version_info < (3, 9):
    raise SystemExit("ERROR: Python 3.9+ is required (found %s)" % ".".join(map(str, sys.version_info[:3])))
PY

# 2) Python dependencies (auto-install with pip if missing)
say "==> Checking Python dependencies..."
python3 - "$ROOT/requirements.txt" <<'PY'
import importlib.util
import os
import subprocess
import sys

missing = []
for mod, pkg in (("requests", "requests"), ("bs4", "beautifulsoup4")):
    if importlib.util.find_spec(mod) is None:
        missing.append(pkg)
if not missing:
    print("    Python dependencies OK (requests, beautifulsoup4)")
    raise SystemExit(0)

print("    Installing missing Python packages: " + " ".join(missing))
base = [sys.executable, "-m", "pip", "install", "--user"]
req = sys.argv[1] if len(sys.argv) > 1 else ""
if req and os.path.exists(req):
    base += ["-r", req]
else:
    base += missing
ok = False
for extra in ([], ["--break-system-packages"]):
    try:
        r = subprocess.run(base + extra)
    except FileNotFoundError:
        break
    if r.returncode == 0:
        ok = True
        break
for mod in ("requests", "bs4"):
    if importlib.util.find_spec(mod) is None:
        print("ERROR: missing Python package. Run: python3 -m pip install --user requests beautifulsoup4")
        raise SystemExit(1)
PY

# 3) Core and optional tools (status summary; doctor gives full details)
CORE_MISSING=0
if command -v ffuf >/dev/null 2>&1; then
  say "==> ffuf: $(command -v ffuf)"
else
  say "==> [MISSING] ffuf not found (required). Install with: sudo apt-get update && sudo apt-get install -y ffuf"
  CORE_MISSING=1
fi
if command -v opencode >/dev/null 2>&1; then
  say "==> opencode: $(command -v opencode)"
elif [ -n "${FFUF_AI_API_BASE:-}" ]; then
  say "==> opencode not found, but FFUF_AI_API_BASE is set (custom OpenAI-compatible provider mode)"
else
  say "==> [OPTIONAL] opencode not found: install OpenCode or use --api-base/--api-model with a custom provider"
fi
if command -v interactsh-client >/dev/null 2>&1; then
  say "==> interactsh-client: $(command -v interactsh-client) (SSRF OAST ready)"
else
  say "==> [OPTIONAL] interactsh-client not found: install with go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"
fi
if [ -d "/usr/share/seclists" ] || [ -d "/usr/share/wordlists/seclists" ] || [ -n "${SECLISTS_DIR:-}" ]; then
  say "==> SecLists: detected (auto-sampling enabled; use -w for any custom wordlist)"
else
  say "==> [OPTIONAL] SecLists not found: install with sudo apt-get install -y seclists, or use -w <wordlist>"
fi
[ "$CORE_MISSING" = "0" ] || fail "Install the missing required tool(s) above and re-run ./install.sh"

# 4) Build the single self-contained executable
say "==> Building single executable..."
python3 build_single.py

# 5) Install zipia + ffuf-ai alias
install_into() {
  target="$1"
  if [ "$(id -u)" = "0" ] || [ -w "$target" ] || [ -w "$(dirname "$target")" ]; then
    mkdir -p "$target" 2>/dev/null || true
    cp dist/zipia "$target/zipia"
    cp dist/zipia "$target/ffuf-ai"
    chmod 0755 "$target/zipia" "$target/ffuf-ai"
    return 0
  fi
  if command -v sudo >/dev/null 2>&1; then
    if sudo -n true 2>/dev/null || [ -t 0 ]; then
      say "    Using sudo for $target (you may be prompted for your password)..."
      sudo mkdir -p "$target"
      sudo cp dist/zipia "$target/zipia"
      sudo cp dist/zipia "$target/ffuf-ai"
      sudo chmod 0755 "$target/zipia" "$target/ffuf-ai"
      return 0
    fi
  fi
  return 1
}

if ! install_into "$BIN_DIR"; then
  if [ "$BIN_DIR" = "/usr/local/bin" ]; then
    say "==> $BIN_DIR is not writable; falling back to $HOME/.local/bin"
    BIN_DIR="$HOME/.local/bin"
    mkdir -p "$BIN_DIR"
    install_into "$BIN_DIR" || fail "could not install to $BIN_DIR"
  else
    fail "cannot write to $BIN_DIR. Re-run with: PREFIX=\$HOME/.local/bin ./install.sh"
  fi
fi

# 6) Verify installation
say "==> Verifying installation..."
"$BIN_DIR/zipia" --version
"$BIN_DIR/zipia" --self-test
"$BIN_DIR/zipia" doctor || true

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) say "NOTE: $BIN_DIR is not on your PATH. Add it with: export PATH=\"$BIN_DIR:\$PATH\"" ;;
esac

say ""
say "Installed successfully:"
say "  $BIN_DIR/zipia      (primary command)"
say "  $BIN_DIR/ffuf-ai    (compatibility alias)"
say ""
say "Try it:"
say "  zipia doctor"
say "  zipia examples"
say "  zipia -u 'http://target/search?q=FUZZ'"
