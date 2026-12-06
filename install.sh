#!/usr/bin/env bash
# A2SV v2.0 installer — safe, non-destructive, supports pipx / venv / user pip.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "🔐 Installing A2SV v2.0 (Auto Scanning to SSL/TLS Vulnerability)"

PYTHON_BIN="${PYTHON_BIN:-}"
if [ -z "$PYTHON_BIN" ]; then
  for cand in python3.13 python3.12 python3.11 python3.10 python3; do
    if command -v "$cand" >/dev/null 2>&1; then
      PYTHON_BIN="$cand"
      break
    fi
  done
fi

if [ -z "$PYTHON_BIN" ]; then
  echo "❌ Python 3.10+ is required but was not found on PATH." >&2
  exit 1
fi

PY_VER="$($PYTHON_BIN -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
if ! $PYTHON_BIN -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
  echo "❌ Python ${PY_VER} detected; A2SV v2.0 requires Python >= 3.10." >&2
  exit 1
fi

WITH_SERVER="${A2SV_WITH_SERVER:-1}"
EXTRAS=""
if [ "$WITH_SERVER" = "1" ]; then
  EXTRAS="[server]"
fi

if command -v pipx >/dev/null 2>&1; then
  echo "📦 Installing via pipx (Python ${PY_VER})…"
  pipx install --force --python "$PYTHON_BIN" ".${EXTRAS}"
elif [ "${A2SV_USER_INSTALL:-0}" = "1" ]; then
  echo "📦 Installing into user site-packages…"
  "$PYTHON_BIN" -m pip install --user ".${EXTRAS}"
else
  VENV_DIR="${A2SV_VENV:-$HOME/.local/share/a2sv/venv}"
  BIN_DIR="${A2SV_BIN_DIR:-$HOME/.local/bin}"
  echo "📦 Creating isolated virtualenv at ${VENV_DIR}…"
  "$PYTHON_BIN" -m venv "$VENV_DIR"
  "$VENV_DIR/bin/pip" install --upgrade pip
  "$VENV_DIR/bin/pip" install ".${EXTRAS}"
  mkdir -p "$BIN_DIR"
  ln -sf "$VENV_DIR/bin/a2sv" "$BIN_DIR/a2sv"
  ln -sf "$VENV_DIR/bin/a2sv-server" "$BIN_DIR/a2sv-server"
  echo "🔗 Linked: ${BIN_DIR}/a2sv"
  case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) echo "💡 Add ${BIN_DIR} to your PATH: export PATH=\"${BIN_DIR}:\$PATH\"" ;;
  esac
fi

echo "✅ Installed! Run: a2sv --help"
echo "   Quick scan: a2sv -t example.com"
echo "   Dashboard:  a2sv serve --port 8080"
