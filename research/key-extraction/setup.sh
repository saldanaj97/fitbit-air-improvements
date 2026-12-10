#!/usr/bin/env bash
# Build the isolated, grpc-exp-patched mitmproxy used for Air key extraction.
#
# Reproducible on any Mac with `uv` installed. Does NOT touch a phone, trust a
# certificate, or start the proxy. It only creates a local virtualenv, installs
# a pinned mitmproxy, applies the grpc-exp patch, and generates the throwaway CA.
#
# Run from this directory:  ./setup.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

MITMPROXY_VERSION="12.2.3"
PYTHON_VERSION="3.12"
VENV="$HERE/.venv"
CONFDIR="$HERE/.mitm-confdir"   # gitignored: holds the throwaway CA

command -v uv >/dev/null || { echo "error: uv not found (brew install uv)"; exit 1; }

echo "==> creating virtualenv ($PYTHON_VERSION)"
uv venv --python "$PYTHON_VERSION" "$VENV"

echo "==> installing mitmproxy==$MITMPROXY_VERSION"
uv pip install --python "$VENV/bin/python" "mitmproxy==$MITMPROXY_VERSION"

echo "==> applying grpc-exp patch"
"$VENV/bin/python" "$HERE/patch_grpc_exp.py" --venv "$VENV" --apply

echo "==> generating throwaway CA in $CONFDIR"
mkdir -p "$CONFDIR"
# A one-shot run writes the CA files, then exits. --no-server avoids binding a port.
"$VENV/bin/mitmdump" --set confdir="$CONFDIR" --no-server --scripts /dev/null &
MITM_PID=$!
# Wait for the CA cert to appear, then stop.
for _ in $(seq 1 30); do
  [ -f "$CONFDIR/mitmproxy-ca-cert.pem" ] && break
  sleep 0.5
done
kill "$MITM_PID" 2>/dev/null || true
wait "$MITM_PID" 2>/dev/null || true

if [ -f "$CONFDIR/mitmproxy-ca-cert.pem" ]; then
  echo "==> CA ready:"
  echo "    PEM: $CONFDIR/mitmproxy-ca-cert.pem"
  echo "    CER: $CONFDIR/mitmproxy-ca-cert.cer"
else
  echo "warning: CA cert not found; run mitmdump once manually to generate it."
fi

echo
echo "Done. Next, on the testing Mac + iPhone, follow RUNBOOK.md."
echo "The CA in $CONFDIR is a throwaway; regenerate it per session and clean it up."
