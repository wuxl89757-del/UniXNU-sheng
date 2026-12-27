#!/usr/bin/env bash
# Entrypoint for device/internal/v010. Credentials are never expanded in shell.
set +x
set -euo pipefail
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
if [ "$(uname -s)" != Darwin ]; then
  echo 'ci-build: a macOS runner is required' >&2
  exit 1
fi
exec python3 "$SCRIPT_DIR/ci-build.py"
