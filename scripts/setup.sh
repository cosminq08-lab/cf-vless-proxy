#!/usr/bin/env bash
set -euo pipefail

UUID_FILE=".vless_uuid"

if [ ! -f "$UUID_FILE" ]; then
  if command -v uuidgen >/dev/null 2>&1; then
    uuidgen | tr '[:upper:]' '[:lower:]' > "$UUID_FILE"
  else
    cat /proc/sys/kernel/random/uuid > "$UUID_FILE"
  fi
fi

UUID=$(cat "$UUID_FILE")
echo "Generated/Loaded UUID: $UUID"

if command -v wrangler >/dev/null 2>&1; then
  PROJECT_NAME="${CF_PROJECT_NAME:-cf-vless-proxy}"
  echo "Deploying to Cloudflare Pages project: $PROJECT_NAME"
  wrangler pages deploy . --project-name="$PROJECT_NAME" --branch=main
else
  echo "wrangler tapylmady. GitHub Actions arkaly deploy edip bilersiň."
fi
