#!/usr/bin/env bash
# Create deploy/compose/.env from .env.example, filling every empty value
# with a random secret. Existing values are kept.
set -euo pipefail
dir="$(cd "$(dirname "$0")/../deploy/compose" && pwd)"
example="$dir/.env.example"
env_file="$dir/.env"

[[ -f "$env_file" ]] || cp "$example" "$env_file"
chmod 600 "$env_file"

rand() { python3 -c "import secrets, string; a = string.ascii_letters + string.digits; print(''.join(secrets.choice(a) for _ in range($1)), end='')"; }

tmp="$(mktemp)"
while IFS= read -r line || [[ -n "$line" ]]; do
  if [[ "$line" =~ ^([A-Z_]+)=$ ]]; then
    key="${BASH_REMATCH[1]}"
    case "$key" in
      KIBANA_ENCRYPTION_KEY|KUBEAUDIT_SECRET_KEY|KUBEAUDIT_AUDIT_HMAC_KEY) value="$(rand 48)" ;;
      *) value="$(rand 20)" ;;
    esac
    echo "$key=$value" >>"$tmp"
  else
    echo "$line" >>"$tmp"
  fi
done <"$env_file"
mv "$tmp" "$env_file"
chmod 600 "$env_file"
echo "wrote $env_file"
