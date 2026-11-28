#!/usr/bin/env bash
# Create the git-ignored secret files a kustomize overlay reads:
#   secret-key, audit-hmac-key, users.json (admin + bob)
#
#   scripts/gen-k8s-secrets.sh deploy/kubernetes/app/overlays/kind/secrets
#
# Passwords come from ADMIN_PASSWORD / VIEWER_PASSWORD, or are generated and
# printed once. Existing files are kept, so re-running does not rotate
# anything; set FORCE=1 to rebuild users.json. Needs only python3.
set -euo pipefail
out="${1:?usage: $0 <output-dir>}"
root="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$out"
chmod 700 "$out"

rand() { python3 -c "import secrets, string; a = string.ascii_letters + string.digits; print(''.join(secrets.choice(a) for _ in range($1)), end='')"; }
[[ -s "$out/secret-key" ]]     || rand 48 >"$out/secret-key"
[[ -s "$out/audit-hmac-key" ]] || rand 48 >"$out/audit-hmac-key"

if [[ ! -s "$out/users.json" || "${FORCE:-0}" == "1" ]]; then
  admin_pw="${ADMIN_PASSWORD:-$(rand 20)}"
  viewer_pw="${VIEWER_PASSWORD:-$(rand 20)}"
  rm -f "$out/users.json"
  useradd=(python3 "$root/app/kubeaudit/useradd.py" "$out/users.json")
  "${useradd[@]}" admin --role admin --password-stdin <<<"$admin_pw" >/dev/null
  "${useradd[@]}" bob --role viewer --password-stdin <<<"$viewer_pw" >/dev/null
  if [[ -z "${ADMIN_PASSWORD:-}" ]]; then
    echo "admin password: $admin_pw"
    echo "bob password:   $viewer_pw"
  fi
fi
chmod 600 "$out"/*
echo "secrets in $out"
