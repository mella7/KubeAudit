#!/usr/bin/env bash
# End-to-end test on a kind cluster:
#   build image -> deploy under PSA "restricted" -> drive traffic ->
#   pull the pods' stdout -> verify every HMAC chain -> deploy Filebeat
#   and check its configuration loads.
#
# Needs: docker, kind, kubectl, python3. Creates the cluster if missing.
set -euo pipefail
cd "$(dirname "$0")/.."
cluster="${KIND_CLUSTER:-kubeaudit}"
overlay=deploy/kubernetes/app/overlays/kind
work="$(mktemp -d)"
trap 'kill "${pf_pid:-}" 2>/dev/null || true; rm -rf "$work"' EXIT

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

if ! kind get clusters 2>/dev/null | grep -qx "$cluster"; then
  step "creating kind cluster $cluster"
  kind create cluster --name "$cluster" --wait 120s
fi

step "secrets for the kind overlay"
export ADMIN_PASSWORD="${ADMIN_PASSWORD:-admin-$(date +%s)-pw}"
export VIEWER_PASSWORD="${VIEWER_PASSWORD:-viewer-$(date +%s)-pw}"
FORCE=1 scripts/gen-k8s-secrets.sh "$overlay/secrets" >/dev/null

step "build and load the image"
docker build -t kubeaudit:dev app
kind load docker-image kubeaudit:dev --name "$cluster"

step "deploy (namespace enforces Pod Security 'restricted')"
kubectl apply -k "$overlay"
kubectl -n kubeaudit rollout status deployment/kubeaudit --timeout=180s
kubectl -n kubeaudit get pods -o wide

step "the app has no API token and no egress"
token_mounted=$(kubectl -n kubeaudit get pods -o jsonpath='{.items[0].spec.automountServiceAccountToken}')
[[ "$token_mounted" == "false" ]] || { echo "service account token is mounted"; exit 1; }
kubectl -n kubeaudit get networkpolicy default-deny-all kubeaudit-allow-http >/dev/null

step "drive traffic through a port-forward"
kubectl -n kubeaudit port-forward svc/kubeaudit 18080:80 >/dev/null 2>&1 &
pf_pid=$!
sleep 3
TARGET=http://127.0.0.1:18080 DEMO_ADMIN_PASSWORD="$ADMIN_PASSWORD" DEMO_VIEWER_PASSWORD="$VIEWER_PASSWORD" \
  python3 scripts/simulate_traffic.py
kill "$pf_pid"; unset pf_pid

step "collect stdout from every pod and verify the chains"
for pod in $(kubectl -n kubeaudit get pods -o name); do
  kubectl -n kubeaudit logs "$pod" >>"$work/audit.ndjson"
done
for action in user-login login-lockout access-denied application-error csrf-rejected; do
  printf '  %-18s %s\n' "$action" "$(grep -c "\"action\":\"$action\"" "$work/audit.ndjson" || true)"
done
for action in user-login login-lockout access-denied application-error; do
  grep -q "\"action\":\"$action\"" "$work/audit.ndjson" || { echo "missing $action events"; exit 1; }
done
KUBEAUDIT_AUDIT_HMAC_KEY="$(cat "$overlay/secrets/audit-hmac-key")" PYTHONPATH=app \
  python3 -m kubeaudit.verify "$work/audit.ndjson"

step "tampering with one event is caught"
python3 - "$work/audit.ndjson" "$work/tampered.ndjson" <<'PY'
import json, sys
src, dst = sys.argv[1], sys.argv[2]
done = False
with open(src) as fin, open(dst, "w") as fout:
    for line in fin:
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        if not done and doc.get("event", {}).get("action") == "user-login" and doc["event"]["outcome"] == "failure":
            doc["source"]["ip"] = "10.9.9.9"
            done = True
        fout.write(json.dumps(doc) + "\n")
PY
if KUBEAUDIT_AUDIT_HMAC_KEY="$(cat "$overlay/secrets/audit-hmac-key")" PYTHONPATH=app \
  python3 -m kubeaudit.verify "$work/tampered.ndjson"; then
  echo "tampered file passed verification"; exit 1
fi

step "Filebeat DaemonSet starts and its config loads"
mkdir -p deploy/kubernetes/logging-ci
cat >deploy/kubernetes/logging-ci/kustomization.yaml <<'YAML'
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../logging
configMapGenerator:
  - name: filebeat-output
    namespace: logging
    behavior: replace
    literals:
      - LOGSTASH_HOSTS=logstash.invalid:5044
      - LOGSTASH_SSL_ENABLED=false
YAML
kubectl apply -k deploy/kubernetes/logging-ci
kubectl -n logging rollout status daemonset/filebeat --timeout=180s
kubectl -n logging exec daemonset/filebeat -- filebeat test config -c /etc/filebeat/filebeat.yml
rm -rf deploy/kubernetes/logging-ci

step "kind end-to-end: OK"
