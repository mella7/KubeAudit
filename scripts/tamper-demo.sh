#!/usr/bin/env bash
# Show that the audit trail is tamper-evident.
#
# Acting as a rogue administrator (the "elastic" superuser), rewrite one
# failed login so it looks like someone else, delete another event, then
# run the verifier as the read-only auditor.
set -euo pipefail
cd "$(dirname "$0")/../deploy/compose"
set -a
# shellcheck source=/dev/null
source .env
set +a
ES=http://127.0.0.1:9200
auth=(-u "elastic:${ELASTIC_PASSWORD}" -H 'Content-Type: application/json')

echo "== before: verifying the untouched trail"
docker compose --profile tools run --rm verify || true

echo
echo "== tampering: rename the attacker in one failed login"
curl -s "${auth[@]}" -X POST "$ES/logs-kubeaudit.app-*/_update_by_query?max_docs=1&refresh=true" -d '{
  "query": {"bool": {"filter": [
    {"term": {"event.action": "user-login"}},
    {"term": {"event.outcome": "failure"}}
  ]}},
  "script": {"source": "ctx._source.source.ip = \"10.0.0.1\"; ctx._source.message = \"failed login (nothing to see)\""}
}' | python3 -c 'import json,sys; print("updated:", json.load(sys.stdin).get("updated"))'

echo "== tampering: delete one access-denied event"
curl -s "${auth[@]}" -X POST "$ES/logs-kubeaudit.app-*/_delete_by_query?max_docs=1&refresh=true" -d '{
  "query": {"term": {"event.action": "access-denied"}}
}' | python3 -c 'import json,sys; print("deleted:", json.load(sys.stdin).get("deleted"))'

echo
echo "== after: the verifier names the exact events"
docker compose --profile tools run --rm verify && { echo "expected a failure"; exit 1; } || true
