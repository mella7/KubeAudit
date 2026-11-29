#!/usr/bin/env bash
# End-to-end test of the Docker Compose demo:
#   whole ELK pipeline up -> traffic -> events land in Elasticsearch ->
#   HMAC chains verify as the read-only auditor -> role separation holds ->
#   tampering by a superuser is detected.
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/gen-env.sh >/dev/null
cd deploy/compose
set -a
# shellcheck source=/dev/null
source .env
set +a
ES=http://127.0.0.1:9200

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

# `docker compose wait` ignores containers that already exited, so poll the
# one-shot service's state and exit code instead.
completed_ok() {
  local state
  for _ in $(seq 1 120); do
    state=$(docker compose ps -a --format '{{.State}} {{.ExitCode}}' "$1")
    case "$state" in
      "exited 0") return 0 ;;
      exited*) echo "$1: $state"; return 1 ;;
    esac
    sleep 3
  done
  return 1
}
fail() { echo "FAIL: $*"; docker compose ps -a; docker compose logs --tail=80; exit 1; }

step "start the stack"
docker compose up -d --build
completed_ok es-setup || fail "es-setup did not succeed"
completed_ok kibana-setup || fail "kibana-setup did not succeed"
docker compose ps

step "traffic"
docker compose --profile tools run --rm traffic

step "wait until Elasticsearch has caught up with the app's audit file"
written=$(docker compose exec -T app sh -c 'wc -l < /var/log/kubeaudit/audit.ndjson' | tr -d ' \r')
echo "app wrote $written events"
for i in $(seq 1 60); do
  count=$(curl -s -u "elastic:$ELASTIC_PASSWORD" "$ES/logs-kubeaudit.app-*/_count" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin).get("count", 0))' 2>/dev/null || echo 0)
  echo "  indexed: $count"
  [[ "$count" -ge "$written" ]] && break
  [[ "$i" -eq 60 ]] && fail "events did not reach Elasticsearch"
  sleep 5
done

step "verify the trail as the auditor"
docker compose --profile tools run --rm verify || fail "fresh trail did not verify"

step "role separation"
code=$(curl -s -o /dev/null -w '%{http_code}' -u "auditor:$AUDITOR_PASSWORD" -X POST \
  "$ES/logs-kubeaudit.app-*/_delete_by_query" -H 'Content-Type: application/json' -d '{"query":{"match_all":{}}}')
echo "  auditor delete_by_query -> HTTP $code"; [[ "$code" == "403" ]] || fail "auditor was able to delete"
code=$(curl -s -o /dev/null -w '%{http_code}' -u "logstash_internal:$LOGSTASH_INTERNAL_PASSWORD" "$ES/logs-kubeaudit.app-*/_search")
echo "  logstash_internal search  -> HTTP $code"; [[ "$code" == "403" ]] || fail "the shipper can read the logs"

step "Kibana data views"
curl -sf -u "elastic:$ELASTIC_PASSWORD" "http://127.0.0.1:5601/api/data_views/data_view/kubeaudit-app" >/dev/null \
  || fail "data view missing"
echo "  ok"

step "tampering by a superuser is detected"
../../scripts/tamper-demo.sh

step "compose end-to-end: OK"
