#!/usr/bin/env bash
# One-shot bootstrap of the Elasticsearch security model and index lifecycle.
# Idempotent: safe to run again after a restart or a password change.
#
# Needs: ES_URL, ELASTIC_PASSWORD, KIBANA_SYSTEM_PASSWORD,
#        LOGSTASH_INTERNAL_PASSWORD, AUDITOR_PASSWORD
# Optional: ES_CACERT (path to the CA when ES_URL is https)
set -euo pipefail

: "${ES_URL:?}" "${ELASTIC_PASSWORD:?}" "${KIBANA_SYSTEM_PASSWORD:?}"
: "${LOGSTASH_INTERNAL_PASSWORD:?}" "${AUDITOR_PASSWORD:?}"
CONF_DIR="${CONF_DIR:-/setup/elasticsearch}"

curl_opts=(--silent --show-error --fail-with-body -u "elastic:${ELASTIC_PASSWORD}" -H "Content-Type: application/json")
[[ -n "${ES_CACERT:-}" ]] && curl_opts+=(--cacert "$ES_CACERT")

es() { # es METHOD PATH [BODY|@file]
  local method=$1 path=$2 body=${3:-}
  if [[ -n "$body" ]]; then
    curl "${curl_opts[@]}" -X "$method" "${ES_URL}${path}" --data-binary "$body"
  else
    curl "${curl_opts[@]}" -X "$method" "${ES_URL}${path}"
  fi
  echo
}

json_password() { printf '{"password":"%s"}' "$1"; }

echo "waiting for Elasticsearch at ${ES_URL}"
for _ in $(seq 1 90); do
  if curl "${curl_opts[@]}" -o /dev/null "${ES_URL}/_cluster/health?wait_for_status=yellow&timeout=5s" 2>/dev/null; then
    break
  fi
  sleep 2
done
es GET "/_cluster/health?wait_for_status=yellow&timeout=30s" >/dev/null

echo "== built-in user: kibana_system"
es POST /_security/user/kibana_system/_password "$(json_password "$KIBANA_SYSTEM_PASSWORD")"

echo "== role: logstash_writer (append-only to logs-kubeaudit.*)"
es PUT /_security/role/logstash_writer "@${CONF_DIR}/role-logstash-writer.json"

echo "== role: kubeaudit_auditor (read-only, no delete, no admin)"
es PUT /_security/role/kubeaudit_auditor "@${CONF_DIR}/role-auditor.json"

echo "== user: logstash_internal"
es PUT /_security/user/logstash_internal \
  "{\"password\":\"${LOGSTASH_INTERNAL_PASSWORD}\",\"roles\":[\"logstash_writer\"],\"full_name\":\"Logstash pipeline\"}"

echo "== user: auditor"
es PUT /_security/user/auditor \
  "{\"password\":\"${AUDITOR_PASSWORD}\",\"roles\":[\"kubeaudit_auditor\"],\"full_name\":\"ISMS auditor (read-only)\"}"

echo "== ILM policy: kubeaudit-retention"
es PUT /_ilm/policy/kubeaudit-retention "@${CONF_DIR}/ilm-policy.json"

echo "== index template: kubeaudit"
es PUT /_index_template/kubeaudit "@${CONF_DIR}/index-template.json"

echo "Elasticsearch setup complete"
