#!/usr/bin/env bash
# Creates the Kibana data views once Kibana is up. Idempotent.
# Needs: KIBANA_URL, ELASTIC_PASSWORD
set -euo pipefail
: "${KIBANA_URL:?}" "${ELASTIC_PASSWORD:?}"

curl_opts=(--silent --show-error -u "elastic:${ELASTIC_PASSWORD}" -H "kbn-xsrf: kubeaudit" -H "Content-Type: application/json")
[[ -n "${KIBANA_CACERT:-}" ]] && curl_opts+=(--cacert "$KIBANA_CACERT")

echo "waiting for Kibana at ${KIBANA_URL}"
for _ in $(seq 1 120); do
  if curl "${curl_opts[@]}" "${KIBANA_URL}/api/status" 2>/dev/null | grep -q '"level":"available"'; then
    break
  fi
  sleep 3
done

data_view() { # id title name
  local code
  code=$(curl "${curl_opts[@]}" -o /dev/null -w '%{http_code}' "${KIBANA_URL}/api/data_views/data_view/$1")
  if [[ "$code" == "200" ]]; then
    echo "data view $1 exists"
    return
  fi
  curl "${curl_opts[@]}" --fail-with-body -X POST "${KIBANA_URL}/api/data_views/data_view" --data-binary @- <<JSON
{"data_view": {"id": "$1", "title": "$2", "name": "$3", "timeFieldName": "@timestamp"}}
JSON
  echo
}

data_view kubeaudit-all      'logs-kubeaudit.*'             'KubeAudit: everything'
data_view kubeaudit-app      'logs-kubeaudit.app-*'         'KubeAudit: application events'
data_view kubeaudit-k8saudit 'logs-kubeaudit.k8s_audit-*'   'KubeAudit: Kubernetes API audit'
echo "Kibana setup complete"
