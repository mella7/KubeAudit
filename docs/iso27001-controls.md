# ISO/IEC 27001:2022 Annex A mapping

This maps what the project implements to Annex A controls and says where an
auditor would look for evidence. It covers the technical side only;
organisational controls (policies, roles, training) are out of scope for a
code repository.

| Control | Implementation | Evidence |
| --- | --- | --- |
| **A.5.15** Access control | App roles (`admin`, `viewer`) checked per route; denied attempts logged | `app/kubeaudit/views.py` (`role_required`), events `access-denied` |
| **A.5.17** Authentication information | Passwords stored as scrypt hashes only; generated secrets never committed | `app/kubeaudit/useradd.py`, `.gitignore`, `scripts/gen-k8s-secrets.sh` |
| **A.5.28** Collection of evidence | Signed, ordered events that can be exported and verified independently | `python -m kubeaudit.verify`, `make verify`, `make lab-verify` |
| **A.5.33** Protection of records | ILM: writable 30 days, then read-only, deleted after 365 days | `elk/elasticsearch/ilm-policy.json`, `retention_*` in the inventory |
| **A.8.2** Privileged access rights | `elastic` superuser only for administration; Logstash and humans use scoped roles | `elk/elasticsearch/role-*.json`, `elk/setup/setup.sh` |
| **A.8.3** Information access restriction | `auditor` reads `logs-kubeaudit.*` only; Filebeat RBAC is read-only metadata | `role-auditor.json`, `deploy/kubernetes/logging/rbac.yaml` |
| **A.8.5** Secure authentication | Lockout, constant-time checks for unknown users, session rotation at login, 30 min sessions, CSRF tokens, SSH keys only on hosts | `app/kubeaudit/auth.py`, `security.py`, `roles/hardening` |
| **A.8.7** Protection against malware | Minimal base image, no shell needed at runtime, read-only root filesystem, image scanning | `app/Dockerfile`, CI `image` job |
| **A.8.8** Management of technical vulnerabilities | Trivy image and config scans block HIGH/CRITICAL; Dependabot; `dnf-automatic` security updates | `.github/workflows/ci.yml`, `.github/dependabot.yml`, `roles/hardening` |
| **A.8.9** Configuration management | Everything as code; stack version pinned and `dnf versionlock`ed; kubeadm config templated | `ansible/`, `deploy/` |
| **A.8.12** Data leakage prevention | Passwords never logged; stack traces kept in logs, never shown to users; API audit records Secrets at Metadata level (no payloads) | `test_failed_login_never_logs_the_password`, `deploy/kubernetes/cluster/audit-policy.yaml` |
| **A.8.15** Logging | App events for every security decision and request, kube-apiserver audit policy, auditd on hosts, persistent journald | `app/kubeaudit/audit.py`, `audit-policy.yaml`, `roles/hardening/templates/kubeaudit.rules.j2` |
| **A.8.15** (protection of logs) | HMAC-SHA256 chain per process; append-only writer; read-only auditor; read-only indices after 30 days | `make tamper`, CI `e2e-elk` job |
| **A.8.16** Monitoring activities | Kibana data views, detection queries, lockout and heartbeat events | `elk/setup/kibana-setup.sh`, `docs/detections.md` |
| **A.8.17** Clock synchronisation | chrony on both nodes, UTC timezone, millisecond UTC timestamps in events | `roles/hardening`, `audit.utc_now` |
| **A.8.20** Network security | firewalld default drop, Kibana and Beats ports limited by source, TLS on every lab hop | `roles/elk/tasks/firewall.yml`, `roles/kubernetes/tasks/prerequisites.yml` |
| **A.8.22** Segregation of networks | Default-deny NetworkPolicies; app has no egress; separate `logging` namespace | `deploy/kubernetes/app/base/networkpolicy.yaml` |
| **A.8.24** Use of cryptography | TLS 1.2+ on Beats, Kibana and Elasticsearch; HMAC-SHA256; scrypt; ECDSA P-384 lab CA | `roles/pki`, `roles/elk/templates` |
| **A.8.25** Secure development life cycle | Lint, tests and scans on every pull request; nothing merges red | `.github/workflows/ci.yml` |
| **A.8.26** Application security requirements | CSP, frame denial, no-sniff, no-referrer, HSTS when served over TLS, open-redirect protection | `app/kubeaudit/security.py`, `test_app.py` |
| **A.8.28** Secure coding | Input length limits, strict request-ID pattern, JSON encoding of all log fields, `ruff` with bandit rules (`S`) | `app/pyproject.toml` |
| **A.8.29** Security testing | Unit tests for every audit event; end-to-end tests for chain verification, tamper detection and role separation | `app/tests/`, `scripts/e2e-*.sh` |
| **A.8.32** Change management | Kubernetes API changes in `kubeaudit` and `logging` namespaces recorded with request bodies; RBAC changes with full bodies; signed images with provenance | `audit-policy.yaml`, CI `publish` job |

## Gaps an auditor would raise

Stated plainly so they can be planned rather than discovered:

- **Elasticsearch audit logging** (`xpack.security.audit`) is not enabled
  because it needs a paid license. Queries and deletions inside Elasticsearch
  are therefore not themselves logged; the HMAC chain detects the effect of a
  deletion but not who did it.
- **Symmetric signing.** The verifier holds the same key the app signs with.
- **No mutual TLS** between Filebeat and Logstash yet; a firewall rule limits
  who can connect.
- **Single nodes.** No high availability for Elasticsearch or the control
  plane, so A.8.14 (redundancy) is not addressed by the lab.
- **Backups.** No snapshot repository is configured (A.8.13).
