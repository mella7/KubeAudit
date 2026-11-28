# Architecture

## Data flow

```mermaid
sequenceDiagram
  autonumber
  participant U as User / attacker
  participant A as KubeAudit pod
  participant F as Filebeat (DaemonSet)
  participant L as Logstash
  participant E as Elasticsearch
  participant K as Kibana / auditor

  U->>A: POST /login
  A->>A: decide, then build ECS event<br/>seq = n, prev = hmac(n-1)
  A->>A: hmac(n) = HMAC-SHA256(key, signed fields)
  A-->>U: 302 / 401 / 429
  A->>F: JSON line on stdout (container log on the node)
  F->>F: add Kubernetes metadata, decode JSON
  F->>L: Beats protocol over TLS
  L->>L: route app vs API audit, map API audit to ECS
  L->>E: append to logs-kubeaudit.app-default (create_doc only)
  K->>E: read as kubeaudit_auditor
  K->>E: kubeaudit.verify pulls all events, recomputes the chain
```

The Kubernetes API server writes its own audit log on the control-plane node.
The same Filebeat DaemonSet tails it (it tolerates the control-plane taint),
Logstash maps it to ECS and it lands in `logs-kubeaudit.k8s_audit-default`.

## Trust boundaries

| Boundary | Control |
| --- | --- |
| Internet to app | NodePort (or Gateway) only; PSA restricted; security headers; CSRF; rate limiting by lockout |
| App to anything else | none allowed: egress NetworkPolicy denies all traffic, no service account token |
| Node to Logstash | TLS with a private CA, firewalld allows port 5044 from the Kubernetes node only |
| Logstash to Elasticsearch | TLS, `logstash_internal` can only `create_doc` in `logs-kubeaudit.*` |
| Humans to Kibana | TLS, `auditor` has read-only index and Kibana privileges |
| Admins to hosts | SSH keys only, root login off, sudo through the `ansible` user, auditd watches identity and config files |

## Design decisions

**Log to stdout, not a file.** The 2024 version wrote to `/app/flask_app.log`
inside the container while Filebeat read `/var/log/flask_app.log` on the host,
so nothing ever arrived. Writing JSON lines to stdout is the Kubernetes-native
way: the kubelet stores them under `/var/log/containers`, rotates them, and
one DaemonSet ships every pod's output. The Compose demo additionally writes a
file to a shared volume because reading Docker's own log directory is not
portable across Docker Desktop and Linux.

**ECS field names.** Using the Elastic Common Schema means Kibana's built-in
views, the SIEM app and anyone else's detection rules understand the data
without custom mappings, and the app events and the API audit records can be
queried with the same fields (`user.name`, `source.ip`, `event.outcome`).

**One chain per process.** Gunicorn runs several workers and Kubernetes runs
several pods. A single global chain would need coordination between them
(a lock service or a database), which is a new failure point for the thing
that is supposed to record failures. A chain per process needs nothing shared:
the chain ID contains the pod name, the PID and a random suffix, so restarts
start new chains instead of colliding with old ones.

**Sign a fixed list of fields.** Filebeat and Logstash add `agent.*`,
`kubernetes.*`, `data_stream.*` and may rewrite `@timestamp` precision. If the
HMAC covered the whole document, every hop would look like tampering. The
signed list contains everything an investigator relies on (who, what, when,
outcome, where from, request ID) plus the chain links. `event.created` keeps
the original timestamp as a string, so it survives the pipeline unchanged.

**Data streams and ILM.** Data streams are append-oriented: the normal write
path only adds documents, and changing one means `_update_by_query` or
writing to a backing index directly, privileges the writer role does not
have. The ILM policy makes backing indices read-only after 30 days and
deletes them after 365. Retention is a variable in the Ansible inventory.

**Separation of duties in Elasticsearch.** Three accounts, three jobs:
`logstash_internal` writes and cannot read, `auditor` reads and cannot write
or delete, `elastic` administers. The Compose end-to-end test checks the first
two boundaries on every CI run and then uses the third to tamper with data and
prove the chain catches it.

**Elasticsearch keeps its own CA.** The Elasticsearch RPM configures TLS on
install. Replacing those certificates means editing its keystore, which is
fragile across upgrades, so the lab keeps them and uses a separate small CA
(`roles/pki`) only for the endpoints Elasticsearch does not cover: the
Logstash Beats input and Kibana.

**SELinux.** Both hosts stay in enforcing mode. containerd's own SELinux
labelling is left at its default (off), which is the configuration kubeadm
supports. Filebeat carries `seLinuxOptions: spc_t` so it keeps working on
nodes where container labelling is turned on.

## Threats considered

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| Brute force / credential stuffing | lockout per user and per IP, events for each failure and each lockout | per-pod counters; detected centrally in Kibana |
| An admin edits or deletes log entries | HMAC chain, writer cannot delete, auditor cannot delete | a deleted chain *tail* needs the heartbeat alert |
| Someone with the HMAC key forges entries | key only in a Kubernetes Secret and on the controller | symmetric key; Ed25519 would remove this |
| Log injection (newlines, fake fields) | JSON encoding, request ID validated against a strict pattern, username length-capped | |
| Spoofed client IP | `X-Forwarded-For` ignored unless `KUBEAUDIT_TRUSTED_PROXIES` is set | |
| Fake events sent to Logstash | TLS plus firewall restricted to the Kubernetes node | no client certificates yet (mTLS) |
| Compromised app pod pivots | no token, no egress, non-root, read-only filesystem, no capabilities | |
| Secrets in git | generators write to git-ignored paths; CI never needs real secrets | |
