# KubeAudit

[![ci](https://github.com/mella7/KubeAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/mella7/KubeAudit/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Tamper-evident audit logging for a Kubernetes workload, shipped to the Elastic
Stack and mapped to ISO/IEC 27001:2022 controls.

KubeAudit started as a university project on logging and traceability for an
ISMS (2024). This is the rebuilt version: the same idea, two VMs with a
Kubernetes app on one and ELK on the other, done the way I would run it in
production.

- **Every security-relevant action is evidence.** Logins, failures, lockouts,
  denied pages, CSRF rejections, crashes and every HTTP request become
  [ECS](https://www.elastic.co/guide/en/ecs/current/index.html) events with
  who, what, when, from where and a request ID.
- **The trail is tamper-evident.** Each event is chained to the previous one
  with HMAC-SHA256. Edit or delete a document in Elasticsearch and
  `kubeaudit.verify` names the sequence number that was touched.
- **The cluster audits itself too.** The kube-apiserver audit log (secret
  access, RBAC changes, `kubectl exec`) lands next to the app events.
- **Least privilege end to end.** Pod Security `restricted`, default-deny
  NetworkPolicies, no service account token, an append-only shipper account
  and a read-only auditor account in Elasticsearch.
- **Tested for real in CI.** Every push runs the full ELK pipeline and a kind
  cluster, drives attack traffic, verifies the chains, then tampers with the
  data and checks the tampering is caught.

## Architecture

```mermaid
flowchart LR
  subgraph K8S["Kubernetes node - kubeadm on RHEL 9"]
    APP["KubeAudit pods<br/>signed ECS events on stdout"]
    API["kube-apiserver<br/>audit log"]
    FB["Filebeat DaemonSet"]
    APP --> FB
    API --> FB
  end
  subgraph ELK["ELK node - RHEL 9"]
    LS["Logstash<br/>route and normalise"]
    ES[("Elasticsearch<br/>data streams + ILM")]
    KB["Kibana"]
    LS -- "logstash_writer<br/>append only" --> ES
    ES --> KB
  end
  FB -- "TLS :5044<br/>firewalled to the k8s node" --> LS
  AUD(["Auditor"]) -- "kubeaudit_auditor<br/>read only" --> KB
  VER["kubeaudit.verify"] -- "read only" --> ES
```

More detail, including trust boundaries and design decisions, in
[docs/architecture.md](docs/architecture.md).

## Try it in five minutes

You need Docker with about 4 GB of free memory.

```bash
git clone https://github.com/mella7/KubeAudit.git && cd KubeAudit
make demo        # app, Filebeat, Logstash, Elasticsearch, Kibana
make traffic     # normal use, a scanner, a credential-stuffing burst, a crash
make verify      # read everything back as the auditor and check the chains
make tamper      # rewrite and delete events as a superuser, then verify again
```

`make demo` prints the generated passwords. Open the app on
<http://localhost:8080> and Kibana on <http://localhost:5601> (log in as
`auditor`, who can read but not change anything). In Discover, pick the
**KubeAudit: application events** data view and try `event.action : "login-lockout"`.

`make tamper` ends with something like this (one chain per Gunicorn worker):

```text
[OK  ] 3c9e1f0a7b2d/7/dc96e344  events=16 seq=1..16
[FAIL] 3c9e1f0a7b2d/8/4ea62c76  events=38 seq=1..39
       ! seq 12: 1 event(s) missing (deleted or never shipped)
       ! seq 19: content was modified (HMAC mismatch)

2 chain(s) checked, 1 with problems
```

`make demo-down` removes everything, data included.

## What gets recorded

| `event.action` | When | Notable fields |
| --- | --- | --- |
| `user-login` | every login attempt | `event.outcome`, `event.reason` (`bad-credentials`, `locked`), `user.name`, `source.ip` |
| `login-lockout` | a user or an IP hits the failure limit | `kubeaudit.lockout.key`, `kubeaudit.lockout.seconds` |
| `user-logout` | logout | `user.name` |
| `access-denied` | a logged-in user opens a page their role does not allow | `user.roles`, `kubeaudit.required_role` |
| `csrf-rejected` | a POST without a valid CSRF token | `url.path`, `source.ip` |
| `application-error` | an unhandled exception (the user only sees a reference ID) | `error.type`, `error.stack_trace` |
| `http-request` | every request except health checks and static files | method, path, status, duration, user agent |
| `heartbeat` | every 60 s per worker | makes a silently truncated chain visible |
| `chain-start`, `service-start`, `insecure-config` | process lifecycle | chain ID, version, missing secrets |

Kubernetes API audit records arrive as `kubeaudit.k8s_audit` with the same ECS
fields filled in (`user.name`, `source.ip`, `event.action` = the verb,
`event.outcome`). Passwords are never logged, not even failed ones.

A lockout event (some fields trimmed):

```json
{
  "@timestamp": "2026-11-28T21:47:12.090Z",
  "message": "user:admin locked for 900s after 5 failed logins",
  "event": {
    "action": "login-lockout",
    "category": ["authentication", "intrusion_detection"],
    "outcome": "success",
    "sequence": 28,
    "dataset": "kubeaudit.app"
  },
  "user": { "name": "admin" },
  "source": { "ip": "203.0.113.99" },
  "user_agent": { "original": "python-requests/2.32" },
  "trace": { "id": "e90fd0a4472949688d7904fdf6e13a5d" },
  "kubeaudit": {
    "chain": {
      "id": "kubeaudit-6f2c1d9b4e-x7k2p/8/4ea62c76",
      "prev": "5a826fffcdc54d5d8d9a205aeefda1e05a104987d681b18949cf7b179fe7227f",
      "hmac": "286f9e3cc65e2601e110f80eaa24a8c675ec188871e2a307ef3edf4819e67c50"
    },
    "lockout": { "key": "user:admin", "seconds": 900 }
  }
}
```

Ready-made Kibana queries for brute force, privilege probing, secret access
and `kubectl exec` are in [docs/detections.md](docs/detections.md).

## How the tamper evidence works

Each worker process starts a chain with a random ID. Every event carries its
sequence number, the HMAC of the previous event and its own HMAC, computed
with a key from a Kubernetes Secret over a fixed list of fields
(`SIGNED_FIELDS` in [app/kubeaudit/audit.py](app/kubeaudit/audit.py)).
Filebeat and Logstash add their own metadata on the way, which is fine: only
the signed fields count.

The verifier groups events by chain, sorts them and reports:

- a changed event (HMAC mismatch),
- a deleted event (a gap in the sequence),
- a reordered or spliced chain (previous HMAC does not match),
- duplicates from at-least-once delivery, as a warning rather than an error.

It reads NDJSON files, `kubectl logs` output or Elasticsearch directly
(point-in-time + `search_after`, so it scales past 10 000 documents), and needs
nothing but Python's standard library.

What it does not do, on purpose or not yet:

- It cannot see a deleted *tail* of a chain. The heartbeat is there so a chain
  that goes quiet is noticed, but that check is a Kibana rule, not the verifier.
- HMAC is symmetric: whoever can verify could also forge. Moving to Ed25519
  signatures would let auditors verify without being able to sign.
- Elasticsearch's own audit log (who queried or deleted what) needs a paid
  license, so it is not enabled. Append-only roles and the chain compensate.

## Kubernetes

The manifests in [deploy/kubernetes](deploy/kubernetes) are plain Kustomize:
a base plus overlays for `kind` (CI and local testing) and `lab` (the kubeadm
VM). What the base enforces:

- Namespace labelled for Pod Security Admission `restricted` (enforce, audit
  and warn).
- Non-root UID 10001, read-only root filesystem, all capabilities dropped,
  `seccompProfile: RuntimeDefault`, no privilege escalation.
- `automountServiceAccountToken: false`: the app never talks to the API.
- NetworkPolicies: deny everything, then allow inbound 8080 only. No egress at
  all, not even DNS, because the app needs none.
- Three replicas, `maxUnavailable: 0` rollouts, a PodDisruptionBudget, an HPA
  on CPU, topology spread and startup/readiness/liveness probes.
- Secrets come from `secretGenerator` files that are generated locally and
  git-ignored. Nothing secret is in the repository.
- `externalTrafficPolicy: Local` in the lab, so `source.ip` is the real client
  and not a node address.

Filebeat runs in its own `logging` namespace. It needs root and `hostPath`
to read `/var/log`, which Pod Security `restricted` forbids, so that namespace
is the one documented exception: everything else (capabilities, read-only
mounts, read-only root filesystem) is still locked down.

Run the kind checks locally with `make kind` (needs Docker, kind, kubectl).

## The two-VM lab (Ansible)

The original setup, rebuilt as Ansible roles in [ansible/](ansible):

| Role | Node | What it does |
| --- | --- | --- |
| `hardening` | both | SELinux enforcing, firewalld, SSH keys only (with a lock-out check first), auditd rules, chrony, persistent journald, kernel sysctls, automatic security updates |
| `pki` | ELK | a small CA for the Logstash and Kibana TLS endpoints |
| `elk` | ELK | Elasticsearch, Logstash and Kibana at one pinned and version-locked release, TLS everywhere, Elasticsearch bound to localhost, roles and users, ILM retention, data views |
| `kubernetes` | k8s | containerd, kubeadm with API server auditing, Calico (so NetworkPolicies are enforced), kubelet serving certs, metrics-server |
| `kubeaudit` | k8s | generates secrets on the controller, deploys Filebeat and the app |

```bash
cd ansible
cp inventory/hosts.example.yml inventory/hosts.yml               # your VM IPs
cp inventory/group_vars/all/vault.example.yml inventory/group_vars/all/vault.yml
ansible-vault encrypt inventory/group_vars/all/vault.yml          # after filling it in
make -C .. lab                                                   # or: ansible-playbook site.yml --ask-vault-pass
make -C .. lab-verify                                            # check the audit trail
```

Step-by-step instructions and troubleshooting:
[docs/lab-guide.md](docs/lab-guide.md).

## CI/CD

[`.github/workflows/ci.yml`](.github/workflows/ci.yml), with every action
pinned to a commit SHA:

| Job | Checks |
| --- | --- |
| app | ruff, unit tests, coverage at least 85% |
| infra | yamllint, shellcheck, `kubectl kustomize` + strict schema validation for every overlay, ansible-lint (production profile), hadolint, Trivy misconfiguration scan |
| image | build, Trivy vulnerability scan (fails on fixable HIGH/CRITICAL), non-root check |
| e2e-kind | deploy under Pod Security `restricted`, drive attack traffic, verify chains from `kubectl logs`, confirm a tampered copy fails, start Filebeat |
| e2e-elk | full Compose stack, events reach Elasticsearch, verify as auditor, auditor cannot delete, shipper cannot read, superuser tampering is detected |
| publish | on `main` and tags: multi-arch image to GHCR with SBOM and provenance, signed with cosign (keyless) |

Verify a published image:

```bash
cosign verify ghcr.io/mella7/kubeaudit:latest \
  --certificate-identity-regexp 'https://github.com/mella7/KubeAudit/.+' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## ISO/IEC 27001:2022

The full mapping, with where to find the evidence for each control, is in
[docs/iso27001-controls.md](docs/iso27001-controls.md). The short version:

| Control | How |
| --- | --- |
| A.8.15 Logging | ECS events for every security decision, API server audit policy, auditd on the hosts |
| A.8.15 Protection of log information | HMAC chain, append-only writer role, read-only auditor role, ILM makes indices read-only after 30 days |
| A.8.16 Monitoring activities | Kibana data views and detection queries, lockout events |
| A.8.17 Clock synchronisation | chrony on both nodes, UTC everywhere, millisecond timestamps |
| A.5.33 Protection of records | ILM retention: read-only at 30 days, deleted at 365 days (configurable) |
| A.5.15 / A.8.2 / A.8.3 Access control | roles in the app, least-privilege Elasticsearch roles, RBAC-scoped Filebeat |
| A.8.5 Secure authentication | scrypt hashes, lockout, timing-safe checks, session rotation on login, CSRF |
| A.8.9 Configuration management | everything as code; versions pinned and dnf-locked |
| A.8.20 / A.8.22 Network security and segregation | firewalld, default-deny NetworkPolicies, ES bound to localhost |
| A.8.24 Use of cryptography | TLS on every hop in the lab, HMAC-SHA256 on events |
| A.8.28 / A.8.29 Secure coding and testing | security headers, CSP, unit and end-to-end tests in CI |
| A.8.8 Technical vulnerabilities | Trivy on the image and the manifests, Dependabot, automatic security updates |

## Repository layout

```text
app/                    Flask app, audit logger, verifier, tests, Dockerfile
deploy/kubernetes/      Kustomize base and overlays, Filebeat, API audit policy
deploy/compose/         the local demo stack
elk/                    Logstash pipeline, index template, ILM policy, roles, setup scripts
ansible/                lab automation (roles, inventory, playbooks)
scripts/                traffic simulator, secret generators, end-to-end tests, tamper demo
docs/                   architecture, ISO 27001 mapping, lab guide, detections
```

## What changed since the 2024 version

The original is kept in the git history under the tag
[`v0.2-legacy`](https://github.com/mella7/KubeAudit/tree/v0.2-legacy).

| 2024 | Now |
| --- | --- |
| Plain-text log lines, while Logstash expected JSON | ECS JSON, parsed without custom grok |
| The app wrote to a file inside the container that Filebeat never read | stdout, read by a Filebeat DaemonSet with Kubernetes metadata |
| Any username and password was accepted | scrypt-hashed users, roles, lockout, CSRF, session rotation |
| Hard-coded secret key, a Secret committed in YAML | secrets generated locally, git-ignored, delivered as Kubernetes Secrets |
| ELK with no authentication, listening on 0.0.0.0 | TLS, least-privilege users, ES on localhost, firewall rules |
| SELinux set to permissive | SELinux enforcing |
| `packages.cloud.google.com` repo (shut down) | `pkgs.k8s.io`, pinned minor version |
| Root container, `chmod 777`, Python 3.9, Flask dev server | non-root, read-only, Python 3.13, Gunicorn |
| Flannel (no NetworkPolicy support) | Calico with default-deny policies |
| No retention, no integrity checks, no tests | ILM retention, HMAC chain, unit and end-to-end tests in CI |

## Limitations

- The lab is a single Elasticsearch node and a single Kubernetes node. That is
  a lab, not high availability; replicas are set to 0 in the index template
  for that reason.
- Login throttling is per pod. The same signal is detected centrally in Kibana.
- Filebeat to Logstash uses server TLS plus a firewall rule, not mutual TLS.
- The Docker Compose demo runs Elasticsearch without TLS on a private Docker
  network bound to localhost. The lab uses TLS on every hop.

## License

MIT. Built by [Mohamed Ali Mellah](https://mella7.me).
