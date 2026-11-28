# Detection queries

KQL for Kibana Discover. Pick the data view noted on each query. Every one of
these can be turned into an alert with **Stack Management > Rules >
Elasticsearch query**, which is available on the Basic license.

## Application (`KubeAudit: application events`)

Failed logins, grouped by source - the brute-force view:

```kql
event.action : "user-login" and event.outcome : "failure"
```

Then use the field list to break down by `source.ip` and `user.name`. As an
alert: more than 10 hits in 5 minutes from one `source.ip`.

Accounts or IPs that hit the lockout:

```kql
event.action : "login-lockout"
```

Successful login right after a lockout for the same user (possible takeover):

```kql
event.action : ("login-lockout" or "user-login") and user.name : "admin"
```

Sort by `@timestamp` and look for `event.outcome : success` following a lockout.

Users trying pages above their role:

```kql
event.action : "access-denied"
```

Forged or replayed form posts:

```kql
event.action : "csrf-rejected"
```

Scanners probing for files that do not exist:

```kql
event.action : "http-request" and http.response.status_code : 404
  and url.path : (*.env or *wp-login* or *.git* or *actuator*)
```

Crashes, with the request ID to correlate:

```kql
event.action : "application-error"
```

A worker that went silent (possible log suppression). As an alert: no
`heartbeat` events for 3 minutes:

```kql
event.action : "heartbeat"
```

Events that arrived without a signature (should always be empty):

```kql
tags : "kubeaudit_unsigned"
```

## Kubernetes API (`KubeAudit: Kubernetes API audit`)

Anyone reading Secrets:

```kql
k8s_audit.objectRef.resource : "secrets" and event.action : ("get" or "list" or "watch")
  and not user.name : system\:*
```

Interactive access to a pod:

```kql
k8s_audit.objectRef.subresource : ("exec" or "attach" or "portforward")
```

Permission changes:

```kql
k8s_audit.objectRef.apiGroup : "rbac.authorization.k8s.io"
  and event.action : ("create" or "update" or "patch" or "delete")
```

Changes to the audited app or the log shipper:

```kql
k8s_audit.objectRef.namespace : ("kubeaudit" or "logging")
  and event.action : ("create" or "update" or "patch" or "delete")
```

Requests the API server refused:

```kql
event.outcome : "failure" and k8s_audit.responseStatus.code >= 401
```

## Across both

Everything one person did, in the app and in the cluster:

```kql
user.name : "admin"
```

Use the **KubeAudit: everything** data view.
