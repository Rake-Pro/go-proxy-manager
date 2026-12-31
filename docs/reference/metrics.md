# Prometheus metrics

The opt-in `/metrics` exposition on the admin listener: how to enable it, how
to scrape it, and every series it publishes.

## Enabling it

Off by default. Set `GPM_METRICS=1` (or `-metrics`) and restart; with it off,
`/metrics` answers `404`.

The endpoint is on the **admin server** (`-admin-addr`, default `:8081`), not
the proxy listeners, because the payload is admin data: it names every proxy host,
stream host and certificate you have configured. It is gated by an admin-role
principal **plus**, for an API token, an explicit `metrics:read` scope, so the
credential you park in a Prometheus config can scrape and nothing else. Mint one
with a single scope:

```
curl -sS -X PUT https://gpm.example.com/api/api-tokens/prometheus \
  -H 'Content-Type: application/json' -b "$COOKIE" -H "X-CSRF-Token: $CSRF" \
  -d '{"scopes":["metrics:read"]}'
```

then scrape with `Authorization: Bearer gpm_...`. An admin browser session works
too and needs no scope.

## Cardinality

**Series cardinality is bounded by design.** Every `host` label is the
ProxyHost/StreamHost **name** from committed config, never the client's `Host`
header: a header is attacker-chosen, and using it would let one client mint
unbounded series and exhaust the process. A request matching no host is labelled
`-`. The `method` label is likewise a fixed set: a method token outside it is
counted as `other`. Each metric additionally caps its series count and folds the rest into a
single `__overflow__` series, so no bug downstream of that rule can grow memory
without limit.

There is no `prometheus/client_golang` dependency: the exposition is a small
internal implementation (`internal/metrics`), matching this project's rule that
every third-party dependency has to earn its place.

## Series

| Metric | Type | Labels |
|--------|------|--------|
| `gpm_build_info` | gauge | `version`, `commit`, `go` |
| `gpm_http_requests_total` | counter | `host`, `method` (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`, `CONNECT`, else `other`), `status` (class, e.g. `2xx`; a client that closed the request before the upstream answered is recorded as `499`, class `4xx`) |
| `gpm_http_request_duration_seconds` | histogram | `host` |
| `gpm_http_requests_in_flight` | gauge | none |
| `gpm_http_request_bytes_total` | counter | `host` |
| `gpm_http_response_bytes_total` | counter | `host` |
| `gpm_http_upstream_errors_total` | counter | `host` (an upstream that failed: the generated `502`/`504`; a client that closed the request first is not counted, see [499](../concepts/request-pipeline.md#when-the-client-goes-away-first-499). With the default unbounded `-upstream-response-header-timeout`, a hung upstream whose clients give up therefore shows no upstream errors, only `499`s; set that flag or `timeouts.readSeconds` on the host to get a `504` and a count, or alert on the `4xx` rate per host) |
| `gpm_http_websocket_upgrades_total` | counter | `host` |
| `gpm_maintenance_responses_total` | counter | `host` (the 503 a host in maintenance answers with; also counted in `gpm_http_requests_total` as `5xx`) |
| `gpm_denials_total` | counter | `host`, `reason` (`rate-limit`, `in-flight-limit`, `access-list`, `access-list-any`, `access-list-auth`, `guard`, `geo`, `bouncer`, `path-block`, `auth-forward`, `auth-request`, `auth-oidc`, `auth-client-cert`, `auth-basic`, `connect` for a refused `CONNECT`, `uri-too-long` for a request target over `requestLimits.maxTargetBytes`). An `accessListsMode: any` group that refuses reports `geo` when a member has geo rules and no GeoIP database is loaded, else `access-list-any` |
| `gpm_stream_connections_active` | gauge | `host` |
| `gpm_stream_connections_total` | counter | `host` |
| `gpm_acme_certificate_expiry_timestamp_seconds` | gauge | `certificate` |
| `gpm_acme_renew_failures_total` | counter | `certificate` |
| `gpm_dns_sync_last_run_timestamp_seconds` | gauge | none |
| `gpm_dns_sync_last_success_timestamp_seconds` | gauge | none |
| `gpm_dns_sync_backend_up` | gauge | `backend` |
| `gpm_dns_sync_records_desired` | gauge | `backend` |
| `gpm_dns_sync_records_managed` | gauge | `backend` |
| `gpm_ingress_discovery_enabled` | gauge | none |
| `gpm_ingress_discovery_last_run_timestamp_seconds` | gauge | none |
| `gpm_ingress_discovery_last_success_timestamp_seconds` | gauge | none |
| `gpm_ingress_discovery_discovered_ingresses` | gauge | none |
| `gpm_ingress_discovery_managed_hosts` | gauge | none |
| `gpm_access_list_sync_enabled` | gauge | none |
| `gpm_access_list_sync_last_run_timestamp_seconds` | gauge | none |
| `gpm_access_list_sync_last_success_timestamp_seconds` | gauge | none |
| `gpm_access_list_sync_sources` | gauge | none |
| `gpm_access_list_sync_refused_sources` | gauge | none |
| `gpm_ha_role` | gauge | `role` (1 for this instance's role, 0 for the other) |
| `gpm_go_goroutines` | gauge | none |
| `gpm_go_memstats_alloc_bytes` | gauge | none |
| `gpm_go_memstats_sys_bytes` | gauge | none |

## Alerting

The ACME series exist only on the **leader** (it is the only issuer; a zero
expiry on a follower would read as "expired" to any sane alert). `LastRun` and
`LastSuccess` are separate on both reconcilers on purpose: freeze-on-error is
precisely the state where they diverge, so alert on the gap between them:

```
time() - gpm_ingress_discovery_last_success_timestamp_seconds > 3600
gpm_acme_certificate_expiry_timestamp_seconds - time() < 7 * 86400
gpm_access_list_sync_refused_sources > 0
```

The `auth-*` denial reasons name the gate that refused, so an SSO or mTLS host
that suddenly serves nothing but 403s is one query rather than a log hunt. A
redirect into a sign-in flow is not a denial and is not counted.
