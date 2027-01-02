# Settings

Singleton application configuration in `config/settings.yaml`. Each key below
has its own reference page; the complete example at the end shows them together.

## Sections

| Section | Keys | Page |
|---|---|---|
| General | `schemaVersion`, `appName`, `externalBaseURL` | [General](general.md) |
| Admin authentication | `adminAuth.*` | [Admin authentication](admin-auth.md) |
| Trusted proxies | `trustedProxies` | [Trusted proxies](trusted-proxies.md) |
| Client limits | `clientLimits.*` | [Client limits](client-limits.md) |
| Request limits | `requestLimits.*` | [Request limits](request-limits.md) |
| TLS | `tls.minVersion` | [TLS](tls.md) |
| Security headers | `securityHeaders`, `stripResponseHeaders`, `stripIdentityHeaders` | [Security headers](security-headers.md) |
| Path block list | `pathBlock` | [Path block list](path-block.md) |
| Error pages | `errorPages` | [Error pages](error-pages.md) |
| Maintenance | `maintenance` | [Maintenance mode](maintenance.md) |
| Analytics | `analytics` | [Analytics](analytics.md) |
| Admin front door | `adminEdge` | [Admin front door](admin-edge.md) |
| DNS sync | `dnsSync` | [DNS sync](dns-sync.md) |
| Ingress discovery | `ingressDiscovery` | [Kubernetes Ingress discovery](ingress-discovery.md) |
| Docker discovery | `dockerDiscovery` | [Docker container discovery](docker-discovery.md) |
| Access-list sync | `accessListSync` | [Access-list source sync](access-list-sync.md) |
| Webhooks | `webhooks` | [Webhooks](webhooks.md) |
| Notifications | `notifications` | [Notifications](notifications.md) |
| PROXY protocol | `proxyProtocol` | [PROXY protocol](proxy-protocol.md) |
| Saved filters | `savedFilters` | [Saved filters](saved-filters.md) |

## Writing settings through the API

`PUT /api/settings` replaces the whole object: read it with `GET`, change what
you need and send everything back.

| Case | Answer |
|---|---|
| A key gpm does not know, at any depth | `400` naming it by path, for example `ingressDiscovery.template.auth: unknown field`. Nothing is written. |
| Several unknown keys | One `400` naming the first ten |
| A key left out | The setting returns to its default |
| An unknown key in `settings.yaml` itself (a hand edit, a newer gpm) | Loaded without it, with a config warning ([Unknown keys](../../../concepts/config-model.md#unknown-keys)) |

## Complete example

```yaml
schemaVersion: 1
appName: Go Proxy Manager
externalBaseURL: https://gpm.example.com
adminAuth:
  providers: [authentik-oidc]
  localLoginEnabled: true
  ssoOnly: false
tls:
  minVersion: "1.2"                 # fleet floor; a host may pin "1.3" (or back to "1.2")
pathBlock:                          # off until set; covers every proxy host except the admin edge
  extensions: [".php", ".env"]
  names: [".git", "wp-login.php"]
  globs: ["/server-status"]
clientLimits:
  maxInFlight: 256                  # requests in progress per client address; absent = no limit
requestLimits:
  maxTargetBytes: 8192              # longest path plus query string; absent = header limit only
webhooks:
  - name: ci
    url: https://hooks.example.com/gpm
    secret: ${FILE:/run/secrets/gpm_webhook_secret}
dnsSync:
  pihole:
    enabled: true
    url: http://pihole.lan
    appPassword: ${FILE:/run/secrets/pihole_app_password}
    apexTarget: edge.example.com
  cloudflare:
    enabled: true
    dnsProviderRef: cloudflare      # an existing dns-providers entry
    zoneName: example.com
    apexTarget: edge.example.com
    proxied: false
accessListSync:
  enabled: true
  pollInterval: 15m
ingressDiscovery:
  enabled: true
  apiURL: https://k8s.example.lan:6443
  tokenFile: /run/secrets/gpm-k8s-token
  caFile: /run/secrets/gpm-k8s-ca.crt
  pollInterval: 60s
  allowedDomainSuffixes: [example.com]
  template:
    upstream: { scheme: http, host: 10.0.0.40, port: 80 }   # the ingress controller
    tls:
      certificateRef: wildcard
      forceSSL: true
    middlewares: [sso]
    robotsNoIndex: true             # same field a hand-written host has
    timeouts: { connectSeconds: 5, readSeconds: 60 }
    tags: [cluster]
    defaultDNS: { lanDirect: true }
  profiles:                         # optional named chains, selected per Ingress
    public-ratelimited:
      upstream: { scheme: http, host: 10.0.0.40, port: 80 }
      tls: { certificateRef: wildcard, forceSSL: true }
      middlewares: [rate-limit]     # and no access list: public on purpose
```
