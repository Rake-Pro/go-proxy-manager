# Hardening

The settings to check before an instance faces the internet.

- Treat the admin listener (`:8081`) as plain HTTP: no password, session
  cookie or API token may cross a network to it. Bind or publish it on
  loopback (`127.0.0.1:8081`) or a management address (`192.0.2.10:8081`),
  not on every interface, and reach it from elsewhere through an SSH tunnel or
  the HTTPS admin hostname
  ([Reach the admin UI through gpm itself](../how-to/admin-ui-behind-gpm.md)).
- Answer scanner paths at the edge: [`settings.pathBlock`](../reference/config/settings/path-block.md) refuses dotfiles, VCS directories and script drop paths with a `404` by default before any upstream sees them ([how-to](../how-to/block-scanner-paths.md)). It is off until set.
- Keep `-debug-headers` off in production (it exposes upstream addressing).
- Keep `-pprof` off unless actively profiling; it is admin-role **and**
  admin-scope gated but still needless attack surface when idle.
- Leave `GPM_COOKIE_SECURE` at its `auto` default. The session cookie becomes
  `Secure` (and `__Host-`-prefixed) on its own once the request reaches gpm over
  TLS, arrives through a **trusted** proxy asserting `X-Forwarded-Proto: https`,
  or `settings.externalBaseURL` is an `https://` URL, so a bootstrap login over
  `http://127.0.0.1:8081` works and the same deployment hardens itself the
  moment it is fronted. Set `1` to force `Secure` everywhere and `0` to force it
  off; `0` against an `https://` `externalBaseURL` is only sane for a deliberate
  LAN-only plain-HTTP admin listener beside the public URL.
- <span id="admin-session-cookie"></span>Watch for `cookieSecure: insecure-public`
  on `GET /api/capabilities`. It means a session cookie was issued without
  `Secure` to a **routable** client address,
  so it is crossing untrusted networks in the clear; the SPA shows a banner and
  gpm logs a rate-limited warning. `insecure-private` (loopback or RFC 1918 /
  ULA) is the ordinary first-run and LAN case.
- If a per-host SSO session may have been exposed (device theft, cookie
  leak), `POST /api/sso/revoke` (or the button under Settings) invalidates
  every outstanding SSO session at once; users re-authenticate at the IdP. A
  user's own [sign-out](../how-to/per-host-sso.md#sign-a-user-out) clears the
  cookie in one browser only and does not invalidate a copy.
- If a backend trusts an identity header that is not on the
  [built-in list](../concepts/request-pipeline.md#identity-headers), name it in
  [`settings.stripIdentityHeaders`](../reference/config/settings/security-headers.md#settings-strip-identity-headers),
  or a client can send it.
- Match a guard's `paths` as widely as the backend routes: set
  [`pathMatch` and `caseInsensitive`](../reference/config/middleware.md#guard-path-matching)
  when it also serves `/login/` or `/LOGIN`.
- If an admin panel session may have been exposed, or you withdrew someone's
  admin access, `POST /api/sessions/revoke` (admin) ends every admin session
  on that instance except your own; run it on each HA instance, since sessions
  are per instance. A session whose sign-in method is no longer allowed (its
  provider removed from `adminAuth.providers` or deleted, or local login turned
  off) is refused on its next request without any action.
- Raise the TLS floor once every client can do 1.3:
  [`settings.tls.minVersion: "1.3"`](../reference/config/settings/tls.md#settings-tls-min-version)
  covers every host, every stream-terminate listener and an unknown SNI in one
  place, and any host still serving older clients can pin `tls.minTLSVersion:
  "1.2"` for itself.
- Bound what one client address can keep in progress:
  [`settings.clientLimits.maxInFlight`](../reference/config/settings/client-limits.md#settings-client-limits-max-in-flight)
  (off by default; `256` is a starting point) refuses a client's requests
  past the limit with `429`.
- Answer overlong URLs at the edge:
  [`settings.requestLimits.maxTargetBytes`](../reference/config/settings/request-limits.md)
  (off by default; `8192` is a starting point) refuses a longer path plus query
  string with `414` before any gate or upstream sees it.
- Cap a public TCP stream host in both dimensions:
  [`maxConns`](../reference/config/stream-host.md#total-connection-cap) for all
  clients together and `maxConnsPerSource` for one of them (both off by default).
- Keep secrets out of the access log: list the path prefixes that carry one
  (webhook ids, share tokens) in the host's
  [`accessLog.redactPaths`](../reference/config/proxy-host.md#access-log-redaction-accesslog).
  Anyone with `*:read` can read recorded paths. Disable such a host rather than
  delete it while clients still call it: a deleted host has no entries left.
- Keep request headers bounded: `-max-header-bytes` (`GPM_MAX_HEADER_BYTES`,
  default 64 KiB) caps the request line plus headers on `:80` and `:443`.
  Past it HTTP/1 gets `431`; HTTP/2 gets `431` when the oversized header block
  ends in the frame where it overflows, and a connection error (GOAWAY,
  PROTOCOL_ERROR, closing every stream on that connection) when the client
  continues the block in CONTINUATION frames after the overflow or
  sends a single frame several times the limit. Raise it only as far as
  your largest legitimate cookie or token needs
  ([Environment variables](../reference/env-vars-and-flags.md)).
- Run with `cap_drop: ALL` and `no-new-privileges`, as in the
  [Compose file](../getting-started/install-docker.md#compose-file).
- Put the admin panel behind your ingress / a tunnel, not on the public internet.
- Prefer `${FILE:...}` secrets (Docker secrets) over `${ENV:...}` so values don't
  show up in the process environment.
- Keep `acme.caBundle` to the one private root you mean to trust: a certificate that sets it trusts **only** that bundle for its ACME directory, and setting or changing it through the API needs the `admin` scope (with `directoryURL` and `eab`), because it decides which server gpm accepts as the CA.
- Give a `webhook` DNS provider a `https` `url` and a `token` held as a `${ENV:}` or `${FILE:}` placeholder (the `url` is a plain setting: a literal is committed and readable by anyone who can read DNS providers, so use a placeholder if it carries a credential). gpm refuses loopback, link-local, unspecified and multicast literals at write time unless `allowInsecureLocal` is set, always refuses a link-local destination when it connects ([below](#link-local-destinations)), never follows redirects with the token attached, and warns in the log about a plain-`http` URL to a non-loopback host; writes on `/api/dns-providers` need the `admin` scope.
- Give a webhook or notification `url` that carries a credential in its path
  (a chat or incident hook token) as a whole-value `${ENV:NAME}` or
  `${FILE:path}` placeholder, so only the reference is committed to git and
  shown by the status endpoints
  ([Keeping the url out of git](../reference/config/settings/webhooks.md#keeping-the-url-out-of-git)).
- What the admin listener does on its own, so you know not to re-implement it
  in front: `/version` needs a signed-in session or token (only `/healthz` is
  anonymous); local login locks a client IP after five failures and a username
  after twenty, both for 15 minutes, with one identical 429 page; an admin
  session is extended while in use but ends 7 days after sign-in; only
  `adminAuth.providers` can start a panel SSO login, and starting one stores
  nothing server-side (the state rides in a signed cookie); idle keep-alive
  connections close after 120 s and the login form bodies are capped at
  64 KiB; a guard
  `queryEquals` trigger fails closed on a repeated query key; a backup restore
  keeps the live `api-tokens/*` and ignores the archive's, as Revert does.

## What the read-only `user` role cannot see

Handing out a viewer login is bounded by more than "no writes": three read
surfaces are redacted for any caller without the `admin` scope.

- **Deployment paths.** `GET /runtime` omits `paths` and `secretFileRoots`, so a
  viewer cannot read the config, certificate or session-database locations.
- **Notification and webhook targets.** `GET /webhooks/status` and
  `GET /notifications/status` reduce each URL to `scheme://host/(redacted)`, so a
  token embedded in a webhook path is not a viewer-readable secret.
- **Raw upstream errors.** `GET /health` reports `acme.lastError` as a
  classification plus the certificate name, never the provider's own message.
- **API tokens.** The `user` role is `*:read` **minus** the `api-tokens`
  subject, in either direction, and `GET /api/config` drops `apiTokens` for the
  same caller.

Full table: [What a non-admin caller does not see](../reference/api.md#what-a-non-admin-caller-does-not-see).

## Link-local destinations

gpm's integration clients never connect to a link-local address, which is where cloud metadata services answer. The check runs on the address actually dialled, after name resolution, so a DNS answer cannot get around it.

| Aspect | Rule |
|---|---|
| Refused addresses | `169.254.0.0/16`, `224.0.0.0/24`, `fe80::/10`, `ff02::/16`, and an IPv6 address that embeds one of the IPv4 ranges: IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`), IPv4-translated (`::ffff:0:0:0/96`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`) and 6to4 (`2002::/16`) |
| Also refused | A destination gpm cannot read as an address. A zone (`%eth0`) is ignored for the check |
| Local-use NAT64 (`64:ff9b:1::/48`) | The address does not show which prefix length the translator uses, so it is read with every length (`/48`, `/56`, `/64`, `/96`) and refused when any reading is link-local, or when bits 64 to 71 are not zero. `64:ff9b:1::/96` has one reading only |
| Still allowed | Loopback and private addresses, except for [access-list sources](../how-to/access-list-sources.md), which accept public destinations only |
| Not recognised | A NAT64 prefix taken from your own address space. Block the metadata address on the translator if you run one |

Clients that connect through the check:

| Client | Environment proxy (`HTTPS_PROXY`, `HTTP_PROXY`) |
|---|---|
| ACME CA (orders and renewal information) and the `cloudflare` DNS-01 solver | **Honoured.** The check then applies to the proxy's address only; the proxy decides which destination it connects to |
| DNS-01 solvers `digitalocean`, `hetzner`, `desec`, `acme-dns` and `webhook` | Ignored |
| DNS-01 solver `rfc2136` (TCP and UDP) | Not applicable, not HTTP |
| DNS sync (Pi-hole and Cloudflare) | Ignored |
| Webhook and notification targets | Ignored |
| Access-list sources | Ignored |
| Bouncer (CrowdSec and HTTP hook) | Ignored |
| Kubernetes discovery, and Docker discovery over `tcp://` or `https://` | Ignored |

Connections made without the check:

| Connection | Why |
|---|---|
| Upstreams of proxy hosts, locations and upstream groups, their health probes, and stream targets | Proxied traffic goes where the host says, and a backend on a link-local address is legitimate. Docker discovery has its own rule ([`allowLinkLocal`](../reference/config/settings/docker-discovery.md#settings-docker-discovery-allow-link-local)) |
| The auth-request outpost (`authRequest.outpostURL`) | Reached like an upstream, normally on the internal network |
| OIDC providers (discovery, keys, token exchange) | Uses the default HTTP client, environment proxy included. Writes on `/api/identity-providers` need the `admin` scope |
| DNS lookups | A resolver on a link-local address is a normal setup. The DNS-01 propagation check asks `1.1.1.1` directly |
| `git fetch` of an HA follower | Runs the `git` command against the remote of the config repo, which the API cannot set |
| Docker discovery over the Unix socket | Not a network connection |

## Multipath TCP is off

gpm listens with plain TCP. Go 1.24 and later open MPTCP-capable listeners by
default wherever the kernel allows it (`net.mptcp.enabled=1`, the Linux
default), so without an explicit opt-out every Go service is an MPTCP listener
without anyone deciding that. Nothing gpm fronts needs MPTCP, and a listening
MPTCP socket was the precondition of the published root exploit for the Linux
kernel flaw CVE-2026-98432 (IPv4 TCP request-socket use-after-free, fixed
upstream in 6.12.113 / 7.2.10 / 7.3). Since 2.6.0 every listener (data plane,
stream hosts, admin) is opened with MPTCP disabled; `GPM_MPTCP=1` (`-mptcp`)
re-enables it. This removes the exploit's foothold while distribution kernels
catch up; it does not replace the kernel update.
