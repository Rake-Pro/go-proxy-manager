# Changelog

All notable changes to go-proxy-manager are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Access-log redaction: `accessLog.redactPaths` on proxy hosts and on discovery
  templates and profiles keeps the rest of a path behind the listed prefixes out
  of the access log, the log lines and the analytics events, also for requests to
  a disabled host, up to 64 prefixes per host. The host editor and the discovery
  forms have a field for it.
- Request target limit: `settings.requestLimits.maxTargetBytes` answers a longer
  path plus query string with `414` before any gate or upstream (off by default;
  4096 to 1048576). Editable under Settings, General.
- Total connection cap for TCP stream hosts: `maxConns` caps the open connections
  from all clients together. Editable in the stream editor.
- `cutShort` on access-log lines and `GET /api/logs` entries marks a response
  that ended early. The Access Logs page shows it as a badge, filters on it with
  `cutshort:yes` and exports it.
- Certificate pin for the Pi-hole: `dnsSync.pihole.tls.pinnedCertSHA256` accepts
  the Pi-hole's self-signed certificate by its SHA-256 fingerprint, so the app
  password travels over HTTPS. Editable under Integrations, DNS sync.
- Guard triggers take `pathMatch` (`exact`, the default, `trailing-slash` or
  `prefix`) and `caseInsensitive`. Both are in the middleware editor.
- `settings.stripIdentityHeaders` adds request header names no client may assert
  to the built-in list. Editable under Settings, Response headers.
- Sign-out for per-host SSO at `/__gpm/oidc/logout`, with logout at the provider
  when it publishes an end-session endpoint and answers within 2 seconds; else
  gpm shows its own signed-out page.
- Config warnings for an admin login in which a listed provider does not resolve
  or nobody could sign in, for stored addresses that new writes refuse, for an
  `oidc` gate whose `roleMapping` maps nobody, and for `clientCertRoles` keys that
  can match no certificate.
- Stored certificate text in the admin UI (a client CA's certificate and inline
  CRL, a certificate's CA bundle, the same text in the wizard's Review and in
  History diffs) is hidden until asked for with **Show**. This is display only:
  the API still returns it to every client that may read the object.
- Admin front door: `settings.adminEdge.accessListsMode` (`all`, the default,
  or `any`) composes the panel's access lists exactly as on a proxy host, so
  the panel can carry two allow-lists and admit a client either one allows.
  `any` needs at least one list and refuses a list with `defaultAction: allow`,
  a `geo.countryDeny` rule or basic-auth users, with the list named. The
  Settings page has the same picker the host editor has.
- Selectable client certificate key size: issuing a client certificate accepts
  `keyType` (`rsa-2048`, `rsa-3072` or `rsa-4096`; empty keeps the default
  `rsa-2048`), and anything else, including ECDSA types, is refused with `400`
  because client certificates are RSA only. The issuance record stores the key
  type and the issued-certificates list shows it (records written before this
  read as `rsa-2048`). Renewing keeps the recorded key type unless the request
  sends a `keyType`, which moves the identity to that size. The Issue and Renew
  forms in the UI offer the three sizes. The CA key size is unchanged.
- Selectable ACME leaf key type: `acme.keyType` accepts `ecdsa-p256`,
  `ecdsa-p384`, `rsa-3072` and `rsa-4096` besides the default (empty, or
  `ecdsa`, kept as an alias of `ecdsa-p256`); anything else is rejected at
  config validation with the accepted values listed. RSA keys are stored as
  `RSA PRIVATE KEY`, ECDSA keys are written as before. A stored certificate
  whose key does not match the setting is due at the next pass, like a changed
  domain set, under the usual retry backoff (a hand-placed P-384 or RSA-3072/4096
  leaf in `acme/issued` with `keyType` empty is therefore re-issued as P-256). The ACME account key stays ECDSA
  P-256. The certificate editor offers the types in a select.
- Certificate pinning for `https` upstreams: `upstream.tls.pinnedCertSHA256`
  takes 1 to 4 SHA-256 fingerprints of the upstream's leaf certificate (the
  `openssl x509 -fingerprint -sha256` form or plain hex, stored lower-case), so
  an appliance with a built-in self-signed certificate (no subjectAltName, CN
  not its address) can be proxied over HTTPS. With pins the connection is
  accepted if and only if the presented certificate matches one, on every
  handshake; chain, name and dates are not checked. Works on proxy hosts,
  locations, upstream-group members (including their HTTP health probes) and
  Kubernetes Ingress discovery templates; an enabled Docker discovery template
  (or a profile `dockerDiscovery` defines itself) refuses it at validation,
  since every container has its own address and certificate, and an inherited
  pinned `ingressDiscovery` profile is accepted with a logged warning that its
  pin does not apply to container-derived hosts. A pinned upstream gets
  its own connection pool, kept across reloads while the pin is unchanged; a
  reload that changes or removes a pin closes the open WebSocket tunnels of
  every host that routes to that upstream. A mismatch is a `502` with a log line naming the host and
  `presentedCertSHA256`. Upstreams without pins are unchanged. Editable in the
  host and upstream-group editors.
- Config warnings for `auth.requiredRoles` that does not do what it says
  (#65): an entry that is not a role (`admin`, `user`), typically a group
  name; `requiredRoles` on an `oidc` or `forward-auth` gate whose provider
  maps no role; and `requiredRoles` on a gate that takes `auth-request` mode
  from its provider, where it is not applied. All three load and behave as
  before.
- Admin UI certificate wizard (#54): **Add certificate** opens a four-step
  wizard (Domains, Authority, Validation, Review) for ACME certificates, with a
  Review dry run, Import from YAML and a create-only save, like the proxy host
  wizard. Without a DNS provider `dns-01` is offered only for a wildcard, which
  forces it. A custom certificate (PEM files on the server) uses the full
  editor, which stays at `#/certs/_new`.
- Admin UI CA picker (#54): Let's Encrypt, Let's Encrypt (staging), ZeroSSL,
  Google Public CA, SSL.com (ECC directory, since gpm issues ECDSA keys) and
  Custom, in the wizard's Authority step and the certificate editor. It fills
  the plain `acme.directoryURL`; ZeroSSL and Google Public CA turn external
  account binding on and lock it, and Custom needs a directory URL (a blank one
  means Let's Encrypt). No config key changed.
- Admin UI Overview panels (#56): "This instance" (version, config commit,
  listener addresses, request capture, metrics, HA role), "Hosts" (counts by
  status and discovery source) and "Certificates" (counts by type and state,
  next expiry of an enabled certificate), each non-zero count linking to the
  filtered list (a zero is plain text).
- Admin UI deep links (#56): `#/hosts?filter=<text>` and
  `#/certs?filter=<text>` open that list with the filter applied. The filter
  replaces the one remembered for the list (on the proxy hosts list it also
  switches every zone chip back on), and the address drops back to `#/hosts`
  or `#/certs`.

- ACME profiles (#62): `acme.profile` names the CA's issuance profile for a
  certificate's orders (1 to 64 characters of letters, digits, `_` or `-`). A CA
  that does not offer it fails the order; changing it on an issued certificate
  makes it due for renewal at the next pass.
- Private CA trust (#62): `acme.caBundle` (inline PEM or a `${FILE:}` /
  `${ENV:}` placeholder, at most 65536 bytes) makes every exchange with that
  certificate's ACME directory trust only the bundle. Setting or changing it
  through the API needs the `admin` scope. New how-to: issuing from a private
  step-ca (#60).
- ACME Renewal Information (#62): when the CA's directory advertises
  `renewalInfo` (RFC 9773), gpm polls it on every pass (early wakes included) and renews at
  the earlier of the CA's time and the lifetime rule. Polling only: orders do
  not send `replaces`.
- Webhook DNS-01 solver (#61): `provider: webhook` (`url`, `token`,
  `allowInsecureLocal`) POSTs each challenge record to an operator endpoint.
  New how-tos: DNS-01 through your own endpoint, and certificates for a domain
  whose DNS host has no API (#60).
- Certificate status `renewAt` and `renewReason` (`lifetime`, `ari`, or
  `changed` when the domains or profile changed and the certificate is due now)
  on `GET /api/certificates` and `GET /api/certificates/{name}` (#62).
- Discovery templates and profiles accept `trustedProxies` (#53), with the proxy
  host's three states. Unset leaves a managed host's own value alone. A value a
  template stamped is marked with the label `<prefix>/trusted-proxies-by`
  (`gpm.rake.pro/trusted-proxies-by` by default, value `ingress-discovery` or
  `docker-discovery`): when the template or profile stops setting the key, a
  labelled host loses the value and the label, and a host without the label
  keeps its own.

- Access log: every access-control refusal is recorded with its reason. The
  JSON log line of a refused request carries `"deny":"<reason>"` and each
  `GET /api/logs` entry carries `deny` (omitted when nothing refused the
  request). Reasons are the `gpm_denials_total` labels: `path-block`,
  `access-list`, `guard`, `rate-limit`, the auth reasons and the rest.
- Path block list (#75): a `type: path-block` middleware (spec key `pathBlock`:
  `extensions`, `names`, `globs`, `allowFrom`, `denyStatus` default `404`,
  `denyWith`) and `settings.pathBlock`, the same spec applied to every proxy
  host. A request whose cleaned path has a listed extension, segment name or
  glob match is refused before any access list, bouncer, auth gate or the
  upstream, and counts as `reason="path-block"` in `gpm_denials_total` and
  analytics. It sits just inside the rate limit, so a blocked request spends
  rate-limit budget. `pathBlock: inherit | off` on a proxy host, an Ingress or
  Docker discovery template and each profile opts a host out of the fleet list.
  Off by default: unset blocks nothing, and existing configs are unchanged. The
  synthesized admin edge host (`settings.adminEdge`) is not covered by the fleet
  list; a hand-written host that fronts the admin panel is, so check the list
  against the panel's paths first.
- Access-list composition: `accessListsMode: any` on a proxy host or location
  passes a request when at least one of its `accessLists` allows it. It
  composes allow-lists only: it needs at least one list, refuses a list with
  `defaultAction: allow`, `geo.countryDeny` or deprecated `basicAuth` users,
  and skips a disabled list. `all` (the default) keeps the
  every-list-must-allow behaviour and existing configs are unchanged. Ingress
  and Docker discovery templates and profiles carry the mode onto derived
  hosts. A refusal by an `any` group counts as `reason="access-list-any"` in
  `gpm_denials_total` and analytics, or `reason="geo"` when a member's geo
  rules have no database loaded; the host, mode and lists consulted are logged
  at debug level (#73).
- Analytics collector (`settings.analytics`): switched on in Settings, every
  finished request is queued to a background worker that resolves the client's
  country, labels scanner patterns with an observe-only signature catalogue
  (`wp-probe`, `secret-probe`, `admin-probe`, `webshell`, `iot-rce`,
  `traversal`, `injection`, `scanner-ua`, `proto-abuse`) and keeps bounded
  aggregates: 24 h of minute counters in memory, hourly rollups in
  `analytics.db` (`-analytics-db` / `GPM_ANALYTICS_DB`) with configurable
  retention (default 7 days), replayed at start. `GET /api/analytics` and the
  Analytics view now serve observed traffic; the 7d and 30d ranges appear when
  retention covers them. `topClients` chooses whether client addresses are
  kept, kept in memory only, or never recorded.
- Analytics source filter: every aggregate is kept per network source, and the
  page's `Source` select (and `GET /api/analytics?scope=external|internal`)
  shows all traffic, only requests from public addresses, or only requests
  from private, loopback and link-local addresses plus
  `settings.analytics.internalNetworks` (extra CIDRs, Settings, General,
  Analytics). Access Logs gain a `source:internal|external` filter term on the
  same split (entries, exports and the access log line carry `source`). The
  rollup database is schema 2; a file written by a pre-release
  dev build (schema 1) is rebuilt on first open and its rows, having no source,
  count in the unfiltered view only.
- Guard triggers accept an optional `name` (object-name characters, at most
  64), reported to analytics as the signature `guard:<name>`; CrowdSec bouncer
  denials carry the decision scenario as `crowdsec:<scenario>`.
- Analytics view (sidebar, Overview group) and `GET /api/analytics`: traffic
  through the edge for a range, fleet-wide or per proxy host - request volume,
  denied and threat-signature counts, countries, denial reasons, hosts and top
  clients, drawn as plain HTML and inline SVG. The API answers 501 until a
  collector is wired; `GPM_ANALYTICS_DEMO=1` serves seed data for review.
- Access Logs: a Country column, `country:` filter term and CSV column, filled
  from the GeoIP database when one is loaded (`GPM_GEOIP_DB`); the JSON log
  line and `GET /api/logs` entries gain the same `country` field.
- Hover-to-copy on Access Logs and Analytics rows: host, path, client address,
  country code and signature label each get a copy button on row hover or
  keyboard focus; values with control characters are copied percent-encoded.
- Access Logs: the in-memory buffer is sizeable. `-access-log-buffer` /
  `GPM_ACCESS_LOG_BUFFER` sets the startup size (default `5000`, was a fixed
  `1000`), and the Buffer selector on the Access Logs page (or `PUT /api/logs`
  with `{"capacity": n}`) resizes it live between 100 and 100000, keeping
  the newest entries. Runtime-only, like the capture toggle.
- Rate limit `blockBackoff` and `blockMax`: a client that trips the limit
  again after its block ended is blocked `blockBackoff` times longer each
  round (`2` doubles it), capped at `blockMax` (default `24h`). The streak is
  forgotten after one block length of good behaviour. Available on
  `type: rate-limit` middlewares and inline host/location `rateLimit` blocks,
  with the matching fields in the UI form.
- Rate limit `allowFrom` accepts `@<access-list>`: the client networks that
  list allows (allow `cidr` rules plus fetched `source` sets, path-scoped
  rules excluded) bypass the limit, so the list that gates a host also exempts
  it. Validation requires the list to exist.

- List filters take alternatives: commas inside a scoped term
  (`status:4xx,5xx`, `host:a.example,b.example`) make the term hold when any
  of them does; a quoted value keeps a literal comma.
- Access Logs: the `client` field matches by address. A CIDR
  (`client:10.0.0.0/8`, `client:2001:db8::/32`) takes every client inside the
  network, a bare IP matches exactly (an IPv4-mapped IPv6 client counts as
  IPv4), and `@name` stands for the networks an access list allows (its
  `cidr` rules plus what its named sources last fetched), so
  `-client:@lan-only` shows only what reached the proxy from outside your
  own networks and `-client:@uptimerobot` hides a monitor fed by its
  published IP list. The `client:` suggestions offer the `@` lists first.
- `GET /api/access-list-networks` (scope `access-lists:read`) returns the
  networks each access list allows, by name, resolved the same way.
- Saved filters: every list's filter box has a **Saved** menu that applies a
  named filter, saves the current one under a name, or deletes one. They are
  kept in settings (`savedFilters`, new routes `GET`/`PUT
  /api/settings/saved-filters`, scope `settings:read`/`settings:write`), so
  they follow you across browsers and show in History. The last filter typed
  on each list also comes back when you return to it (per browser).
- Access Logs: **Export** downloads every request the filter matches as CSV
  or JSON, across all pages and in the table's order, with
  spreadsheet-formula cells neutralised.
- Access Logs: the table is paged (50, 100, 250 or 500 rows per page,
  remembered in the browser) with a pager pinned to the bottom of the page.
  The filter, the sort and the count cover the whole buffer; auto-refresh
  waits while a page after the first is open.
- Discovery: `allowedHostnames` on the Ingress or Docker discovery template or
  on a profile binds it to exact hostnames. A derived name not listed is
  rejected like a name outside `allowedDomainSuffixes`. Unset keeps today's
  behaviour. It binds a profile with no gate to the names meant to be public,
  including a zone apex a suffix list cannot single out.
- DNS sync: a plain `http://` `pihole.url` on a non-loopback host is logged at
  warn, once per URL; the application password crosses the network in clear.
- `maxCoverage` on an access-list source (`ipv4`, `ipv6`, as prefix-length
  equivalents): an optional budget for the total address space one remote feed
  may cover. A fetch over the budget is refused whole and a stored set over it
  matches nothing. Without the key nothing changes; a feed that covers more
  than one /8 of IPv4 or one /24 of IPv6 without it is logged as a warning
  (#136).
- `POST /api/sessions/revoke` (admin): ends every admin panel session except
  the caller's own; also allowed on an HA follower (#153).
- `settings.clientLimits` (`maxInFlight`, `allowFrom`): an optional bound on
  how many requests one client address may have in progress at once on the
  proxy listeners (IPv6 per /64, upgraded connections count while open).
  Requests past it get 429 with denial reason `in-flight-limit`. The tracking
  table holds 65536 addresses; when it is full, new addresses are served
  without a limit (logged) rather than refused. Off by default.
- Rate limits: optional `scope: host` makes a host and all of its locations
  share one budget per client; the default (`route`) keeps one budget per
  route, and the docs now say so (#148).
- Stream hosts: optional TCP `idleTimeout` and `maxConnsPerSource` (IPv6 by
  /56). Both are off unless set and refused on `protocol: udp` (#114).
- Access-list sources: optional `maxAge`. The age of a source's stored set is
  measured from the last successful fetch recorded in the ledger, or from when
  `maxAge` was first applied to the source if that is later. Once it exceeds
  `maxAge` and a fetch is refused, the set is emptied in the ledger (one
  commit, one `WARN`) and every rule naming the source matches nothing: an
  `allow` rule admits nobody through it, a `deny` rule denies nobody. The next
  successful fetch restores it. It must not be shorter than the source's
  `interval`; status reports `expired: true`. The ledger gains `expiredAt` and
  `maxAgeSince`, written only for sources with `maxAge`. Unset keeps the
  previous set however old it is, as before (#172).
- Stream hosts: optional `newSessionsPerMinute` (UDP only) limits how many new
  sessions one client address (IPv6 by /56) may open per minute; it counts
  session attempts that reach the dial. Unset keeps today's behaviour and it is
  refused on `protocol: tcp` (#172).
- Rate limit `ipv6Prefix` (48 to 64, default 64): the prefix length IPv6
  clients are grouped by, so one large delegation cannot spread a flood over
  many buckets (#172).
- `GET /health` `configWarnings` (the Needs attention list) names every
  access-list deny rule whose source the data plane resolves to the empty set
  (never fetched successfully, expired under `maxAge`, over `maxCoverage`, or
  every stored entry refused by the entry guard), since such a rule denies no
  one (#172).
- Docker discovery `allowLinkLocal` (default `false`): accept a container
  whose address is link-local, as before this release (#172).
- OpenAPI documents `settings.dockerDiscovery`.
- `GPM_SSO_SIGNING_KEY_FILE` (#172): the path of a file holding the per-host
  SSO signing key, read at startup like the other `_FILE` secrets. A non-empty
  file wins over `GPM_SSO_SIGNING_KEY`; an unreadable or empty file stops
  startup instead of signing every SSO user out with a generated key.
- More config warnings (#172), both loading and behaving as before: a
  `forward-auth` gate whose provider maps no role (every request is refused),
  and a DNS provider with `allowInsecureLocal` whose `baseURL` or `url` is a
  link-local address (every DNS-01 challenge fails).

### Security

- While local sign-in is off, no write can create a state in which no listed
  identity provider can sign anyone in (missing, not `oidc`, no role from
  `roleMapping`, or no `externalBaseURL`).
- A signed-in client can no longer remove the identity headers set by an inline
  `auth` gate on a location (`auth-request` or `forward-auth`, also on hosts
  derived from a discovery template or profile) by naming them in `Connection`.
  Affects v1.0.0 to v2.9.6; a gate attached as a middleware or on the host is not
  affected.
- The ACME CA client and the Cloudflare and RFC 2136 solvers refuse link-local
  destinations at connect time.
- All link-local checks recognise IPv4 addresses embedded in IPv6 (IPv4-mapped,
  IPv4-compatible, IPv4-translated, NAT64, 6to4). Access-list sources also refuse
  destinations that embed a private or loopback address, and feed entries in a
  translation prefix.
- Validation, transport and log messages no longer repeat user info, path or
  query of a configured URL, including OIDC issuer errors.
- Access-list sources refuse `0.0.0.0/8` and `240.0.0.0/4`, as destination and as
  feed entry. Under `64:ff9b:1::/48` an address is refused when any prefix-length
  reading of it is not allowed; `64:ff9b:1::/96` keeps working.
- Webhook, notification and service URLs shown to readers without admin rights no
  longer reveal part of a password that contains an unescaped `/`.
- The access log no longer misses requests whose client disconnects during the
  response.
- The underscore spelling of `X-Client-Cert-SAN` is no longer passed on from
  untrusted peers.
- An access list with geo rules exempts nobody from a rate limit or path block
  while no GeoIP database is loaded.

The open items of the 2026-10-18 review (issues #49, #50, #51), all shipped:

- Writes to `/api/dns-providers` and `/api/identity-providers` take the
  `admin` scope; a bouncer middleware whose `apiKey` is a placeholder is
  created, or has its `url`/`apiKey` changed, by `admin` only (403 otherwise).
  The bouncer client refuses link-local destinations like the other outbound
  clients. (#49)
- A secret is a placeholder only when it is nothing but placeholders; mixed
  values are literals and refused. `GET /settings` redacts webhook and
  notification URLs below `admin`. The SSO session cookie is bound to the
  provider that minted it, and a host with more than one OIDC gate is warned
  about. A client-cert gate refuses a certificate verified under another
  host's SNI (so on a host without its own `tls.clientAuth`, which is warned
  about, it admits only its allowFrom exemptions) and re-checks revocation per
  request, as does the host's own mTLS gate. Rate-limit buckets key IPv6 by /64
  (the basic-auth lockout by /56, see below).
  Discovery keeps an existing managed host's current domain ahead of any
  claimant instead of failing the batch. (#50)
- Explicit discovery `tokenFile`/`caFile` paths are confined to the secret
  file roots. Webhooks are signed (`X-GPM-Webhook-Signature`,
  `X-GPM-Webhook-Timestamp`) instead of carrying the secret. The `Host`
  header's port is validated; request-override headers (`X-Original-URL`,
  `X-HTTP-Method-Override`, ...) are stripped from every peer and the
  client-address headers (`True-Client-IP`, `CF-Connecting-IP`, `Forwarded`,
  ...) unless the peer is one of the host's trusted proxies; a request body
  may stall at most
  60 s between reads; the sticky
  cookie carries an opaque tag instead of the upstream label; a revert to a
  commit holding a literal secret is refused; `POST /api/middlewares/{name}/revert`
  is admin-only; the Kubernetes, DNS-sync, webhook, notification and ACME
  DNS-01 REST-provider clients ignore proxy environment variables, and every
  link-local guard refuses zoned addresses; the release workflow only
  runs from `main` and only builds a tag that sits on `main`, and the docs
  workflow grants Pages permissions per job. (#51)
- A request target not in origin form is answered `400` before routing on
  both listeners.
- A proxied response write that makes no progress for 60 s (a client that
  stopped reading) fails and frees its copy buffer and upstream request;
  each write is bounded on its own, so idle server-sent-event streams, slow
  but steady readers and trailers are unaffected. HTTP/2 connections get a
  60 s write-byte timeout.
- Underscore spellings of stripped request headers (`X_Forwarded_User`,
  `Remote_User`, `X_Client_Cert_Subject`, ...) are removed under the same
  trust tier as the hyphen form; other underscore headers pass. More
  forwarded-family headers are stripped unless the peer is one of the host's
  trusted proxies: forwarded scheme, port, prefix, server, path and host
  (`X-Forwarded-Port`, `X-Forwarded-Prefix`, `X-Original-Host`, ...), more
  client-address headers (`Fastly-Client-IP`, ...) and front-proxy
  client-certificate headers (`X-Forwarded-Client-Cert`, `Ssl-Client-Cert`,
  ...). A trusted proxy keeps forwarding them as before.
- A `setRequest` header of a headers middleware can no longer be removed by
  naming it in the client's `Connection` header.
- A guard trigger's `methods` match the request method in any letter case
  (`post` and `Post` fire a `POST` trigger), as the access-list tier already
  did.
- A host's `minTLSVersion` (or the fleet floor) is enforced for the host a
  request is routed to, not only for the SNI of the handshake: a request whose
  `Host` names a host with a higher floor than the connection negotiated gets
  `421` with `Connection: close`, like the mTLS gate.
- An mTLS host re-checks on an open connection that the client certificate's
  verified chain still ends in the host's current client CA. After a reload
  that re-points `caRef` or removes the CA certificate from `caPEM`, the next
  request on a connection verified under the old CA gets `421` with
  `Connection: close` (checked once per connection per reload).
- UDP stream hosts: one source address (IPv6 by /64) may hold at most 64 of a
  listener's 4096 sessions. A full table lets a new source replace the
  session that was silent the longest only if it has had no client traffic for
  30 s; otherwise the new source is dropped as before. TCP stream hosts in
  `tls.mode: terminate` complete the TLS handshake within 10 s of the
  ClientHello before the backend is dialled.
- `gpm_http_requests_total{method}` carries only `GET`, `HEAD`, `POST`, `PUT`,
  `PATCH`, `DELETE`, `OPTIONS`, `CONNECT` or `other`, so request methods sent
  by clients cannot use up the series budget. Any other method (including
  `TRACE` and non-upper-case spellings) is counted under `other`.
- Data-plane basic auth (`mode: basic` and deprecated access-list `basicAuth`):
  the failure map sweeps expired entries before it reports itself full, so a
  past burst of distinct clients no longer locks every new client out until a
  reload; it still fails closed while full of live entries. Password checks
  in flight count against the 5-failure budget and further parallel requests
  from the same client wait for one to finish, so a parallel burst gets no
  more guesses than the limit while parallel correct-password requests (a page
  load) all pass. IPv6 clients are counted per /56.
- Access-list source feeds: an IPv4-mapped entry (`::ffff:a.b.c.d/k`) is judged
  and stored as the IPv4 network it matches, so the `/8` IPv4 limit applies to
  it, and an entry that overlaps a non-public range is refused even when its
  network address is public (`172.0.0.0/8` covers `172.16.0.0/12`).

Admin plane:

- Only the OIDC providers listed in `adminAuth.providers` can start or
  complete an admin-panel login; any other configured provider is answered
  as an unknown name.
- An admin SSO login no longer keeps server-side state per login start: the
  state, nonce, PKCE verifier and return path travel in the signed, HttpOnly
  `gpm_oidc_state` cookie, cleared at the callback. The per-client and global
  pending-login caps are gone, so login starts from one shared address (the
  edge's loopback hop) can no longer refuse everyone else's. The signing key is
  random per process: a login started before a restart or upgrade fails once
  at its callback and is simply started again. With `adminEdge` enabled and
  the loopback hop not in `settings.trustedProxies`, a warning is logged at
  startup.
- Admin sessions end 7 days after sign-in; sliding expiry no longer extends
  them past that.
- Webhook and notification delivery error text no longer repeats the receiver
  URL (whose path is the credential for Discord, Slack and ntfy targets), so
  the status routes and the test result no longer expose it.
- A `GPM_LOCAL_ADMIN_TOTP_SECRET_FILE` that is set but unreadable is logged at
  error level and refuses every local admin login instead of dropping to the
  password alone; an unreadable `GPM_LOCAL_ADMIN_PASSWORD_HASH_FILE` is now
  logged at error level too. Neither stops the process.
- The admin listener closes idle keep-alive connections after 120 s, and the
  local login and TOTP form bodies are capped at 64 KiB.

Follow-ups of the 2026-11-15 review:

- Release workflow: only a `vX.Y.Z` tag name is released, on the computed
  path and on the pushed-tag path, and the tag reaches the shell only through
  quoted environment variables. Other `v*` tag names are ignored when the next
  version is computed. A pushed tag must still sit on `main`.
- Docs: secret files are created owned by the image's `gpm` user with mode
  `0400` (was `chmod 644`), the admin password is fed to `gpm hashpw` on
  stdin, and the backup cron reads its token from a header file and calls the
  HTTPS admin hostname. The break-glass recovery under `ssoOnly` is
  documented step by step (both flags, restart, repair, restore the settings
  file, rotate the password).

The non-breaking items of the 2026-11-18 review:

- Every write of a response, including error pages and redirects gpm writes
  itself, is bounded by a write-progress deadline, and the rest of a response
  is flushed under it after the handler returns, so a client that stops
  accepting data cannot hold a request. The data-plane listeners advertise 100
  concurrent HTTP/2 streams per connection (was 250).
- Upstream-group retry buffering is bounded per request (64 KiB, was 1 MiB),
  in time (5 s) and process-wide (32 MiB of buffers held); a body over any
  bound gets a single attempt and its buffered prefix is released as soon as
  it is sent. The proxy copy buffer is 64 KiB per response (was 512 KiB)
  (#137).
- A Host or HTTP/2 `:authority` containing whitespace, control or non-ASCII
  bytes is refused with 400 (#144).
- Guard `queryEquals` triggers also match query keys a lenient backend reads
  as the trigger key (leading spaces, NUL, a `[...]` suffix, space or `.` for
  `_`); two spellings of one key fail closed (#146).
- Request method, Host and path are clipped before they are stored in the
  access-log buffer or written to log lines; clearing the access-log buffer
  releases its entries (#165).
- Generic http bouncer lookups carry at most 1024 bytes of the path and 2048
  bytes of `X-Original-URL`, and a fail-open verdict that came from a hook
  error is no longer cached for the client address (#147).
- CrowdSec stream mode runs one startup pull at a time with a retry backoff;
  other requests wait for it for at most `timeout`, and a verdict given
  because the pull had not finished is not cached. Range decisions are indexed
  by prefix and each pull is folded outside the request lock (#150, #163).
- The basic-auth failure lockout is shared by all routes of a host that use
  the same gate (#148), and rate-limit blocks and basic-auth lockouts survive
  a config reload when their spec is unchanged (#167).
- Error-page output is capped at 1 MiB (the built-in response is served past
  it) and inline error-page templates are limited to 256 KiB (#155).
- The UDP stream per-source session cap groups IPv6 clients by /56 (#138).
- A config write that validates but that the data plane cannot build (a custom
  certificate whose files do not load, an unreadable `errorPages.dir`, a
  client CA bundle with no certificate) is refused with 400 before it is
  committed, on every write path including revert, restore and discovery
  batches; a stored config that already fails stays editable so it can be
  repaired (#156).
- A reload that fails late no longer detaches the running client CAs from the
  CRL watch (#157).
- An ACME chain whose leaf is not for gpm's key, does not cover the requested
  names or has expired is refused and not stored; the current certificate
  keeps serving. ACME requests have a 30 s timeout, do not follow redirects
  and cap every response at 1 MiB; the stored and notified renewal error is
  truncated to 2 KiB (#156, #161).
- Setting or changing `acme.directoryURL` or `acme.eab` on a certificate needs
  the `admin` scope (#152).
- Access-list source feeds: the data plane re-applies the entry rules to the
  stored ledger at every compile, dropping and logging entries stored before a
  rule existed, so a refused fetch can no longer keep them served (#135).
- Admin listener: a `ReadTimeout` of 60 s ends a request whose body never
  arrives; the restore upload lifts it for its own request (#141).
- A `GPM_LOCAL_ADMIN_TOTP_SECRET_FILE` or `GPM_LOCAL_ADMIN_PASSWORD_HASH_FILE`
  that is set but empty is an error and refuses local login, instead of
  silently disabling the second factor (#142).
- Proxy-host writes carry at most 64 plaintext basic-auth passwords per
  request across the host and all locations, counted before any hashing;
  hashing stops when the request is cancelled (#151).
- Admin sessions are refused once the sign-in method they came from is no
  longer allowed (provider unlisted or deleted, local login off) (#153).
- The admin OIDC login-state cookie is `__Host-gpm_oidc_state` with `Path=/`
  on Secure requests, and the callback tries every cookie of that name. A
  login started before the upgrade may fail once (#154).
- Analytics: queued events keep clipped copies of path, query and User-Agent;
  reports are built one at a time and cached for 5 s on the in-memory ranges;
  at the top-clients cap a new address replaces the lowest-count entry (#166,
  #169).
- Ingress and Docker discovery: an existing host that is skipped for a domain
  conflict no longer keeps a chain its profile has since changed; it is
  restamped on its current domains, or disabled when a stored domain is no
  longer allowed (#139).
- Ingress discovery: after an oversized page the smaller page size is kept for
  the following pages, and the list bound counts objects and bytes instead of
  pages (#140). The docs no longer say an Ingress author cannot influence
  `profileRules`; a rule that matches on labels without a namespace is logged
  as a warning (#162).
- Docs: image verification uses an exact signing identity per release path
  instead of a pattern that accepted any tag (#143).
- DNS sync (Pi-hole): names held by a local host record are skipped and warned
  about instead of receiving a CNAME (#164).

Follow-ups to the 2026-11-18 review (items that needed a decision first):

- Error pages: templates are checked against an allow-list (the documented
  fields, `if`/`else`/`with`, comparisons, and
  `html`/`js`/`urlquery`/`print`/`printf`/`len` applied to a field, with fixed
  argument and size limits and at most 256 printing actions). A new or changed
  inline template outside it is refused. A stored one, or a file in
  `errorPages.dir`, is skipped with a warning and the next fallback page is
  served; it never fails a reload or the start (#155).
- OIDC gate: with the identity provider's `requireVerifiedEmail` set, a login
  whose email is not verified is refused with a message that says so, and an
  existing gate session issued without a verified email is sent back through
  sign-in, so no unverified email reaches `X-Forwarded-User` or `X-Forwarded-
  Email` (#149).
- The release workflow builds a pushed `vX.Y.Z` tag only when its commit is
  the current head of `main` (#143).
- An admin front door host name listed with a port on another host is refused
  when a write adds it and reported as a config warning when it is already
  stored.
- SSO gate: the gate's own session and login-state cookies are no longer
  forwarded to the upstream of a request the gate admitted; the callback no
  longer echoes the identity provider's error text.
- Headers middleware: `removeResponse` and `setResponse` apply to the final
  response as well as to an interim 1xx (such as 103 Early Hints) that
  precedes it.
- ACME: an order refuses an authorization for a name it did not request.
- Proxy: upstream response headers are capped at 1 MiB (was 10 MiB); bouncer
  lookups use at most 64 connections per bouncer; the auth-request outpost
  passthrough uses the same dedicated transport as the auth subrequest.
- Admin API responses carry `Cache-Control: no-store`.
- Logs and messages: access-list source logs name the host only, webhook
  failure logs omit the receiver URL, Docker and Kubernetes API error messages
  are clipped, Discord notifications never trigger mentions, PROXY-protocol
  and UDP-denial warnings are logged once per IPv6 /64. Clipped log values no
  longer end in a partial UTF-8 sequence.
- A config warning is reported for a proxy host with `tls.minTLSVersion:
  "1.3"` and `forceSSL` off; Docker discovery skips containers that report a
  loopback, unspecified or multicast address; config git calls ignore the
  system git config.

Hardening follow-ups from the 2026-11 review (#172), none a known
vulnerability:

- `stripResponseHeaders` now also applies to interim `1xx` responses relayed
  from an upstream. At most 16 interim responses are relayed per request, and
  an upstream that sends more than 256 gets a `502`.
- A lifecycle webhook `url` and a notification target `url` may be a
  whole-value `${ENV:...}` / `${FILE:...}` placeholder, resolved and checked at
  each delivery, so a credential-bearing url (a Discord webhook, an ntfy topic,
  a token in the path) no longer has to be committed to the config repository
  or included in backups. The whole resolved url, host included, is hidden in
  the API, UI, delivery status, test results and logs; a failed delivery to
  such a url reports only its cause (name resolution, connection, TLS
  handshake, timeout, outbound policy, other) or the HTTP status. Plain urls
  are unchanged, including their error text.
- The dry-run plan routes (`GET /api/dns-sync/plan`,
  `/api/ingress-discovery/plan`, `/api/docker-discovery/plan`) share one
  provider query between concurrent callers. A successful plan is reused for up
  to 5 seconds unless a config commit lands or a reconcile runs through the
  API; a failed plan, including a DNS plan reporting an unreachable backend, is
  never reused. A read-scoped token can no longer drive unlimited provider API
  calls, and concurrent callers get the shared result instead of `409`.
- `POST /api/{plural}/_parse` refuses a YAML document whose aliases add more
  than 100,000 nodes once expanded. The check runs on the parsed tree before
  any value is decoded, so a small body can no longer allocate tens of MiB.
  Ordinary anchors, aliases and merge keys are still accepted.
- API reads no longer return basic-auth `passwordHash` values: every JSON
  reply shows the user's hash as `***` (except `_parse`, which echoes the
  document it was sent), and dry-run previews and history diffs
  show `***` for every `passwordHash` value. A write that sends `***` back
  keeps the stored hash of the user of that name in the same user list; a new
  list, or the one list that replaces the single gone list of its level, may
  take the one hash that username has in the stored object, and anything else
  is refused. The backup archive is unchanged (#172).
- Config store: a symbolic link in the config directory is read only when it
  resolves to a file inside that directory (the resolved target is compared
  with the resolved config directory, so ConfigMap `..data` layouts and a
  linked config directory keep working). A link that resolves outside it, or
  not at all, fails the load, backup, revert or restore with an error naming
  the file. Writes, revert and restore no longer write or delete through such
  a link; before, a revert or restore could write a token file or remove files
  outside the config directory through one (#172).
- `clientCertRoles`: the bare-common-name fallback is skipped when the CN
  contains `=`, so a certificate's CN can no longer spell another
  certificate's full subject and take its role (#172).
- Several auth gates on one route: a request on an `auth-request` gate's
  outpost `pathPrefix` or an `oidc` gate's callback now also has to pass the
  route's `basic`, `client-cert` and `forward-auth` gates (with their
  `allowFrom` exemptions), wherever they sit in the run order. Other `oidc` /
  `auth-request` gates that run after it still step aside there, so a sign-in
  flow never waits on a gate that runs after it (#172).
- A write that asked for a dry run could commit (#172): `dryRun` was ignored
  on every route except the object `PUT /api/{plural}/{name}`, so
  `PUT /api/settings?dryRun=1` committed (also on an HA follower) and
  `DELETE /api/{plural}/{name}?dryRun=1` deleted. Any other write carrying
  `dryRun=1`, `true` or an unrecognised value is now refused with `400` and
  writes nothing (an HA follower answers its usual `503`, except
  `POST /api/sessions/revoke?dryRun=1`, which gets the `400`). `dryRun=0` or
  `false` is a normal write.
- Outbound link-local guard (#172): gpm refuses to connect to link-local
  addresses (`169.254.0.0/16`, `fe80::/10`, link-local multicast) from the
  bouncer, webhook and notification targets, the acme-dns, webhook,
  DigitalOcean, Hetzner and deSEC DNS-01 solvers, Kubernetes and Docker
  discovery, and DNS sync. An IPv4-mapped link-local literal written with a
  zone, for example `[::ffff:169.254.169.254%25eth0]`, got past the guard; the
  zone is now ignored when deciding, and a destination the guard cannot read is
  refused. Unix socket paths (Docker) are unaffected.
- A disabled access list no longer exempts anyone through an `@<list>`
  reference in a rate limit's or path block's `allowFrom` (#172), as it already
  granted nothing under `accessListsMode: any`. Takes effect on reload.
- Rate-limit blocks survive a flood of new clients: at the 16384-bucket cap a
  rate limit evicted its least recently used bucket even when that client was
  blocked, so a blocked client that went quiet while 16384 other addresses (or
  IPv6 prefixes) appeared was served again before its `blockFor` ended, with
  its `blockBackoff` streak forgotten. Blocked buckets now wait apart, ordered
  by block end, and a bucket whose block has ended rejoins the unblocked
  buckets as the most recently used one, so its streak is remembered as long
  as any active client's bucket. While at most half the table is blocked,
  eviction takes the
  least recently used unblocked bucket, so new clients within their own limit
  never lift a block; while more than half is blocked, it takes the running
  block that ends soonest, so addresses that each get themselves blocked can
  still lift a block early (the shortest remaining first), and unblocked
  clients are never crowded out of the table. A block starting or ending and
  a blocked eviction cost O(log n); every other request stays O(1).
- Request headers are capped at 64 KiB on the data-plane listeners (Go's
  default was 1 MiB, and a 1 MiB header block was accepted and forwarded
  upstream). On HTTP/1 a larger request line plus headers gets `431`. On
  HTTP/2 it gets `431` when the oversized header block ends in the frame
  where it overflows, and a connection error (GOAWAY, PROTOCOL_ERROR, closing
  every stream on that connection) when the client continues the block in
  CONTINUATION frames after the overflow or sends a single frame several
  times the limit. Either way the request never reaches the chain. `-max-header-bytes` / `GPM_MAX_HEADER_BYTES` sets it
  (`4096` to `1048576`; out of range stops startup); the admin listener has a
  fixed 64 KiB cap.

- `POST /api/certificates/{name}/revert` needs the `admin` scope (it was
  `certificates:write`), like the middleware revert: a revert restores a stored
  certificate without the admin check on `acme.directoryURL`, `acme.eab` and
  `acme.caBundle`. (#62)

### Changed

- `PUT /api/settings` refuses unknown keys with `400` naming each path, where it
  used to drop them.
- Upstream hosts, redirect targets, DNS sync targets and ACME contacts are
  checked by syntax when a write adds them; a stored value that fails the check
  keeps working and is a config warning. A new host name is ASCII: an
  internationalised one is written in its `xn--` form. The admin UI shows the
  complaint on the field before the save.
- `POST /api/{plural}/_parse` reports invalid domains and addresses.
- On a config that already has a broken settings reference, an object write or a
  settings write is accepted unless it adds another one.
- Writes refuse a `localhost` DNS solver URL without `allowInsecureLocal`, and
  user info in an acme-dns `baseURL`. Stored ones still work but are deprecated.
- The bouncer's "verdict unavailable" log line for an `http` hook no longer
  includes the lookup URL.
- The `upstream error` log line names the path without the upstream's base path
  (`upstream.path`), and the "composed upstream path escaped" line no longer
  names the request path.
- Ten more identity headers are removed from client requests on every proxy host.
- A refused revert or restore stays on screen in the admin UI with the reason and
  what to do, instead of in a toast that disappears.
- Dependencies are vendored: `vendor/` is committed and the image, CI and
  local builds compile from it (`-mod=vendor`), so a build needs no module
  download and uses exactly the reviewed sources. CI fails when `vendor/` is
  not what `go mod vendor` writes from `go.mod` and `go.sum`. No module
  version changed.
- Error pages print the request's host (#191): `{{.Host}}` in a custom error
  page is now the host name the client asked for, as the router matched it
  (lower-case, no port), instead of the ProxyHost object name, which for a
  discovered host encodes where the backend lives. A Host the router would not
  accept, one over 253 bytes, or an IPv6 literal prints as the empty string. The object name
  stays in gpm's log lines and the metrics `host` label. Applies to every page:
  the generated `502`/`504`, `interceptUpstream`, gate refusals, maintenance
  and parked hosts.
- Docs (#65): the per-host SSO how-to is corrected after the walk. Its
  example put a group name in `requiredRoles`, which denies everyone; it now
  also covers the per-domain redirect URI, the port 443 requirement, the
  default scopes, how a session ends and the missing per-user sign-out.
- Admin UI certificate editor (#54): same layout as the proxy host editor, with
  tabs in the title band (Certificate, Authority, Validation for ACME;
  Certificate, Files for custom) and a rail with status, renewal, issuer,
  covered names, last attempt and the config file path.
- Admin UI: **Add certificate** (the list toolbar, the empty list and the
  Overview) opens the certificate wizard instead of the editor (#54); a
  middle-click still opens the full editor.
- Admin UI Overview (#56): the one-line summary under Needs attention now holds
  only the upstream members sentence; the host and certificate counts moved
  into the panels.
- Renewal is lifetime-relative (#62): an ACME certificate renews when
  `min(30 days, lifetime / 3)` remains, so a certificate living less than 90
  days no longer renews on every pass. The `expiring` state of an ACME certificate, the
  `expiring` count of `GET /api/health` and the `cert.expiring` digest follow
  the same rule (a custom certificate keeps the fixed 30 days), and the digest lists an ACME certificate only when its renewal
  is already due.
- The renewal loop wakes early when the next certificate enters its window
  (never sooner than one minute), besides the regular 12-hour pass (#62).
- A failed renewal is retried after a backoff that grows with consecutive
  failures (it used to wait for the next 12-hour pass): the base is a quarter of
  the certificate's renewal window (5 minutes to 1 hour), and the n-th failure
  waits `min(base * 2^(n-1), 12 hours)` from when the attempt started, so 1 h,
  2 h, 4 h, 8 h, then every 12 h for a 90-day certificate. A success resets it,
  and a restart starts again at the base. A pass that cannot load the config is
  retried every 5 minutes (#62).
- Every renewal attempt has a deadline of the DNS propagation timeout plus 10
  minutes (13 minutes by default): an order that hangs fails with `the attempt
  did not finish within 13m0s: ...`, the backoff applies and its TXT records
  are still cleaned up (#62).
- ACME renewal information is bounded: the `renewalInfo` URL must match the
  directory's scheme, host and port, the suggested window is cut to the
  certificate's validity, an ARI time cannot renew a certificate younger than
  `min(72 hours, lifetime / 3)`, and each request times out after 10 seconds
  (#62).
- Discovery keeps tags added by hand to a managed host (#53): the template's
  tags come first, then the host's other tags. A template tag removed from the
  template is dropped while gpm keeps running; after a restart it stays until
  removed by hand.
- An unset template `trustedProxies` no longer wipes a managed host's own value
  on reconcile (#53).

- `gpm_denials_total{reason}` and the analytics denial reasons now count an
  access-list denial decided by a **country rule** under `geo` (before: under
  `access-list`, indistinguishable from a CIDR deny). A dashboard or alert
  that sums `access-list` sees those move to `geo`; `geo` still also covers
  "geo rules configured but no database loaded".
- Discovery: a source object that cannot be derived (no usable hostname, no
  usable upstream) while its profile still resolves now disables its existing
  host when the stored chain (TLS and client auth, middlewares, access lists
  and mode, locations, response-header policy) differs from what that profile
  renders today, or a stored domain is no longer allowed. Before, it froze the
  host with the chain from before the profile change. A host whose chain still matches is frozen as before, and a
  clean derive re-enables it.
- Open WebSocket and other upgraded connections are closed when a reload
  removes or disables their host or changes its access configuration (access
  lists, `auth`, `guard`, `rate-limit` and `bouncer` middlewares, client-
  certificate settings, trusted proxies), when the SSO session that admitted
  them expires or is revoked, and when a CRL update revokes their client
  certificate. Other reloads, including edits to `headers` or `rewrite`
  middlewares, keep them open. At most 65536 upgraded connections are tracked;
  past that a new upgrade is refused (#145).
- Basic auth: the failure table tracks up to 65536 clients per gate, and a
  client that signed in successfully in the last 24 hours (up to 1024 per
  gate) is still checked while the table is full; its failures count and a
  lockout drops it from that list. Other untracked clients are still refused
  while the table is full (#134).
- Host and certificate domains must be hostnames (no port, no trailing dot;
  certificates may use `*.`). A write that adds another spelling is refused; a
  stored one still loads, is reported as a config warning and stays editable.
  Revert and restore accept such a state with a warning (#158).
- Saving an object stored under a file name that is not its own moves it to
  `<name>.yaml` in the same commit; a write that would overwrite another
  object's file is refused (#159).
- Bouncer live lookups: concurrent requests that miss the cache with the same
  lookup share one call to the bouncer. The shared call is bounded by `timeout`
  and is not cancelled when the request that started it goes away (#172).
- UDP stream sessions take their read buffers from a pool instead of allocating
  64 KiB each (#172).
- Guard triggers that list `GET` now also match `HEAD`. Method-override
  parameters (`_method`, `X-HTTP-Method-Override`) are not read; list `POST`
  too if your backend honours them (#172).
- Documented the run order of several auth gates on one route (location
  inline, host inline, then referenced auth middlewares last-referenced
  first); the order itself is unchanged (#172).
- Auth-request outpost passthrough: the outpost's response headers must arrive
  within 10 s (the subrequest's bound), and the passthrough sends the derived
  client IP in `X-Forwarded-For` (as the auth subrequest does) and in
  `X-Real-Ip` (#172).
- A rate limit's `allowFrom: ["@<list>"]` entry now exempts a client only when
  the first rule of that access list matching it is an allow rule, checked per
  request like the list's own gate; a client a `deny` rule above that allow
  rule matches is now rate limited (#172).
- TCP stream hosts forward a half-close: when one side finishes sending, gpm
  shuts only the write side toward the other peer (after a TLS `close_notify`
  in terminate mode) and keeps the other direction open until it finishes too.
  On a host with `idleTimeout` the idle deadline is the only bound after a
  half-close, so an active transfer is never cut; on a host without it, a pair
  whose other side has not finished 60 s after the first half-close is reset
  (TCP RST to both peers), so a cut reply is not read as complete. A read or
  write error still closes both sides at once, and the connection keeps its
  `maxConnsPerSource` slot until it closes. Before, the first EOF from either
  side closed the connection, so a reply sent after a client's half-close was
  lost (#172).
- Docker discovery: a container whose address is link-local (`169.254.0.0/16`,
  `fe80::/10`) is now skipped, with the reason in the reconcile status; a
  host already derived for it is kept as it is while its profile is unchanged.
  `dockerDiscovery.allowLinkLocal: true` restores the previous behaviour
  (#172).
- Restore logs each symbolic-link or hard-link archive entry it skips.
- `PUT /api/settings` and `PUT /api/settings/saved-filters` with settings equal
  to the stored ones write nothing and make no commit (#172) when the config
  repository has no uncommitted changes: `X-Config-Commit` is empty and no
  reload or event fires. An unchanged save no longer adds the
  default `appName` to a `settings.yaml` that leaves it out, or reformats a
  hand-edited file.
- Admin UI (#172): Overview does not offer the first-time setup card when the
  counts could not be read and shows "Could not read proxy hosts" under Needs
  attention when that read fails. A custom certificate in error reads "could
  not be loaded" and an ACME one "has no usable certificate" (never issued, or
  its stored certificate cannot be read); expiry reads "expires today", "expires tomorrow" or "expires in 1
  day", and one that ended less than a day ago "expired today" or "expired
  yesterday". Pressing **Add** on the proxy host wizard's Review step before
  the server check has answered shows "Wait for the server check to finish.",
  and Review says so, with how to retry (Back, then Next), when the server
  cannot be reached. **Import from YAML** still fills the steps when the server
  reports the document invalid, and shows the server's message after the
  step's own at a step that objects. The certificate editor warns while a
  private `acme.caBundle` is set and the directory URL that will be written is
  a public CA (or blank with a preset picked).

### Fixed

- A request whose response was cut short after the headers now leaves an
  access-log entry, an analytics event and a request count.
- A config write, revert or restore runs to its end once it has started, also
  when the client disconnects. One that is refused or fails puts the files, the
  git index and the permissions back as they were, does not bring back a rotated
  API token, and leaves no git lock to block the next write. This does not cover
  a crash of gpm itself in the middle of a revert or restore. A successful revert
  or restore no longer makes files or directories readable to more users.
- A git lock left in the config repository by a crash no longer blocks config
  writes: gpm removes it at startup, or before a write once it is 90 seconds old.
- Deleting an object whose file holds another object is refused with `409` instead
  of removing that other object.
- Access-list sources can be fetched through NAT64 with the prefix
  `64:ff9b::/96`: the destination is judged by the IPv4 address it embeds.
- A DNS solver URL with no host is treated as gpm's own host and needs
  `allowInsecureLocal`.
- A location-only gate whose provider is missing or of another type answers `503`
  on its own paths instead of passing them to the upstream.
- Saving a client CA in the admin UI no longer trims or rewrites the line ends of
  a certificate or CRL that was not edited.
- API Tokens form: an **All reads** switch grants `*:read`. The form could not
  produce that scope, and ticking every read box does not add up to it, so a
  token made in the UI could read the access log, analytics, health, history
  and the whole-config read only as Full admin. The hint under the scope table
  says so, editing a token that holds `*:read` shows the switch on, and
  switching it off puts the read column back as it was.
- Container image: the `gpm` user has fixed IDs again (uid 100, gid 101), set
  explicitly and before any package is installed, and the image build fails if
  they differ. They used to be whatever was free: dev builds from 2026-12-03 on
  ran as 101:102 after a base package started adding a system user of its own,
  and could no longer read a data directory or secret files owned by 100:101
  (the process exited at start with `permission denied`). No release shipped
  with the shifted IDs.

- `CONNECT` is refused with `405` (#192): on the plain HTTP and HTTPS
  listeners (HTTP/1.1 and HTTP/2) a `CONNECT` request is answered before
  routing and before every tier with `405 Method Not Allowed` and an `Allow`
  header, logged with `deny: connect` and counted in
  `gpm_denials_total{reason="connect"}`. It used to reach the reverse proxy and
  get a generated `502`, logged and counted as an upstream error although no
  upstream was contacted. WebSocket over HTTP/2 (extended CONNECT) was never
  offered and is refused the same way.
- A client that closes the request before the upstream sent response headers
  (#199) is recorded as `499` (access log, analytics, the request counter's
  `4xx` class) instead of `502`: no error page is written, no
  `WARN upstream error` is logged, `gpm_http_upstream_errors_total` is not
  incremented, and an upstream group neither marks the member down nor tries
  the next one. An HTTP/1.1 connection is closed without a response. A
  timeout gpm enforces (`504`), a refused, reset, TLS or pin failure (`502`)
  and a stalled upload keep their status. With the default unbounded
  `-upstream-response-header-timeout`, a hung upstream whose clients give up
  is now only visible as `499`s; set that flag or `timeouts.readSeconds` to
  get a `504` and an upstream-error count.
- Per-host SSO on a location (#65): a sign-in started by an `oidc` or
  `auth-request` gate that only a `locations` entry carries now completes. The
  gate's own path (`/__gpm/oidc/callback`, the outpost `pathPrefix`) lies
  outside the location and used to reach the upstream instead of the gate.
  Found in the first walk of `oidc` mode against a real identity provider.
- The path of such a gate (#65) now meets the host's rate limit, path block,
  access lists, bouncer and auth gates, then that gate (not the guard, headers
  or rewrite, as on any gate path). It routes as before when another location
  covers the path, the host carries an `oidc` or `auth-request` gate of its
  own, two different gates of the host's locations own the path, the outpost
  `pathPrefix` is `/`, or the gate's provider is of another type.
- An auth gate that cannot be built (`oidc` or `auth-request` mode on a
  provider of another type) now answers `503` on another gate's sign-in paths
  too. It used to step aside there, so on a host with such a gate and a
  second, working gate the callback or outpost path was still served.
- Non-secret DNS provider settings can be written as literals through the API
  and the UI (#61): rfc2136 `server`, `zone`, `tsigKeyName`, `tsigAlgorithm`,
  `transport`, `ttl`, `timeout`; acme-dns `baseURL`, `subdomain`,
  `allowInsecureLocal`. They are stored and returned as written. rfc2136 and
  acme-dns providers could not be saved from the UI before, and the webhook
  provider's `url` and `allowInsecureLocal` follow the same rule. Credentials (`apiToken`, `tsigSecret`, `username`,
  `password`, `token`) still need a placeholder.

- A batch save (import) whose objects are all unchanged no longer makes a
  commit, and unchanged members of a mixed batch keep their file and
  `updatedAt` (#58).
- Renew now: the manager released its in-flight lock only after the change
  notification, so a renew requested straight after one could be refused with
  "an order is already in progress" (409). This was also the cause of the
  flaky `TestRenewNowEndToEnd` (#59).
- Discovery: managed hosts of one source that swap or rotate domains in a
  single poll now converge in one reconcile commit instead of being skipped on
  every poll. A host whose new domain is held by a hand-written, other-source,
  redirect or parked host, by a discovered host that keeps it, or by a stored
  host whose file has keys from a newer gpm is skipped, together with every
  host whose move depends on it; a refusal that was only a lost contest is
  revisited. A managed host that keeps one domain while gaining one held by a
  foreign host is now skipped instead of failing validation of the whole
  batch. Skip reasons name the holder's kind and say whether discovery manages
  it (#74).
- Ingress discovery: a list page larger than the 8 MiB body cap is requested
  again with `limit` 10, then 1, instead of failing the list and freezing
  discovery. The page, item and body bounds are now documented.
- Discovery: a derived host name longer than 250 characters (one whose object
  file would not fit a 255-byte file name) is skipped per object instead of
  failing the whole reconcile batch on every poll.
- Discovery: the store-side ownership re-check uses the configured
  `annotationPrefix` (and, during `annotationPrefixMigrate`, the previous
  one). With a custom prefix every update, fail-closed disable and delete of a
  discovered host was silently dropped.
- DNS sync: a create or delete the Pi-hole or Cloudflare backend refuses is
  recorded in the status and the run continues; deletes run regardless of
  create failures. Before, the first refusal stopped every later create and
  every delete on every run.
- DNS sync: Cloudflare skips (and reports) names that are not the configured
  zone or under it instead of submitting them to the zone.
- A TCP stream listener retries transient accept errors instead of stopping
  (#168).
- Two hosts whose domains differ only by a `:port` suffix are treated
  as one name when a write is checked, as the router does; a write may not
  create or widen such a pair, and a pair already stored loads with a warning
  (#158).
- An object file whose name does not match its object name is reported as a
  config warning; a restore archive may only carry kind files named after a
  valid object name (#159).
- Control characters and angle brackets are removed from commit authors (a
  name git would refuse falls back to the default author), a failed commit no
  longer leaves the written change in the working tree, and history parsing no
  longer drops commits (#160).
- CrowdSec stream mode: a panic inside the startup pull is handled as a failed
  pull, so waiting requests are released and the pull is retried after the
  backoff.
- A client that disconnects during the first OIDC discovery no longer fails
  the other requests waiting on it; an admin OIDC login with an oversized
  return path lands on `/` instead of failing.
- The upstream-group retry-buffer budget is returned only once the buffered
  body is no longer being sent.
- A headers middleware's `setResponse` / `removeResponse` rules now apply to
  `101 Switching Protocols` (WebSocket) responses, in the same order as other
  responses. `Connection`, `Upgrade`, `Sec-WebSocket-Accept`,
  `Sec-WebSocket-Protocol` and `Sec-WebSocket-Extensions` are never changed on
  a 101 (#172).
- A config reload closes the idle upstream connections of the per-host timeout
  transports, auth-request clients and bouncer clients it replaces, instead of
  leaving them open until their idle timeout (#172).
- UDP stream hosts: a new session's backend is dialled without holding the
  listener, so a slow dial (for example a DNS lookup for a hostname target) no
  longer stalls every other session on that port. At most 64 dials run at once
  per listener and 8 per source address, and at most 32 datagrams (64 KiB) are
  queued per session being dialled (#172).
- Discovery: a host whose source cannot be derived, or that is skipped for a
  domain conflict, is now compared with its profile on the upstream and
  upstream group (Ingress discovery), `timeouts` and `robotsNoIndex` too, and
  on its derived `dns` policy when the source still derives, so it no longer
  keeps those old values after the profile changes (#172).
- DNS sync: a failed retarget no longer ends the run. The remaining retargets,
  creates and deletes still run, the backend reports `ok: false`, and the
  ledger records what the backend holds for that name (#172).
- Hetzner and deSEC DNS-01 solvers follow API pagination (Hetzner zone and
  record listings, deSEC domain listing), capped at 100 pages with an error
  instead of a partial result (#172).
- Discovery: references in a template or profile are now checked like a proxy
  host's, at host level and per location (unknown or disabled upstream groups,
  location middlewares and access lists, `rateLimit.allowFrom` lists, inline
  auth providers), on settings writes and on object saves, deletes, reverts,
  scoped reverts and restores, with the settings write's error text. Docker
  discovery does not check a template's or profile's own `upstream` /
  `upstreamGroupRef`, which it ignores. A config already stored with a broken
  reference still loads, with a config warning (#90).
- Discovery: a derived host whose name is already used by a redirect, parked or
  stream host is skipped with a reason instead of failing the whole reconcile
  on every poll (#90).
- Docker discovery: a host restamped after a domain conflict now takes the
  container's current upstream address instead of keeping the one stored
  earlier, and is restamped when only that address changed while the conflict
  lasts; after a container was recreated the stored address could be another
  container's.
- An access-list rule written as a bare IPv4-mapped IPv6 address (`cidr:
  "::ffff:203.0.113.5"`) now matches that IPv4 address, as a bare IPv4 address
  does; it was read as the IPv6 network `::/32`, so the rule missed its
  address and matched unrelated `::/32` clients instead.
- DigitalOcean DNS-01 solver: a domain listing with more than 20 pages is now
  an error instead of being matched against a partial list.
- The admin UI says that webhook and notification URLs accept `${ENV:...}` /
  `${FILE:...}` placeholders.
- Rate limit (#172): clients with a zoned IPv6 address (an IPv6 link-local
  peer such as `fe80::1%eth0`) no longer share one bucket with every other such
  client; each network interface has its own bucket, shared by every such peer
  on it. Access lists and `allowFrom` still treat such a client as having no
  address.
- Debug headers (#172): `X-GPM-Upstream` is no longer sent when a gate serves
  its own path (the sign-in callback, the outpost `pathPrefix`), because the
  upstream is not contacted. A refusal by a tier that runs before the gate on
  that path (rate limit, path block, access list, bouncer, an outer auth gate)
  still carries it.
- Analytics (#172): a request in flight while analytics is switched on is
  recorded under its host, not the unknown-host label.
- Config store (#172): when a write's commit fails, a symbolic link the write
  replaced or removed comes back as the same link, and its target file is never
  written.
- DigitalOcean DNS-01 (#172): a relative next-page link in the domain listing
  is followed. A link that leaves `https://api.digitalocean.com` (another
  scheme or host), is opaque, does not parse, or has a `.` or `..` path segment
  fails the challenge with an error that ends `refusing to use a partial
  listing`. Before, a relative, opaque or unparseable link ended the listing
  early, and a link to another host was followed on the API host with its path
  and query.
- Config store (#172): the batch write path (discovery batches use it, but
  they only write derived proxy hosts and are not affected) now runs the same
  settings reference check as single writes: a batch is refused when it leaves a
  discovery template, a profile or `settings.pathBlock.allowFrom` naming a
  missing or unusable object. A stored config that already fails the check
  still accepts the batch, with a log warning.
- Admin UI (#172): saving the Ingress discovery template keeps the `upstream`
  keys the form has no control for (`path`, `hostHeader`), and saving the
  Docker one keeps `upstream` and `upstreamGroupRef`. An untouched certificate
  save no longer writes an implied `acme.challenge`. A `?query` on the address
  no longer breaks tab selection in Settings and Integrations.

## [2.5.0] - 2026-10-20

### Added

- Structured filters on every list (Proxy Hosts, Certificates, the other
  object lists, API Tokens, Access Logs, History): the filter box takes
  field-scoped terms such as `tag:lan`, `status:disabled`, `cert:wildcard`,
  `source:ingress-discovery` or `status:5xx`, with a leading `-` to exclude
  and quotes for a value with spaces. Typing suggests the field names, then
  the values present in the list; a complete term becomes a chip, and the
  matched text is highlighted in the rows. Plain words still match
  everything, and the term chips compose with the domain-group chips.
- Every table sorts by its columns: the object lists, API Tokens, Access
  Logs, the discovery and access-list source status tables and the issued
  client certificates, besides Proxy Hosts (now also by certificate,
  sign-in, status and tags) and Certificates (now also by type and issuer).
  The choice is remembered per table in the browser.
- Access Logs: **Clear** empties the buffer (`DELETE /api/logs`, admin
  scope), an auto-refresh interval (off, 2 s, 5 s, 15 s, 1 min) reloads the
  rows in place while keeping the filter, the sort and the scroll position,
  a Bytes column, a count line (shown of total, buffer capacity), and the
  filter understands `method:`, `host:`, `path:`, `status:` (a code or a
  class such as `4xx`), `client:` and `slow:yes`. `GET /api/logs` reports
  the buffer `capacity`.
- Proxy Hosts bulk bar: **Maintenance on** / **Maintenance off** beside
  Enable / Disable, one commit per host (#52).
- `gpm_maintenance_responses_total{host}`: counts the 503 a host in
  maintenance answers with, so an alert can notice a window nobody closed
  (#52).

### Changed

- The always-visible explanatory paragraphs at the top of pages and cards are
  gone (Integrations tabs, Settings cards, host editor sections, the Error
  Pages and Runtime pages, the middleware list, the Access Logs capture
  banner). The `?` next to each control and the documentation carry the same
  text; the page keeps only its one-line subtitle.
- Hovering a Tags cell (Proxy Hosts and the other object lists) shows every
  tag; the middleware check-lists in the host editor and the wizard say
  "sign-in" for an `auth` middleware, as the rail does (#57).
- The three font files no stylesheet declared (Inter, Space Grotesk,
  JetBrains Mono) are gone from the embedded bundle, about 100 KB off the
  binary; a test now refuses an embedded face nothing names (#57).

- Proxy Hosts list: the Source column is gone. A discovered host's source
  (`k8s-managed`, `docker-managed`) is the first chip in the Tags column,
  which is always shown, and a display or object name that differs from the
  domain sits beside the domain.

### Security

- Guard `queryEquals` triggers fail closed on a repeated query key:
  `?direct=0&direct=1` counts as matching the trigger instead of being judged
  on the first value only (#50).
- `GET /version` requires a signed-in session or an API token (any role), so
  the build commit, date and Go version are no longer visible to anonymous
  clients; `/healthz` stays open (#51).
- Restoring a backup archive keeps the live `api-tokens/*` and ignores the
  archive's, matching Revert; the ignored files are logged (#51).
- Local login is also locked per username: twenty failures against one
  account within 15 minutes, from any clients, lock it for the window (the
  per-IP limit stays five), so a distributed guess is bounded; a locked
  username and a locked IP get the identical response (#51).

### Fixed

- Saving an object without changing anything no longer writes a file, commits
  or restamps `updatedAt`; the API answers with an empty `X-Config-Commit` and
  the UI says "No changes" (#58).
- Access Logs: with nothing captured the page no longer shows "No request
  matches this filter".
- mTLS: the 421 that refuses a request whose connection never presented the
  client certificate now closes that connection (GOAWAY on HTTP/2), so the
  browser re-handshakes under the host's own SNI and is asked for the
  certificate. Before, a connection kept busy from before the host required a
  certificate, or one coalesced from a non-mTLS host under the same wildcard
  certificate, answered "Misdirected Request" until it went idle.

## [2.4.0] - 2026-10-20

### Added

- History: **Changes** on a commit shows every file it touched as a unified
  diff with a per-file summary, and **Compare** on two commits shows what
  changed between them, oldest to newest. Backed by `GET /api/history/diff`
  (admin scope: the patch carries whole object files).
- API tokens: **Edit** on a token changes its scopes and expiry in place. The
  secret in use keeps working; Rotate is still the only way to mint a new one.

- Admin front door (`settings.adminEdge`, Settings > General): gpm serves its
  own panel at the edge on `externalBaseURL`'s hostname, with the access
  lists, middlewares, TLS and DNS policy of a proxy host but without a proxy
  host object. It is never listed, disabled, deleted or discovery-managed; the
  name `gpm-admin` is reserved and a stored host may not claim the hostname
  while it is on (the write is refused, either side). Replaces the hand-written
  proxy host route, which remains supported.
- Fleet-wide maintenance leaves the admin front door and the hosts the admin
  sign-in providers live behind up, so the panel stays reachable to turn it
  off; the Settings page lists what stays up and `GET /api/capabilities`
  reports it under `maintenance.exempt`. A per-host maintenance flag on one of
  them is still honoured. Fixes #9.
- Integrations is tabbed like Settings: DNS sync, Ingress discovery, Docker
  discovery, Access-list sync, Webhooks and Notifications, each deep-linkable
  as `#/integrations/<tab>`, any tab's Save writing the whole settings object.

### Fixed

- Admin UI on a phone: the tab strip no longer shows its own scrollbar under
  the tabs, and the hover underline no longer sticks to the last tapped tab.
- README: the Go badge now reads `.go-version`, the toolchain the binary and
  image are built with, instead of the language minimum in `go.mod`.
- Docs: the upgrade table dated its 1.0.0 rows "Unreleased"; the UI tour
  describes the Proxy Hosts columns and API token Edit; the flags reference no
  longer claims `-version` has an environment variable.

## [2.3.0] - 2026-10-20

### Added

- Ingress and Docker discovery templates and profiles take `locations`, the
  same path-scoped overrides a hand-written proxy host has, stamped onto every
  derived host and validated by the same rules at settings-write time. They
  live on the operator's template or profile only; an Ingress annotation still
  carries a profile name and nothing else. Meant for a profile written for one
  service whose upstream is not the cluster ingress controller (a hostPort pod
  serving a sidecar under a path).

### Changed

- Admin UI list pages for identity providers, middleware, access lists,
  client CAs, DNS providers, upstream groups, streams, redirects and parked
  hosts are tables, as Proxy Hosts and Certificates already were: one row per
  object, one column per summary field, long values wrapped instead of cut
  short. The Add button sits on the filter row on every list.
- Admin UI Identity Providers list no longer shows the OIDC client ID; it is
  in the provider's editor only.
- Admin UI tables size their cells to the window: every fixed pixel cap on a
  name, upstream, issuer, path or list value is now a viewport-relative clamp,
  so a wide screen shows the full text instead of clipping it beside empty
  space, and a phone still gets the old floor.
- Admin UI lists are one line per row, everywhere. Proxy Hosts' second line
  (kind chip, source path, object name, tags) became two columns: Source,
  with the k8s/docker chip and its namespace/name, or the display or object
  name when it differs from the domain; and Tags, present only when some host
  has tags. Certificates and the generic object lists show a display or
  object name inline, muted, only when it differs from the name. The
  certificate Type cell is one line and the issuer column is no longer
  clipped at 200px.
- Admin UI frame: the masthead and sidebar stay put and only the main column
  scrolls, so the scrollbar starts under the masthead instead of running up
  its edge; the tab strip no longer shows a stray scrollbar thumb.

### Fixed

- API responses omit `createdAt`/`updatedAt` when the store never stamped
  them, instead of sending the zero time (shown as year 0 in the lists).

- Admin UI sidebar footer no longer repeats the commit hash on a dev build
  ("dev-abc1234 (abc1234)"), and the config-commit link next to it is never
  truncated.

## [2.2.0] - 2026-10-19

### Changed

- Admin UI visual refresh ("drift"): the sidebar is PatternFly's dark rail
  under the masthead in both themes; the masthead, dialog and wizard title
  bands drift from black into navy and end in a brand-to-cyan hairline; the
  logo sits in a brand tile; the canvas is a cool grey; every shadow is cast
  in the palette's blue (a hairline ring plus a faint glow in dark mode), so
  cards keep an edge on both canvases.
- Admin UI buttons are one filled system: solid blue primary, tonal (tinted,
  borderless) secondary, solid red only for a dialog's confirm, tonal red for
  the page-level Delete that opens it. Chips, segmented controls, help and
  icon buttons, step and chain numbers, bordered sub-blocks and the History
  timeline dots are filled rather than outlined. Text inputs keep their box.
- Every object editor carries Clone and Delete (and Renew now on an ACME
  certificate) in the title band, as the proxy host editor already did; save
  bars put the primary first, as dialogs do. Settings tabs sit in the title
  band like the host editor's. The bulk-action bar is a white bar with the
  brand edge so its buttons show.
- Sign-in and verification-code pages open with the app's masthead strip.
- The "managed" chip on a discovered host reads "k8s-managed" or
  "docker-managed" instead of naming the reconciler.
- Dark mode: inline alerts, attention rows and banners keep a translucent
  tint of their severity colour instead of a neutral grey fill.
- List cards (access lists, middleware, upstream groups, identity providers,
  DNS providers, client CAs, redirects, parked hosts, streams) say they open:
  a kind tile with the section's glyph and a round "go" mark at rest; on
  hover or keyboard focus the card lifts, takes the brand ring, the name turns
  brand and the hairline wire lights along its top edge.

- Dev builds report their identity: the `dev-<sha>` image is built with
  `dev-<sha>` as its version plus the commit and build date, so `/version` and
  the admin shell name the build instead of "dev" and "unknown".

### Fixed

- Admin UI: on a phone the theme button shows only its glyph, so the instance
  name no longer truncates in the masthead; the open navigation drawer in dark
  mode has a visible edge.

## [2.1.0] - 2026-10-19

### Changed

- Admin UI: the dot that marked a host editor tab holding a non-default
  value is gone; it read as an unread badge. The fold summaries inside each
  tab and the rail carry that information.
- Admin UI consistency round, from an adversarial review of every page:
  - Sign-in page on the app's design and theme; a refused sign-in (wrong
    password, wrong code, lockout, failed SSO callback) re-renders the page
    with the reason and the username kept instead of a plain-text error.
  - Delete left the list cards. Every delete, token rotate and client
    certificate renew asks in the app's own dialog, naming the hosts that
    still use the object; a refused delete is a banner, not a toast.
  - One vocabulary: Upstream (not Backend), Sign-in (not Auth), Sign out,
    Client addresses, Exempt networks, Request chain, commit (not revision).
    Pointers name the real page: Integrations > DNS sync, Error Pages,
    Settings > Operations for fleet-wide maintenance, "Public URL of this
    panel", "Admin sign-in > Single sign-on providers". History and the
    revert dialog use the UI's names for object kinds.
  - Hosts list: the TLS column is now "Certificate", resolved by domain the
    way the handshake does, with the certificate's state (amber inside the
    renewal window, red when expired, "no certificate" when nothing covers
    the domain); the rail says "N of M domains covered". A muted "disabled"
    chip marks disabled objects on every list.
  - Editors: one "Name and status" card on every kind (certificates gain
    display name, tags and disabled); "Add <kind>" on every new object, a
    create opens the object's page, an edit returns to the list; fold
    summaries and "Attached:" lines follow your edits; client-side
    validation flags the field, opens its fold and switches to its tab;
    the Access card is "Request chain" and its order text matches the rail;
    the stream editor greys out access lists with path rules; the host
    editor's Advanced tab is "More".
  - Wizards: the name follows the first domain again after Back; a dirty
    wizard keeps its page when a leave prompt is declined; the setup wizard
    checks for unsaved edits first and hands off to the host wizard only on
    an instance with no host; Force SSL defaults on only when every domain
    is covered and follows the domain list; "Open the full editor instead"
    carries the draft; the Review leaves out the timestamps; wizards and
    editors apply one rule per field (wildcard proxies warn, HSTS needs
    Force SSL).
  - Dialogs: closed on navigation; Enter confirms only from the dialog's own
    controls; natural height on phones; one footer convention; toasts above
    the scrim; focus returns to the page title when the opener is gone.
  - Text: plurals through one helper, subtitles on one line, sentence-case
    chips and buttons, failure toasts named for the action, help popovers
    that add to the inline line instead of repeating it (a test keeps it
    so), the sidebar foot without "(none)".
  - Lists: the Overview counts hosts in maintenance apart and lists them
    under Needs attention; the hosts list sorts by Domain with the header
    marked, zone chips group by the primary domain's zone and hide exactly
    what they count, tags cap at three plus "+N"; Redirects and Parked
    Hosts lead with the domain, status, tags and last change, and Parked
    Hosts moved into the Hosts group; API Tokens shows the list first with
    "Add token" and Enable/Disable per row; upstream group cards show
    health; access log times carry seconds; per-list filter hints.
  - Phone and tablet: below 1000 px the hosts table drops Upstream and
    Updated, below 720 px it shows Domain and Status with no sideways
    scroll; the sidebar becomes a drawer below 800 px, the menu button
    toggles and the page behind it is inert.
  - Keyboard and screen readers: a "Skip to content" link, the title band
    inside the main landmark, the same focus ring on fold summaries and
    tabs, help popovers reachable by Tab with "Learn more" inside, the
    theme button showing its state as text, the masthead name with a
    tooltip.
  - Typography: 15 px base, no thin antialiasing, darker secondary text in
    light mode, secondary text half a step larger, no 11 px text.
- API and model: validation errors lead with the dotted path of the field
  they are about (`proxy host "app": upstream.port: ...`), cross-object
  conflicts name the field of the object being saved, and the store's
  "rejecting save:" wrapper is gone. Scripts that matched the old text need
  updating.

### Fixed

- Admin UI: a location's "(host default)" scheme saved `http` on an https
  host; the option is gone and a new row starts on the host's scheme.
- Admin UI: bulk actions reached hosts the filter had hidden; the selection
  now follows the filter and every bulk dialog lists the targets. Tag
  changes skip discovery-managed hosts and say so.
- Admin UI: a clone kept the source's labels (including the discovery
  ownership label, so the copy was deleted on the next reconcile) and its
  timestamps; stream clones kept the listen port.
- Admin UI: the fleet-wide maintenance banner linked to a control that does
  not exist.

### Security

- Admin UI: creating an object through any editor could silently replace an
  existing object of the same name with a plain upsert; recreating an API
  token raised the existing token's scopes and kept its secret. Every create
  is now create-only (`If-None-Match: *`) and a duplicate name is refused
  with a link to the existing object.
- Sign-in: an identity provider's error code from the SSO callback is logged,
  not echoed into the page, trimmed to the RFC 6749 charset and 64 bytes.
- Local sign-in lockout: the attempt is now counted before the credential is
  checked, so a burst of parallel guesses from one address cannot exceed the
  limit; a gate full of expired entries no longer keeps every new client
  locked out until a restart; IPv6 clients are keyed by /64. The callback
  clears the state cookie and drops the pending login on every failure path.
  The sign-in and TOTP pages send `Cache-Control: no-store`.

## [2.0.1] - 2026-10-19

### Changed

- Admin UI: the proxy host editor is five tabs in the title band (Routing,
  TLS, Access, Headers, Advanced), a dot on every tab that holds a
  non-default value, a rail (status, certificate, request chain in evaluation
  order, config file) and the object actions YAML, Clone and Delete in the
  band. The "Request flow" panel and the two-column card grid are gone; a
  validation error switches to the tab of the field it names.
- Admin UI: Clone left the list rows (proxy hosts, certificates and every
  card list). It lives on the object's page and asks for the copy's name
  first, checked against the names in use, before opening the editor on the
  copy.
- Admin UI: "YAML" on a proxy host shows the config file as the server writes
  it (a dry run of the stored object; nothing is written).

## [2.0.0] - 2026-10-18

### Added

- Admin UI: a first-time setup wizard. A fresh instance (no proxy host, no
  certificate) greets the first admin on the Overview with "Set up this
  instance": instance name, public URL of the panel and the proxies to trust
  for client addresses, a review, then the host wizard. Skippable per browser
  and always reachable from the account menu.
- Admin UI: a creation wizard for proxy hosts. "Add proxy host" opens four
  steps (Service, Certificate, Access, Review); every finished step summarizes
  what was chosen in the step list, the Review step shows the exact YAML the
  server would commit (through the new dry-run route) and "Import from YAML"
  fills the steps from a pasted document (through the new parse route),
  naming any field the wizard does not cover and offering the full editor
  for it. The full editor stays at `#/hosts/_new`. Pure vanilla JS, no new
  dependency.
- API: `PUT /api/{plural}/{name}?dryRun=1` (or `dryRun=true`) runs every check
  a real save runs and returns the YAML it would commit and the file path,
  without writing, committing, reloading or firing a webhook. A failing check
  is the same `400` as the real save, and an API-token dry run never mints a
  secret. The reply also says whether the name is already stored, and
  `If-None-Match: *` on any `PUT` makes it create-only (`409` on a stored
  name), which is what the creation wizard sends.
- API: `POST /api/{plural}/_parse` turns one YAML document
  (`Content-Type: application/yaml`) into that kind's object with the same
  decode rules as a `PUT`, and reports whether it passes validation without
  refusing an incomplete object. Nothing is persisted; the body is capped at
  1 MiB and excessive YAML aliasing is refused.

### Changed

- Admin UI: restyled on the PatternFly 4 design grammar (the system
  Authentik's admin uses): a dark masthead across the top with the instance
  name, a theme button and an account menu (who is signed in, API tokens,
  History, Log out), the sidebar beneath it with text-only groups and the
  version and config commit at its foot, a title band above the content that
  carries each page's title and one summary line (no page shows its title
  twice), flat square cards on a grey canvas, form controls with a darker
  bottom edge that turns primary on focus, outline status labels, underline
  tabs and inline alerts. Dark mode follows the same tokens on neutral greys.
  The primary colour is `#0066cc` (the previous brand blue did not meet AA on
  white). Fonts are now Red Hat Text, Display and Mono (OFL 1.1), vendored
  like before, one variable file per family; the Inter, Space Grotesk and
  JetBrains Mono files are no longer referenced.

### Fixed

- HA followers answer `PUT ...?dryRun=1` and `POST .../_parse` like the leader:
  neither writes, and a warm standby should preview exactly as the leader does.
- Ingress discovery truncates the annotation value it logs when the value is
  not `true` or `false`, as Docker discovery already did.
- Admin UI: on card views (identity providers, middlewares and the other
  generic object lists) the filter box was a fixed 360px wide, a few pixels
  wider than the card column under it. The toolbar now shares the card
  grid's columns, so the box ends exactly where the first card ends at any
  window width.
- Admin UI: text typed into a chip field (domains, allow-from networks,
  trusted proxies, scopes, tags) but not committed with Enter was silently
  left out of the save. It is now committed when the field loses focus and
  included in every save.
- Admin UI: saving a certificate dropped its display name, labels, tags and
  disabled flag, and rotating an API token dropped its display name, labels
  and tags. Both now carry them through. A location's middleware and
  access-list references are also kept when their list failed to load.
- Admin UI: a zone filter remembered from an earlier visit could hide every
  proxy host with no chip left to clear it. The filter now applies only while
  the zone chips are shown, and zones that no longer exist are forgotten.
- Admin UI: issuing or renewing a client certificate, migrating an access
  list's basic auth and generating a client CA no longer throw away unsaved
  edits on the page without asking.
- Admin UI: navigating quickly between pages could leave the previous page's
  content, or its "Reference list unavailable" banner, on the new page.
- Admin UI: clicking a field's label opened its help popover instead of
  focusing the field. Most field labels are now tied to their controls
  (screen readers announce them), and the "?" sits beside the label. On a
  collapsed section the "?" now appears once the section is opened.
- Admin UI: hints, column headers, section labels and every coloured text
  (links, warnings, error and status chips) are now at least 4.5:1 against
  their background in both themes; the light-theme off switch and keyboard
  focus ring are clearly visible.
- Admin UI: layout fixes - keyboard focus no longer squares off pill switches
  and round buttons; segmented pickers have rounded corners; the issued
  client certificates table no longer overflows its card; inline field rows
  keep the same 14px spacing as other fields; the Settings SSO provider list
  matches the other check lists; discovery upstream fields line up with the
  fields around them; the menu and row-arrow icons have a fixed size; banners,
  nested blocks and Integrations save bars share one style; long domains no
  longer break mid-label in list cards; long log paths are truncated with the
  full path on hover; toasts fit a phone screen; the page title lines up with
  the page content on wide screens and the topbar stays one line on a phone.
- Admin UI: proxy host and certificate rows, and object cards, can now be
  opened from the keyboard; sortable column headers keep their header
  semantics and announce the sort order; the off-screen navigation drawer on
  narrow screens is out of the tab order and closes on Escape; Settings tabs
  support the arrow keys; the current page, segmented pickers and zone chips
  expose their state to screen readers.
- Admin UI: Enter on a card's Clone or Delete button no longer also opens the
  object, and destructive confirm dialogs now open with Cancel focused.
- Admin UI: the hosts bulk-edit bar is greyed out for read-only users, not
  only on HA followers; refreshing or re-rendering the hosts, certificates,
  tokens, access logs and history pages keeps the read-only and maintenance
  banners and gating.
- Admin UI: the "config @" commit badge now updates after a restore or
  revert, and appears after the first write on a fresh install.
- Admin UI: deleting a certificate with unsaved edits no longer raises an
  "unsaved changes" prompt; the new-token card's border uses the accent
  colour; the certificate expiry sort keeps certificates without an expiry
  last in both directions; a failed DNS provider list now also disables the
  certificate editor's Save; the client certificate download is no longer
  cancelled in browsers that start it asynchronously.
- Admin UI: a webhook or notification secret that reads `***` (a redacted
  literal) is refused before saving, and the Settings page explains where to
  fix a refused literal secret it has no field for.

### Changed

- Docs accuracy and structure pass; neutralized wording in test fixtures and
  in failure-mode comments and docs. No behavior change.
- Admin UI: blocking validation messages are shown in the sticky banner at
  the top of the page, like a failed save, instead of a 7-second toast.
- Admin UI: every Integrations save bar is labelled "Save integrations",
  since each one saves every card on the page; all of them are disabled
  while a save is in flight.
- Admin UI: the middleware rate-limit card uses the same per-window /
  per-second form as the host and location rate limits, with free-form
  durations, so a middleware stored with `requestsPerSecond` keeps that form.
  A new rate-limit middleware now defaults to a 1m window (was 1s), as host
  and location rate limits already did.
- Admin UI: the stream, DNS provider, access list and middleware editors use
  the full page width instead of the left half; the Overview "Retry now"
  action, which only opened the certificate, is labelled "Open".
- Admin UI: domains, certificate names, upstreams and other names no longer
  break mid-word in tables and cards. They stay on one line and are cut off
  with "..." only when unusually long, with the full value on hover. Every
  Proxy Hosts row now has the same two lines: the domain, then the
  ingress/docker badge, source and tags.
- Admin UI: quieter lists. Timestamps and numbers are right-aligned, row
  buttons line up in one column, the certificate type and issuance method
  share one column, API tokens show three scopes plus a count (folded lists
  open with a tap or keypress on their "+N"), a commit author's email moves
  to a tooltip, discovery counters are only coloured when non-zero, and
  filter boxes use short placeholders with the full hint on hover.

### Security

- The post-login return path refuses every control byte, not only CR, LF and
  NUL: a TAB survived `http.Redirect` and browsers collapse `/\t/evil.com`
  into an off-site `//evil.com` redirect.
- `${FILE:...}` references can no longer read gpm's own credential files (the
  paths behind `GPM_LOCAL_ADMIN_PASSWORD_HASH_FILE`,
  `GPM_LOCAL_ADMIN_TOTP_SECRET_FILE` and `GPM_SSO_SIGNING_KEY_FILE`), by path
  or through a symlink, whichever secret root they sit under.
- mTLS: client-certificate revocation is checked on resumed TLS sessions too.
  The stdlib skips `VerifyPeerCertificate` on resumption and TLS 1.3 renews
  the ticket every time, so a certificate revoked after its first handshake
  could keep access by resuming; `VerifyConnection` now re-checks it.
- Restore counts and sizes every archive entry before deciding whether to keep
  it, so entries it skips can no longer carry unbounded data through the
  decompressor.

## [1.0.10] - 2026-09-26

### Fixed

- ACME `keyType` was documented and offered in the UI as accepting `rsa`, but
  the CSR path only ever issues ECDSA P-256 certificates; a config with
  `keyType: rsa` validated successfully and only failed at the next
  issue/renew attempt. `Validate()` now rejects an unsupported
  `acme.keyType` at config-write time, and the docs, OpenAPI enum, and UI
  placeholder (`EC256` -> `ecdsa`) were corrected to match.
- Corrected the `acme.email` hint and docs text, which still described Let's
  Encrypt using the address for expiry notices; Let's Encrypt stopped
  sending those in 2025, and the address is now used only for
  account/policy notices.

## [1.0.9] - 2026-09-24

### Security

- Alpine base image bumped from 3.24.1 to 3.24.2.

### Changed

- Dependencies: modernc.org/sqlite v1.58.0 -> v1.59.0.

## [1.0.8] - 2026-09-22

### Security

- Dependencies: golang.org/x/crypto v0.56.0 -> v0.57.0.

### Changed

- Dependencies: github.com/oschwald/maxminddb-golang/v2 v2.5.0 -> v2.6.0
  (GeoIP lookups).

## [1.0.7] - 2026-09-10

### Security

- Dependencies: github.com/go-jose/go-jose/v4 v4.1.4 -> v4.1.5,
  golang.org/x/oauth2 v0.36.0 -> v0.37.0.

## [1.0.6] - 2026-09-06

### Changed

- CI: added a weekly Trivy rescan (Monday cron) of the released image on
  GHCR, so CVEs disclosed after release surface without needing a code push.

## [1.0.5] - 2026-09-06

### Changed

- CI: release flow renamed from `main -> prod` to `dev -> main`. `dev` is the
  default working branch, `main` the protected release branch; the bot PR is
  now "Merge dev to main". Mechanics unchanged. Pushes to `dev` now also
  publish `:dev` and `:dev-<sha>` images.

## [1.0.4] - 2026-09-05

### Changed

- Dependencies: migrated from the archived `gopkg.in/yaml.v3` to the
  maintained `go.yaml.in/yaml/v3` fork (same API).

## [1.0.3] - 2026-09-05

### Fixed

- The sidebar wordmark uses the same fan-out glyph as the favicon; the two
  had diverged in 1.0.2.

## [1.0.2] - 2026-09-03

### Added

- The admin UI declares a favicon (`favicon.svg`: a two-way fan-out on the
  brand gradient tile), so browser tabs and bookmarks show the app icon
  instead of the generic page glyph.

### Changed

- Removed the unused `deploy/runbook-template.md` authoring scaffold.
- The Go toolchain is pinned once, in `.go-version`: CI reads it, `make
  bump-go VERSION=X.Y.Z` rewrites it together with both builder images (tag
  and digest), and a test fails when any of them drift or when the docs quote
  a language minimum other than go.mod's.

## [1.0.1] - 2026-09-02

### Changed

- Build on Go 1.27.1 (builder image and CI toolchain).
- Dependencies: go-oidc v3.21.0, golang.org/x/crypto v0.56.0,
  modernc.org/sqlite v1.58.0 (with its libc and memory modules).

## [1.0.0] - 2026-09-02

First public release.

### Added

- **Proxying.** SNI-based TLS termination with exact and wildcard certificate
  matching, HTTP/2 and WebSockets, HTTP-to-HTTPS redirect, path-scoped
  locations, upstream groups (failover, weighted round-robin,
  least-connections, sticky ip-hash) with active and passive health checks,
  redirect hosts, raw TCP/UDP streams with SNI routing, and parked hosts.
- **Certificates.** ACME issuance and renewal over HTTP-01 or DNS-01 against
  any CA, four named DNS providers plus RFC2136 and acme-dns solvers, custom
  PEM certificates, a fleet-wide TLS floor, and a built-in client CA with
  PKCS#12 client bundles and CRL revocation.
- **Access and auth.** Ordered allow/deny access lists with GeoIP, path and
  method scoping and remote CIDR feeds, all keyed on one derived client IP;
  OIDC, forward-auth, `auth_request`, client-certificate and basic auth as
  typed config; a composable middleware chain (rate limits, guards, rewrites,
  security headers, bouncer hooks, maintenance mode).
- **Automation.** Kubernetes Ingress and Docker label discovery with plan and
  reconcile, DNS record sync, and notifications to ntfy, Discord or a generic
  webhook.
- **Admin panel and API.** Git-backed per-object YAML config with history,
  a REST API with an OpenAPI description and scoped tokens, local login with
  optional TOTP, OIDC admin sign-in with group-to-role mapping, a read-only
  viewer role, Prometheus metrics, and an Overview that lists only what needs
  attention.

[Unreleased]: https://github.com/Rake-Pro/go-proxy-manager/compare/v2.5.0...HEAD
[2.5.0]: https://github.com/Rake-Pro/go-proxy-manager/compare/v2.4.0...v2.5.0
[2.4.0]: https://github.com/Rake-Pro/go-proxy-manager/compare/v2.3.0...v2.4.0
[2.3.0]: https://github.com/Rake-Pro/go-proxy-manager/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/Rake-Pro/go-proxy-manager/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/Rake-Pro/go-proxy-manager/compare/v2.0.1...v2.1.0
[2.0.1]: https://github.com/Rake-Pro/go-proxy-manager/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/Rake-Pro/go-proxy-manager/compare/v1.0.10...v2.0.0
[1.0.10]: https://github.com/Rake-Pro/go-proxy-manager/compare/v1.0.9...v1.0.10
[1.0.9]: https://github.com/Rake-Pro/go-proxy-manager/compare/v1.0.8...v1.0.9
[1.0.8]: https://github.com/Rake-Pro/go-proxy-manager/compare/v1.0.7...v1.0.8
[1.0.7]: https://github.com/Rake-Pro/go-proxy-manager/compare/v1.0.6...v1.0.7
[1.0.6]: https://github.com/Rake-Pro/go-proxy-manager/compare/v1.0.5...v1.0.6
[1.0.5]: https://github.com/Rake-Pro/go-proxy-manager/compare/v1.0.4...v1.0.5
[1.0.4]: https://github.com/Rake-Pro/go-proxy-manager/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/Rake-Pro/go-proxy-manager/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/Rake-Pro/go-proxy-manager/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/Rake-Pro/go-proxy-manager/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/Rake-Pro/go-proxy-manager/releases/tag/v1.0.0
