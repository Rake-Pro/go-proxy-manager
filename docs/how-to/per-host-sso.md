# Gate a host with SSO

Put an identity provider in front of one proxied host, so the proxy listeners
refuse a request that carries no valid identity. This is separate from
[admin SSO](admin-oidc-sso.md), which governs the gpm panel itself.

## Prerequisites

- An [IdentityProvider](../reference/config/identity-provider.md) object, or the
  details to create one: an OIDC issuer URL and client credentials, the CIDRs of
  a trusted forward-auth proxy, or an outpost URL.
- The host already serves HTTPS with `tls.forceSSL: true`.
- For `oidc` mode, the ability to register `https://<domain>/__gpm/oidc/callback`
  as a redirect URI at the identity provider, once for every domain of the host.
- For `oidc` mode, browsers reach the host on port 443. The redirect URI gpm
  sends never carries a port, so a host published on another HTTPS port cannot
  complete the sign-in.

## Choosing a mode

| Mode | Identity comes from | Use it when |
|---|---|---|
| `oidc` | A browser redirect to the IdP; gpm is the relying party | gpm is the only thing in front of the app and you want a login page |
| `forward-auth` | Identity headers asserted by a trusted proxy | Something ahead of gpm already authenticated the user |
| `auth-request` | A subrequest to an identity outpost | You run an Authentik-style outpost that owns the sign-in flow |
| `client-cert` | The TLS handshake | Devices carry certificates: see [mTLS](mtls-client-certs.md) |
| `basic` | The middleware's own bcrypt hashes | A shared password is enough: see [Basic auth](basic-auth.md) |

Full field rules for every mode are in
[Middleware](../reference/config/middleware.md).

## Steps

1. **Create the identity provider:**

   ```yaml
   # config/identity-providers/authentik.yaml
   name: authentik
   type: oidc
   oidc:
     issuerURL: https://auth.example.com/application/o/gpm/
     clientID: gpm
     clientSecret: ${FILE:/run/secrets/oidc_secret}
   roleMapping:
     adminGroups: [proxy-admins]
     userGroups: [staff]
   ```

   - **Scopes.** gpm requests `openid profile email groups` unless
     [`oidc.scopes`](../reference/config/identity-provider.md#identity-provider-oidc-scopes)
     says otherwise. Set it when the IdP has no `groups` scope.
   - **Groups.** The group list is read from the ID token's `groups` claim
     (`roleMapping.groupsClaim` renames it).

2. **Register the callback URI** at the IdP:
   `https://<domain>/__gpm/oidc/callback`, once per domain of every gated
   host. One OIDC client can carry all of them.
3. **Gate the host.** For a single host, write the block inline:

   ```yaml
   # config/proxy-hosts/grafana.yaml
   auth:
     identityProvider: authentik
     mode: oidc
     requiredRoles: [admin, user]
   ```

   - **`requiredRoles` holds roles, not groups.** The roles are `admin` and
     `user`, matched exactly. The provider's `roleMapping` above turns the
     group `proxy-admins` into `admin` and `staff` into `user`.
   - **List every role that may pass.** `[admin, user]` admits both groups;
     `[user]` alone refuses a member of `proxy-admins`, who holds `admin`.
   - **No `requiredRoles`.** Any user the `roleMapping` gives a role passes. A
     user in none of the mapped groups is refused unless `defaultRole` is set.
   - **No `roleMapping` on the provider.** In `oidc` mode every signed-in
     user passes, and `requiredRoles` must stay empty. In `forward-auth` mode
     nobody passes without a `roleMapping`.
   - **An empty `roleMapping`.** `roleMapping: {}`, or one that sets only
     `groupsClaim`, gives nobody a role, so nobody passes in either mode. Leave
     the key out instead.

   For a policy shared by several hosts, create a middleware instead and
   reference it from each host's `middlewares`:

   ```yaml
   # config/middlewares/require-sso.yaml
   name: require-sso
   type: auth
   auth:
     identityProvider: authentik
     mode: oidc
     requiredRoles: [admin, user]
   ```

4. **Exempt a trusted network**, if wanted. `allowFrom` is accepted in
   `auth-request`, `client-cert` and `basic` modes only; it is refused in
   `oidc` and `forward-auth` mode, where the gate has no bypass to honour.
5. **Scope it to a path**, if only part of the host needs the gate, by putting
   the same block on a `locations` entry instead of the host. The redirect URI
   stays `https://<domain>/__gpm/oidc/callback`, outside the location, and gpm
   lets the location's gate answer it when all of these hold:
   - **No interactive gate on the host.** A host with its own `oidc` gate
     answers the callback itself, and a location can still add a stricter
     `requiredRoles` for the same provider. A host `auth-request` gate with a
     location `oidc` gate is not supported.
   - **No other location covers the callback path.** A `/` location does;
     put the gate on that location as well, or on the host.
   - **One `oidc` gate for all locations.** Locations of one host that use
     `oidc` reference the same middleware or carry equal blocks. Blocks with
     different `requiredRoles` or providers are two gates, and neither
     sign-in completes.
6. **Know how a session ends.**
   - **One hour.** The `__Host-gpm_sso` session cookie lasts one hour from
     sign-in and is not extended by use. The next request then goes through
     the IdP again, silently while the IdP session is alive.
   - **Per domain.** The cookie belongs to one domain, so each gated domain
     signs in on its own (again silently at the IdP).
   - **Sign-out.** `https://<domain>/__gpm/oidc/logout` signs one browser out
     ([Sign a user out](#sign-a-user-out)). Signing out at the IdP alone ends the
     IdP session, not a gpm session that is still running.
   - **Revoke all.** `POST /api/sso/revoke`, or the button under Settings,
     ends every per-host SSO session at once, copied cookies included.
   - **Signing key.** The key is created on first use at
     `<cert-dir>/sso_signing.key`. Set `GPM_SSO_SIGNING_KEY` only to supply
     your own, for example the same value on both nodes of an HA pair, or
     `GPM_SSO_SIGNING_KEY_FILE` to read it from a file such as a mounted
     secret. A non-empty file wins over `GPM_SSO_SIGNING_KEY`; an unreadable or
     empty file stops startup.

## Sign a user out

Link the application's "Sign out" to `/__gpm/oidc/logout`. The path is reserved on
every route where the callback is answered, and never reaches the application.

| Request | Answer |
|---|---|
| `GET`, with a session cookie | A page with a "Sign out" button. Nothing is ended yet |
| `GET`, without one | A "You are signed out" page |
| `POST` from this site (the button, or a form of the application) | Both gate cookies are cleared, then a redirect to the IdP's end-session endpoint, or the "You are signed out" page when the IdP publishes none or does not answer within 2 seconds |
| `POST` from another site, a sibling subdomain included | `403`, and the session stays |

- **At the IdP.** gpm reads `end_session_endpoint` from the IdP's discovery document and sends `client_id` and `post_logout_redirect_uri`. Register `https://<domain>/__gpm/oidc/logout` as a post-logout redirect URI for every domain of the host. There is no `id_token_hint`, because gpm does not keep the ID token, so an IdP may ask the user to confirm.
- **Without a session.** Signing out twice, or after the session expired, gives the same answer.

What it does not end:

| Still running | How to end it |
|---|---|
| A copy of the session cookie. The cookie is a signed token that gpm keeps no record of, so clearing it in one browser does not invalidate a copy | `POST /api/sso/revoke`, or its one-hour lifetime |
| The user's sessions on other gated domains and in other browsers | Sign out there; they need the IdP again within an hour |
| A WebSocket that is already open | It closes when the session it was opened with expires, or on revoke-all |
| The application's own session | The application's own sign-out |

## Verify

| Check | Expected |
|---|---|
| A fresh browser at `https://<host>/some/page?x=1` | Redirected to the IdP, then back to the same path and query, then the app |
| The same request with `curl` and no cookie | `302` to the IdP, not the app's response |
| The request the app receives | `X-Forwarded-User`, `X-Forwarded-Email` and `X-Forwarded-Groups` set by gpm, and no `__Host-gpm_sso` cookie |
| A user outside `requiredRoles` | `403` on the callback, rendered through the host's error page, and no session cookie |
| `https://<host>/__gpm/oidc/logout`, then the button | The IdP's sign-out, then "You are signed out"; the next page asks for a login |
| `GET /api/health` | No entry about `requiredRoles` or `roleMapping` under `configWarnings` |
| `GET /api/history` | One commit per object you created |

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `503` and "authentication not available" | The middleware could not be compiled, usually a dangling `identityProvider` | Fix the reference; the proxy listeners fail closed rather than serving the host open |
| The IdP shows an error about the redirect URI | The redirect URI registered at the IdP does not match `https://<domain>/__gpm/oidc/callback` exactly, or is missing for this domain | Register the exact URI for every domain of the host |
| The IdP answers `invalid_scope` | gpm asks for the `groups` scope by default and the IdP does not define it | Set `oidc.scopes` on the identity provider to the scopes the IdP offers |
| Everyone is denied with `403` | `requiredRoles` lists a group name; only `admin` and `user` are roles | Use the role the group maps to. The Overview shows a config warning naming the entry |
| Everyone is denied with `403` | `requiredRoles` is set and the provider has no `roleMapping` | Add a `roleMapping`, or remove `requiredRoles` |
| Everyone is denied with `403` | The groups claim is not in the ID token | gpm reads claims from the ID token; configure the IdP to include the groups claim there |
| One user is denied with `403` | The user is in none of the mapped groups and `roleMapping.defaultRole` is empty | Add the user to a mapped group, or set `defaultRole: user` |
| A page stops loading data after about an hour | The session expired; a background request is redirected to the IdP and the browser blocks that cross-origin answer | Reload the page; the sign-in is silent while the IdP session is alive |
| Everyone is denied with `403` on a `forward-auth` gate and the Overview shows `a forward-auth gate admits only a user with a role, but the roleMapping of identity provider "<idp>" gives no user a role, so every request is refused; ...` | A `forward-auth` gate admits only a user who holds a role, with or without `requiredRoles`, and the provider's `roleMapping` gives none | Map groups to roles on the provider (`roleMapping.adminGroups`, `userGroups` or `defaultRole`) |
| Everyone is denied with `403` on an `oidc` gate and the Overview shows `the roleMapping of identity provider "<idp>" is set but gives no user a role, so an oidc gate refuses every user; ...` | The provider has a `roleMapping` with no `adminGroups`, `userGroups` or `defaultRole` (for example `roleMapping: {}`) | Map groups to roles, or remove `roleMapping` to admit any signed-in user |
| Signing out ends on an IdP error about the redirect URI | `https://<domain>/__gpm/oidc/logout` is not registered as a post-logout redirect URI at the IdP. The gpm session is ended already | Register it for every domain of the host |
| After signing out, the next page signs in without asking | The IdP session is still alive: the IdP publishes no `end_session_endpoint`, or the user did not confirm there | Sign out at the IdP as well |
| `403` and "cross-site sign-out refused" | The `POST` to `/__gpm/oidc/logout` came from a page on another domain | Link to the path instead; the page there has the button |
| `503` on `/__gpm/oidc/callback` or `/__gpm/oidc/logout` while the rest of the host serves | A location's `oidc` gate cannot work: its client secret does not resolve, or its provider is not of type `oidc` | Fix the provider or the `mode` |
| Sign-in on a gated location ends on an application page for `/__gpm/oidc/callback` | The callback did not reach the gate: another location covers that path, the host carries an `auth-request` gate, or two locations use different `oidc` gates | See step 5 |
| A write is refused: `allowFrom` not permitted | `allowFrom` in `oidc` or `forward-auth` mode, including via an unset `mode` inheriting the provider type | Set `mode` explicitly, or move the network rule into an [access list](../reference/config/access-list.md) |
| Sessions end after an hour | The per-host SSO cookie has a 1-hour absolute TTL, not a sliding window | Expected. Re-auth is silent while the IdP session is valid |
