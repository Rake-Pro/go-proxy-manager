# Settings: admin authentication

Which identity providers may sign in to the admin panel, and the anti-lockout
rules that keep at least one login method usable.

| Field | Type | Notes |
|-------|------|-------|
| <span id="settings-admin-auth-providers"></span> `adminAuth.providers` | []string | Identity-provider names allowed to log into the admin panel. Only an `oidc` provider renders a sign-in button; a `forward-auth` or `auth-request` provider gates proxy hosts through an auth middleware and shows nothing here. An `oidc` provider that is not listed cannot start or complete a panel login (`/auth/login?idp=<name>` answers as for an unknown name). |
| <span id="settings-admin-auth-local-login-enabled"></span> `adminAuth.localLoginEnabled` | bool | Keep username/password login available (anti-lockout). Default true. It only grants access when `GPM_LOCAL_ADMIN_USER` and a bcrypt hash are also set: see [Environment variables and flags](../../env-vars-and-flags.md). |
| <span id="settings-admin-auth-sso-only"></span> `adminAuth.ssoOnly` | bool | Disable local login entirely, whatever `localLoginEnabled` says. Recovery from an SSO outage: [Break-glass recovery](#break-glass-recovery). |

**Brute-force lockout on local login.** Five failures from one client IP, or
twenty against one username from any clients, within 15 minutes lock that IP
or that username for the window with the same 429 page; a successful sign-in
clears both counters. Not configurable.

**Existing sessions follow the policy.** A panel session is refused on its
next request once the method it signed in with is no longer allowed: its
provider was removed from `providers` or deleted, or (for a password session)
local login was turned off or the local admin credential is no longer
configured. To end every session regardless, an admin calls
`POST /api/sessions/revoke`, which keeps only the caller's own.

## Anti-lockout rules

`localLoginEnabled: false` without `providers`, and `ssoOnly: true` without
`providers`, are never valid. With `ssoOnly: true` or `localLoginEnabled: false`
there is no password form, so at least one listed provider must be able to sign
someone in. A provider can when all of these hold:

| Condition | Why |
|---|---|
| It exists and its `type` is `oidc` | No other type gives a sign-in button |
| `externalBaseURL` is set | The sign-in redirect is built from it |
| Its `roleMapping` gives some user a role: `adminGroups`, `userGroups` or `defaultRole` | A user without a role is turned away. A user who only gets the `user` role signs in read-only |

Whether the issuer answers and the client secret resolves is not checked.

| Write | No listed provider can sign anyone in | One entry does not resolve, another works |
|---|---|---|
| Settings write | Refused (`400`) | Refused when the write adds the entry |
| Save, dry run, batch or delete of an identity provider | Refused (`400`; `DELETE` answers `409`) | Accepted, with a config warning |
| Revert, scoped revert, restore | Refused, and the working tree is rolled back | Accepted, with a config warning |
| Load, HA follower pull | Config warning | Config warning |

- **To retire the last working provider**, add another one or turn local sign-in
  on first.
- **A config already stored in the locked-out state** takes other writes, so it
  can be repaired
  ([Settings references stay intact](../../../concepts/config-model.md#settings-references-stay-intact)).

## Break-glass recovery

`ssoOnly: true` overrides `localLoginEnabled`: with both set to `true`, local
login stays off. Setting only `localLoginEnabled: true` during an
identity-provider outage therefore does not open the password form.

1. Edit the live `settings.yaml` in the config directory (`GPM_CONFIG_DIR`,
   default `/data/config`) and set **both** flags:

   ```yaml
   adminAuth:
     ssoOnly: false
     localLoginEnabled: true
   ```

2. Restart gpm. A hand edit of the config directory is read at start, not
   while running.
3. Sign in with `GPM_LOCAL_ADMIN_USER` and the break-glass password, and repair
   the identity provider or the settings that locked you out.
4. Restore the login settings. The config directory is a git repository and
   every save commits the whole working tree:
   - Nothing saved since the edit: discard it with
     `git -C /data/config checkout -- settings.yaml` (for Docker,
     `docker exec <container> git -C /data/config checkout -- settings.yaml`),
     then restart.
   - A change was saved since the edit: the edit was committed with it. Set
     **Require SSO for admins** and **Local sign-in** in Settings back to
     their values before the edit, and check **History** for the commit that
     carried it.
5. Confirm an SSO sign-in works, then rotate the break-glass password: write a
   new hash with `gpm hashpw` (see
   [Environment variables and flags](../../env-vars-and-flags.md#cli-subcommands))
   to the hash file, and restart.
