# Settings: request limits

Bound what one request to the `:80`/`:443` proxy listeners may look like, whoever sends it. Off until you set it.

| Key | Type | Default | Required | Description |
|-----|------|---------|----------|-------------|
| <span id="settings-request-limits"></span> `requestLimits` | RequestLimitsSettings | unset | no | Unset adds no limit to the request header limit (`-max-header-bytes`). |
| <span id="settings-request-limits-max-target-bytes"></span> `requestLimits.maxTargetBytes` | int | `0` (off) | no | Longest request target accepted, in bytes: path plus query string as the client sent it. A longer one gets `414 URI Too Long`. `0`, or `4096` to `1048576`. |

- **What is measured.** The request target on HTTP/1.1 (`/path?query`) and the `:path` on HTTP/2, before any decoding. The `Host` and the other headers do not count.
- **Order.** The `414` is answered before the per-client in-flight limit, routing, mTLS, maintenance and every middleware. No gate runs and no upstream is contacted.
- **Answer.** The plain status text, without an error page or `securityHeaders`: no host has been chosen yet.
- **Records.** One access log entry with `deny: uri-too-long`, and one count in `gpm_denials_total{reason="uri-too-long"}` and in analytics.
- **Header limit first.** The request line also counts against `-max-header-bytes` (default 64 KiB). A target too long for that limit gets `431` whatever this key says, so a value above it has no effect ([Environment variables](../../env-vars-and-flags.md)).
- **Floor of 4096.** A smaller value is refused when settings are saved: it would refuse ordinary URLs, and sign-in callbacks carry a code and a state that together can exceed 2 KiB.
- **Suggested value.** `8192`, about what common web servers accept for the request line.
- A change applies to the next request.

```yaml
requestLimits:
  maxTargetBytes: 8192
```
