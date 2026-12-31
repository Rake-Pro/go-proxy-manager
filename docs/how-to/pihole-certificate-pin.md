# Connect DNS sync to a Pi-hole over pinned HTTPS

Send the Pi-hole application password over HTTPS instead of plain HTTP, by pinning the self-signed certificate the Pi-hole serves.

## Prerequisites

- [DNS sync](dns-sync.md) to a Pi-hole v6 that answers HTTPS, for example at `192.0.2.10:443`.
- `openssl` on a machine that can reach the Pi-hole.
- An `admin` session or token (`PUT /api/settings`), or write access to the config repo.
- Know what a pin checks before you rely on it:

| A pin checks | A pin does not check |
|---|---|
| That the SHA-256 of the leaf certificate the Pi-hole presents equals one of the pins, before the application password is sent | The issuer, the chain or any CA |
| | The certificate's names against the address in `url` |
| | The validity dates: an expired pinned certificate is still accepted |

## Steps

1. Read the fingerprint of the certificate the Pi-hole presents, from a network path you trust:

   ```sh
   openssl s_client -connect 192.0.2.10:443 </dev/null | openssl x509 -noout -fingerprint -sha256
   ```

   The output looks like `sha256 Fingerprint=3A:7F:0C:...:1D`. Copy the part after `=`. Better still, run `openssl x509` on the certificate file on the Pi-hole itself, so the value cannot come from a machine in the middle.
2. Set the `https` URL and the pin (any case, with or without `:`; gpm stores 64 lower-case hex characters):

   ```yaml
   # config/settings.yaml
   dnsSync:
     pihole:
       enabled: true
       url: https://192.0.2.10
       tls:
         pinnedCertSHA256:
           - 3A:7F:0C:55:91:DE:2B:48:6E:A1:C4:09:F3:8D:72:B6:5E:10:AA:C7:34:9B:E2:61:0F:D8:4C:93:27:B5:E8:1D
       appPassword: ${FILE:/run/secrets/pihole_app_password}
       apexTarget: edge.example.com
   ```

3. Save. The change applies from the next reconcile, which the save triggers.
4. Replace the application password on the Pi-hole if it was used over `http://` before, and update the secret.

## Verify

| Check | Expected |
|---|---|
| `GET /api/dns-sync/plan` | `pihole.ok` is `true` and `pihole.error` is absent |
| `GET /api/settings` | `dnsSync.pihole.tls.pinnedCertSHA256` holds the lower-case form of your pin |
| Logs after a reconcile | No `dnsSync.pihole.url is plain http on a non-loopback host` warning |

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Write refused: `dnsSync.pihole.tls.pinnedCertSHA256: a certificate pin needs an https url, got "http://192.0.2.10"` | A pin next to an `http://` URL | Set the `https://` URL, or remove `tls` |
| Write refused: `dnsSync.pihole.tls.pinnedCertSHA256[0]: "3A:7F" is not a SHA-256 fingerprint (want 64 hex characters, optionally as 32 ":"-separated bytes)` | Not a SHA-256 fingerprint; a SHA-1 one is 40 characters | Use `-sha256`, and copy only the part after `Fingerprint=` |
| Write refused: `dnsSync.pihole.tls.pinnedCertSHA256: at most 4 fingerprints, got 5` | More than four pins | Keep the current and the next certificate only |
| Sync status `error` contains `presented certificate sha256 <hex> does not match any pinned fingerprint` | The Pi-hole presents another certificate: it was regenerated or replaced, or something else answers at that address | Confirm on the Pi-hole itself that `<hex>` is its certificate before you pin it |
| Sync status `error` contains `tls: failed to verify certificate: x509: ...` | An `https://` URL with no pin, so the certificate is verified against the system roots | Add the pin |
| Sync status `error` contains `unexpected status 301` (or `302`, `307`, `308`) | The Pi-hole or a proxy in front of it redirects; gpm never follows a redirect, because the request carries the application password or the session id | Set `url` to the final address |
| Sync fails after the Pi-hole's certificate was renewed | Only the pinned certificates are accepted | Add the new fingerprint next to the old one before the change, then remove the old pin; on a Pi-hole that regenerates its certificate by itself, install one whose renewal you control |
