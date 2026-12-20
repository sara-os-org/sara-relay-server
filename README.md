# Sara relay

English · [한국어](README.ko.md)

The relay lets the Sara phone app talk to Sara on your SaraOS computer from anywhere, without
port forwarding: both connect out to the relay, and the relay passes messages between them.
Messages are end-to-end encrypted between your phone and your computer, so the relay only
ever handles ciphertext. It stores no messages and keeps no logs of who connected.

The phone app and hosted relay are in development. To run an independent relay, follow the
Linux installation steps below.

- One Rust binary, no database, no Docker.
- Linux x86_64 and arm64.
- Needs an address phones can reach over HTTPS (`wss://`), usually a domain.

How it works, byte by byte: [PROTOCOL.md](PROTOCOL.md).

## Install

1. Download `sara-relay-server-<arch>-linux.tar.gz` from the
   [latest release](https://github.com/sara-os-org/sara-relay-server/releases/latest).
2. Check that GitHub built it from this repository:
   `gh attestation verify sara-relay-server-x86_64-linux.tar.gz --repo sara-os-org/sara-relay-server`
3. Unpack it and install:

   ```sh
   tar -xzf sara-relay-server-x86_64-linux.tar.gz
   cd sara-relay-server-x86_64-linux
   sudo install -Dm755 sara-relay-server /usr/bin/sara-relay-server
   sudo install -Dm644 packaging/systemd/sara-relay-server.service /etc/systemd/system/sara-relay-server.service
   sudo install -Dm644 packaging/sysusers.d/sara-relay-server.conf /etc/sysusers.d/sara-relay-server.conf
   sudo install -Dm640 packaging/config /etc/sara-relay-server/config
   sudo systemd-sysusers
   sudo systemctl daemon-reload
   sudo systemctl enable --now sara-relay-server
   ```

## Make it reachable (HTTPS)

Phones connect from the internet, so the relay needs HTTPS. Pick one, in
`/etc/sara-relay-server/config`, then `sudo systemctl restart sara-relay-server`:

- **Automatic certificate.** Point your domain's DNS at this machine, open port 443, and set
  `SARA_RELAY_DOMAIN=relay.example.com` (optionally `SARA_RELAY_ACME_EMAIL`). Comment out the sample
  `SARA_RELAY_LISTEN=127.0.0.1:8765` line to let the relay listen on port 443. It gets
  and renews a Let's Encrypt certificate itself.
- **Your own certificate.** Set `SARA_RELAY_TLS_CERT`, `SARA_RELAY_TLS_KEY` and
  `SARA_RELAY_LISTEN=0.0.0.0:443`. After renewing, `sudo systemctl reload sara-relay-server`.
- **Behind a reverse proxy.** Keep `SARA_RELAY_LISTEN=127.0.0.1:8765`, set
  `SARA_RELAY_TRUSTED_PROXIES=127.0.0.1`, and forward WebSockets to it:
  [Caddy](packaging/examples/Caddyfile), [nginx](packaging/examples/nginx.conf). Turn the
  proxy's access log off: the relay keeps no addresses, and the proxy should not either.

The relay refuses to serve plain `ws://` on a public address.

## Connect your computer

By default the relay only accepts computers you invite.

1. On the relay machine, make a one-time code (valid 7 days, or `--days N`):

   ```sh
   sudo -u sara-relay sara-relay-server invite
   ```

2. On SaraOS: **Settings → AI → Mobile devices → Relay server** (the same setting is under
   **Settings → Device sharing**), enter `wss://relay.example.com` and the code. The computer
   is admitted for good, for both the phone link and device sharing; the code is used up.
   Phones need no code: they get the address when they scan the pairing QR code.

One code per computer. (SaraOS listens on two mailboxes, one for the phone link and one for
device sharing; the first one admitted vouches for the other, see `PROTOCOL.md`. Relays
up to 0.2.1 need a separate code for each.)

**Moving computers to this relay from another one.** Change the address on the computer;
paired phones and the user's other SaraOS computers follow by themselves, and people the
user shares with are asked whether to follow. Keep the old relay running for a while (30
days is enough) so that devices that were off at the time learn the new address there.

To let any computer use your relay, set `SARA_RELAY_REGISTRATION=open`. To stop admitting
new ones, `closed`.

## Notifications (optional)

A relay can also wake phones whose app is closed (`PROTOCOL.md`, "Notifications"). This needs
the credentials of the app you ship, so it is for the operator of an app: the official Sara app
uses the official gateway whichever relay a computer uses. A relay without these settings
answers "no notifications here" and works as before.

1. Make the ticket key and put its public key into your app:
   `sudo -u sara-relay sara-relay-server push-key` (writes `/var/lib/sara-relay-server/push.key`;
   back it up: tickets made for it stop working without it).
2. Copy the credentials to `/etc/sara-relay-server/` (owner `root`, group `sara-relay`, mode 0640)
   and add to `/etc/sara-relay-server/config`:

   ```sh
   # iPhone (APNs): the .p8 auth key from your Apple developer account
   SARA_PUSH_APNS_KEY=/etc/sara-relay-server/apns.p8
   SARA_PUSH_APNS_KEY_ID=ABC123DEFG
   SARA_PUSH_APNS_TEAM_ID=TEAM123456
   SARA_PUSH_APNS_TOPIC=com.example.sara
   # Android (FCM): a Firebase service account JSON with the Cloud Messaging role
   SARA_PUSH_FCM_CREDENTIALS=/etc/sara-relay-server/fcm.json
   ```

   Copy a file over and set its owner and mode in one step, for example
   `sudo install -o root -g sara-relay -m 0640 AuthKey_ABC123DEFG.p8 /etc/sara-relay-server/apns.p8`.
   One APNs key serves both development builds (sandbox) and store builds: the app says which
   in its ticket, so there is no sandbox setting. The Firebase project id is read from the JSON
   file. The app needs the gateway's address (`wss://` and this relay's domain) and the public
   key from step 1; with sara-mobile's core, pass both to `set_push`.

3. `sudo systemctl restart sara-relay-server`. The log says `notifications on (apns+fcm)` and
   the public key. To change keys, make a new one with `push-key /var/lib/sara-relay-server/push2.key`,
   set `SARA_PUSH_KEYS=/var/lib/sara-relay-server/push2.key,/var/lib/sara-relay-server/push.key`
   (current first), ship the app with the new key, and drop the old one later.

The gateway stores nothing: each request carries the sealed token, which it opens in memory,
sends to Apple or Google with only the kind of event and a random reference, and forgets.

## Manage

| Task | Command |
|---|---|
| List admitted computers | `sudo -u sara-relay sara-relay-server mailboxes` |
| Remove one | `sudo -u sara-relay sara-relay-server revoke <first 8+ characters of its id>` (its other mailboxes go with it), then `sudo systemctl restart sara-relay-server` to cut a connection that is open now |
| Logs | `journalctl -u sara-relay-server` (start-up, errors and a totals line every 15 minutes) |
| Notification key | `sudo -u sara-relay sara-relay-server push-key` prints the public key |
| Update | install the new binary, `sudo systemctl restart sara-relay-server`. Paired phones reconnect by themselves. |
| Uninstall | `sudo systemctl disable --now sara-relay-server`, remove the files above and `/var/lib/sara-relay-server` |

Removing a computer here only stops it from using this relay. Which phones may reach a
computer is decided on the computer (Settings → AI → Mobile devices), never by the relay.

## What the relay sees and keeps

- **Sees while connected:** IP addresses, connection times, message sizes, and the random
  mailbox and session ids that route messages. Rate limits use in-memory hashes with a new
  random key on each restart.
- **Never sees:** messages, keys, your phone's identity. A relay that is also a notification
  gateway opens a phone's notification token in memory while it sends one notification and
  keeps it nowhere; a relay without the gateway never sees tokens.
- **Keeps on disk:** its settings, the ids of admitted computers (`invite`/`closed` modes),
  unused invite codes (hashed) and, with `SARA_RELAY_DOMAIN`, its certificate.
- **Logs:** totals only (connections, refusals, pairs, notifications sent).
- **Gateway, on disk:** its ticket key and your APNs/FCM credentials.

## Develop

```sh
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all --check
cargo run -- serve            # ws://127.0.0.1:8765, invite mode, state in /var/lib/... (set SARA_RELAY_STATE_DIR)
```

Releases go through the "Release" button only (`.github/workflows/release.yml`).

## License

MIT. The Sara phone app is not part of this repository.
