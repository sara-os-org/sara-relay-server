# Sara relay

English · [한국어](README.ko.md)

The relay lets the Sara phone app talk to Sara on your SaraOS computer from anywhere, without
port forwarding: both connect out to the relay, and the relay passes messages between them.
Messages are end-to-end encrypted between your phone and your computer, so the relay only
ever handles ciphertext. It stores no messages and keeps no logs of who connected.

SaraOS uses the official relay unless you choose your own. Run your own when you want the
connection to go only through a machine you control.

- One Rust binary, no database, no Docker.
- Linux x86_64 and arm64. SaraOS has it as the package `sara-relay-server`.
- Needs an address phones can reach over HTTPS (`wss://`), usually a domain.

How it works, byte by byte: [PROTOCOL.md](PROTOCOL.md).

## Install

### On SaraOS

```sh
sudo pacman -S sara-relay-server
sudo systemctl enable --now sara-relay-server
```

### On another Linux machine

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
   sudo systemctl enable --now sara-relay-server
   ```

## Make it reachable (HTTPS)

Phones connect from the internet, so the relay needs HTTPS. Pick one, in
`/etc/sara-relay-server/config`, then `sudo systemctl restart sara-relay-server`:

- **Automatic certificate.** Point your domain's DNS at this machine, open port 443, and set
  `SARA_RELAY_DOMAIN=relay.example.com` (optionally `SARA_RELAY_ACME_EMAIL`). The relay gets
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

2. On SaraOS: **Settings → AI → Mobile devices → Relay server**, enter
   `wss://relay.example.com` and the code. The computer is admitted for good; the code is
   used up. Phones need no code: they get the address when they scan the pairing QR code.

To let any computer use your relay, set `SARA_RELAY_REGISTRATION=open`. To stop admitting
new ones, `closed`.

## Manage

| Task | Command |
|---|---|
| List admitted computers | `sudo -u sara-relay sara-relay-server mailboxes` |
| Remove one | `sudo -u sara-relay sara-relay-server revoke <first 8+ characters of its id>`, then `sudo systemctl restart sara-relay-server` to cut a connection that is open now |
| Logs | `journalctl -u sara-relay-server` (start-up, errors and a totals line every 15 minutes) |
| Update | install the new binary, `sudo systemctl restart sara-relay-server`. Paired phones reconnect by themselves. |
| Uninstall | `sudo systemctl disable --now sara-relay-server`, remove the files above and `/var/lib/sara-relay-server` |

Removing a computer here only stops it from using this relay. Which phones may reach a
computer is decided on the computer (Settings → AI → Mobile devices), never by the relay.

## What the relay sees and keeps

- **Sees while connected:** IP addresses, connection times, message sizes, and the random
  mailbox and session ids that route messages. Addresses are held in memory for rate limits
  only.
- **Never sees:** messages, keys, your phone's identity, notification tokens.
- **Keeps on disk:** its settings, the ids of admitted computers (`invite`/`closed` modes),
  unused invite codes (hashed) and, with `SARA_RELAY_DOMAIN`, its certificate.
- **Logs:** totals only (connections, refusals, pairs).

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
