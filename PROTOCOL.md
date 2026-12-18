# Sara remote protocol, version 1

How the Sara phone app reaches a SaraOS computer. Three layers:

1. **Relay** (this server): matches a phone's connection with the computer and forwards
   bytes. Cleartext, but carries nothing the relay could use.
2. **Channel** (`channel/`, crate `sara-channel`): Noise handshakes between the two devices,
   end-to-end encryption, pairing by QR code.
3. **Messages** (`wire/`, crate `sara-remote-wire`): JSON inside the channel: the
   conversation, sending, stopping, approvals.

Nothing here needs the phone app's source. A third-party client that follows this document
and passes the tests in this repository works with SaraOS and any relay.

## Roles and keys

| Thing | Who has it | What it is |
|---|---|---|
| PC static key | the computer (private file, 0600) | Curve25519. The phone pins its public half at pairing. |
| Phone static key | the phone (iOS Keychain / Android Keystore) | Curve25519. The computer pins its public half at pairing. |
| Mailbox secret | the computer only | 32 random bytes. Proves to the relay that a connection is the computer. |
| Mailbox | the computer, paired phones, the relay | `SHA-256("sara-relay/v1/mailbox" ‖ secret)`. The address phones dial. |
| Pairing secret | the computer, briefly; the QR code | 32 random bytes, a Noise PSK. Valid while the QR code is on screen (the computer's choice, 2 minutes in SaraOS) and for one pairing. |

The relay sees mailboxes, session ids, connection times, sizes and IP addresses, and nothing
else. A mailbox gives no access to the computer: every session must complete a Noise
handshake with a phone key the computer has pinned.

## 1. Relay

WebSocket (RFC 6455), `wss://` in production. Binary messages only; a text message ends the
connection. Ping/Pong is answered by the relay. Limits: 64 KiB per message, 120 s without any
message (send a Ping every 30–60 s), 10 s to finish TLS, WebSocket and the hello.

The first binary message is a **hello**:

| Role | Bytes |
|---|---|
| Listen (computer, control) | `01 01` ‖ secret[32] ‖ n[1] ‖ invite[n] (n = 0 without an invite, ≤ 64) |
| Dial (phone) | `01 02` ‖ mailbox[32] |
| Answer (computer, data) | `01 03` ‖ secret[32] ‖ session[16] |
| Dial by code | `01 04` ‖ code[4] (big-endian) |

The relay sends **notices**:

| Notice | Bytes | Meaning |
|---|---|---|
| Ready | `01` | The computer listens on its mailbox. |
| Paired | `02` | Both ends are connected; from now on every binary message is the other end's, verbatim and in order. |
| Incoming | `10` ‖ session[16] | (to a listener) A phone dialled: open a new connection and send Answer with this session within 15 s. |
| Code | `03` ‖ code[4] | (to a listener) The pairing code it claimed (below). |
| Error | `EE` ‖ code[1] | Sent right before the relay closes. |

Error codes: `1` bad hello, `2` invite required, `3` invite invalid, `4` offline (no computer
listening), `5` busy, `6` replaced (the same computer listened again from another connection),
`7` timeout (the computer did not answer, or an Answer matched nothing), `8` rate limited,
`9` closed (the relay admits no new computers).

Flow: the computer keeps one Listen connection open. A phone Dials; the relay sends Incoming
to the listener; the computer opens a second connection with Answer; the relay sends Paired to
both and forwards. Each phone session uses its own pair of connections, so ending one never
disturbs another. At most 8 phone connections per mailbox; dials and hellos are rate-limited.

**Pairing codes.** A listener may send `20` (claim) on its control connection after Ready.
The relay answers Code with the smallest number no other listener holds, and from then on a
Dial by code with that number works like a Dial to the listener's mailbox. A code lasts
10 minutes and 3 dials, whichever ends first; claiming again replaces it, `21` (release) or
closing the listener ends it. A code that reaches nobody gets error `4` (offline). The
number only routes a dial: it proves nothing, so whatever runs over the paired connection
must authenticate the two ends itself (SaraOS device sharing runs SPAKE2 on the words that
go with the number). Any other message from a listener ends it, and relays from before
this addition end a listener that claims, so a client treats that as "no codes here".

**Admission** (relay setting): `open` admits any computer and stores nothing. `invite` (the
default) admits a computer the first time it Listens with a one-time invite code made by the
operator (`sara-relay-server invite`), then remembers its mailbox. `closed` admits only
mailboxes admitted before. Phones are never registered with the relay.

The relay keeps no queue: a message to an end that is gone is dropped, and the session ends.
It writes no request contents, addresses or ids to logs; its log has totals only.

## 2. Channel

After Paired, the phone sends the first message: one byte **mode** followed by a Noise
handshake message.

| Mode | Pattern | Prologue |
|---|---|---|
| `01` session | `Noise_IK_25519_ChaChaPoly_BLAKE2s` | `"sara-remote/v1/"` ‖ `01` ‖ mailbox |
| `02` pairing | `Noise_IKpsk1_25519_ChaChaPoly_BLAKE2s`, PSK = pairing secret | `"sara-remote/v1/"` ‖ `02` ‖ mailbox |

The phone is the initiator and knows the computer's static key (from the QR code). The
computer answers with the second handshake message.

- **Session**: the computer reads the phone's static key from the first message and refuses
  (closes) unless it is pinned and not revoked. Handshake payloads are empty.
- **Pairing**: refused unless the computer is showing a QR code (the PSK is checked on the
  first message, so a wrong or old code fails there). The phone's payload is its display
  name (UTF-8, ≤ 1024 bytes); the computer's is its own name. Both sides then show a
  six-digit code, `SHA-256("sara-remote/v1/sas" ‖ handshake hash)`, first 4 bytes big-endian
  mod 1 000 000, written `123 456`. The user checks that both screens match and confirms on
  the computer; only then does the computer pin the phone's key and send `Paired` (below).
  The phone pins the computer's key from the QR code.

Then both sides use the Noise transport. Each WebSocket message is one record: a Noise
transport message whose plaintext is a flag byte (`00` last record of the message, `01` more
records follow) and up to 65 518 bytes. A message may span records; receivers cap a message
at 4 MiB. Any decryption error, unknown flag or oversize ends the session. A new connection
always starts with a new handshake.

## 3. QR code

`sara://pair?v=1&r=<relay>&m=<mailbox>&k=<computer key>&s=<pairing secret>&n=<name>`

Keys are base64url without padding (43 characters); `r` (a `wss://` URL) and `n` are
percent-encoded UTF-8. Unknown parameters are ignored; repeated ones are an error.

## 4. Messages

Each channel message is one JSON object (`wire/src/lib.rs` has every type, and its tests
pin the exact shape).

1. Phone → `{"t":"hello","app":"…","protocol":1}`; computer → `{"t":"welcome","pc":"…",
   "protocol":1,"generation":"…"}`. During pairing the computer sends `{"t":"paired"}` first,
   once the user confirms (or closes if the user declines).
2. Phone → `{"t":"call","id":N,"call":{"c":"…",…}}`; computer → exactly one
   `{"t":"reply","id":N,"body":{"r":"…",…}}`.
3. Computer → `{"t":"update",…}` (watched thread), `{"t":"reset",…}`,
   `{"t":"approvals_changed",…}`, `{"t":"revoked"}` on its own.

Calls: `status`, `threads`, `page`, `watch`, `send`, `check`, `stop`, `approvals`, `answer`,
`push_token`.

### Conversation

The computer's conversation record is the only copy that counts. Entries have increasing
ids; the entry of an answer that is still streaming is sent again with the same id and
longer text (replace it). On every new session the phone reads the latest `page` (it
replaces what the phone shows) and then `watch`es from the newest id it got: every newer
entry, and recent entries that changed, follow, then live changes. If entries the phone
holds are removed on the computer (the user cleared the conversation), the computer sends
`reset` and the phone reads the page again. If `generation` changed, the phone drops
everything it holds for that computer, cursors included.

### Sending once

The phone makes a request id (16 random bytes, 32 lower-case hex) when the user sends a
message and keeps it for every retry. The computer writes the id to disk before it hands the
message to Sara and runs each id at most once:

- `accepted`: taken now. `duplicate`: taken before (a retry).
- `pending`: the computer was restarting between writing the id and confirming it. Do not
  send again; `check` later.
- `unknown`: never seen (only from `check`): it is safe to send with the same id.

A message sent while Sara is answering joins the running answer, as on the computer.

### Approvals

`approvals` lists the cards waiting, built by the computer from the real request. `answer`
names the card and the `digest` the phone showed; the computer refuses it if the card is gone
(`already_answered`, also when the other device answered first) or changed (`changed`).
Cards that need a password on the computer (`on_computer`) cannot be answered from the phone.
A message or a notification never stands in for an approval.

## Out of scope in version 1

Files and photos, voice, the Sara Box screen, several computers in one app, direct (LAN)
connections, and notification delivery (designed separately: the computer sends the
notification service only the kind and a random reference, never content).
