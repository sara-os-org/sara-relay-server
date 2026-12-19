//! End-to-end channel between a SaraOS computer ("PC") and a phone, carried by the relay.
//!
//! Everything here is sans-IO: callers move the returned byte strings over their own
//! WebSocket. The relay only ever sees ciphertext. See `PROTOCOL.md` at the repository root.
//!
//! - [`relay`]: the cleartext hello and notices spoken with the relay itself.
//! - [`Invite`]: what the PC shows as a QR code (relay address, mailbox, PC key, pairing secret).
//! - [`phone_pair`] / [`phone_session`] and [`pc_accept`]: the Noise handshakes
//!   (`IKpsk1` for pairing, `IK` for every later session). The PC pins the phone's static key
//!   at pairing and refuses any session from a key it has not pinned.
//! - [`Channel`]: ordered, authenticated transport with framing for messages over 64 KiB.
//! - [`push`]: notification tickets (a phone's notification token sealed to a gateway).
//!
//! Discard the WebSocket and all channel state on any error.

use sha2::{Digest, Sha256};
use snow::{Builder, HandshakeState, TransportState};

pub mod push;
pub mod relay;

pub type Key = [u8; 32];

/// Noise pattern for an ordinary session (phone knows the PC key; PC checks the phone key).
pub const SESSION_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
/// Noise pattern for pairing: as [`SESSION_PATTERN`] plus the one-time secret from the QR code.
pub const PAIR_PATTERN: &str = "Noise_IKpsk1_25519_ChaChaPoly_BLAKE2s";
/// Largest Noise transport message.
pub const MAX_RECORD: usize = 65535;
/// Payload bytes per record (Noise tag and our one framing byte taken off).
pub const RECORD_PAYLOAD: usize = MAX_RECORD - 16 - 1;
/// Largest application message [`Channel`] reassembles by default.
pub const DEFAULT_MAX_MESSAGE: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub enum Error {
    /// Handshake or decryption failed (wrong key, wrong pairing secret, tampering, replay).
    Noise(snow::Error),
    /// Bytes that do not follow this protocol.
    Malformed,
    /// A session from a phone key the PC has not pinned.
    UnknownDevice,
    /// A pairing attempt while the PC is not showing a pairing code.
    NotPairing,
    /// A message larger than the channel accepts.
    TooLarge,
    /// The operating system's random source failed.
    Random,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Noise(e) => write!(f, "noise: {e}"),
            Error::Malformed => f.write_str("malformed frame"),
            Error::UnknownDevice => f.write_str("device is not registered"),
            Error::NotPairing => f.write_str("not pairing"),
            Error::TooLarge => f.write_str("message too large"),
            Error::Random => f.write_str("random source failed"),
        }
    }
}

impl std::error::Error for Error {}

impl From<snow::Error> for Error {
    fn from(e: snow::Error) -> Self {
        Error::Noise(e)
    }
}

/// Fresh random bytes from the operating system.
pub fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| Error::Random)?;
    Ok(b)
}

/// The public mailbox address the relay routes on, derived from the PC's secret.
/// Only the holder of `secret` can listen on (or answer for) the mailbox.
pub fn mailbox_of(secret: &Key) -> Key {
    let mut h = Sha256::new();
    h.update(b"sara-relay/v1/mailbox");
    h.update(secret);
    h.finalize().into()
}

/// A Curve25519 static key pair. Keep `private` in the platform key store (phone) or a
/// private file (PC).
#[derive(Clone)]
pub struct Keypair {
    pub private: Key,
    pub public: Key,
}

impl std::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keypair")
            .field("public", &hex(&self.public))
            .finish_non_exhaustive()
    }
}

impl Keypair {
    pub fn generate() -> Result<Self, Error> {
        let k = Builder::new(SESSION_PATTERN.parse()?).generate_keypair()?;
        Ok(Keypair {
            private: k
                .private
                .as_slice()
                .try_into()
                .map_err(|_| Error::Malformed)?,
            public: k
                .public
                .as_slice()
                .try_into()
                .map_err(|_| Error::Malformed)?,
        })
    }

    /// The public key of a stored private key.
    pub fn from_private(private: Key) -> Self {
        let public = curve25519_dalek::MontgomeryPoint::mul_base_clamped(private).to_bytes();
        Keypair { private, public }
    }
}

/// Lower-case hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parses lower- or upper-case hexadecimal of exactly `N` bytes.
pub fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// Invite (QR code)

/// What the PC shows as a QR code while it waits for a phone to pair. Valid only while the PC
/// keeps the pairing window open (the PC forgets `secret` when it closes).
#[derive(Clone, PartialEq, Eq)]
pub struct Invite {
    /// `wss://` (or `ws://` for local tests) address of the relay the PC listens on.
    pub relay: String,
    pub mailbox: Key,
    /// The PC's static public key: the phone pins it.
    pub pc_key: Key,
    /// One-time pairing secret (Noise PSK). Proves the phone saw this QR code.
    pub secret: Key,
    /// The computer's name, shown on the phone before it connects.
    pub name: String,
}

impl std::fmt::Debug for Invite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Invite")
            .field("relay", &self.relay)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

const INVITE_PREFIX: &str = "sara://pair?";

impl Invite {
    /// `sara://pair?v=1&r=<relay>&m=<mailbox>&k=<pc key>&s=<secret>&n=<name>`
    /// (keys base64url without padding, text percent-encoded).
    pub fn to_uri(&self) -> String {
        format!(
            "{INVITE_PREFIX}v=1&r={}&m={}&k={}&s={}&n={}",
            pct_encode(&self.relay),
            b64(&self.mailbox),
            b64(&self.pc_key),
            b64(&self.secret),
            pct_encode(&self.name)
        )
    }

    pub fn parse(uri: &str) -> Result<Self, Error> {
        let query = uri.strip_prefix(INVITE_PREFIX).ok_or(Error::Malformed)?;
        let mut v = None;
        let (mut r, mut m, mut k, mut s, mut n) = (None, None, None, None, None);
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').ok_or(Error::Malformed)?;
            let slot = match key {
                "v" => &mut v,
                "r" => &mut r,
                "m" => &mut m,
                "k" => &mut k,
                "s" => &mut s,
                "n" => &mut n,
                _ => continue,
            };
            if slot.replace(value).is_some() {
                return Err(Error::Malformed);
            }
        }
        if v != Some("1") {
            return Err(Error::Malformed);
        }
        let key = |x: Option<&str>| -> Result<Key, Error> {
            unb64(x.ok_or(Error::Malformed)?).ok_or(Error::Malformed)
        };
        let relay = pct_decode(r.ok_or(Error::Malformed)?)?;
        if !(relay.starts_with("wss://") || relay.starts_with("ws://")) {
            return Err(Error::Malformed);
        }
        let name = pct_decode(n.unwrap_or(""))?;
        if name.chars().count() > 64 {
            return Err(Error::Malformed);
        }
        Ok(Invite {
            relay,
            mailbox: key(m)?,
            pc_key: key(k)?,
            secret: key(s)?,
            name,
        })
    }
}

fn pct_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn pct_decode(s: &str) -> Result<String, Error> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let h = s.get(i + 1..i + 3).ok_or(Error::Malformed)?;
                out.push(u8::from_str_radix(h, 16).map_err(|_| Error::Malformed)?);
                i += 3;
            }
            b'+' => return Err(Error::Malformed),
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| Error::Malformed)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url without padding.
pub fn b64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &b)| acc | (b as u32) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

/// Parses base64url without padding (canonical encodings only), any length.
pub fn unb64_vec(s: &str) -> Option<Vec<u8>> {
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4 + 2);
    for chunk in s.as_bytes().chunks(4) {
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            let v = B64.iter().position(|x| x == c)? as u32;
            n |= v << (18 - 6 * i);
        }
        for i in 0..chunk.len() - 1 {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    (b64(&out) == s).then_some(out)
}

/// Parses base64url without padding into exactly `N` bytes.
pub fn unb64<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != (N * 4).div_ceil(3) {
        return None;
    }
    let mut out = Vec::with_capacity(N + 2);
    for chunk in s.as_bytes().chunks(4) {
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            let v = B64.iter().position(|x| x == c)? as u32;
            n |= v << (18 - 6 * i);
        }
        for i in 0..chunk.len() - 1 {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    let arr: [u8; N] = out.try_into().ok()?;
    // Reject non-canonical encodings (stray low bits).
    (b64(&arr) == s).then_some(arr)
}

// ---------------------------------------------------------------------------------------------
// Handshakes

/// First byte of the phone's first frame after the relay pairs the sockets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Mode {
    Session = 1,
    Pair = 2,
}

fn prologue(mode: Mode, mailbox: &Key) -> Vec<u8> {
    let mut p = b"sara-remote/v1/".to_vec();
    p.push(mode as u8);
    p.extend_from_slice(mailbox);
    p
}

/// A six-digit code both screens show during pairing ("123 456"). Equal codes mean the two
/// devices completed the handshake with each other and nobody in between.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sas(pub u32);

impl std::fmt::Display for Sas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:03} {:03}", self.0 / 1000, self.0 % 1000)
    }
}

fn sas(hash: &[u8]) -> Sas {
    let mut h = Sha256::new();
    h.update(b"sara-remote/v1/sas");
    h.update(hash);
    let d: [u8; 32] = h.finalize().into();
    Sas(u32::from_be_bytes([d[0], d[1], d[2], d[3]]) % 1_000_000)
}

/// Phone side of a handshake in progress.
pub struct PhoneHandshake {
    state: HandshakeState,
    mode: Mode,
}

/// Starts pairing from a scanned [`Invite`]. `hello` (for example the phone's display name)
/// travels encrypted to the PC. Send the returned frame, then call [`PhoneHandshake::finish`].
pub fn phone_pair(
    phone_private: &Key,
    invite: &Invite,
    hello: &[u8],
) -> Result<(PhoneHandshake, Vec<u8>), Error> {
    let state = Builder::new(PAIR_PATTERN.parse()?)
        .local_private_key(phone_private)?
        .remote_public_key(&invite.pc_key)?
        .psk(1, &invite.secret)?
        .prologue(&prologue(Mode::Pair, &invite.mailbox))?
        .build_initiator()?;
    start(state, Mode::Pair, hello)
}

/// Starts an ordinary session with a PC this phone paired with.
pub fn phone_session(
    phone_private: &Key,
    pc_key: &Key,
    mailbox: &Key,
) -> Result<(PhoneHandshake, Vec<u8>), Error> {
    let state = Builder::new(SESSION_PATTERN.parse()?)
        .local_private_key(phone_private)?
        .remote_public_key(pc_key)?
        .prologue(&prologue(Mode::Session, mailbox))?
        .build_initiator()?;
    start(state, Mode::Session, &[])
}

fn start(
    mut state: HandshakeState,
    mode: Mode,
    payload: &[u8],
) -> Result<(PhoneHandshake, Vec<u8>), Error> {
    if payload.len() > 1024 {
        return Err(Error::TooLarge);
    }
    let mut frame = vec![0u8; 1 + 96 + payload.len() + 16];
    frame[0] = mode as u8;
    let n = state.write_message(payload, &mut frame[1..])?;
    frame.truncate(1 + n);
    Ok((PhoneHandshake { state, mode }, frame))
}

/// A finished handshake.
pub struct Established {
    pub channel: Channel,
    /// The other side's static public key.
    pub peer: Key,
    /// The pairing code (only for [`Mode::Pair`]).
    pub sas: Option<Sas>,
    /// What the other side put in its handshake message.
    pub payload: Vec<u8>,
}

impl PhoneHandshake {
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Reads the PC's reply frame.
    pub fn finish(mut self, reply: &[u8]) -> Result<Established, Error> {
        let mut payload = vec![0u8; reply.len()];
        let n = self.state.read_message(reply, &mut payload)?;
        payload.truncate(n);
        finish(self.state, self.mode, payload)
    }
}

fn finish(state: HandshakeState, mode: Mode, payload: Vec<u8>) -> Result<Established, Error> {
    if !state.is_handshake_finished() {
        return Err(Error::Malformed);
    }
    let peer: Key = state
        .get_remote_static()
        .and_then(|k| k.try_into().ok())
        .ok_or(Error::Malformed)?;
    let sas = (mode == Mode::Pair).then(|| sas(state.get_handshake_hash()));
    Ok(Established {
        channel: Channel::new(state.into_transport_mode()?),
        peer,
        sas,
        payload,
    })
}

/// What the PC needs to answer a phone's first frame.
pub struct PcAccept<'a> {
    pub pc_private: &'a Key,
    pub mailbox: &'a Key,
    /// The pairing secret of the QR code on screen, if the PC is showing one now.
    pub pairing: Option<&'a Key>,
    /// Whether a phone key is pinned (registered and not revoked).
    pub registered: &'a dyn Fn(&Key) -> bool,
    /// Sent encrypted in the PC's reply (for example the computer's name). Pairing only.
    pub reply: &'a [u8],
}

/// PC side: reads the phone's first frame and produces the reply frame to send.
/// For a session, the phone's key must be registered. For pairing, the caller shows
/// [`Established::sas`] and pins [`Established::peer`] only after the user confirms.
pub fn pc_accept(a: PcAccept<'_>, first: &[u8]) -> Result<(Established, Vec<u8>), Error> {
    let (&mode, msg) = first.split_first().ok_or(Error::Malformed)?;
    let mode = match mode {
        1 => Mode::Session,
        2 => Mode::Pair,
        _ => return Err(Error::Malformed),
    };
    let builder = match mode {
        Mode::Session => Builder::new(SESSION_PATTERN.parse()?),
        Mode::Pair => {
            let secret = a.pairing.ok_or(Error::NotPairing)?;
            Builder::new(PAIR_PATTERN.parse()?).psk(1, secret)?
        }
    };
    let mut state = builder
        .local_private_key(a.pc_private)?
        .prologue(&prologue(mode, a.mailbox))?
        .build_responder()?;
    let mut payload = vec![0u8; msg.len()];
    let n = state.read_message(msg, &mut payload)?;
    payload.truncate(n);
    let phone: Key = state
        .get_remote_static()
        .and_then(|k| k.try_into().ok())
        .ok_or(Error::Malformed)?;
    let reply_payload: &[u8] = match mode {
        Mode::Session => {
            if !(a.registered)(&phone) {
                return Err(Error::UnknownDevice);
            }
            &[]
        }
        Mode::Pair => a.reply,
    };
    if reply_payload.len() > 1024 {
        return Err(Error::TooLarge);
    }
    let mut reply = vec![0u8; 64 + reply_payload.len() + 16];
    let n = state.write_message(reply_payload, &mut reply)?;
    reply.truncate(n);
    let est = finish(state, mode, payload)?;
    Ok((est, reply))
}

// ---------------------------------------------------------------------------------------------
// Transport

/// An established, ordered channel. Each WebSocket binary message carries one record:
/// a Noise transport message whose plaintext is one flag byte (bit 0: more records follow
/// for this message) and up to [`RECORD_PAYLOAD`] bytes.
pub struct Channel {
    t: TransportState,
    partial: Vec<u8>,
    max: usize,
}

impl Channel {
    fn new(t: TransportState) -> Self {
        Channel {
            t,
            partial: Vec::new(),
            max: DEFAULT_MAX_MESSAGE,
        }
    }

    /// Changes the largest message [`Channel::open`] reassembles.
    pub fn set_max_message(&mut self, max: usize) {
        self.max = max;
    }

    /// Encrypts one application message into one or more records, in order.
    pub fn seal(&mut self, msg: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        if msg.len() > self.max {
            return Err(Error::TooLarge);
        }
        let mut out = Vec::with_capacity(msg.len() / RECORD_PAYLOAD + 1);
        let mut chunks = msg.chunks(RECORD_PAYLOAD).peekable();
        let mut plain = Vec::with_capacity(RECORD_PAYLOAD.min(msg.len()) + 1);
        loop {
            let chunk = chunks.next().unwrap_or(&[]);
            let more = chunks.peek().is_some();
            plain.clear();
            plain.push(u8::from(more));
            plain.extend_from_slice(chunk);
            let mut record = vec![0u8; plain.len() + 16];
            let n = self.t.write_message(&plain, &mut record)?;
            record.truncate(n);
            out.push(record);
            if !more {
                return Ok(out);
            }
        }
    }

    /// Decrypts one record. Returns a message once its last record arrives.
    pub fn open(&mut self, record: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        if record.len() > MAX_RECORD || record.len() < 17 {
            return Err(Error::Malformed);
        }
        let mut plain = vec![0u8; record.len()];
        let n = self.t.read_message(record, &mut plain)?;
        let (&flags, body) = plain[..n].split_first().ok_or(Error::Malformed)?;
        if flags > 1 {
            return Err(Error::Malformed);
        }
        if self.partial.len() + body.len() > self.max {
            return Err(Error::TooLarge);
        }
        self.partial.extend_from_slice(body);
        if flags == 1 {
            Ok(None)
        } else {
            Ok(Some(std::mem::take(&mut self.partial)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Pc {
        keys: Keypair,
        secret: Key,
        pinned: Vec<Key>,
    }

    impl Pc {
        fn new() -> Self {
            Pc {
                keys: Keypair::generate().unwrap(),
                secret: random().unwrap(),
                pinned: vec![],
            }
        }
        fn mailbox(&self) -> Key {
            mailbox_of(&self.secret)
        }
        fn invite(&self, secret: Key) -> Invite {
            Invite {
                relay: "wss://relay.example.com/".into(),
                mailbox: self.mailbox(),
                pc_key: self.keys.public,
                secret,
                name: "작업실 PC".into(),
            }
        }
        fn accept(
            &self,
            pairing: Option<&Key>,
            first: &[u8],
        ) -> Result<(Established, Vec<u8>), Error> {
            let pinned = self.pinned.clone();
            let registered = move |k: &Key| pinned.contains(k);
            pc_accept(
                PcAccept {
                    pc_private: &self.keys.private,
                    mailbox: &self.mailbox(),
                    pairing,
                    registered: &registered,
                    reply: "작업실 PC".as_bytes(),
                },
                first,
            )
        }
    }

    fn pair(pc: &mut Pc, phone: &Keypair) -> (Established, Established) {
        let qr: Key = random().unwrap();
        let invite = Invite::parse(&pc.invite(qr).to_uri()).unwrap();
        let (hs, first) = phone_pair(&phone.private, &invite, b"iPhone").unwrap();
        let (on_pc, reply) = pc.accept(Some(&qr), &first).unwrap();
        let on_phone = hs.finish(&reply).unwrap();
        pc.pinned.push(on_pc.peer);
        (on_pc, on_phone)
    }

    #[test]
    fn pairing_shows_the_same_code_and_pins_both_keys() {
        let mut pc = Pc::new();
        let phone = Keypair::generate().unwrap();
        let (on_pc, on_phone) = pair(&mut pc, &phone);
        assert_eq!(on_pc.sas, on_phone.sas);
        assert!(on_pc.sas.is_some());
        assert_eq!(on_pc.peer, phone.public);
        assert_eq!(on_phone.peer, pc.keys.public);
        assert_eq!(on_pc.payload, b"iPhone");
        assert_eq!(on_phone.payload, "작업실 PC".as_bytes());
        assert_eq!(on_pc.sas.unwrap().to_string().len(), 7);
    }

    #[test]
    fn pairing_needs_the_code_on_screen() {
        let pc = Pc::new();
        let phone = Keypair::generate().unwrap();
        let qr: Key = random().unwrap();
        let (_, first) = phone_pair(&phone.private, &pc.invite(qr), b"").unwrap();
        // Window closed.
        assert!(matches!(pc.accept(None, &first), Err(Error::NotPairing)));
        // Another code on screen (expired QR, or a guess).
        let other: Key = random().unwrap();
        assert!(matches!(
            pc.accept(Some(&other), &first),
            Err(Error::Noise(_))
        ));
    }

    #[test]
    fn sessions_only_from_pinned_phones() {
        let mut pc = Pc::new();
        let phone = Keypair::generate().unwrap();
        let stranger = Keypair::generate().unwrap();
        let (_, first) = phone_session(&phone.private, &pc.keys.public, &pc.mailbox()).unwrap();
        assert!(matches!(pc.accept(None, &first), Err(Error::UnknownDevice)));
        pair(&mut pc, &phone);
        let (hs, first) = phone_session(&phone.private, &pc.keys.public, &pc.mailbox()).unwrap();
        let (mut on_pc, reply) = pc.accept(None, &first).unwrap();
        let mut on_phone = hs.finish(&reply).unwrap();
        assert!(on_pc.sas.is_none());
        let r = on_phone.channel.seal(b"hello").unwrap();
        assert_eq!(on_pc.channel.open(&r[0]).unwrap().unwrap(), b"hello");
        // Revoked (or never paired) keys are refused even with a valid handshake.
        let (_, first) = phone_session(&stranger.private, &pc.keys.public, &pc.mailbox()).unwrap();
        assert!(matches!(pc.accept(None, &first), Err(Error::UnknownDevice)));
        pc.pinned.clear();
        let (_, first) = phone_session(&phone.private, &pc.keys.public, &pc.mailbox()).unwrap();
        assert!(matches!(pc.accept(None, &first), Err(Error::UnknownDevice)));
    }

    #[test]
    fn a_session_is_bound_to_the_mailbox_and_pc_key() {
        let mut pc = Pc::new();
        let phone = Keypair::generate().unwrap();
        pair(&mut pc, &phone);
        let wrong_mailbox: Key = random().unwrap();
        let (_, first) = phone_session(&phone.private, &pc.keys.public, &wrong_mailbox).unwrap();
        assert!(pc.accept(None, &first).is_err());
        let impostor = Keypair::generate().unwrap();
        let (_, first) = phone_session(&phone.private, &impostor.public, &pc.mailbox()).unwrap();
        assert!(pc.accept(None, &first).is_err());
    }

    #[test]
    fn large_messages_are_split_and_rejoined() {
        let mut pc = Pc::new();
        let phone = Keypair::generate().unwrap();
        let (mut a, mut b) = pair(&mut pc, &phone);
        let big: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
        let records = a.channel.seal(&big).unwrap();
        assert_eq!(records.len(), 4);
        assert!(records.iter().all(|r| r.len() <= MAX_RECORD));
        let mut got = None;
        for r in &records {
            got = b.channel.open(r).unwrap();
        }
        assert_eq!(got.unwrap(), big);
        // Empty message is one record.
        let r = b.channel.seal(&[]).unwrap();
        assert_eq!(a.channel.open(&r[0]).unwrap().unwrap(), b"");
        // Replay and reordering fail.
        let r = a.channel.seal(b"x").unwrap();
        b.channel.open(&r[0]).unwrap();
        assert!(b.channel.open(&r[0]).is_err());
    }

    #[test]
    fn size_limit() {
        let mut pc = Pc::new();
        let phone = Keypair::generate().unwrap();
        let (mut a, mut b) = pair(&mut pc, &phone);
        b.channel.set_max_message(100_000);
        let records = a.channel.seal(&vec![0u8; 200_000]).unwrap();
        assert!(b.channel.open(&records[0]).unwrap().is_none());
        assert!(matches!(b.channel.open(&records[1]), Err(Error::TooLarge)));
    }

    #[test]
    fn invite_round_trip_and_rejects() {
        let pc = Pc::new();
        let invite = pc.invite(random().unwrap());
        let uri = invite.to_uri();
        assert!(uri.starts_with("sara://pair?v=1&r=wss%3A%2F%2Frelay.example.com%2F&"));
        assert_eq!(Invite::parse(&uri).unwrap(), invite);
        assert!(Invite::parse(&uri.replace("v=1", "v=2")).is_err());
        assert!(Invite::parse(&uri.replace("r=wss", "r=http")).is_err());
        assert!(Invite::parse(&format!("{uri}&k=AAAA")).is_err());
        assert!(Invite::parse("https://example.com").is_err());
    }

    #[test]
    fn encodings() {
        for n in [0usize, 1, 2, 3, 31, 32] {
            let b: Vec<u8> = (0..n as u8).collect();
            let s = b64(&b);
            assert!(!s.contains('='));
        }
        let k: Key = random().unwrap();
        assert_eq!(unb64::<32>(&b64(&k)), Some(k));
        assert_eq!(unhex::<32>(&hex(&k)), Some(k));
        // Non-canonical last character.
        let mut s = b64(&k);
        let last = s.pop().unwrap();
        let alt = B64[B64.iter().position(|&c| c as char == last).unwrap() ^ 1] as char;
        s.push(alt);
        assert_eq!(unb64::<32>(&s), None);
        assert_eq!(
            pct_decode(&pct_encode("작업실 PC & 1")).unwrap(),
            "작업실 PC & 1"
        );
    }

    #[test]
    fn keypair_from_private() {
        let k = Keypair::generate().unwrap();
        assert_eq!(Keypair::from_private(k.private).public, k.public);
    }
}
