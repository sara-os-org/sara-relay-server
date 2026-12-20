//! Notifications while the phone app is closed (`PROTOCOL.md`, "Notifications").
//!
//! The phone seals its notification address (an APNs or FCM token) to the public key of a
//! notification gateway and hands the result, a **ticket**, to the computer. The computer
//! keeps the ticket and, when Sara finishes or waits for an approval, sends the gateway the
//! ticket, the kind of event and a random reference. Only the gateway can open the ticket, so
//! neither the computer nor a relay it uses ever holds the token, and the gateway needs to
//! store nothing: everything it needs comes with each request.
//!
//! Sealing is the one-way Noise pattern `N` (the phone knows the gateway's static key; a
//! fresh ephemeral key per ticket). A ticket is `01` ‖ key id[8] ‖ Noise message, where the
//! key id is the first 8 bytes of `SHA-256(gateway public key)`, so a gateway can rotate keys.

use crate::{Error, Key, Keypair};
use sha2::{Digest, Sha256};
use snow::Builder;

/// Noise pattern of a ticket.
pub const TICKET_PATTERN: &str = "Noise_N_25519_ChaChaPoly_BLAKE2s";
/// First byte of a ticket.
pub const TICKET_VERSION: u8 = 1;
/// Longest ticket (bytes, before base64url) a gateway or computer accepts.
pub const MAX_TICKET: usize = 4096;
/// Longest notification token sealed in a ticket.
pub const MAX_TOKEN: usize = 1024;
/// Length of the random reference sent with each notification.
pub const REFERENCE_LEN: usize = 16;
pub type Reference = [u8; REFERENCE_LEN];

/// Where the platform delivers notifications for one app installation.
#[derive(Clone, PartialEq, Eq)]
pub struct Destination {
    pub service: Service,
    /// The token the platform gave the app (APNs device token in hex, or FCM registration
    /// token).
    pub token: String,
    /// APNs only: a development build, registered with the APNs sandbox.
    pub sandbox: bool,
}

impl std::fmt::Debug for Destination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the token.
        f.debug_struct("Destination")
            .field("service", &self.service)
            .field("sandbox", &self.sandbox)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    /// Apple Push Notification service (iPhone, iPad).
    Apns,
    /// Firebase Cloud Messaging (Android).
    Fcm,
}

impl Service {
    pub fn as_str(self) -> &'static str {
        match self {
            Service::Apns => "apns",
            Service::Fcm => "fcm",
        }
    }
}

/// What happened on the computer. The only thing about the event the gateway, Apple and
/// Google learn.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Kind {
    /// Sara finished what the phone asked.
    Done = 1,
    /// Sara waits for an approval.
    Approval = 2,
}

impl Kind {
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(Kind::Done),
            2 => Some(Kind::Approval),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Done => "done",
            Kind::Approval => "approval",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "done" => Some(Kind::Done),
            "approval" => Some(Kind::Approval),
            _ => None,
        }
    }
}

/// The gateway's answer to a notification request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Outcome {
    /// Apple or Google took the notification.
    Sent = 0,
    /// The ticket can never be used again (the app was removed, the token expired, or the
    /// gateway no longer has the key): forget it. The phone sends a new one when it connects.
    Gone = 1,
    /// Apple, Google or the gateway failed for now: try again later.
    Later = 2,
}

impl Outcome {
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Outcome::Sent),
            1 => Some(Outcome::Gone),
            2 => Some(Outcome::Later),
            _ => None,
        }
    }
}

/// Identifies a gateway key inside a ticket.
pub fn key_id(public: &Key) -> [u8; 8] {
    let h = Sha256::digest(public);
    h[..8].try_into().expect("8 bytes")
}

fn prologue(public: &Key) -> Vec<u8> {
    let mut p = b"sara-push/v1/".to_vec();
    p.extend_from_slice(public);
    p
}

fn encode(d: &Destination) -> Vec<u8> {
    // service ‖ flags ‖ token (UTF-8, the rest)
    let mut b = vec![
        match d.service {
            Service::Apns => 1,
            Service::Fcm => 2,
        },
        u8::from(d.sandbox),
    ];
    b.extend_from_slice(d.token.as_bytes());
    b
}

fn decode(b: &[u8]) -> Option<Destination> {
    let [service, flags, token @ ..] = b else {
        return None;
    };
    let service = match service {
        1 => Service::Apns,
        2 => Service::Fcm,
        _ => return None,
    };
    if *flags > 1 || token.is_empty() || token.len() > MAX_TOKEN {
        return None;
    }
    let token = std::str::from_utf8(token).ok()?;
    // Tokens are printable ASCII (hex for APNs, base64-like for FCM); anything else would
    // end up in an HTTP path or JSON.
    if !token
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b':' | b'.'))
    {
        return None;
    }
    Some(Destination {
        service,
        token: token.into(),
        sandbox: *flags == 1,
    })
}

/// Phone: seals `d` for the gateway whose public key is `gateway`.
pub fn seal(gateway: &Key, d: &Destination) -> Result<Vec<u8>, Error> {
    if d.token.is_empty() || d.token.len() > MAX_TOKEN || decode(&encode(d)).is_none() {
        return Err(Error::Malformed);
    }
    let mut hs = Builder::new(TICKET_PATTERN.parse()?)
        .remote_public_key(gateway)?
        .prologue(&prologue(gateway))?
        .build_initiator()?;
    let mut msg = vec![0u8; 32 + 1026 + 16 + 8];
    let n = hs.write_message(&encode(d), &mut msg)?;
    let mut out = vec![TICKET_VERSION];
    out.extend_from_slice(&key_id(gateway));
    out.extend_from_slice(&msg[..n]);
    Ok(out)
}

/// Gateway: opens a ticket with whichever of `keys` it names. `None` for anything that is
/// not a valid ticket for these keys.
pub fn open(keys: &[Keypair], ticket: &[u8]) -> Option<Destination> {
    if ticket.len() > MAX_TICKET {
        return None;
    }
    let (&version, rest) = ticket.split_first()?;
    if version != TICKET_VERSION || rest.len() < 8 {
        return None;
    }
    let (id, msg) = rest.split_at(8);
    let key = keys.iter().find(|k| key_id(&k.public) == id)?;
    let mut hs = Builder::new(TICKET_PATTERN.parse().ok()?)
        .local_private_key(&key.private)
        .ok()?
        .prologue(&prologue(&key.public))
        .ok()?
        .build_responder()
        .ok()?;
    let mut out = vec![0u8; msg.len()];
    let n = hs.read_message(msg, &mut out).ok()?;
    decode(&out[..n])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apns() -> Destination {
        Destination {
            service: Service::Apns,
            token: "a1b2c3d4".repeat(8),
            sandbox: true,
        }
    }

    #[test]
    fn seal_and_open() {
        let gw = Keypair::generate().unwrap();
        let old = Keypair::generate().unwrap();
        let t = seal(&gw.public, &apns()).unwrap();
        assert_eq!(t[0], TICKET_VERSION);
        assert_eq!(open(&[old.clone(), gw.clone()], &t), Some(apns()));
        // Two tickets for the same token differ (fresh ephemeral key).
        assert_ne!(seal(&gw.public, &apns()).unwrap(), t);
        // Another gateway cannot open it.
        assert_eq!(open(&[old], &t), None);
        let fcm = Destination {
            service: Service::Fcm,
            token: "dGVzdA:APA91b-x_y.z".into(),
            sandbox: false,
        };
        assert_eq!(
            open(std::slice::from_ref(&gw), &seal(&gw.public, &fcm).unwrap()),
            Some(fcm)
        );
    }

    #[test]
    fn rejects_tampering_and_bad_tokens() {
        let gw = Keypair::generate().unwrap();
        let mut t = seal(&gw.public, &apns()).unwrap();
        let last = t.len() - 1;
        t[last] ^= 1;
        assert_eq!(open(std::slice::from_ref(&gw), &t), None);
        assert_eq!(open(std::slice::from_ref(&gw), &[]), None);
        // Tickets travel as base64url.
        let ok = seal(&gw.public, &apns()).unwrap();
        assert_eq!(crate::unb64_vec(&crate::b64(&ok)), Some(ok.clone()));
        assert_eq!(crate::unb64_vec("A"), None);
        assert_eq!(crate::unb64_vec("AB"), None); // stray low bits
        assert_eq!(crate::unb64_vec(""), Some(vec![]));
        assert_eq!(open(std::slice::from_ref(&gw), &[2; 60]), None);
        for token in ["", "a/b", "a b", "\"x\"", &"a".repeat(MAX_TOKEN + 1)] {
            let d = Destination {
                token: token.into(),
                ..apns()
            };
            assert!(seal(&gw.public, &d).is_err(), "{token:?}");
        }
        // The token never shows in debug output.
        assert!(!format!("{:?}", apns()).contains("a1b2"));
    }

    #[test]
    fn codes() {
        for k in [Kind::Done, Kind::Approval] {
            assert_eq!(Kind::from_u8(k as u8), Some(k));
            assert_eq!(Kind::parse(k.as_str()), Some(k));
        }
        for o in [Outcome::Sent, Outcome::Gone, Outcome::Later] {
            assert_eq!(Outcome::from_u8(o as u8), Some(o));
        }
        assert_eq!(Kind::from_u8(0), None);
        assert_eq!(Outcome::from_u8(9), None);
    }
}
