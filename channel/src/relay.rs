//! The cleartext part of the protocol, spoken between an endpoint and the relay
//! (`PROTOCOL.md`, "Relay"). After [`Notice::Paired`] the relay forwards binary messages
//! verbatim and this module is no longer involved.

use crate::Key;

pub const VERSION: u8 = 1;
/// Length of a session id the relay hands out for one phone connection.
pub const SESSION_LEN: usize = 16;
pub type SessionId = [u8; SESSION_LEN];
/// Longest invite code accepted in a hello.
pub const MAX_INVITE: usize = 64;

/// The first binary message on a new WebSocket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hello {
    /// PC, control connection: listen on the mailbox derived from `secret`.
    /// `invite` registers a new mailbox on relays that require an invitation.
    Listen { secret: Key, invite: Option<String> },
    /// Phone: reach the PC listening on `mailbox`.
    Dial { mailbox: Key },
    /// PC, data connection: take the phone connection announced as `session`.
    Answer { secret: Key, session: SessionId },
    /// Reach the listener that holds the short pairing `code` ([`Control::Claim`]), without
    /// knowing its mailbox.
    DialCode { code: u32 },
}

const LISTEN: u8 = 1;
const DIAL: u8 = 2;
const ANSWER: u8 = 3;
const DIAL_CODE: u8 = 4;

impl Hello {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![VERSION];
        match self {
            Hello::Listen { secret, invite } => {
                b.push(LISTEN);
                b.extend_from_slice(secret);
                let invite = invite.as_deref().unwrap_or("").as_bytes();
                let invite = &invite[..invite.len().min(MAX_INVITE)];
                b.push(invite.len() as u8);
                b.extend_from_slice(invite);
            }
            Hello::Dial { mailbox } => {
                b.push(DIAL);
                b.extend_from_slice(mailbox);
            }
            Hello::Answer { secret, session } => {
                b.push(ANSWER);
                b.extend_from_slice(secret);
                b.extend_from_slice(session);
            }
            Hello::DialCode { code } => {
                b.push(DIAL_CODE);
                b.extend_from_slice(&code.to_be_bytes());
            }
        }
        b
    }

    pub fn decode(b: &[u8]) -> Option<Hello> {
        let (&version, rest) = b.split_first()?;
        if version != VERSION {
            return None;
        }
        let (&role, rest) = rest.split_first()?;
        match role {
            LISTEN => {
                let secret: Key = rest.get(..32)?.try_into().ok()?;
                let (&n, invite) = rest[32..].split_first()?;
                if invite.len() != n as usize || invite.len() > MAX_INVITE {
                    return None;
                }
                let invite = std::str::from_utf8(invite).ok()?;
                Some(Hello::Listen {
                    secret,
                    invite: (!invite.is_empty()).then(|| invite.to_string()),
                })
            }
            DIAL if rest.len() == 32 => Some(Hello::Dial {
                mailbox: rest.try_into().ok()?,
            }),
            ANSWER if rest.len() == 32 + SESSION_LEN => Some(Hello::Answer {
                secret: rest[..32].try_into().ok()?,
                session: rest[32..].try_into().ok()?,
            }),
            DIAL_CODE if rest.len() == 4 => Some(Hello::DialCode {
                code: u32::from_be_bytes(rest.try_into().ok()?),
            }),
            _ => None,
        }
    }
}

/// Why the relay closed a connection. Sent as [`Notice::Error`] right before closing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Refusal {
    /// The hello did not follow the protocol (or came too late).
    BadHello = 1,
    /// This relay needs an invite code to register a new mailbox.
    InviteRequired = 2,
    /// The invite code is unknown, used or expired.
    InviteInvalid = 3,
    /// No PC is listening on that mailbox now.
    Offline = 4,
    /// Too many connections (on the relay or for this mailbox).
    Busy = 5,
    /// Another connection took over this mailbox (the PC reconnected).
    Replaced = 6,
    /// The PC did not answer in time.
    Timeout = 7,
    /// Too many attempts from this address. Try again later.
    RateLimited = 8,
    /// This relay does not register new mailboxes.
    Closed = 9,
}

impl Refusal {
    fn from_u8(b: u8) -> Option<Self> {
        use Refusal::*;
        Some(match b {
            1 => BadHello,
            2 => InviteRequired,
            3 => InviteInvalid,
            4 => Offline,
            5 => Busy,
            6 => Replaced,
            7 => Timeout,
            8 => RateLimited,
            9 => Closed,
            _ => return None,
        })
    }
}

/// A message from the relay before forwarding starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// The PC listens on its mailbox now.
    Ready,
    /// Both ends are connected. Every later binary message is the other end's.
    Paired,
    /// A phone dialled the mailbox: answer with a new connection and [`Hello::Answer`].
    Incoming(SessionId),
    /// (to a listener) The short pairing code it claimed with [`Control::Claim`].
    Code(u32),
    Error(Refusal),
}

const READY: u8 = 0x01;
const PAIRED: u8 = 0x02;
const CODE: u8 = 0x03;
const INCOMING: u8 = 0x10;
const ERROR: u8 = 0xEE;

impl Notice {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Notice::Ready => vec![READY],
            Notice::Paired => vec![PAIRED],
            Notice::Incoming(s) => {
                let mut b = vec![INCOMING];
                b.extend_from_slice(s);
                b
            }
            Notice::Code(c) => {
                let mut b = vec![CODE];
                b.extend_from_slice(&c.to_be_bytes());
                b
            }
            Notice::Error(r) => vec![ERROR, *r as u8],
        }
    }

    pub fn decode(b: &[u8]) -> Option<Notice> {
        match b {
            [READY] => Some(Notice::Ready),
            [PAIRED] => Some(Notice::Paired),
            [INCOMING, rest @ ..] if rest.len() == SESSION_LEN => {
                Some(Notice::Incoming(rest.try_into().ok()?))
            }
            [CODE, rest @ ..] if rest.len() == 4 => {
                Some(Notice::Code(u32::from_be_bytes(rest.try_into().ok()?)))
            }
            [ERROR, r] => Some(Notice::Error(Refusal::from_u8(*r)?)),
            _ => None,
        }
    }
}

/// A message from a listener to the relay on its control connection, after [`Notice::Ready`].
/// Relays older than this addition close the listener on any of these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    /// Hold a short pairing code that reaches this listener ([`Hello::DialCode`]). The relay
    /// answers [`Notice::Code`]; a new claim replaces the old one.
    Claim,
    /// Give the code back before it expires.
    Release,
}

const CLAIM: u8 = 0x20;
const RELEASE: u8 = 0x21;

impl Control {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Control::Claim => vec![CLAIM],
            Control::Release => vec![RELEASE],
        }
    }

    pub fn decode(b: &[u8]) -> Option<Control> {
        match b {
            [CLAIM] => Some(Control::Claim),
            [RELEASE] => Some(Control::Release),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        for h in [
            Hello::Listen {
                secret: [7; 32],
                invite: None,
            },
            Hello::Listen {
                secret: [7; 32],
                invite: Some("ABCD-EFGH".into()),
            },
            Hello::Dial { mailbox: [1; 32] },
            Hello::Answer {
                secret: [2; 32],
                session: [3; 16],
            },
            Hello::DialCode { code: 7 },
            Hello::DialCode { code: u32::MAX },
        ] {
            assert_eq!(Hello::decode(&h.encode()), Some(h));
        }
        assert_eq!(Hello::DialCode { code: 7 }.encode(), [1, 4, 0, 0, 0, 7]);
        for c in [Control::Claim, Control::Release] {
            assert_eq!(Control::decode(&c.encode()), Some(c));
        }
        for n in [
            Notice::Ready,
            Notice::Paired,
            Notice::Incoming([9; 16]),
            Notice::Code(42),
            Notice::Error(Refusal::Offline),
        ] {
            assert_eq!(Notice::decode(&n.encode()), Some(n));
        }
    }

    #[test]
    fn rejects() {
        assert_eq!(Hello::decode(&[]), None);
        assert_eq!(Hello::decode(&[2, 2]), None);
        let mut dial = Hello::Dial { mailbox: [1; 32] }.encode();
        dial.push(0);
        assert_eq!(Hello::decode(&dial), None);
        let mut listen = Hello::Listen {
            secret: [1; 32],
            invite: Some("AB".into()),
        }
        .encode();
        listen.push(b'C');
        assert_eq!(Hello::decode(&listen), None);
        assert_eq!(Notice::decode(&[ERROR, 200]), None);
        assert_eq!(Hello::decode(&[1, 4, 0, 0, 7]), None);
        assert_eq!(Notice::decode(&[CODE, 0, 7]), None);
        assert_eq!(Control::decode(&[CLAIM, 0]), None);
    }
}
