//! The cleartext part of the protocol, spoken between an endpoint and the relay
//! (`PROTOCOL.md`, "Relay"). After [`Notice::Paired`] the relay forwards binary messages
//! verbatim and this module is no longer involved.

use crate::{
    push::{Kind, Outcome, Reference, MAX_TICKET, REFERENCE_LEN},
    Key,
};

pub const VERSION: u8 = 1;
/// Length of a session id the relay hands out for one phone connection.
pub const SESSION_LEN: usize = 16;
pub type SessionId = [u8; SESSION_LEN];
/// Longest invite code accepted in a hello.
pub const MAX_INVITE: usize = 64;
/// How a voucher starts in a hello's invite field ([`voucher`]). Invite codes never hold `:`.
const VOUCHER: &str = "v:";

/// The invite field that admits another mailbox of the same computer: it proves that the
/// computer holds `secret`, the secret of a mailbox this relay already admitted (with an invite
/// code). SaraOS uses it so that one invite code covers both the phone link and device sharing.
/// The relay sees that secret anyway whenever the computer listens on it.
pub fn voucher(secret: &Key) -> String {
    format!("{VOUCHER}{}", crate::b64(secret))
}

/// The admitted mailbox's secret in a [`voucher`], or `None` for an ordinary invite code.
pub fn parse_voucher(invite: &str) -> Option<Key> {
    crate::unb64(invite.strip_prefix(VOUCHER)?)
}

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
    /// Computer: ask this relay's notification gateway to notify the phone whose `ticket`
    /// ([`crate::push`]) this is. The relay answers [`Notice::Pushed`] (or an error) and
    /// closes.
    Push {
        kind: Kind,
        reference: Reference,
        ticket: Vec<u8>,
    },
}

const LISTEN: u8 = 1;
const DIAL: u8 = 2;
const ANSWER: u8 = 3;
const DIAL_CODE: u8 = 4;
const PUSH: u8 = 5;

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
            Hello::Push {
                kind,
                reference,
                ticket,
            } => {
                b.push(PUSH);
                b.push(*kind as u8);
                b.extend_from_slice(reference);
                b.extend_from_slice(ticket);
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
            PUSH => {
                let (&kind, rest) = rest.split_first()?;
                let reference = rest.get(..REFERENCE_LEN)?.try_into().ok()?;
                let ticket = &rest[REFERENCE_LEN..];
                if ticket.is_empty() || ticket.len() > MAX_TICKET {
                    return None;
                }
                Some(Hello::Push {
                    kind: Kind::from_u8(kind)?,
                    reference,
                    ticket: ticket.to_vec(),
                })
            }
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
    /// This relay sends no notifications (no gateway configured).
    NoPush = 10,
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
            10 => NoPush,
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
    /// (to a [`Hello::Push`]) What became of the notification.
    Pushed(Outcome),
    Error(Refusal),
}

const READY: u8 = 0x01;
const PAIRED: u8 = 0x02;
const CODE: u8 = 0x03;
const PUSHED: u8 = 0x04;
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
            Notice::Pushed(o) => vec![PUSHED, *o as u8],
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
            [PUSHED, o] => Some(Notice::Pushed(Outcome::from_u8(*o)?)),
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
    fn vouchers() {
        let secret: Key = crate::random().unwrap();
        let v = voucher(&secret);
        assert!(v.len() <= MAX_INVITE);
        assert_eq!(parse_voucher(&v), Some(secret));
        assert_eq!(parse_voucher("ABCD-EFGH-JKMN-PQRS"), None);
        assert_eq!(parse_voucher("v:short"), None);
    }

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
            Hello::Push {
                kind: Kind::Approval,
                reference: [5; 16],
                ticket: vec![1, 2, 3],
            },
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
            Notice::Pushed(Outcome::Gone),
            Notice::Error(Refusal::Offline),
            Notice::Error(Refusal::NoPush),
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
        // A push needs a known kind, a whole reference and a ticket.
        assert_eq!(Hello::decode(&[1, 5, 1]), None);
        assert_eq!(
            Hello::decode(&[[1, 5, 1].as_slice(), &[0; 16]].concat()),
            None
        );
        assert_eq!(
            Hello::decode(&[[1, 5, 9].as_slice(), &[0; 17]].concat()),
            None
        );
        assert_eq!(
            Hello::decode(&[[1, 5, 1].as_slice(), &[0; 16], &[7; MAX_TICKET + 1]].concat()),
            None
        );
        assert_eq!(Notice::decode(&[PUSHED, 7]), None);
    }
}
