//! Application messages between the Sara phone app and a SaraOS computer. Each message is
//! one JSON document sent through a `sara_channel::Channel` (so the relay never sees it).
//!
//! The computer is the only source of truth: the conversation is SaraOS's own record
//! (`history.db` of the AI daemon), and the phone shows a copy of it. The phone sends
//! [`ToPc`]; the computer answers each [`Call`] with a [`ToPhone::Reply`] of the same `id` and,
//! while the phone [`Call::Watch`]es, pushes [`ToPhone::Update`]s on its own.
//!
//! Ordering and retries (`PROTOCOL.md`, "Conversation"):
//! - Entries have increasing ids. An entry that is still being written (a streaming answer)
//!   can arrive again with the same id and longer text: replace it.
//! - A [`Call::Send`] carries a request id the phone makes once per message and reuses on
//!   every retry. The computer runs a request id at most once and answers retries with
//!   [`ReceiptState::Duplicate`]. When the phone cannot tell whether a send arrived, it asks
//!   with [`Call::Check`] instead of sending again.

use serde::{Deserialize, Serialize};

/// Version of these messages. Raised only for changes old peers cannot ignore.
pub const PROTOCOL: u32 = 1;
/// Longest message text, in characters (the same as typing on the computer).
pub const MAX_TEXT_CHARS: usize = 16_000;
/// Most entries in one [`ReplyBody::Page`] or [`ToPhone::Update`].
pub const MAX_PAGE: u32 = 200;

/// Phone → computer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ToPc {
    /// First message on every session.
    Hello {
        app: String,
        protocol: u32,
    },
    Call {
        id: u32,
        call: Call,
    },
}

/// A request from the phone. Each gets exactly one [`ToPhone::Reply`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "c", rename_all = "snake_case")]
pub enum Call {
    /// → [`ReplyBody::Status`]
    Status,
    /// Work threads and projects. → [`ReplyBody::Threads`]
    Threads,
    /// Older entries of a thread (0 = the conversation with Sara), before entry `before`
    /// (0 = the newest). → [`ReplyBody::Page`]
    Page {
        thread: i64,
        before: i64,
        limit: u32,
    },
    /// Push [`ToPhone::Update`]s for `thread`: first everything after entry `after` (the
    /// newest the phone has; entries it holds that changed since are sent again), then
    /// changes as they happen. Replaces an earlier watch. `thread: None` stops. → `Done`
    Watch { thread: Option<i64>, after: i64 },
    /// A message to Sara, as if typed on the computer. While Sara is answering it joins the
    /// running turn, like a follow-up typed on the computer. → [`ReplyBody::Receipt`]
    Send { request: String, text: String },
    /// Did this request arrive? → [`ReplyBody::Receipt`]
    Check { request: String },
    /// Stop what Sara is doing (the running turn and its work). → `Done`
    Stop,
    /// → [`ReplyBody::Approvals`]
    Approvals,
    /// Allow or deny a pending approval. `digest` is [`Approval::digest`] as shown: if the
    /// request changed since, the answer is refused. → `Done`
    Answer {
        approval: i64,
        digest: String,
        allow: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        choices: Vec<(String, String)>,
    },
    /// Where to send notifications while the app is closed (`None`: stop). The phone sends
    /// it on every session (tokens change). → `Done`
    PushTarget { target: Option<PushTarget> },
    /// The text of a notification the phone was woken for, by the reference it carried.
    /// → [`ReplyBody::Notification`]
    Notification { reference: String },
}

/// A notification gateway and the phone's ticket for it (`PROTOCOL.md`, "Notifications").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushTarget {
    /// The gateway's address (`wss://…`), as built into the app.
    pub gateway: String,
    /// The phone's notification token sealed to the gateway's key, base64url. Only the gateway
    /// can open it.
    pub ticket: String,
}

/// What a notification stands for, read over the end-to-end channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notification {
    /// `done` (Sara finished what the phone asked) or `approval` (Sara waits for one).
    pub kind: String,
    /// 0: the conversation with Sara; otherwise the work thread.
    pub thread: i64,
    /// Short title, in the computer's language (the approval's title for `approval`).
    pub title: String,
    /// The start of Sara's answer for `done`; empty for `approval`.
    pub text: String,
    /// Unix seconds.
    pub at: i64,
}

/// Computer → phone.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ToPhone {
    /// Pairing only, before anything else: the user confirmed the code on the computer and
    /// the computer pinned this phone. (If the user declines, the computer just closes.)
    Paired,
    /// Answer to [`ToPc::Hello`].
    Welcome {
        /// The computer's name.
        pc: String,
        protocol: u32,
        /// Changes when the conversation record was replaced (cleared or restored): drop the
        /// copy and every cursor, and never resend old requests.
        generation: String,
    },
    Reply {
        id: u32,
        body: ReplyBody,
    },
    /// New or changed entries of the watched thread, in id order.
    Update {
        thread: i64,
        entries: Vec<Entry>,
        /// Sara is working on this thread now.
        working: bool,
    },
    /// Entries the phone holds for `thread` were removed on the computer (the user cleared
    /// the conversation or deleted a thread): drop the copy, read the latest page again and
    /// watch from there.
    Reset {
        thread: i64,
    },
    /// The approvals waiting for an answer changed: ask again with [`Call::Approvals`].
    ApprovalsChanged {
        pending: u32,
    },
    /// The user removed this phone on the computer. Forget the pairing.
    Revoked,
    /// The computer now uses another relay: keep the pairing (the mailbox and both keys stay
    /// the same), store `relay` in its place and connect there from now on. Arrives on any
    /// session, also before [`ToPhone::Welcome`] when the phone reached the computer on the
    /// relay it used before; the computer then closes. Only `wss://` (or `ws://` to the
    /// phone's own loopback, for tests) is valid; ignore anything else.
    Moved {
        relay: String,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "r", rename_all = "snake_case")]
pub enum ReplyBody {
    Done,
    Status(Status),
    Threads {
        threads: Vec<ThreadInfo>,
    },
    Page {
        entries: Vec<Entry>,
        more: bool,
    },
    Receipt(Receipt),
    Approvals {
        approvals: Vec<Approval>,
    },
    /// `None`: the computer does not know the reference (too old, or it restarted).
    Notification {
        notification: Option<Notification>,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The call does not make sense (bad id, empty text, unknown thread…).
    Invalid,
    /// The same request id came with different text.
    Conflict,
    /// The approval was already answered (here or on the other device) or expired.
    AlreadyAnswered,
    /// The approval changed since the phone showed it.
    Changed,
    /// This needs the computer itself (an administrator password, for example).
    OnComputer,
    /// Sara is not set up on the computer yet.
    NotSetUp,
    /// Remote connections were turned off on the computer.
    Disabled,
    /// Something failed on the computer. `message` says what (in the computer's language).
    Failed,
}

/// One line of the conversation record, as the computer shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: i64,
    /// Unix seconds.
    pub at: i64,
    /// `user`, `assistant`, `error`, or a step kind (`tool`, `approval`, `allowed`, …).
    pub kind: String,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Sara can answer (an AI is set up and reachable).
    pub ready: bool,
    /// Sara still needs to be set up on the computer.
    pub setup: bool,
    /// Sara is working (a turn is running).
    pub working: bool,
    /// The model name, as the computer shows it.
    pub model: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadInfo {
    pub id: i64,
    pub title: String,
    /// `working`, `waiting`, `done`, `failed`, …
    pub status: String,
    pub skill: String,
    pub created: i64,
    pub updated: i64,
    /// The thread that started this one.
    pub parent: Option<i64>,
    /// The project this thread coordinates, if it is a project: (slug, archived).
    pub project: Option<(String, bool)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub request: String,
    pub state: ReceiptState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptState {
    /// Taken now.
    Accepted,
    /// Taken earlier (this is a retry).
    Duplicate,
    /// The computer started taking it but cannot confirm it yet (it restarted meanwhile).
    /// Do not send it again; ask with [`Call::Check`] later.
    Pending,
    /// Never seen.
    Unknown,
}

/// An approval card, built by the computer from the real request (not from the AI's words,
/// except `reason` and `steps`, which say so on screen).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub id: i64,
    /// 0: the conversation with Sara; otherwise the work thread asking.
    pub thread: i64,
    /// Identifies this exact request; send it back with [`Call::Answer`].
    pub digest: String,
    /// `settings`, `shell`, `mail`, … (`saraos_ai_proto::approval::WriteCategory`)
    pub category: String,
    pub title: String,
    pub details: Vec<(String, String)>,
    pub code: Option<String>,
    /// The AI's own explanation (show it as such).
    pub reason: Option<String>,
    pub steps: Vec<String>,
    pub files: Vec<(String, String)>,
    pub choices: Vec<Choice>,
    pub irreversible: bool,
    pub tainted: bool,
    /// Can only be answered on the computer (it needs a password there).
    pub on_computer: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Choice {
    pub key: String,
    pub label: String,
    /// (value, label)
    pub options: Vec<(String, String)>,
    pub selected: String,
}

/// A request id: 16 random bytes as 32 lower-case hex characters.
pub fn valid_request_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl ToPc {
    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("serializable")
    }
    pub fn from_json(b: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(b)
    }
}

impl ToPhone {
    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("serializable")
    }
    pub fn from_json(b: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(b)
    }

    pub fn error(id: u32, code: ErrorCode, message: impl Into<String>) -> Self {
        ToPhone::Reply {
            id,
            body: ReplyBody::Error {
                code,
                message: message.into(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The JSON shape is the contract with the phone apps: changing it breaks them.
    #[test]
    fn json_shape_is_stable() {
        let send = ToPc::Call {
            id: 7,
            call: Call::Send {
                request: "00112233445566778899aabbccddeeff".into(),
                text: "테스트도".into(),
            },
        };
        assert_eq!(
            String::from_utf8(send.to_json()).unwrap(),
            r#"{"t":"call","id":7,"call":{"c":"send","request":"00112233445566778899aabbccddeeff","text":"테스트도"}}"#
        );
        let update = ToPhone::Update {
            thread: 0,
            entries: vec![Entry {
                id: 41,
                at: 1_797_206_400,
                kind: "assistant".into(),
                text: "진행".into(),
            }],
            working: true,
        };
        assert_eq!(
            String::from_utf8(update.to_json()).unwrap(),
            r#"{"t":"update","thread":0,"entries":[{"id":41,"at":1797206400,"kind":"assistant","text":"진행"}],"working":true}"#
        );
        let receipt = ToPhone::Reply {
            id: 7,
            body: ReplyBody::Receipt(Receipt {
                request: "00112233445566778899aabbccddeeff".into(),
                state: ReceiptState::Duplicate,
            }),
        };
        assert_eq!(
            String::from_utf8(receipt.to_json()).unwrap(),
            r#"{"t":"reply","id":7,"body":{"r":"receipt","request":"00112233445566778899aabbccddeeff","state":"duplicate"}}"#
        );
        assert_eq!(ToPhone::Paired.to_json(), br#"{"t":"paired"}"#);
        let note = ToPhone::Reply {
            id: 2,
            body: ReplyBody::Notification {
                notification: Some(Notification {
                    kind: "done".into(),
                    thread: 0,
                    title: "Sara".into(),
                    text: "끝".into(),
                    at: 1,
                }),
            },
        };
        assert_eq!(
            String::from_utf8(note.to_json()).unwrap(),
            r#"{"t":"reply","id":2,"body":{"r":"notification","notification":{"kind":"done","thread":0,"title":"Sara","text":"끝","at":1}}}"#
        );
        let target = ToPc::Call {
            id: 3,
            call: Call::PushTarget {
                target: Some(PushTarget {
                    gateway: "wss://g".into(),
                    ticket: "AQ".into(),
                }),
            },
        };
        assert_eq!(
            String::from_utf8(target.to_json()).unwrap(),
            r#"{"t":"call","id":3,"call":{"c":"push_target","target":{"gateway":"wss://g","ticket":"AQ"}}}"#
        );
        assert_eq!(
            String::from_utf8(ToPhone::error(1, ErrorCode::OnComputer, "x").to_json()).unwrap(),
            r#"{"t":"reply","id":1,"body":{"r":"error","code":"on_computer","message":"x"}}"#
        );
        assert_eq!(
            String::from_utf8(
                ToPhone::Moved {
                    relay: "wss://relay.example.com".into()
                }
                .to_json()
            )
            .unwrap(),
            r#"{"t":"moved","relay":"wss://relay.example.com"}"#
        );
    }

    #[test]
    fn round_trips() {
        let msgs = [
            ToPc::Hello {
                app: "sara-ios/0.1".into(),
                protocol: PROTOCOL,
            },
            ToPc::Call {
                id: 1,
                call: Call::Watch {
                    thread: Some(0),
                    after: 40,
                },
            },
            ToPc::Call {
                id: 2,
                call: Call::Answer {
                    approval: 3,
                    digest: "ab".into(),
                    allow: true,
                    choices: vec![("scope".into(), "window".into())],
                },
            },
            ToPc::Call {
                id: 3,
                call: Call::PushTarget { target: None },
            },
            ToPc::Call {
                id: 4,
                call: Call::PushTarget {
                    target: Some(PushTarget {
                        gateway: "wss://relay.sara-os.com".into(),
                        ticket: "AQ".into(),
                    }),
                },
            },
            ToPc::Call {
                id: 5,
                call: Call::Notification {
                    reference: "00112233445566778899aabbccddeeff".into(),
                },
            },
        ];
        for m in msgs {
            assert_eq!(ToPc::from_json(&m.to_json()).unwrap(), m);
        }
    }

    #[test]
    fn unknown_fields_are_ignored() {
        let m = ToPc::from_json(br#"{"t":"call","id":1,"call":{"c":"stop","later":true},"x":1}"#)
            .unwrap();
        assert_eq!(
            m,
            ToPc::Call {
                id: 1,
                call: Call::Stop
            }
        );
    }

    #[test]
    fn request_ids() {
        assert!(valid_request_id("00112233445566778899aabbccddeeff"));
        assert!(!valid_request_id("00112233445566778899AABBCCDDEEFF"));
        assert!(!valid_request_id("0011"));
    }
}
