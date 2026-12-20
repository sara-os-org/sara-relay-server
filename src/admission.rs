//! Who may listen on a mailbox. `open`: anyone (nothing is stored). `invite` (the default):
//! a new mailbox needs a one-time invite code from `sara-relay-server invite`; admitted
//! mailboxes are remembered as empty files `<state>/mailboxes/<hex>`. `closed`: only the
//! mailboxes already admitted.
//!
//! An invite is a file `<state>/invites/<sha256 of the code>` holding its expiry (Unix
//! seconds). Using it deletes the file, so a code works once even with several processes.
//!
//! A computer listens on more than one mailbox (the phone link and device sharing). Once one
//! is admitted with a code, the computer admits up to [`MAX_VOUCHED`] more with a voucher
//! ([`sara_channel::relay::voucher`]); their files read `<admitted at> by=<the one admitted
//! with the code>`, and removing that one removes them too.

use sara_channel::{
    hex, mailbox_of,
    relay::{parse_voucher, Refusal},
    Key,
};
use sha2::{Digest, Sha256};
use std::{
    io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Registration {
    Open,
    Invite,
    Closed,
}

impl std::str::FromStr for Registration {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim() {
            "open" => Ok(Registration::Open),
            "invite" => Ok(Registration::Invite),
            "closed" => Ok(Registration::Closed),
            other => Err(format!(
                "registration must be open, invite or closed, not '{other}'"
            )),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Admission {
    pub mode: Registration,
    pub state: PathBuf,
}

/// Mailboxes one admitted mailbox may vouch for (the other mailboxes of the same computer).
pub const MAX_VOUCHED: usize = 3;

/// An admitted mailbox: its hex id, when it was admitted and, if it came with a voucher, the
/// mailbox that vouched for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admitted {
    pub id: String,
    pub at: u64,
    pub by: Option<String>,
}

fn parse_admitted(id: String, text: &str) -> Admitted {
    let mut words = text.split_whitespace();
    let at = words.next().and_then(|w| w.parse().ok()).unwrap_or(0);
    let by = words
        .find_map(|w| w.strip_prefix("by="))
        .filter(|b| b.len() == 64 && b.bytes().all(|c| c.is_ascii_hexdigit()))
        .map(str::to_string);
    Admitted { id, at, by }
}

/// Characters of an invite code (Crockford base32: no I, L, O, U).
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Upper-cases, drops separators and reads O as 0 and I/L as 1, so `abcd-efgh`,
/// `ABCDEFGH` and a misread letter are the same code.
fn normalize(code: &str) -> String {
    code.chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect()
}

fn digest(code: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"sara-relay/v1/invite");
    h.update(normalize(code).as_bytes());
    hex(&h.finalize())
}

impl Admission {
    fn mailboxes(&self) -> PathBuf {
        self.state.join("mailboxes")
    }

    fn invites(&self) -> PathBuf {
        self.state.join("invites")
    }

    /// May a PC listen on `mailbox`? Consumes `invite` when it admits a new mailbox.
    pub fn check(&self, mailbox: &Key, invite: Option<&str>) -> Result<(), Refusal> {
        if self.mode == Registration::Open {
            return Ok(());
        }
        let known = self.mailboxes().join(hex(mailbox));
        if known.exists() {
            return Ok(());
        }
        if self.mode == Registration::Closed {
            return Err(Refusal::Closed);
        }
        let code = invite.ok_or(Refusal::InviteRequired)?;
        if let Some(parent) = parse_voucher(code) {
            return self.vouch(&known, &mailbox_of(&parent));
        }
        let file = self.invites().join(digest(code));
        let expires = std::fs::read_to_string(&file)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        // Whoever deletes the file first owns the invite.
        if std::fs::remove_file(&file).is_err() {
            return Err(Refusal::InviteInvalid);
        }
        match expires {
            Some(t) if t > now() => {}
            _ => return Err(Refusal::InviteInvalid),
        }
        write_new(&known, now().to_string().as_bytes()).map_err(|_| Refusal::Busy)?;
        Ok(())
    }

    /// Admits `known` (a new mailbox's file) on behalf of `parent`, an admitted mailbox. All
    /// the mailboxes of one computer hang off the one admitted with a code (its "root"; a
    /// vouched mailbox vouches on the root's behalf), and a root has at most [`MAX_VOUCHED`].
    fn vouch(&self, known: &Path, parent: &Key) -> Result<(), Refusal> {
        let parent = hex(parent);
        let text = std::fs::read_to_string(self.mailboxes().join(&parent))
            .map_err(|_| Refusal::InviteInvalid)?;
        let root = parse_admitted(parent.clone(), &text).by.unwrap_or(parent);
        if !self.mailboxes().join(&root).exists() {
            return Err(Refusal::InviteInvalid);
        }
        // Count and write under one lock, across threads and processes sharing the state
        // directory, so concurrent vouchers cannot pass the limit together.
        std::fs::create_dir_all(&self.state).map_err(|_| Refusal::Busy)?;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.state.join("vouch.lock"))
            .map_err(|_| Refusal::Busy)?;
        lock.lock().map_err(|_| Refusal::Busy)?;
        let vouched = self
            .list()
            .map_err(|_| Refusal::Busy)?
            .iter()
            .filter(|a| a.by.as_deref() == Some(root.as_str()))
            .count();
        if vouched >= MAX_VOUCHED {
            return Err(Refusal::InviteInvalid);
        }
        write_new(known, format!("{} by={root}", now()).as_bytes()).map_err(|_| Refusal::Busy)
    }

    /// Creates an invite code valid for `days` days and returns it (`XXXX-XXXX-XXXX-XXXX`).
    pub fn create_invite(&self, days: u64) -> io::Result<String> {
        let bytes: [u8; 10] =
            sara_channel::random().map_err(|e| io::Error::other(e.to_string()))?;
        // 80 bits as 16 base32 characters.
        let mut n = u128::from_be_bytes({
            let mut b = [0u8; 16];
            b[6..].copy_from_slice(&bytes);
            b
        });
        let mut code = String::new();
        for i in 0..16 {
            if i > 0 && i % 4 == 0 {
                code.push('-');
            }
            code.push(ALPHABET[(n & 31) as usize] as char);
            n >>= 5;
        }
        let expires = now() + days.max(1) * 86_400;
        write_new(
            &self.invites().join(digest(&code)),
            expires.to_string().as_bytes(),
        )?;
        Ok(code)
    }

    /// Admitted mailboxes, oldest first.
    pub fn list(&self) -> io::Result<Vec<Admitted>> {
        let mut out = Vec::new();
        let dir = match std::fs::read_dir(self.mailboxes()) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e),
        };
        for entry in dir {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
                let text = std::fs::read_to_string(entry.path()).unwrap_or_default();
                out.push(parse_admitted(name, &text));
            }
        }
        out.sort_by(|a, b| a.at.cmp(&b.at).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    /// Removes the one admitted mailbox whose id starts with `prefix` (at least 8 characters),
    /// and the mailboxes it vouched for. Returns the ids removed.
    pub fn revoke(&self, prefix: &str) -> io::Result<Vec<String>> {
        let prefix = prefix.trim().to_ascii_lowercase();
        if prefix.len() < 8 {
            return Err(io::Error::other("give at least 8 characters of the id"));
        }
        let all = self.list()?;
        let hits: Vec<&String> = all
            .iter()
            .map(|a| &a.id)
            .filter(|id| id.starts_with(&prefix))
            .collect();
        match hits.as_slice() {
            [one] => {
                let mut removed = vec![(*one).clone()];
                removed.extend(
                    all.iter()
                        .filter(|a| a.by.as_ref() == Some(*one))
                        .map(|a| a.id.clone()),
                );
                for id in &removed {
                    match std::fs::remove_file(self.mailboxes().join(id)) {
                        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                        _ => {}
                    }
                }
                Ok(removed)
            }
            [] => Err(io::Error::other("no mailbox has that id")),
            _ => Err(io::Error::other(
                "several mailboxes match; give more characters",
            )),
        }
    }

    /// Deletes expired invite files.
    pub fn prune(&self) {
        let Ok(dir) = std::fs::read_dir(self.invites()) else {
            return;
        };
        let now = now();
        for entry in dir.flatten() {
            let expired = std::fs::read_to_string(entry.path())
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .is_none_or(|t| t <= now);
            if expired {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

/// Writes a small file atomically (temporary file + rename) with mode 0640, creating the
/// directory (0750). When run as root (the admin commands under sudo), hands the file to
/// the owner of the state directory so the service can delete it.
fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = path.parent().ok_or_else(|| io::Error::other("no parent"))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(dir)?;
    let tmp = dir.join(format!(
        ".tmp-{}",
        hex(&sara_channel::random::<8>().map_err(|e| io::Error::other(e.to_string()))?)
    ));
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    give_to_state_owner(dir, &tmp);
    std::fs::rename(&tmp, path)
}

fn give_to_state_owner(dir: &Path, file: &Path) {
    use std::os::unix::fs::MetadataExt;
    // SAFETY-free: geteuid via /proc is enough here.
    let root = std::fs::metadata("/proc/self")
        .map(|m| m.uid() == 0)
        .unwrap_or(false);
    if !root {
        return;
    }
    let Some(state) = dir.parent() else { return };
    if let Ok(m) = std::fs::metadata(state) {
        let _ = std::os::unix::fs::chown(dir, Some(m.uid()), Some(m.gid()));
        let _ = std::os::unix::fs::chown(file, Some(m.uid()), Some(m.gid()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "sara-relay-test-{}",
            hex(&sara_channel::random::<8>().unwrap())
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn invite_admits_one_mailbox_once() {
        let a = Admission {
            mode: Registration::Invite,
            state: temp(),
        };
        let m1 = [1u8; 32];
        let m2 = [2u8; 32];
        assert_eq!(a.check(&m1, None), Err(Refusal::InviteRequired));
        let code = a.create_invite(7).unwrap();
        assert_eq!(code.len(), 19);
        assert_eq!(
            a.check(&m1, Some("WRONG-CODE")),
            Err(Refusal::InviteInvalid)
        );
        // Lower case and no dashes are the same code.
        let typed = code.replace('-', "").to_lowercase();
        assert_eq!(a.check(&m1, Some(&typed)), Ok(()));
        // Admitted: no invite needed again.
        assert_eq!(a.check(&m1, None), Ok(()));
        // Used up.
        assert_eq!(a.check(&m2, Some(&code)), Err(Refusal::InviteInvalid));
        let list = a.list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, hex(&m1));
        assert_eq!(list[0].by, None);
        assert!(a.revoke("0101").is_err());
        assert_eq!(a.revoke(&hex(&m1)[..10]).unwrap(), vec![hex(&m1)]);
        assert_eq!(a.check(&m1, None), Err(Refusal::InviteRequired));
        std::fs::remove_dir_all(&a.state).unwrap();
    }

    #[test]
    fn an_admitted_mailbox_vouches_for_its_siblings() {
        use sara_channel::relay::voucher;
        let a = Admission {
            mode: Registration::Invite,
            state: temp(),
        };
        let first: Key = sara_channel::random().unwrap();
        let stranger: Key = sara_channel::random().unwrap();
        let sibling = mailbox_of(&sara_channel::random::<32>().unwrap());
        // Nobody vouches for a mailbox that was never admitted.
        assert_eq!(
            a.check(&sibling, Some(&voucher(&stranger))),
            Err(Refusal::InviteInvalid)
        );
        let code = a.create_invite(7).unwrap();
        assert_eq!(a.check(&mailbox_of(&first), Some(&code)), Ok(()));
        assert_eq!(a.check(&sibling, Some(&voucher(&first))), Ok(()));
        assert_eq!(a.check(&sibling, None), Ok(()));
        // A vouched mailbox vouches on behalf of the first one (a new sharing mailbox after
        // a lost device, vouched by the phone link's), within the same limit.
        let sibling_secret: Key = sara_channel::random().unwrap();
        assert_eq!(
            a.check(&mailbox_of(&sibling_secret), Some(&voucher(&first))),
            Ok(())
        );
        let grandchild = mailbox_of(&sara_channel::random::<32>().unwrap());
        assert_eq!(
            a.check(&grandchild, Some(&voucher(&sibling_secret))),
            Ok(())
        );
        let first_id = hex(&mailbox_of(&first));
        assert!(a
            .list()
            .unwrap()
            .iter()
            .filter(|m| m.id != first_id)
            .all(|m| m.by.as_deref() == Some(first_id.as_str())));
        // At most MAX_VOUCHED for one computer.
        assert_eq!(
            a.check(&[8; 32], Some(&voucher(&first))),
            Err(Refusal::InviteInvalid)
        );
        assert_eq!(
            a.check(&[8; 32], Some(&voucher(&sibling_secret))),
            Err(Refusal::InviteInvalid)
        );
        assert_eq!(a.list().unwrap().len(), 1 + MAX_VOUCHED);
        // Removing the first removes the ones it vouched for.
        assert_eq!(a.revoke(&first_id[..12]).unwrap().len(), 4);
        assert!(a.list().unwrap().is_empty());
        // A closed relay admits nothing new, vouched or not.
        let closed = Admission {
            mode: Registration::Closed,
            state: a.state.clone(),
        };
        assert_eq!(
            closed.check(&sibling, Some(&voucher(&first))),
            Err(Refusal::Closed)
        );
        std::fs::remove_dir_all(&a.state).unwrap();
    }

    #[test]
    fn expired_invites_fail_and_are_pruned() {
        let a = Admission {
            mode: Registration::Invite,
            state: temp(),
        };
        let code = a.create_invite(1).unwrap();
        let file = a.invites().join(digest(&code));
        std::fs::write(&file, "1").unwrap();
        assert_eq!(a.check(&[3; 32], Some(&code)), Err(Refusal::InviteInvalid));
        let other = a.create_invite(1).unwrap();
        std::fs::write(a.invites().join(digest(&other)), "1").unwrap();
        a.prune();
        assert_eq!(std::fs::read_dir(a.invites()).unwrap().count(), 0);
        std::fs::remove_dir_all(&a.state).unwrap();
    }

    #[test]
    fn open_and_closed() {
        let state = temp();
        let open = Admission {
            mode: Registration::Open,
            state: state.clone(),
        };
        assert_eq!(open.check(&[1; 32], None), Ok(()));
        // Open mode stores nothing.
        assert!(open.list().unwrap().is_empty());
        let closed = Admission {
            mode: Registration::Closed,
            state: state.clone(),
        };
        assert_eq!(closed.check(&[1; 32], None), Err(Refusal::Closed));
        std::fs::remove_dir_all(&state).unwrap();
    }
}
