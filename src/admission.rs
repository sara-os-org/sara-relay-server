//! Who may listen on a mailbox. `open`: anyone (nothing is stored). `invite` (the default):
//! a new mailbox needs a one-time invite code from `sara-relay-server invite`; admitted
//! mailboxes are remembered as empty files `<state>/mailboxes/<hex>`. `closed`: only the
//! mailboxes already admitted.
//!
//! An invite is a file `<state>/invites/<sha256 of the code>` holding its expiry (Unix
//! seconds). Using it deletes the file, so a code works once even with several processes.

use sara_channel::{hex, relay::Refusal, Key};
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

    /// Admitted mailboxes: (hex id, admitted at).
    pub fn list(&self) -> io::Result<Vec<(String, u64)>> {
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
                let at = std::fs::read_to_string(entry.path())
                    .ok()
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0);
                out.push((name, at));
            }
        }
        out.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
        Ok(out)
    }

    /// Removes the one admitted mailbox whose id starts with `prefix` (at least 8 characters).
    pub fn revoke(&self, prefix: &str) -> io::Result<String> {
        let prefix = prefix.trim().to_ascii_lowercase();
        if prefix.len() < 8 {
            return Err(io::Error::other("give at least 8 characters of the id"));
        }
        let hits: Vec<String> = self
            .list()?
            .into_iter()
            .map(|(id, _)| id)
            .filter(|id| id.starts_with(&prefix))
            .collect();
        match hits.as_slice() {
            [one] => {
                std::fs::remove_file(self.mailboxes().join(one))?;
                Ok(one.clone())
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
        assert_eq!(list[0].0, hex(&m1));
        assert!(a.revoke("0101").is_err());
        assert_eq!(a.revoke(&hex(&m1)[..10]).unwrap(), hex(&m1));
        assert_eq!(a.check(&m1, None), Err(Refusal::InviteRequired));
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
