//! The notification gateway (`PROTOCOL.md`, "Notifications"): opens a ticket a phone sealed
//! to this gateway and hands Apple (APNs) or Google (FCM) a notification without content.
//!
//! It stores nothing. The token exists in memory only while one request is sent; rate limits
//! keep salted hashes of tickets, like the other limits. On only when the operator gives it a
//! ticket key (`push-key`) and the credentials of at least one service.

use crate::limit::Limiter;
use ring::{
    rand::SystemRandom,
    signature::{self, EcdsaKeyPair, RsaKeyPair},
};
use rustls_pki_types::{pem::PemObject, PrivateKeyDer};
use sara_channel::{
    b64, hex,
    push::{self, Destination, Kind, Outcome, Reference, Service},
    relay::Refusal,
    unhex, Keypair,
};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex, Semaphore};

/// How long Apple and Google keep a notification for a phone that is off.
pub const EXPIRY: Duration = Duration::from_secs(3600);
/// Each request to Apple, Google or the Google token service.
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// Notifications sent at once (the rest wait their turn).
const IN_FLIGHT: usize = 64;
/// Apple wants a new provider token at most every 20 minutes and refuses one older than 60.
const APNS_TOKEN_LIFE: Duration = Duration::from_secs(40 * 60);

pub const APNS_PRODUCTION: &str = "https://api.push.apple.com";
pub const APNS_SANDBOX: &str = "https://api.sandbox.push.apple.com";
pub const FCM: &str = "https://fcm.googleapis.com";
const FCM_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";

pub struct Apns {
    key: EcdsaKeyPair,
    key_id: String,
    team_id: String,
    /// The app's bundle id.
    topic: String,
    production: String,
    sandbox: String,
    token: Mutex<Option<(String, Instant)>>,
}

pub struct Fcm {
    key: RsaKeyPair,
    client_email: String,
    token_uri: String,
    project: String,
    base: String,
    token: Mutex<Option<(String, Instant)>>,
}

/// Totals for the periodic log line.
#[derive(Default)]
pub struct Stats {
    pub sent: AtomicU64,
    pub gone: AtomicU64,
    pub failed: AtomicU64,
}

pub struct Gateway {
    keys: Vec<Keypair>,
    apns: Option<Apns>,
    fcm: Option<Fcm>,
    http: reqwest::Client,
    by_ticket: Limiter,
    slots: Arc<Semaphore>,
    rng: SystemRandom,
    pub stats: Stats,
}

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A ticket key file: the private key in hex, as `push-key` writes it.
pub fn read_key(path: &Path) -> Result<Keypair, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let private =
        unhex::<32>(text.trim()).ok_or_else(|| format!("{}: not a ticket key", path.display()))?;
    Ok(Keypair::from_private(private))
}

/// Makes `path` (0600) unless it exists, and returns its key.
pub fn create_key(path: &Path) -> Result<Keypair, String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if path.exists() {
        return read_key(path);
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let k = Keypair::generate().map_err(|e| e.to_string())?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(format!("{}\n", hex(&k.private)).as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(k)
}

fn pkcs8(pem: &str, what: &str) -> Result<Vec<u8>, String> {
    match PrivateKeyDer::from_pem_slice(pem.as_bytes()) {
        Ok(PrivateKeyDer::Pkcs8(k)) => Ok(k.secret_pkcs8_der().to_vec()),
        _ => Err(format!(
            "{what}: not a PKCS#8 private key (BEGIN PRIVATE KEY)"
        )),
    }
}

impl Apns {
    pub fn new(
        p8: &str,
        key_id: String,
        team_id: String,
        topic: String,
        production: String,
        sandbox: String,
    ) -> Result<Self, String> {
        let der = pkcs8(p8, "APNs key")?;
        let key = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &der,
            &SystemRandom::new(),
        )
        .map_err(|_| "APNs key: not a P-256 key (the .p8 file from Apple)".to_string())?;
        Ok(Apns {
            key,
            key_id,
            team_id,
            topic,
            production,
            sandbox,
            token: Mutex::default(),
        })
    }
}

impl Fcm {
    /// `credentials`: the service account JSON file from the Firebase console.
    pub fn new(credentials: &str, base: String) -> Result<Self, String> {
        let v: Value =
            serde_json::from_str(credentials).map_err(|e| format!("FCM credentials: {e}"))?;
        let field = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("FCM credentials: no {k}"))
        };
        let der = pkcs8(&field("private_key")?, "FCM credentials private_key")?;
        let key = RsaKeyPair::from_pkcs8(&der)
            .map_err(|e| format!("FCM credentials private_key: {e}"))?;
        Ok(Fcm {
            key,
            client_email: field("client_email")?,
            token_uri: field("token_uri")
                .unwrap_or_else(|_| "https://oauth2.googleapis.com/token".into()),
            project: field("project_id")?,
            base,
            token: Mutex::default(),
        })
    }
}

fn jwt(
    header: Value,
    claims: Value,
    sign: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Option<String> {
    let input = format!(
        "{}.{}",
        b64(header.to_string().as_bytes()),
        b64(claims.to_string().as_bytes())
    );
    let sig = sign(input.as_bytes())?;
    Some(format!("{input}.{}", b64(&sig)))
}

/// What one HTTP attempt came to.
enum Try {
    Done(Outcome),
    /// The credentials were refused: make a new access token and try once more.
    Reauth,
}

impl Gateway {
    /// From the environment (`--help`). `Ok(None)`: no gateway on this relay.
    pub fn from_env(state: &Path) -> Result<Option<Self>, String> {
        let key_files: Vec<PathBuf> = match env("SARA_PUSH_KEYS") {
            Some(v) => v
                .split([',', ' '])
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect(),
            None => {
                let p = state.join("push.key");
                if p.exists() {
                    vec![p]
                } else {
                    vec![]
                }
            }
        };
        let apns_vars = [
            "SARA_PUSH_APNS_KEY",
            "SARA_PUSH_APNS_KEY_ID",
            "SARA_PUSH_APNS_TEAM_ID",
            "SARA_PUSH_APNS_TOPIC",
        ]
        .map(env);
        let apns = match apns_vars {
            [None, None, None, None] => None,
            [Some(file), Some(key_id), Some(team_id), Some(topic)] => {
                let p8 = std::fs::read_to_string(&file).map_err(|e| format!("{file}: {e}"))?;
                Some(Apns::new(
                    &p8,
                    key_id,
                    team_id,
                    topic,
                    env("SARA_PUSH_APNS_URL").unwrap_or_else(|| APNS_PRODUCTION.into()),
                    env("SARA_PUSH_APNS_SANDBOX_URL").unwrap_or_else(|| APNS_SANDBOX.into()),
                )?)
            }
            _ => {
                return Err(
                    "APNs needs all of SARA_PUSH_APNS_KEY, SARA_PUSH_APNS_KEY_ID, \
                            SARA_PUSH_APNS_TEAM_ID and SARA_PUSH_APNS_TOPIC"
                        .into(),
                )
            }
        };
        let fcm = match env("SARA_PUSH_FCM_CREDENTIALS") {
            None => None,
            Some(file) => {
                let json = std::fs::read_to_string(&file).map_err(|e| format!("{file}: {e}"))?;
                Some(Fcm::new(
                    &json,
                    env("SARA_PUSH_FCM_URL").unwrap_or_else(|| FCM.into()),
                )?)
            }
        };
        if apns.is_none() && fcm.is_none() {
            if !key_files.is_empty() {
                eprintln!("notifications off: a ticket key but no APNs or FCM credentials");
            }
            return Ok(None);
        }
        if key_files.is_empty() {
            return Err("APNs or FCM credentials but no ticket key: run \
                        `sara-relay-server push-key` (or set SARA_PUSH_KEYS)"
                .into());
        }
        let keys = key_files
            .iter()
            .map(|p| read_key(p))
            .collect::<Result<Vec<_>, _>>()?;
        Gateway::new(keys, apns, fcm).map(Some)
    }

    pub fn new(keys: Vec<Keypair>, apns: Option<Apns>, fcm: Option<Fcm>) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .connect_timeout(HTTP_TIMEOUT)
            .pool_idle_timeout(Duration::from_secs(600))
            .user_agent(concat!("sara-relay-server/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Gateway {
            keys,
            apns,
            fcm,
            http,
            // A phone hears about at most a few events a minute in a burst, 30 an hour.
            by_ticket: Limiter::with_rate(0.5, 10),
            slots: Arc::new(Semaphore::new(IN_FLIGHT)),
            rng: SystemRandom::new(),
            stats: Stats::default(),
        })
    }

    /// Public keys phones seal tickets to (the first is the current one).
    pub fn public_keys(&self) -> Vec<String> {
        self.keys.iter().map(|k| b64(&k.public)).collect()
    }

    /// Services with credentials, for the start-up line.
    pub fn services(&self) -> String {
        let mut s = vec![];
        if self.apns.is_some() {
            s.push("apns");
        }
        if self.fcm.is_some() {
            s.push("fcm");
        }
        s.join("+")
    }

    pub fn sweep(&self) {
        self.by_ticket.sweep();
    }

    /// Notifies the phone behind `ticket`.
    pub async fn send(
        &self,
        kind: Kind,
        reference: &Reference,
        ticket: &[u8],
    ) -> Result<Outcome, Refusal> {
        if !self.by_ticket.allow(&ticket) {
            return Err(Refusal::RateLimited);
        }
        let Some(dest) = push::open(&self.keys, ticket) else {
            self.stats.gone.fetch_add(1, Ordering::Relaxed);
            return Ok(Outcome::Gone);
        };
        let _slot = self
            .slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Refusal::Busy)?;
        let outcome = match dest.service {
            Service::Apns => match &self.apns {
                Some(a) => self.apns(a, &dest, kind, reference).await,
                None => Outcome::Gone,
            },
            Service::Fcm => match &self.fcm {
                Some(f) => self.fcm(f, &dest, kind, reference).await,
                None => Outcome::Gone,
            },
        };
        match outcome {
            Outcome::Sent => &self.stats.sent,
            Outcome::Gone => &self.stats.gone,
            Outcome::Later => &self.stats.failed,
        }
        .fetch_add(1, Ordering::Relaxed);
        Ok(outcome)
    }

    // --- APNs ---------------------------------------------------------------------------

    async fn apns_token(&self, a: &Apns, fresh: bool) -> Option<String> {
        let mut cached = a.token.lock().await;
        if let Some((t, made)) = cached.as_ref() {
            if !fresh && made.elapsed() < APNS_TOKEN_LIFE {
                return Some(t.clone());
            }
        }
        let t = jwt(
            json!({"alg": "ES256", "kid": a.key_id}),
            json!({"iss": a.team_id, "iat": unix()}),
            |input| Some(a.key.sign(&self.rng, input).ok()?.as_ref().to_vec()),
        )?;
        *cached = Some((t.clone(), Instant::now()));
        Some(t)
    }

    async fn apns(&self, a: &Apns, d: &Destination, kind: Kind, r: &Reference) -> Outcome {
        for attempt in 0..2 {
            let Some(token) = self.apns_token(a, attempt > 0).await else {
                return Outcome::Later;
            };
            match self.apns_once(a, d, kind, r, &token).await {
                Try::Done(o) => return o,
                Try::Reauth => continue,
            }
        }
        Outcome::Later
    }

    async fn apns_once(
        &self,
        a: &Apns,
        d: &Destination,
        kind: Kind,
        r: &Reference,
        token: &str,
    ) -> Try {
        let base = if d.sandbox { &a.sandbox } else { &a.production };
        let body = json!({
            "aps": {
                "alert": {
                    "title-loc-key": "SARA_PUSH_TITLE",
                    "loc-key": match kind {
                        Kind::Done => "SARA_PUSH_DONE",
                        Kind::Approval => "SARA_PUSH_APPROVAL",
                    },
                },
                "sound": "default",
                // The app's notification service extension fetches the text over the
                // end-to-end channel and replaces the generic one.
                "mutable-content": 1,
                "thread-id": "sara",
            },
            "k": kind.as_str(),
            "r": hex(r),
        });
        let res = self
            .http
            .post(format!("{base}/3/device/{}", d.token))
            .header("authorization", format!("bearer {token}"))
            .header("apns-topic", &a.topic)
            .header("apns-push-type", "alert")
            .header("apns-priority", "10")
            .header("apns-expiration", (unix() + EXPIRY.as_secs()).to_string())
            .header("apns-collapse-id", format!("sara-{}", kind.as_str()))
            .json(&body)
            .send()
            .await;
        let res = match res {
            Ok(r) => r,
            Err(e) => {
                eprintln!("APNs: {}", e.without_url());
                return Try::Done(Outcome::Later);
            }
        };
        let status = res.status().as_u16();
        if status == 200 {
            return Try::Done(Outcome::Sent);
        }
        let reason = res
            .json::<Value>()
            .await
            .ok()
            .and_then(|v| v.get("reason")?.as_str().map(str::to_string))
            .unwrap_or_default();
        Try::Done(match (status, reason.as_str()) {
            (410, _) => Outcome::Gone,
            (400, "BadDeviceToken" | "DeviceTokenNotForTopic" | "MissingDeviceToken") => {
                Outcome::Gone
            }
            (403, "ExpiredProviderToken" | "InvalidProviderToken") => return Try::Reauth,
            _ => {
                eprintln!("APNs refused a notification: {status} {reason}");
                Outcome::Later
            }
        })
    }

    // --- FCM ----------------------------------------------------------------------------

    async fn fcm_token(&self, f: &Fcm, fresh: bool) -> Option<String> {
        let mut cached = f.token.lock().await;
        if let Some((t, expires)) = cached.as_ref() {
            if !fresh && Instant::now() < *expires {
                return Some(t.clone());
            }
        }
        let now = unix();
        let assertion = jwt(
            json!({"alg": "RS256", "typ": "JWT"}),
            json!({
                "iss": f.client_email,
                "scope": FCM_SCOPE,
                "aud": f.token_uri,
                "iat": now,
                "exp": now + 3600,
            }),
            |input| {
                let mut sig = vec![0u8; f.key.public().modulus_len()];
                f.key
                    .sign(&signature::RSA_PKCS1_SHA256, &self.rng, input, &mut sig)
                    .ok()?;
                Some(sig)
            },
        )?;
        let res = self
            .http
            .post(&f.token_uri)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={assertion}"
            ))
            .send()
            .await;
        let v: Value = match res {
            Ok(r) if r.status().is_success() => r.json().await.ok()?,
            Ok(r) => {
                eprintln!("FCM: Google refused the service account: {}", r.status());
                return None;
            }
            Err(e) => {
                eprintln!("FCM token: {}", e.without_url());
                return None;
            }
        };
        let token = v.get("access_token")?.as_str()?.to_string();
        let life = v.get("expires_in").and_then(Value::as_u64).unwrap_or(3600);
        let expires = Instant::now() + Duration::from_secs(life.saturating_sub(300).max(60));
        *cached = Some((token.clone(), expires));
        Some(token)
    }

    async fn fcm(&self, f: &Fcm, d: &Destination, kind: Kind, r: &Reference) -> Outcome {
        for attempt in 0..2 {
            let Some(token) = self.fcm_token(f, attempt > 0).await else {
                return Outcome::Later;
            };
            match self.fcm_once(f, d, kind, r, &token).await {
                Try::Done(o) => return o,
                Try::Reauth => continue,
            }
        }
        Outcome::Later
    }

    async fn fcm_once(
        &self,
        f: &Fcm,
        d: &Destination,
        kind: Kind,
        r: &Reference,
        token: &str,
    ) -> Try {
        // Data only: the app wakes, fetches the text over the end-to-end channel and shows
        // the notification itself.
        let body = json!({
            "message": {
                "token": d.token,
                "data": {"k": kind.as_str(), "r": hex(r)},
                "android": {
                    "priority": "HIGH",
                    "ttl": format!("{}s", EXPIRY.as_secs()),
                    "collapse_key": kind.as_str(),
                },
            }
        });
        let res = self
            .http
            .post(format!(
                "{}/v1/projects/{}/messages:send",
                f.base, f.project
            ))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await;
        let res = match res {
            Ok(r) => r,
            Err(e) => {
                eprintln!("FCM: {}", e.without_url());
                return Try::Done(Outcome::Later);
            }
        };
        let status = res.status().as_u16();
        if status == 200 {
            return Try::Done(Outcome::Sent);
        }
        let v = res.json::<Value>().await.unwrap_or(Value::Null);
        // The FCM error code is in error.details[].errorCode; error.status is the generic one.
        let code = v["error"]["details"]
            .as_array()
            .into_iter()
            .flatten()
            .find_map(|d| d.get("errorCode")?.as_str())
            .or_else(|| v["error"]["status"].as_str())
            .unwrap_or("")
            .to_string();
        Try::Done(match (status, code.as_str()) {
            (404, _) | (_, "UNREGISTERED") => Outcome::Gone,
            (400, "INVALID_ARGUMENT") => Outcome::Gone,
            (403, "SENDER_ID_MISMATCH") => Outcome::Gone,
            (401, _) => return Try::Reauth,
            _ => {
                eprintln!("FCM refused a notification: {status} {code}");
                Outcome::Later
            }
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    //! Fake APNs, FCM and Google token service: a few lines of HTTP/1.1 on a local port.
    use super::*;
    use std::sync::Mutex as StdMutex;
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };

    #[derive(Clone, Debug)]
    pub struct Seen {
        pub path: String,
        pub headers: Vec<(String, String)>,
        pub body: String,
    }

    impl Seen {
        pub fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        }
    }

    /// Answers each request with the next (status, body) of `replies` (the last repeats).
    pub async fn fake(replies: Vec<(u16, String)>) -> (String, Arc<StdMutex<Vec<Seen>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(StdMutex::new(vec![]));
        let log = seen.clone();
        tokio::spawn(async move {
            let mut n = 0;
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut r = BufReader::new(tcp);
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let path = line.split(' ').nth(1).unwrap_or("").to_string();
                    let mut headers = vec![];
                    let mut len = 0;
                    loop {
                        let mut h = String::new();
                        r.read_line(&mut h).await.unwrap();
                        let h = h.trim_end();
                        if h.is_empty() {
                            break;
                        }
                        let (k, v) = h.split_once(':').unwrap();
                        let (k, v) = (k.to_ascii_lowercase(), v.trim().to_string());
                        if k == "content-length" {
                            len = v.parse().unwrap();
                        }
                        headers.push((k, v));
                    }
                    let mut body = vec![0; len];
                    r.read_exact(&mut body).await.unwrap();
                    log.lock().unwrap().push(Seen {
                        path,
                        headers,
                        body: String::from_utf8(body).unwrap(),
                    });
                    let (status, reply) = replies[n.min(replies.len() - 1)].clone();
                    n += 1;
                    let out = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{reply}",
                        reply.len()
                    );
                    r.get_mut().write_all(out.as_bytes()).await.unwrap();
                }
            }
        });
        (format!("http://{addr}"), seen)
    }

    // Throwaway keys made for these tests only (`openssl genpkey`), never used anywhere else.
    pub const TEST_P8: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgF5D+r6Vxgur/72sI
UL2bmQhjcb3eBemSbc24tQvN1iOhRANCAAQ/Ooiqj8VA9gHHxtau4HAPc0jha2s0
KT0yAkWp9qZwxjhpplMStlYmFul7at8Q4JDZCgj06h53Yj7Lxe/zwwB2
-----END PRIVATE KEY-----
";

    pub fn apns(base: &str) -> Apns {
        Apns::new(
            TEST_P8,
            "KEY123".into(),
            "TEAM45".into(),
            "com.example.sara".into(),
            base.into(),
            format!("{base}/sandbox"),
        )
        .unwrap()
    }

    pub fn fcm(base: &str, token_uri: &str) -> Fcm {
        let creds = json!({
            "type": "service_account",
            "project_id": "sara-test",
            "client_email": "push@sara-test.iam.gserviceaccount.com",
            "token_uri": token_uri,
            "private_key": TEST_RSA,
        });
        Fcm::new(&creds.to_string(), base.into()).unwrap()
    }

    fn ticket(gw: &Keypair, service: Service, sandbox: bool) -> Vec<u8> {
        push::seal(
            &gw.public,
            &Destination {
                service,
                token: "abc123".into(),
                sandbox,
            },
        )
        .unwrap()
    }

    #[tokio::test]
    async fn apns_content_free_and_outcomes() {
        let (base, seen) = fake(vec![
            (200, String::new()),
            (410, r#"{"reason":"Unregistered"}"#.into()),
            (403, r#"{"reason":"ExpiredProviderToken"}"#.into()),
            (200, String::new()),
            (503, r#"{"reason":"ServiceUnavailable"}"#.into()),
        ])
        .await;
        let k = Keypair::generate().unwrap();
        let gw = Gateway::new(vec![k.clone()], Some(apns(&base)), None).unwrap();
        let t = ticket(&k, Service::Apns, false);
        assert_eq!(gw.send(Kind::Done, &[9; 16], &t).await, Ok(Outcome::Sent));
        {
            let s = seen.lock().unwrap()[0].clone();
            assert_eq!(s.path, "/3/device/abc123");
            assert_eq!(s.header("apns-topic"), Some("com.example.sara"));
            assert_eq!(s.header("apns-push-type"), Some("alert"));
            assert!(s.header("authorization").unwrap().starts_with("bearer ey"));
            let body: Value = serde_json::from_str(&s.body).unwrap();
            assert_eq!(body["aps"]["alert"]["loc-key"], "SARA_PUSH_DONE");
            assert_eq!(body["aps"]["mutable-content"], 1);
            assert_eq!(body["k"], "done");
            assert_eq!(body["r"], hex(&[9; 16]));
            // Nothing else: no text, no token.
            assert_eq!(body.as_object().unwrap().len(), 3);
        }
        assert_eq!(gw.send(Kind::Done, &[9; 16], &t).await, Ok(Outcome::Gone));
        // An expired provider token: a new one, then the retry goes through.
        assert_eq!(
            gw.send(Kind::Approval, &[1; 16], &t).await,
            Ok(Outcome::Sent)
        );
        let first = seen.lock().unwrap()[2]
            .header("authorization")
            .map(str::to_string);
        let second = seen.lock().unwrap()[3]
            .header("authorization")
            .map(str::to_string);
        assert_ne!(first, second);
        assert_eq!(gw.send(Kind::Done, &[9; 16], &t).await, Ok(Outcome::Later));
        // Sandbox tickets go to the sandbox address.
        let sb = ticket(&k, Service::Apns, true);
        let _ = gw.send(Kind::Done, &[9; 16], &sb).await;
        assert_eq!(
            seen.lock().unwrap().last().unwrap().path,
            "/sandbox/3/device/abc123"
        );
        assert_eq!(gw.stats.sent.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn fcm_data_only_with_oauth() {
        let (oauth, oauth_seen) = fake(vec![(
            200,
            r#"{"access_token":"ya29.test","expires_in":3599,"token_type":"Bearer"}"#.into(),
        )])
        .await;
        let (base, seen) = fake(vec![
            (200, r#"{"name":"projects/sara-test/messages/1"}"#.into()),
            (
                404,
                r#"{"error":{"status":"NOT_FOUND","details":[{"errorCode":"UNREGISTERED"}]}}"#
                    .into(),
            ),
            (401, r#"{"error":{"status":"UNAUTHENTICATED"}}"#.into()),
            (200, "{}".into()),
        ])
        .await;
        let k = Keypair::generate().unwrap();
        let gw = Gateway::new(
            vec![k.clone()],
            None,
            Some(fcm(&base, &format!("{oauth}/token"))),
        )
        .unwrap();
        let t = ticket(&k, Service::Fcm, false);
        assert_eq!(
            gw.send(Kind::Approval, &[3; 16], &t).await,
            Ok(Outcome::Sent)
        );
        {
            let s = seen.lock().unwrap()[0].clone();
            assert_eq!(s.path, "/v1/projects/sara-test/messages:send");
            assert_eq!(s.header("authorization"), Some("Bearer ya29.test"));
            let body: Value = serde_json::from_str(&s.body).unwrap();
            let m = &body["message"];
            assert_eq!(m["token"], "abc123");
            assert_eq!(m["data"], json!({"k": "approval", "r": hex(&[3; 16])}));
            assert!(m.get("notification").is_none());
            assert_eq!(m["android"]["priority"], "HIGH");
            let o = oauth_seen.lock().unwrap()[0].clone();
            assert!(o.body.starts_with("grant_type=urn%3Aietf"));
            assert!(o.body.contains("&assertion=ey"));
        }
        assert_eq!(gw.send(Kind::Done, &[3; 16], &t).await, Ok(Outcome::Gone));
        // A refused access token: a new one, then the retry.
        assert_eq!(gw.send(Kind::Done, &[3; 16], &t).await, Ok(Outcome::Sent));
        assert_eq!(oauth_seen.lock().unwrap().len(), 2);
        // An APNs ticket on a gateway without APNs can never work.
        let a = ticket(&k, Service::Apns, false);
        assert_eq!(gw.send(Kind::Done, &[3; 16], &a).await, Ok(Outcome::Gone));
    }

    #[tokio::test]
    async fn bad_tickets_and_rate_limit() {
        let (base, seen) = fake(vec![(200, String::new())]).await;
        let k = Keypair::generate().unwrap();
        let other = Keypair::generate().unwrap();
        let gw = Gateway::new(vec![k.clone()], Some(apns(&base)), None).unwrap();
        // Sealed to another gateway: gone, and nothing reaches Apple.
        let t = ticket(&other, Service::Apns, false);
        assert_eq!(gw.send(Kind::Done, &[0; 16], &t).await, Ok(Outcome::Gone));
        assert!(seen.lock().unwrap().is_empty());
        let t = ticket(&k, Service::Apns, false);
        for _ in 0..10 {
            assert_eq!(gw.send(Kind::Done, &[0; 16], &t).await, Ok(Outcome::Sent));
        }
        assert_eq!(
            gw.send(Kind::Done, &[0; 16], &t).await,
            Err(Refusal::RateLimited)
        );
        // Another phone is not held up.
        let t2 = ticket(&k, Service::Apns, false);
        assert_eq!(gw.send(Kind::Done, &[0; 16], &t2).await, Ok(Outcome::Sent));
    }

    #[test]
    fn key_files() {
        let dir = std::env::temp_dir().join(format!(
            "sara-push-key-{}",
            hex(&sara_channel::random::<6>().unwrap())
        ));
        let p = dir.join("push.key");
        let a = create_key(&p).unwrap();
        let b = create_key(&p).unwrap();
        assert_eq!(a.public, b.public);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(read_key(&p).unwrap().public, a.public);
        assert!(Apns::new(
            "nope",
            "a".into(),
            "b".into(),
            "c".into(),
            "".into(),
            "".into()
        )
        .is_err());
    }

    pub const TEST_RSA: &str = "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDAlPBXbWRHdyUE
or1e5/DEtqIZyAH5coJyEO09S/oODyKJ+6q7mVuSw9GcLUX/2ABZgxMS3DF4yX1M
gOZZxcd53kqi16TG7iR93WzAuM8ZFfNZc3847gdviK6UVW78RnrcVbpZ7ChliNt8
7zswpFpBjRGtCHJAJ408itRsyPctJcQ798Hu60vSdWSwIlSFoSNSJ3StGqsBXfRL
gOi76lLX8yQms5S/t505+/zUpX/erUhRKQGv3RWgnjYnWWV6kGphqwxhT9EvnEgM
B+p4tHugmuCHLRpZYC2VsExgz0/FpqeRVvA9eaik/Tubk+DHCMyLGKyAa0++RJnQ
dUP96RhdAgMBAAECggEAQh/BqFs8t9cehEl2mUwtXPXSkeSdXO+m/5B1TPs16Dbl
Jpidhl2BVlLbOXNIGjEp6ZI6bdriN7WDSs3ligSBWgRr/x7pCo8BQ6BQM5ohLd1e
GaQxFjSQpAi73N26xm9Sxy2+Vxrhwf8sUej4m1qLTP+pho6kYAfUlGmcx593U24P
tk/0zGMUDJpwTNTHXaYVCLR4y4YzMlhhmaX13T6PiBKdQSyuc0psV62i+CtCJgbC
WYeQYDdfpj4wErxqlVzFJF4HlqHb3ELdzvN6ImwlHReVEBZd/9nySukjjLfbLgrG
5rG725xfadOOgQyxQM8KqLspVAv1q41mqbT7Uz3sxwKBgQDyJEyEPq0MbIUUIOIC
cnQNOc3PSskwwCdOVtEJAmiIi5vzWuh2t7nYNnaRt+XAzaD6ayiE8lVfW6pGzXve
dwFfS8K9yfCZ74YQPq1TMv+k/3YlAK2Dk90P9m5QnbGXb+owIJjCiDnxV+746v0F
X1lrIxXY6xo6qMfmQDjHs8z9YwKBgQDLmoUIHM+FUPGJ7C3toHYtpxGHwnj9yhsu
J7RMm18YKz6hdFNphq0HaWAVrr3AeVrMRt+34jdvZeU6K2deBt75gd5dSylJGUXy
hXIDoQir6HAYL2aNz17bbH2nWZ33+e2gCDmub120SLFyeE60KWaoEA45n17LVeZu
qoDEWIVfPwKBgQDtdeeL8SMngezoFm9OUwu4RK2u0fqH0ok5bC5HFZOKBM+FUeuT
MQ4SGSciNCQedgmeSyRLbJOIlo5gLPeC7VXtLJDoKnfHnnvsxmqXovXNy7EDDK0c
0g8Crnr0mBEnH9ucIvtsGsgoBEIY3eoQMLeyN5AfUEBCsm6HQQft4EfxXQKBgAsQ
HVRghGIhEM7Gt4Qm6OT4I/q1dW+M0MdEPwa+ln8wslmBgZrFR5eUgTUMZqETtvxM
iZFrSEnURo1PmHFCfFEgXl3BXL/tEKDp4VUTJe55VcXqpW7lKqlPjtBODUhRGzlL
2R6CTJwkKwgmQ1iEu2A8Zxl4cGUqCLhQqWiBytVvAoGBAJ59Jj10MtDTWx+jFVNS
83pp4+L6mrfti6NM/MRJd9UBOhCF6Adzg9BumCK8oR4ZEAcdUl6xkVk2mICOO5eK
duefvEAj/WgK6vKVUa4I9jValTrE/gEWCjEhTW59d70rQBmh//P5p+WX+U7uxZTk
B+FeGMFl2CvlbZLuXbv6KoXS
-----END PRIVATE KEY-----
";
}
