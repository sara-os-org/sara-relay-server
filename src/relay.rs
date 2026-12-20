//! The relay: matches a phone's connection with a fresh connection from the PC listening on
//! the mailbox, then forwards binary messages between them verbatim. It never sees keys or
//! plaintext, stores no messages and logs no addresses or ids (`PROTOCOL.md`).

use crate::{admission::Admission, limit::Limiter, push::Gateway};
use futures_util::{SinkExt, StreamExt};
use sara_channel::{
    mailbox_of,
    push::{Kind, Reference},
    relay::{Control, Hello, Notice, Refusal, SessionId},
    Key,
};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{mpsc, oneshot},
    time::{sleep_until, timeout, Instant},
};
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        protocol::WebSocketConfig,
        Message,
    },
    WebSocketStream,
};

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for T {}

pub type Socket = WebSocketStream<Box<dyn Stream>>;

#[derive(Clone, Debug)]
pub struct Settings {
    /// From TCP accept to a valid hello (TLS and WebSocket handshakes included).
    pub hello: Duration,
    /// How long a phone waits for the PC to answer.
    pub answer: Duration,
    /// A listener or pair with no message (pings included) for this long is closed.
    pub idle: Duration,
    /// One write may take this long.
    pub write: Duration,
    /// Phone connections (waiting or forwarding) per mailbox.
    pub sessions_per_mailbox: usize,
    /// Largest WebSocket message.
    pub max_message: usize,
    /// Hellos per minute from one client address (burst: the same number).
    pub hellos_per_minute: u32,
    /// Phone dials per minute to one mailbox.
    pub dials_per_minute: u32,
    /// Reverse proxies whose `X-Forwarded-For` names the client (for rate limits only).
    pub trusted_proxies: Vec<IpAddr>,
    /// How long a claimed pairing code reaches its listener.
    pub code_life: Duration,
    /// Dials one pairing code allows before it is given up.
    pub code_dials: u8,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            hello: Duration::from_secs(10),
            answer: Duration::from_secs(15),
            idle: Duration::from_secs(120),
            write: Duration::from_secs(10),
            sessions_per_mailbox: 8,
            max_message: 64 * 1024,
            hellos_per_minute: 60,
            dials_per_minute: 30,
            trusted_proxies: vec![],
            code_life: Duration::from_secs(10 * 60),
            code_dials: 3,
        }
    }
}

/// Totals only: what the periodic log line reports.
#[derive(Default)]
pub struct Stats {
    pub connections: AtomicU64,
    pub refused: AtomicU64,
    pub paired: AtomicU64,
    pub listening: AtomicUsize,
    pub forwarding: AtomicUsize,
}

enum Event {
    Incoming(SessionId),
    Replaced,
}

/// A short pairing code held by a listener ([`Control::Claim`]).
struct Claim {
    mailbox: Key,
    listener: u64,
    expires: Instant,
    dials_left: u8,
}

struct Listener {
    id: u64,
    tx: mpsc::Sender<Event>,
    sessions: Arc<AtomicUsize>,
}

pub struct Relay {
    settings: Settings,
    admission: Admission,
    listeners: Mutex<HashMap<Key, Listener>>,
    pending: Mutex<HashMap<(Key, SessionId), oneshot::Sender<Socket>>>,
    codes: Mutex<HashMap<u32, Claim>>,
    by_ip: Limiter,
    by_mailbox: Limiter,
    next: AtomicU64,
    pub stats: Stats,
    /// Notifications (`None`: this relay sends none).
    pub gateway: Option<Gateway>,
}

/// Decrements a counter when dropped.
struct Count(Arc<AtomicUsize>);

impl Drop for Count {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Relay {
    pub fn new(settings: Settings, admission: Admission, gateway: Option<Gateway>) -> Arc<Self> {
        Arc::new(Relay {
            by_ip: Limiter::new(settings.hellos_per_minute, settings.hellos_per_minute),
            by_mailbox: Limiter::new(settings.dials_per_minute, settings.dials_per_minute),
            settings,
            admission,
            listeners: Mutex::default(),
            pending: Mutex::default(),
            codes: Mutex::default(),
            next: AtomicU64::new(1),
            stats: Stats::default(),
            gateway,
        })
    }

    #[cfg(test)]
    pub fn admission(&self) -> &Admission {
        &self.admission
    }

    /// Periodic cleanup of rate-limit state, expired pairing codes and expired invites.
    pub fn sweep(&self) {
        let now = Instant::now();
        lock(&self.codes).retain(|_, c| c.expires > now);
        self.by_ip.sweep();
        self.by_mailbox.sweep();
        self.admission.prune();
        if let Some(g) = &self.gateway {
            g.sweep();
        }
    }

    /// Serves one accepted connection to the end.
    pub async fn handle(self: Arc<Self>, io: Box<dyn Stream>, peer: IpAddr) {
        self.stats.connections.fetch_add(1, Ordering::Relaxed);
        let Ok(Some((ws, hello, client))) =
            timeout(self.settings.hello, self.hello(io, peer)).await
        else {
            self.stats.refused.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let mut ws = ws;
        if !self.by_ip.allow(&client) {
            return self.refuse(&mut ws, Refusal::RateLimited).await;
        }
        let Some(hello) = hello else {
            return self.refuse(&mut ws, Refusal::BadHello).await;
        };
        match hello {
            Hello::Listen { secret, invite } => self.listen(ws, secret, invite).await,
            Hello::Dial { mailbox } => self.dial(ws, mailbox).await,
            Hello::Answer { secret, session } => self.answer(ws, secret, session).await,
            Hello::DialCode { code } => match self.use_code(code) {
                Some(mailbox) => self.dial(ws, mailbox).await,
                None => self.refuse(&mut ws, Refusal::Offline).await,
            },
            Hello::Push {
                kind,
                reference,
                ticket,
            } => self.push(ws, kind, reference, ticket).await,
        }
    }

    /// One notification request: answer what became of it, then close.
    async fn push(&self, mut ws: Socket, kind: Kind, reference: Reference, ticket: Vec<u8>) {
        let Some(gateway) = &self.gateway else {
            return self.refuse(&mut ws, Refusal::NoPush).await;
        };
        match gateway.send(kind, &reference, &ticket).await {
            Ok(outcome) => {
                let _ = self.notice(&mut ws, Notice::Pushed(outcome)).await;
                let _ = timeout(self.settings.write, ws.close(None)).await;
            }
            Err(r) => self.refuse(&mut ws, r).await,
        }
    }

    async fn hello(
        &self,
        io: Box<dyn Stream>,
        peer: IpAddr,
    ) -> Option<(Socket, Option<Hello>, IpAddr)> {
        let cfg = WebSocketConfig::default()
            .max_message_size(Some(self.settings.max_message))
            .max_frame_size(Some(self.settings.max_message))
            .read_buffer_size(16 * 1024)
            .write_buffer_size(0);
        let trusted = self.settings.trusted_proxies.contains(&peer);
        let mut forwarded: Option<IpAddr> = None;
        let callback = |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
            if trusted {
                // The proxy appends the address it saw last.
                forwarded = req
                    .headers()
                    .get("x-forwarded-for")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.rsplit(',').next())
                    .and_then(|v| v.trim().parse().ok());
            }
            Ok(resp)
        };
        let mut ws = accept_hdr_async_with_config(io, callback, Some(cfg))
            .await
            .ok()?;
        let client = forwarded.unwrap_or(peer);
        let hello = loop {
            match ws.next().await?.ok()? {
                Message::Binary(b) => break Hello::decode(&b),
                Message::Ping(_) | Message::Pong(_) => continue,
                _ => break None,
            }
        };
        Some((ws, hello, client))
    }

    async fn send(&self, ws: &mut Socket, msg: Message) -> Option<()> {
        timeout(self.settings.write, ws.send(msg)).await.ok()?.ok()
    }

    async fn notice(&self, ws: &mut Socket, n: Notice) -> Option<()> {
        self.send(ws, Message::binary(n.encode())).await
    }

    async fn refuse(&self, ws: &mut Socket, r: Refusal) {
        self.stats.refused.fetch_add(1, Ordering::Relaxed);
        let _ = self.notice(ws, Notice::Error(r)).await;
        let _ = timeout(self.settings.write, ws.close(None)).await;
    }

    async fn listen(&self, mut ws: Socket, secret: Key, invite: Option<String>) {
        let mailbox = mailbox_of(&secret);
        let admission = self.admission.clone();
        let checked =
            tokio::task::spawn_blocking(move || admission.check(&mailbox, invite.as_deref()))
                .await
                .unwrap_or(Err(Refusal::Busy));
        if let Err(r) = checked {
            return self.refuse(&mut ws, r).await;
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = mpsc::channel(16);
        let old = lock(&self.listeners).insert(
            mailbox,
            Listener {
                id,
                tx,
                sessions: Arc::new(AtomicUsize::new(0)),
            },
        );
        if let Some(old) = old {
            let _ = old.tx.try_send(Event::Replaced);
        }
        self.stats.listening.fetch_add(1, Ordering::Relaxed);
        let replaced = self.serve_listener(&mut ws, &mut rx, mailbox, id).await;
        self.stats.listening.fetch_sub(1, Ordering::Relaxed);
        lock(&self.codes).retain(|_, c| c.listener != id);
        {
            let mut map = lock(&self.listeners);
            if map.get(&mailbox).is_some_and(|l| l.id == id) {
                map.remove(&mailbox);
            }
        }
        if replaced {
            self.refuse(&mut ws, Refusal::Replaced).await;
        } else {
            let _ = timeout(self.settings.write, ws.close(None)).await;
        }
    }

    /// Runs a listener until it ends. `true`: another connection took the mailbox.
    async fn serve_listener(
        &self,
        ws: &mut Socket,
        rx: &mut mpsc::Receiver<Event>,
        mailbox: Key,
        id: u64,
    ) -> bool {
        if self.notice(ws, Notice::Ready).await.is_none() {
            return false;
        }
        loop {
            tokio::select! {
                ev = rx.recv() => match ev {
                    Some(Event::Incoming(s)) => {
                        if self.notice(ws, Notice::Incoming(s)).await.is_none() {
                            return false;
                        }
                    }
                    Some(Event::Replaced) => return true,
                    None => return false,
                },
                msg = timeout(self.settings.idle, ws.next()) => match msg {
                    Ok(Some(Ok(Message::Ping(_)))) => {
                        // tungstenite queued the pong; send it.
                        if timeout(self.settings.write, ws.flush()).await.ok().and_then(|r| r.ok()).is_none() {
                            return false;
                        }
                    }
                    Ok(Some(Ok(Message::Pong(_)))) => {}
                    Ok(Some(Ok(Message::Binary(b)))) => match Control::decode(&b) {
                        Some(Control::Claim) => {
                            let code = self.claim(mailbox, id);
                            if self.notice(ws, Notice::Code(code)).await.is_none() {
                                return false;
                            }
                        }
                        Some(Control::Release) => {
                            lock(&self.codes).retain(|_, c| c.listener != id);
                        }
                        None => return false,
                    },
                    _ => return false,
                },
            }
        }
    }

    /// Gives a listener the smallest free pairing code, replacing one it held. Small numbers
    /// keep codes short; the code only routes a dial, so guessing one gains nothing.
    fn claim(&self, mailbox: Key, listener: u64) -> u32 {
        let now = Instant::now();
        let mut codes = lock(&self.codes);
        codes.retain(|_, c| c.listener != listener && c.expires > now);
        let code = (1..).find(|n| !codes.contains_key(n)).unwrap_or(1);
        codes.insert(
            code,
            Claim {
                mailbox,
                listener,
                expires: now + self.settings.code_life,
                dials_left: self.settings.code_dials,
            },
        );
        code
    }

    /// The mailbox a pairing code reaches, using up one of its dials.
    fn use_code(&self, code: u32) -> Option<Key> {
        let mut codes = lock(&self.codes);
        let claim = codes.get_mut(&code)?;
        if claim.expires <= Instant::now() || claim.dials_left == 0 {
            codes.remove(&code);
            return None;
        }
        claim.dials_left -= 1;
        let mailbox = claim.mailbox;
        if claim.dials_left == 0 {
            codes.remove(&code);
        }
        Some(mailbox)
    }

    async fn dial(&self, mut ws: Socket, mailbox: Key) {
        if !self.by_mailbox.allow(&mailbox) {
            return self.refuse(&mut ws, Refusal::RateLimited).await;
        }
        let Ok(session) = sara_channel::random::<16>() else {
            return self.refuse(&mut ws, Refusal::Busy).await;
        };
        let (tx, mut rx) = oneshot::channel();
        // Register the session before the listener can see it, so a quick answer finds it.
        lock(&self.pending).insert((mailbox, session), tx);
        let sessions = {
            let map = lock(&self.listeners);
            match map.get(&mailbox) {
                None => Err(Refusal::Offline),
                Some(l)
                    if l.sessions.load(Ordering::Relaxed) >= self.settings.sessions_per_mailbox
                        || l.tx.try_send(Event::Incoming(session)).is_err() =>
                {
                    Err(Refusal::Busy)
                }
                Some(l) => {
                    l.sessions.fetch_add(1, Ordering::Relaxed);
                    Ok(l.sessions.clone())
                }
            }
        };
        let sessions = match sessions {
            Ok(s) => s,
            Err(r) => {
                lock(&self.pending).remove(&(mailbox, session));
                return self.refuse(&mut ws, r).await;
            }
        };
        let _session = Count(sessions);
        let deadline = Instant::now() + self.settings.answer;
        let answered = loop {
            tokio::select! {
                pc = &mut rx => break pc.ok(),
                _ = sleep_until(deadline) => break None,
                msg = ws.next() => match msg {
                    // Keepalives while the computer opens its answer don't cancel the attempt.
                    Some(Ok(Message::Ping(_))) => {
                        if timeout(self.settings.write, ws.flush()).await.ok().and_then(|r| r.ok()).is_none() {
                            break None;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    // The phone gave up (or broke the protocol) while waiting.
                    _ => break None,
                },
            }
        };
        lock(&self.pending).remove(&(mailbox, session));
        let Some(mut pc) = answered else {
            return self.refuse(&mut ws, Refusal::Timeout).await;
        };
        if self.notice(&mut pc, Notice::Paired).await.is_none()
            || self.notice(&mut ws, Notice::Paired).await.is_none()
        {
            return;
        }
        self.stats.paired.fetch_add(1, Ordering::Relaxed);
        self.stats.forwarding.fetch_add(1, Ordering::Relaxed);
        self.forward(ws, pc).await;
        self.stats.forwarding.fetch_sub(1, Ordering::Relaxed);
    }

    async fn answer(&self, mut ws: Socket, secret: Key, session: SessionId) {
        let mailbox = mailbox_of(&secret);
        let waiting = lock(&self.pending).remove(&(mailbox, session));
        match waiting {
            Some(tx) => {
                if let Err(mut ws) = tx.send(ws) {
                    self.refuse(&mut ws, Refusal::Timeout).await;
                }
            }
            None => self.refuse(&mut ws, Refusal::Timeout).await,
        }
    }

    async fn forward(&self, mut phone: Socket, mut pc: Socket) {
        loop {
            let next = timeout(self.settings.idle, async {
                tokio::select! {
                    f = phone.next() => (true, f),
                    f = pc.next() => (false, f),
                }
            })
            .await;
            let Ok((from_phone, frame)) = next else { break };
            let (src, dst) = if from_phone {
                (&mut phone, &mut pc)
            } else {
                (&mut pc, &mut phone)
            };
            match frame {
                Some(Ok(msg @ Message::Binary(_))) => {
                    if self.send(dst, msg).await.is_none() {
                        break;
                    }
                }
                Some(Ok(Message::Ping(_))) => {
                    if timeout(self.settings.write, src.flush())
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .is_none()
                    {
                        break;
                    }
                }
                Some(Ok(Message::Pong(_))) => {}
                _ => break,
            }
        }
        let _ = timeout(self.settings.write, phone.close(None)).await;
        let _ = timeout(self.settings.write, pc.close(None)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::Registration;
    use sara_channel as ch;
    use tokio::net::{TcpListener, TcpStream};
    use tokio_tungstenite::{client_async, MaybeTlsStream};

    type Client = WebSocketStream<MaybeTlsStream<TcpStream>>;

    async fn start(mode: Registration, settings: Settings) -> (std::net::SocketAddr, Arc<Relay>) {
        start_with(mode, settings, None).await
    }

    async fn start_with(
        mode: Registration,
        settings: Settings,
        gateway: Option<Gateway>,
    ) -> (std::net::SocketAddr, Arc<Relay>) {
        let state = std::env::temp_dir().join(format!(
            "sara-relay-it-{}",
            ch::hex(&ch::random::<8>().unwrap())
        ));
        let relay = Relay::new(settings, Admission { mode, state }, gateway);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let r = relay.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, peer) = listener.accept().await.unwrap();
                tokio::spawn(r.clone().handle(Box::new(tcp), peer.ip()));
            }
        });
        (addr, relay)
    }

    async fn connect(addr: std::net::SocketAddr, hello: Hello) -> Client {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut s, _) = client_async(format!("ws://{addr}/"), MaybeTlsStream::Plain(tcp))
            .await
            .unwrap();
        s.send(Message::binary(hello.encode())).await.unwrap();
        s
    }

    async fn read(s: &mut Client) -> Option<Vec<u8>> {
        match timeout(Duration::from_secs(3), s.next()).await.ok()?? {
            Ok(Message::Binary(b)) => Some(b.to_vec()),
            _ => None,
        }
    }

    async fn notice(s: &mut Client) -> Option<Notice> {
        Notice::decode(&read(s).await?)
    }

    async fn send(s: &mut Client, b: Vec<u8>) {
        s.send(Message::binary(b)).await.unwrap();
    }

    /// The PC side: listener plus one answer per incoming phone.
    async fn listen(addr: std::net::SocketAddr, secret: Key) -> Client {
        let mut l = connect(
            addr,
            Hello::Listen {
                secret,
                invite: None,
            },
        )
        .await;
        assert_eq!(notice(&mut l).await, Some(Notice::Ready));
        l
    }

    async fn answer(addr: std::net::SocketAddr, l: &mut Client, secret: Key) -> Client {
        let Some(Notice::Incoming(session)) = notice(l).await else {
            panic!("no incoming")
        };
        let mut a = connect(addr, Hello::Answer { secret, session }).await;
        assert_eq!(notice(&mut a).await, Some(Notice::Paired));
        a
    }

    #[tokio::test]
    async fn pair_a_phone_then_talk_through_the_relay() {
        let (addr, relay) = start(Registration::Open, Settings::default()).await;
        let secret: Key = ch::random().unwrap();
        let mailbox = ch::mailbox_of(&secret);
        let pc_keys = ch::Keypair::generate().unwrap();
        let phone_keys = ch::Keypair::generate().unwrap();
        let mut l = listen(addr, secret).await;

        // Pairing through the relay.
        let qr: Key = ch::random().unwrap();
        let invite = ch::Invite {
            relay: format!("ws://{addr}/"),
            mailbox,
            pc_key: pc_keys.public,
            secret: qr,
            name: "PC".into(),
        };
        let mut phone = connect(addr, Hello::Dial { mailbox }).await;
        let mut pc = answer(addr, &mut l, secret).await;
        assert_eq!(notice(&mut phone).await, Some(Notice::Paired));
        let (hs, first) = ch::phone_pair(&phone_keys.private, &invite, b"phone").unwrap();
        send(&mut phone, first).await;
        let first = read(&mut pc).await.unwrap();
        let no = |_: &Key| false;
        let (mut on_pc, reply) = ch::pc_accept(
            ch::PcAccept {
                pc_private: &pc_keys.private,
                mailbox: &mailbox,
                pairing: Some(&qr),
                registered: &no,
                reply: b"PC",
            },
            &first,
        )
        .unwrap();
        send(&mut pc, reply).await;
        let mut on_phone = hs.finish(&read(&mut phone).await.unwrap()).unwrap();
        assert_eq!(on_pc.sas, on_phone.sas);
        for r in on_phone.channel.seal(b"request").unwrap() {
            send(&mut phone, r).await;
        }
        let got = on_pc.channel.open(&read(&mut pc).await.unwrap()).unwrap();
        assert_eq!(got.as_deref(), Some(&b"request"[..]));
        for r in on_pc.channel.seal(&vec![7u8; 100_000]).unwrap() {
            send(&mut pc, r).await;
        }
        let mut got = None;
        while got.is_none() {
            got = on_phone
                .channel
                .open(&read(&mut phone).await.unwrap())
                .unwrap();
        }
        assert_eq!(got.unwrap().len(), 100_000);
        assert_eq!(relay.stats.forwarding.load(Ordering::Relaxed), 1);

        // A text frame ends the pair for both.
        pc.send(Message::text("no")).await.unwrap();
        assert!(read(&mut phone).await.is_none());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(relay.stats.forwarding.load(Ordering::Relaxed), 0);

        // A later session with the pinned key, through the same listener.
        let mut phone = connect(addr, Hello::Dial { mailbox }).await;
        let mut pc = answer(addr, &mut l, secret).await;
        assert_eq!(notice(&mut phone).await, Some(Notice::Paired));
        let (hs, first) =
            ch::phone_session(&phone_keys.private, &pc_keys.public, &mailbox).unwrap();
        send(&mut phone, first).await;
        let pinned = phone_keys.public;
        let known = move |k: &Key| *k == pinned;
        let (_, reply) = ch::pc_accept(
            ch::PcAccept {
                pc_private: &pc_keys.private,
                mailbox: &mailbox,
                pairing: None,
                registered: &known,
                reply: &[],
            },
            &read(&mut pc).await.unwrap(),
        )
        .unwrap();
        send(&mut pc, reply).await;
        assert!(hs.finish(&read(&mut phone).await.unwrap()).is_ok());
    }

    #[tokio::test]
    async fn keepalive_while_waiting_for_the_answer() {
        let (addr, _relay) = start(Registration::Open, Settings::default()).await;
        let secret: Key = ch::random().unwrap();
        let mailbox = ch::mailbox_of(&secret);
        let mut l = listen(addr, secret).await;
        let mut phone = connect(addr, Hello::Dial { mailbox }).await;
        let Some(Notice::Incoming(session)) = notice(&mut l).await else {
            panic!("no incoming")
        };
        // The phone pings before the computer answers; the attempt goes on.
        phone.send(Message::Ping(vec![1].into())).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut pc = connect(addr, Hello::Answer { secret, session }).await;
        assert_eq!(notice(&mut pc).await, Some(Notice::Paired));
        loop {
            match timeout(Duration::from_secs(3), phone.next()).await {
                Ok(Some(Ok(Message::Pong(_)))) => continue,
                Ok(Some(Ok(Message::Binary(b)))) => {
                    assert_eq!(Notice::decode(&b), Some(Notice::Paired));
                    break;
                }
                other => panic!("phone got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn pairing_codes_reach_their_listener_a_few_times() {
        let settings = Settings {
            code_dials: 2,
            ..Settings::default()
        };
        let (addr, relay) = start(Registration::Open, settings).await;
        let (a, b): (Key, Key) = (ch::random().unwrap(), ch::random().unwrap());
        let mut la = listen(addr, a).await;
        let mut lb = listen(addr, b).await;
        send(&mut la, Control::Claim.encode()).await;
        assert_eq!(notice(&mut la).await, Some(Notice::Code(1)));
        send(&mut lb, Control::Claim.encode()).await;
        assert_eq!(notice(&mut lb).await, Some(Notice::Code(2)));
        // Claiming again replaces the old code (and takes the smallest free one).
        send(&mut la, Control::Claim.encode()).await;
        assert_eq!(notice(&mut la).await, Some(Notice::Code(1)));

        // A dial by code reaches B's mailbox and pairs like a dial by mailbox.
        let mut d = connect(addr, Hello::DialCode { code: 2 }).await;
        let mut ans = answer(addr, &mut lb, b).await;
        assert_eq!(notice(&mut d).await, Some(Notice::Paired));
        send(&mut d, b"hi".to_vec()).await;
        assert_eq!(read(&mut ans).await.as_deref(), Some(&b"hi"[..]));

        // The second dial is the last; the code is gone after it.
        let mut d2 = connect(addr, Hello::DialCode { code: 2 }).await;
        let _ = answer(addr, &mut lb, b).await;
        assert_eq!(notice(&mut d2).await, Some(Notice::Paired));
        let mut d3 = connect(addr, Hello::DialCode { code: 2 }).await;
        assert_eq!(notice(&mut d3).await, Some(Notice::Error(Refusal::Offline)));

        // Released, or the listener gone: the code reaches nobody.
        send(&mut la, Control::Release.encode()).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut d4 = connect(addr, Hello::DialCode { code: 1 }).await;
        assert_eq!(notice(&mut d4).await, Some(Notice::Error(Refusal::Offline)));
        send(&mut la, Control::Claim.encode()).await;
        assert_eq!(notice(&mut la).await, Some(Notice::Code(1)));
        drop(la);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(lock(&relay.codes).is_empty());
        let mut d5 = connect(addr, Hello::DialCode { code: 1 }).await;
        assert_eq!(notice(&mut d5).await, Some(Notice::Error(Refusal::Offline)));
    }

    #[tokio::test]
    async fn pairing_codes_expire() {
        let settings = Settings {
            code_life: Duration::from_millis(200),
            ..Settings::default()
        };
        let (addr, relay) = start(Registration::Open, settings).await;
        let secret: Key = ch::random().unwrap();
        let mut l = listen(addr, secret).await;
        send(&mut l, Control::Claim.encode()).await;
        assert_eq!(notice(&mut l).await, Some(Notice::Code(1)));
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut d = connect(addr, Hello::DialCode { code: 1 }).await;
        assert_eq!(notice(&mut d).await, Some(Notice::Error(Refusal::Offline)));
        send(&mut l, Control::Claim.encode()).await;
        assert_eq!(notice(&mut l).await, Some(Notice::Code(1)));
        tokio::time::sleep(Duration::from_millis(300)).await;
        relay.sweep();
        assert!(lock(&relay.codes).is_empty());
        // Anything else from a listener still ends it.
        send(&mut l, vec![0x7F]).await;
        assert!(read(&mut l).await.is_none());
    }

    #[tokio::test]
    async fn offline_wrong_secret_and_timeout() {
        let settings = Settings {
            answer: Duration::from_millis(300),
            ..Settings::default()
        };
        let (addr, _) = start(Registration::Open, settings).await;
        let secret: Key = ch::random().unwrap();
        let mailbox = ch::mailbox_of(&secret);
        let mut phone = connect(addr, Hello::Dial { mailbox }).await;
        assert_eq!(
            notice(&mut phone).await,
            Some(Notice::Error(Refusal::Offline))
        );
        let mut l = listen(addr, secret).await;
        let mut phone = connect(addr, Hello::Dial { mailbox }).await;
        let Some(Notice::Incoming(session)) = notice(&mut l).await else {
            panic!()
        };
        // Knowing the session id is not enough: the answer must come from the secret holder.
        let mut thief = connect(
            addr,
            Hello::Answer {
                secret: ch::random().unwrap(),
                session,
            },
        )
        .await;
        assert_eq!(
            notice(&mut thief).await,
            Some(Notice::Error(Refusal::Timeout))
        );
        // Nobody answers in time.
        assert_eq!(
            notice(&mut phone).await,
            Some(Notice::Error(Refusal::Timeout))
        );
        // Too late now.
        let mut late = connect(addr, Hello::Answer { secret, session }).await;
        assert_eq!(
            notice(&mut late).await,
            Some(Notice::Error(Refusal::Timeout))
        );
    }

    #[tokio::test]
    async fn reconnecting_pc_replaces_its_listener() {
        let (addr, relay) = start(Registration::Open, Settings::default()).await;
        let secret: Key = ch::random().unwrap();
        let mut old = listen(addr, secret).await;
        let mut new = listen(addr, secret).await;
        assert_eq!(
            notice(&mut old).await,
            Some(Notice::Error(Refusal::Replaced))
        );
        let mailbox = ch::mailbox_of(&secret);
        let _phone = connect(addr, Hello::Dial { mailbox }).await;
        assert!(matches!(notice(&mut new).await, Some(Notice::Incoming(_))));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(relay.stats.listening.load(Ordering::Relaxed), 1);
        drop(new);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(relay.stats.listening.load(Ordering::Relaxed), 0);
        let mut phone = connect(addr, Hello::Dial { mailbox }).await;
        assert_eq!(
            notice(&mut phone).await,
            Some(Notice::Error(Refusal::Offline))
        );
    }

    #[tokio::test]
    async fn invite_only_relay() {
        let (addr, relay) = start(Registration::Invite, Settings::default()).await;
        let secret: Key = ch::random().unwrap();
        let mut l = connect(
            addr,
            Hello::Listen {
                secret,
                invite: None,
            },
        )
        .await;
        assert_eq!(
            notice(&mut l).await,
            Some(Notice::Error(Refusal::InviteRequired))
        );
        let code = relay.admission().create_invite(1).unwrap();
        let mut l = connect(
            addr,
            Hello::Listen {
                secret,
                invite: Some(code.clone()),
            },
        )
        .await;
        assert_eq!(notice(&mut l).await, Some(Notice::Ready));
        drop(l);
        // Admitted for good; the code is spent.
        listen(addr, secret).await;
        let mut other = connect(
            addr,
            Hello::Listen {
                secret: ch::random().unwrap(),
                invite: Some(code),
            },
        )
        .await;
        assert_eq!(
            notice(&mut other).await,
            Some(Notice::Error(Refusal::InviteInvalid))
        );
        std::fs::remove_dir_all(&relay.admission().state).unwrap();
    }

    #[tokio::test]
    async fn limits() {
        let settings = Settings {
            sessions_per_mailbox: 1,
            hellos_per_minute: 6,
            ..Settings::default()
        };
        let (addr, _) = start(Registration::Open, settings).await;
        let secret: Key = ch::random().unwrap();
        let mailbox = ch::mailbox_of(&secret);
        let mut l = listen(addr, secret).await; // 1
        let _first = connect(addr, Hello::Dial { mailbox }).await; // 2
        assert!(matches!(notice(&mut l).await, Some(Notice::Incoming(_))));
        let mut second = connect(addr, Hello::Dial { mailbox }).await; // 3
        assert_eq!(
            notice(&mut second).await,
            Some(Notice::Error(Refusal::Busy))
        );
        let mut bad = connect(addr, Hello::Dial { mailbox }).await; // 4
        let _ = notice(&mut bad).await;
        for _ in 0..2 {
            let mut c = connect(addr, Hello::Dial { mailbox: [0; 32] }).await; // 5, 6
            let _ = notice(&mut c).await;
        }
        let mut limited = connect(addr, Hello::Dial { mailbox }).await; // 7
        assert_eq!(
            notice(&mut limited).await,
            Some(Notice::Error(Refusal::RateLimited))
        );
    }

    #[tokio::test]
    async fn garbage_hello() {
        let (addr, _) = start(Registration::Open, Settings::default()).await;
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut s, _) = client_async(format!("ws://{addr}/"), MaybeTlsStream::Plain(tcp))
            .await
            .unwrap();
        s.send(Message::binary(vec![9, 9, 9])).await.unwrap();
        assert_eq!(notice(&mut s).await, Some(Notice::Error(Refusal::BadHello)));
    }

    #[tokio::test]
    async fn notifications_through_the_relay() {
        use crate::push::tests::{apns, fake};
        use sara_channel::push::{self, Destination, Outcome, Service};
        // Without a gateway: refused with "no notifications here".
        let (addr, _) = start(Registration::Invite, Settings::default()).await;
        let hello = Hello::Push {
            kind: Kind::Done,
            reference: [1; 16],
            ticket: vec![1; 40],
        };
        let mut c = connect(addr, hello.clone()).await;
        assert_eq!(notice(&mut c).await, Some(Notice::Error(Refusal::NoPush)));

        // With one: needs no admission (a computer on any relay may use it).
        let (base, seen) = fake(vec![(200, String::new())]).await;
        let k = ch::Keypair::generate().unwrap();
        let gw = Gateway::new(vec![k.clone()], Some(apns(&base)), None).unwrap();
        let (addr, relay) = start_with(Registration::Closed, Settings::default(), Some(gw)).await;
        let ticket = push::seal(
            &k.public,
            &Destination {
                service: Service::Apns,
                token: "feed".into(),
                sandbox: false,
            },
        )
        .unwrap();
        let mut c = connect(
            addr,
            Hello::Push {
                kind: Kind::Approval,
                reference: [2; 16],
                ticket,
            },
        )
        .await;
        assert_eq!(notice(&mut c).await, Some(Notice::Pushed(Outcome::Sent)));
        assert!(read(&mut c).await.is_none());
        assert_eq!(seen.lock().unwrap()[0].path, "/3/device/feed");
        assert_eq!(
            relay
                .gateway
                .as_ref()
                .unwrap()
                .stats
                .sent
                .load(Ordering::Relaxed),
            1
        );
        // A ticket it cannot open: gone.
        let mut c = connect(addr, hello).await;
        assert_eq!(notice(&mut c).await, Some(Notice::Pushed(Outcome::Gone)));
    }
}
