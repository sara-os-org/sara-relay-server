//! sara-relay-server: connects a SaraOS computer and the Sara phone app through one public
//! address, so neither needs port forwarding. Messages are end-to-end encrypted between the
//! two devices; the relay forwards ciphertext and keeps nothing on disk but its settings,
//! admitted mailboxes and invite codes. See README.md and PROTOCOL.md.

mod admission;
mod limit;
mod push;
mod relay;
mod tls;

use admission::{Admission, Registration};
use relay::{Relay, Settings};
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    process::ExitCode,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tokio::{net::TcpListener, sync::Semaphore};

const HELP: &str = "\
sara-relay-server — relay between a SaraOS computer and the Sara phone app

USAGE
  sara-relay-server [serve]            run the relay (settings below)
  sara-relay-server invite [--days N]  print a one-time invite code (default 7 days)
  sara-relay-server mailboxes          list admitted computers (mailbox ids)
  sara-relay-server revoke <id>        remove an admitted computer (8+ characters of its id;
                                       its other mailboxes go with it)
  sara-relay-server push-key [FILE]    make the notification ticket key (default STATE_DIR/push.key)
                                       if missing, and print its public key for the phone app
  sara-relay-server version

SETTINGS (environment; /etc/sara-relay-server/config for the service)
  SARA_RELAY_LISTEN            address:port (default 127.0.0.1:8765)
  SARA_RELAY_DOMAIN            this server's domain: automatic Let's Encrypt certificate,
                               wss:// on 0.0.0.0:443 (port 443 must be reachable)
  SARA_RELAY_ACME_EMAIL        contact address for Let's Encrypt (optional)
  SARA_RELAY_TLS_CERT          or your own PEM certificate chain: serve wss:// directly
  SARA_RELAY_TLS_KEY           PEM private key (reloaded on SIGHUP with the certificate)
  SARA_RELAY_REGISTRATION      invite (default), open or closed
  SARA_RELAY_STATE_DIR         admitted mailboxes and invites (default /var/lib/sara-relay-server)
  SARA_RELAY_TRUSTED_PROXIES   reverse proxy addresses whose X-Forwarded-For is believed
  SARA_RELAY_MAX_CONNECTIONS   open connections at once (default 1024)
  SARA_RELAY_ALLOW_PLAINTEXT   1: allow ws:// on a non-loopback address (a TLS proxy elsewhere)

NOTIFICATIONS (optional; on when a ticket key and APNs or FCM credentials are set)
  SARA_PUSH_KEYS               ticket key files, current first (default STATE_DIR/push.key)
  SARA_PUSH_APNS_KEY           APNs auth key (.p8 file from Apple)
  SARA_PUSH_APNS_KEY_ID        its key id
  SARA_PUSH_APNS_TEAM_ID       the Apple developer team id
  SARA_PUSH_APNS_TOPIC         the iOS app's bundle id
  SARA_PUSH_FCM_CREDENTIALS    Firebase service account JSON file
";

enum TlsSetting {
    None,
    Files(PathBuf, PathBuf),
    Acme {
        domain: String,
        email: Option<String>,
        staging: bool,
    },
}

struct Config {
    listen: SocketAddr,
    tls: TlsSetting,
    registration: Registration,
    state: PathBuf,
    trusted: Vec<IpAddr>,
    max_connections: usize,
    allow_plaintext: bool,
}

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

impl Config {
    fn from_env() -> Result<Self, String> {
        let tls = match (
            env("SARA_RELAY_DOMAIN"),
            env("SARA_RELAY_TLS_CERT"),
            env("SARA_RELAY_TLS_KEY"),
        ) {
            (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
                return Err("set SARA_RELAY_DOMAIN or SARA_RELAY_TLS_CERT/KEY, not both".into())
            }
            (Some(domain), None, None) => TlsSetting::Acme {
                domain,
                email: env("SARA_RELAY_ACME_EMAIL"),
                staging: env("SARA_RELAY_ACME_STAGING").as_deref() == Some("1"),
            },
            (None, Some(c), Some(k)) => TlsSetting::Files(c.into(), k.into()),
            (None, None, None) => TlsSetting::None,
            _ => return Err("set both SARA_RELAY_TLS_CERT and SARA_RELAY_TLS_KEY".into()),
        };
        let default_listen = match tls {
            TlsSetting::Acme { .. } => "0.0.0.0:443",
            _ => "127.0.0.1:8765",
        };
        let listen = env("SARA_RELAY_LISTEN")
            .unwrap_or_else(|| default_listen.into())
            .parse()
            .map_err(|e| format!("SARA_RELAY_LISTEN: {e}"))?;
        let registration = env("SARA_RELAY_REGISTRATION")
            .map(|v| v.parse())
            .transpose()?
            .unwrap_or(Registration::Invite);
        let trusted = env("SARA_RELAY_TRUSTED_PROXIES")
            .map(|v| {
                v.split([',', ' '])
                    .filter(|s| !s.is_empty())
                    .map(|s| {
                        s.parse()
                            .map_err(|e| format!("SARA_RELAY_TRUSTED_PROXIES '{s}': {e}"))
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .unwrap_or_default();
        let max_connections = env("SARA_RELAY_MAX_CONNECTIONS")
            .map(|v| {
                v.parse()
                    .map_err(|e| format!("SARA_RELAY_MAX_CONNECTIONS: {e}"))
            })
            .transpose()?
            .unwrap_or(1024);
        Ok(Config {
            listen,
            tls,
            registration,
            state: state_dir(),
            trusted,
            max_connections,
            allow_plaintext: env("SARA_RELAY_ALLOW_PLAINTEXT").as_deref() == Some("1"),
        })
    }
}

fn state_dir() -> PathBuf {
    env("SARA_RELAY_STATE_DIR")
        .or_else(|| env("STATE_DIRECTORY"))
        .unwrap_or_else(|| "/var/lib/sara-relay-server".into())
        .into()
}

fn admission() -> Admission {
    Admission {
        mode: env("SARA_RELAY_REGISTRATION")
            .and_then(|v| v.parse().ok())
            .unwrap_or(Registration::Invite),
        state: state_dir(),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        [] | ["serve"] => serve(),
        ["invite"] => invite(7),
        ["invite", "--days", n] => match n.parse() {
            Ok(n) => invite(n),
            Err(_) => Err("--days takes a number".into()),
        },
        ["mailboxes"] => mailboxes(),
        ["push-key"] => push_key(state_dir().join("push.key")),
        ["push-key", file] => push_key(file.into()),
        ["revoke", id] => admission()
            .revoke(id)
            .map(|ids| ids.iter().for_each(|id| println!("removed {id}")))
            .map_err(|e| e.to_string()),
        ["version" | "--version" | "-V"] => {
            println!("sara-relay-server {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["help" | "--help" | "-h"] => {
            print!("{HELP}");
            Ok(())
        }
        _ => Err(format!("unknown command\n\n{HELP}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sara-relay-server: {e}");
            ExitCode::FAILURE
        }
    }
}

fn invite(days: u64) -> Result<(), String> {
    let a = admission();
    if a.mode == Registration::Open {
        eprintln!("note: registration is open; codes are not needed until you set it to invite");
    }
    let code = a.create_invite(days).map_err(|e| {
        format!(
            "cannot write to {}: {e} (run as the service user or root)",
            a.state.display()
        )
    })?;
    eprintln!("Enter this code in SaraOS under Relay server (Settings → AI → Mobile devices, or Settings → Device sharing). It admits one computer (its phone link and device sharing) once, within {days} day(s):");
    println!("{code}");
    Ok(())
}

fn push_key(path: PathBuf) -> Result<(), String> {
    let k = push::create_key(&path)?;
    eprintln!(
        "Ticket key {} (keep it private; back it up). Public key for the phone app:",
        path.display()
    );
    println!("{}", sara_channel::b64(&k.public));
    Ok(())
}

fn mailboxes() -> Result<(), String> {
    let list = admission().list().map_err(|e| e.to_string())?;
    if list.is_empty() {
        println!("no admitted computers");
    }
    for m in &list {
        match &m.by {
            None => println!("{}  admitted {}", &m.id[..16], unix_date(m.at)),
            Some(by) => println!(
                "{}  admitted {}  same computer as {}",
                &m.id[..16],
                unix_date(m.at),
                &by[..16]
            ),
        }
    }
    Ok(())
}

/// YYYY-MM-DD (UTC) without a date library.
fn unix_date(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn serve() -> Result<(), String> {
    let cfg = Config::from_env()?;
    if matches!(cfg.tls, TlsSetting::None) && !cfg.listen.ip().is_loopback() && !cfg.allow_plaintext
    {
        return Err(format!(
            "{} is reachable from other machines without TLS. Set SARA_RELAY_TLS_CERT/KEY, \
             set SARA_RELAY_DOMAIN, listen on 127.0.0.1 behind a TLS reverse proxy, or set SARA_RELAY_ALLOW_PLAINTEXT=1 \
             if a TLS proxy on another machine forwards to it",
            cfg.listen
        ));
    }
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(run(cfg))
}

async fn run(cfg: Config) -> Result<(), String> {
    let gateway = push::Gateway::from_env(&cfg.state)?;
    let tls = match &cfg.tls {
        TlsSetting::None => None,
        TlsSetting::Files(cert, key) => Some(tls::Tls::files(cert.clone(), key.clone())?),
        TlsSetting::Acme {
            domain,
            email,
            staging,
        } => Some(tls::Tls::acme(
            domain.clone(),
            email.clone(),
            cfg.state.join("acme"),
            *staging,
        )?),
    };
    let listener = TcpListener::bind(cfg.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", cfg.listen))?;
    let relay = Relay::new(
        Settings {
            trusted_proxies: cfg.trusted.clone(),
            ..Settings::default()
        },
        Admission {
            mode: cfg.registration,
            state: cfg.state.clone(),
        },
        gateway,
    );
    eprintln!(
        "sara-relay-server {} listening on {}://{} (registration: {:?})",
        env!("CARGO_PKG_VERSION"),
        if tls.is_some() { "wss" } else { "ws" },
        cfg.listen,
        cfg.registration
    );
    if let Some(g) = &relay.gateway {
        eprintln!(
            "notifications on ({}), ticket key {}",
            g.services(),
            g.public_keys()[0]
        );
    }

    // Housekeeping and the totals-only log line.
    {
        let relay = relay.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(900));
            tick.tick().await;
            loop {
                tick.tick().await;
                relay.sweep();
                let s = &relay.stats;
                let pushes = relay
                    .gateway
                    .as_ref()
                    .map(|g| {
                        format!(
                            "; notifications sent {} gone {} failed {}",
                            g.stats.sent.load(Ordering::Relaxed),
                            g.stats.gone.load(Ordering::Relaxed),
                            g.stats.failed.load(Ordering::Relaxed),
                        )
                    })
                    .unwrap_or_default();
                eprintln!(
                    "totals: connections {} refused {} paired {}; now listening {} forwarding {}{pushes}",
                    s.connections.load(Ordering::Relaxed),
                    s.refused.load(Ordering::Relaxed),
                    s.paired.load(Ordering::Relaxed),
                    s.listening.load(Ordering::Relaxed),
                    s.forwarding.load(Ordering::Relaxed),
                );
            }
        });
    }
    if let Some(tls) = &tls {
        let tls = tls.clone();
        tokio::spawn(async move {
            let Ok(mut hup) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            else {
                return;
            };
            while hup.recv().await.is_some() {
                match tls.reload() {
                    Ok(()) => eprintln!("certificate reloaded"),
                    Err(e) => eprintln!("certificate reload failed, keeping the old one: {e}"),
                }
            }
        });
    }

    let slots = Arc::new(Semaphore::new(cfg.max_connections));
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| e.to_string())?;
    loop {
        let (tcp, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(c) => c,
                Err(e) => {
                    // Out of file descriptors and similar: back off instead of spinning.
                    eprintln!("accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            },
            _ = term.recv() => return Ok(()),
            _ = tokio::signal::ctrl_c() => return Ok(()),
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            relay.stats.refused.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let _ = tcp.set_nodelay(true);
        let relay = relay.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let io: Box<dyn relay::Stream> = match tls {
                Some(tls) => {
                    match tokio::time::timeout(Duration::from_secs(10), tls.acceptor().accept(tcp))
                        .await
                    {
                        Ok(Ok(s)) if !tls::Tls::is_challenge(&s) => Box::new(s),
                        _ => return,
                    }
                }
                None => Box::new(tcp),
            };
            relay.handle(io, peer.ip()).await;
        });
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn dates() {
        assert_eq!(super::unix_date(0), "1970-01-01");
        assert_eq!(super::unix_date(1_797_206_400), "2026-12-14");
    }
}
