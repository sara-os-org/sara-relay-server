//! Loopback transport prototype. The relay never interprets application frames.
use futures_util::{SinkExt, StreamExt};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{oneshot, Semaphore},
    time::timeout,
};
use tokio_tungstenite::{
    accept_async_with_config,
    tungstenite::{protocol::WebSocketConfig, Message},
    WebSocketStream,
};

type Socket = WebSocketStream<TcpStream>;
type Ticket = [u8; 32];
type Rooms = Arc<Mutex<HashMap<Ticket, oneshot::Sender<Socket>>>>;
const LIMIT: usize = 65536;
const WRITE: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> std::io::Result<()> {
    serve(TcpListener::bind(("127.0.0.1", 8765)).await?).await
}

async fn serve(listener: TcpListener) -> std::io::Result<()> {
    let rooms = Rooms::default();
    let slots = Arc::new(Semaphore::new(128));
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let rooms = rooms.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let _ = session(stream, rooms).await;
        });
    }
}

async fn hello(stream: TcpStream) -> Option<(Socket, u8, Ticket)> {
    let cfg = WebSocketConfig::default()
        .max_message_size(Some(LIMIT))
        .max_frame_size(Some(LIMIT))
        .read_buffer_size(4096)
        .write_buffer_size(0);
    let mut ws = accept_async_with_config(stream, Some(cfg)).await.ok()?;
    let Message::Binary(b) = ws.next().await?.ok()? else {
        return None;
    };
    if b.len() != 34 || b[0] != 1 {
        return None;
    }
    Some((ws, b[1], b[2..].try_into().ok()?))
}

async fn send(ws: &mut Socket, msg: Message) -> Option<()> {
    timeout(WRITE, ws.send(msg)).await.ok()?.ok()
}

async fn session(stream: TcpStream, rooms: Rooms) -> Option<()> {
    let (mut host, role, key) = timeout(WRITE, hello(stream)).await.ok()??;
    if role == 2 {
        let tx = rooms.lock().ok()?.remove(&key)?;
        return tx.send(host).ok();
    }
    if role != 1 {
        return None;
    }
    let (tx, mut rx) = oneshot::channel();
    {
        let mut map = rooms.lock().ok()?;
        if map.contains_key(&key) {
            return None;
        }
        map.insert(key, tx);
    }
    // Only remove this waiter: the ticket may already have been registered again.
    let peer = async {
        send(&mut host, Message::binary(vec![1u8])).await?;
        tokio::select! {
            peer=&mut rx=>peer.ok(),
            _=host.next()=>None,
            _=tokio::time::sleep(Duration::from_secs(30))=>None
        }
    }
    .await;
    rx.close();
    rooms.lock().ok()?.retain(|_, tx| !tx.is_closed());
    let mut guest = peer?;
    send(&mut host, Message::binary(vec![2u8])).await?;
    send(&mut guest, Message::binary(vec![2u8])).await?;
    loop {
        let (from_host, frame) = timeout(Duration::from_secs(90), async {
            tokio::select! {f=host.next()=>(true,f),f=guest.next()=>(false,f)}
        })
        .await
        .ok()?;
        let (src, dst) = if from_host {
            (&mut host, &mut guest)
        } else {
            (&mut guest, &mut host)
        };
        match frame?.ok()? {
            msg @ Message::Binary(_) => send(dst, msg).await?,
            Message::Ping(_) => timeout(WRITE, src.flush()).await.ok()?.ok()?,
            Message::Pong(_) => (),
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::client_async;
    async fn join(addr: std::net::SocketAddr, role: u8, id: u8) -> Socket {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut s, _) = client_async(format!("ws://{addr}/"), tcp).await.unwrap();
        let mut b = vec![1, role];
        b.extend([id; 32]);
        s.send(Message::binary(b)).await.unwrap();
        s
    }
    async fn read(s: &mut Socket) -> Option<Message> {
        timeout(Duration::from_secs(2), s.next())
            .await
            .unwrap()?
            .ok()
    }
    #[tokio::test]
    async fn routes_only_a_matching_pair() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener));
        let mut h = join(addr, 1, 3).await;
        assert_eq!(read(&mut h).await, Some(Message::binary(vec![1u8])));
        assert!(read(&mut join(addr, 1, 3).await).await.is_none());
        assert!(read(&mut join(addr, 2, 4).await).await.is_none());
        let mut g = join(addr, 2, 3).await;
        for s in [&mut h, &mut g] {
            assert_eq!(read(s).await, Some(Message::binary(vec![2u8])))
        }
        assert!(read(&mut join(addr, 2, 3).await).await.is_none());
        use sara_channel as ch;
        let pc = ch::generate().unwrap();
        let phone = ch::generate().unwrap();
        let mut a = ch::begin(true, &phone.private, &pc.public, &[3; 32]).unwrap();
        let mut b = ch::begin(false, &pc.private, &phone.public, &[3; 32]).unwrap();
        g.send(Message::binary(ch::hello(&mut a).unwrap()))
            .await
            .unwrap();
        ch::accept(&mut b, &read(&mut h).await.unwrap().into_data()).unwrap();
        h.send(Message::binary(ch::hello(&mut b).unwrap()))
            .await
            .unwrap();
        ch::accept(&mut a, &read(&mut g).await.unwrap().into_data()).unwrap();
        let mut a = a.into_transport_mode().unwrap();
        let mut b = b.into_transport_mode().unwrap();
        {
            let (sender, receiver, outbound, inbound) = (&mut a, &mut b, &mut g, &mut h);
            let msg = ch::seal(sender, b"request").unwrap();
            outbound.send(Message::binary(msg)).await.unwrap();
            assert_eq!(
                ch::open(receiver, &read(inbound).await.unwrap().into_data()).unwrap(),
                b"request"
            );
            let reply = ch::seal(receiver, b"event").unwrap();
            inbound.send(Message::binary(reply)).await.unwrap();
            assert_eq!(
                ch::open(sender, &read(outbound).await.unwrap().into_data()).unwrap(),
                b"event"
            );
        }
        h.send(Message::text("unsupported")).await.unwrap();
        assert!(read(&mut g).await.is_none());
    }

    #[tokio::test]
    async fn disconnect_drops_waiter() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let rooms = Rooms::default();
        let shared = rooms.clone();
        let task =
            tokio::spawn(async move { session(listener.accept().await.unwrap().0, shared).await });
        let mut h = join(addr, 1, 1).await;
        assert!(read(&mut h).await.is_some());
        drop(h);
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        assert!(rooms.lock().unwrap().is_empty());
    }
}
