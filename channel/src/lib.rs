//! Endpoint code only. Keys must be pinned by an independent pairing ceremony.
//! Discard the connection and all channel state on ANY protocol error.
pub use snow::Keypair;
use snow::{Builder, Error, HandshakeState, TransportState};

fn builder<'a>() -> Result<Builder<'a>, Error> {
    Ok(Builder::new("Noise_KK_25519_ChaChaPoly_BLAKE2s".parse()?))
}
pub fn generate() -> Result<Keypair, Error> {
    builder()?.generate_keypair()
}

pub fn begin(
    initiator: bool,
    local: &[u8],
    pinned: &[u8],
    ticket: &[u8; 32],
) -> Result<HandshakeState, Error> {
    let mut context = b"sara-relay/v1/".to_vec();
    context.extend(ticket);
    let b = builder()?
        .local_private_key(local)?
        .remote_public_key(pinned)?
        .prologue(&context)?;
    if initiator {
        b.build_initiator()
    } else {
        b.build_responder()
    }
}

pub fn hello(h: &mut HandshakeState) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; 64];
    let n = h.write_message(&[], &mut bytes)?;
    bytes.truncate(n);
    Ok(bytes)
}
pub fn accept(h: &mut HandshakeState, bytes: &[u8]) -> Result<(), Error> {
    h.read_message(bytes, &mut [])?;
    Ok(())
}

pub fn seal(t: &mut TransportState, plain: &[u8]) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; plain.len().min(65519) + 16];
    let n = t.write_message(plain, &mut bytes)?;
    bytes.truncate(n);
    Ok(bytes)
}
pub fn open(t: &mut TransportState, bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut plain = vec![0; bytes.len().min(65535)];
    let n = t.read_message(bytes, &mut plain)?;
    plain.truncate(n);
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_pinned_peer_and_same_ticket() {
        let a = generate().unwrap();
        let b = generate().unwrap();
        let c = generate().unwrap();
        let msg = hello(&mut begin(true, &a.private, &b.public, &[1; 32]).unwrap()).unwrap();
        for (peer, id) in [(&c.public, 1), (&a.public, 2)] {
            let mut h = begin(false, &b.private, peer, &[id; 32]).unwrap();
            assert!(accept(&mut h, &msg).is_err());
        }
    }
    #[test]
    fn round_trip_and_duplicate() {
        let a = generate().unwrap();
        let b = generate().unwrap();
        let mut x = begin(true, &a.private, &b.public, &[1; 32]).unwrap();
        let mut y = begin(false, &b.private, &a.public, &[1; 32]).unwrap();
        accept(&mut y, &hello(&mut x).unwrap()).unwrap();
        accept(&mut x, &hello(&mut y).unwrap()).unwrap();
        let mut x = x.into_transport_mode().unwrap();
        let mut y = y.into_transport_mode().unwrap();
        let msg = seal(&mut x, b"example").unwrap();
        assert_eq!(open(&mut y, &msg).unwrap(), b"example");
        assert!(open(&mut y, &msg).is_err());
    }
}
