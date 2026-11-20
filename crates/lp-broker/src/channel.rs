//! Broker protocol v2's encrypted channel (9.3c, audit L-10): the Noise handshakes, the key and
//! code derivations, and the chunked transport messages. Shared by the app ([`crate::server`]),
//! the Rust client ([`crate::client`]) and the native-messaging helper ([`crate::nmhost`]).
//!
//! * Paired clients: `Noise_NNpsk0_25519_ChaChaPoly_SHA256`, PSK = HKDF-SHA256 (no salt) of the
//!   client's 32-byte secret with info `"lp-broker/v2/psk\0" ‖ clientId` ([`psk`]); prologue
//!   `"lp-broker/2\0" ‖ kind ‖ "\0" ‖ clientId` ([`psk_prologue`]). A wrong secret fails at the
//!   first message on the app's side and at the second on the client's, so each side knows the
//!   other holds the secret, and every later byte is bound to this handshake.
//! * Pairing: `Noise_NN_25519_ChaChaPoly_SHA256`, prologue `"lp-broker/2/pair\0" ‖ kind ‖ "\0" ‖
//!   name` ([`pair_prologue`]). Both sides show [`comparison_code`] of the handshake hash: a relay
//!   in the middle ends up with two different handshakes and so two different codes.
//! * Transport: each JSON message is cut into chunks of at most [`MAX_CHUNK`] bytes. A chunk is
//!   one Noise transport message (frame `0x01 ‖ ciphertext`) whose plaintext is a flag byte
//!   ([`FLAG_FINAL`] or [`FLAG_MORE`]) and the chunk. Noise's counter nonces reject a replayed,
//!   reordered or changed frame (the connection is then closed); a message whose final chunk never
//!   arrives is discarded. Reassembled messages are limited to [`MAX_MESSAGE`].

use std::fmt;
use std::sync::{Arc, Mutex};

use lp_core::crypto::hkdf_sha256;
use snow::{Builder, HandshakeState, TransportState};
use zeroize::Zeroizing;

use crate::clients::ClientKind;
use crate::framing::MAX_MESSAGE;

pub const PSK_PATTERN: &str = "Noise_NNpsk0_25519_ChaChaPoly_SHA256";
pub const PAIR_PATTERN: &str = "Noise_NN_25519_ChaChaPoly_SHA256";

/// First byte of a frame that carries a Noise handshake message.
pub const TAG_HANDSHAKE: u8 = 0x00;
/// First byte of a frame that carries a Noise transport message.
pub const TAG_TRANSPORT: u8 = 0x01;
/// The last chunk of a message.
pub const FLAG_FINAL: u8 = 0;
/// More chunks of this message follow.
pub const FLAG_MORE: u8 = 1;
/// Most message bytes in one chunk.
pub const MAX_CHUNK: usize = 60_000;
/// Noise's authentication tag.
const TAG_LEN: usize = 16;
/// Largest handshake message we produce or accept (an ephemeral key and a tag).
const MAX_HANDSHAKE: usize = 256;

/// Why the channel failed. Every one of them ends the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelError {
    /// A message over [`MAX_MESSAGE`] bytes (sent or reassembled).
    TooLarge,
    /// A frame that is not a well-formed transport chunk.
    BadFrame,
    /// A frame that does not decrypt: changed, replayed, reordered, or from another session.
    Decrypt,
    /// The handshake failed (wrong key, wrong prologue, or not a handshake message).
    Handshake,
}

impl fmt::Display for ChannelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ChannelError::TooLarge => "the message is too large",
            ChannelError::BadFrame => "a frame is not part of the protocol",
            ChannelError::Decrypt => "a frame did not decrypt",
            ChannelError::Handshake => "the handshake failed",
        })
    }
}

impl std::error::Error for ChannelError {}

fn kind_name(kind: ClientKind) -> &'static [u8] {
    match kind {
        ClientKind::Extension => b"extension",
        ClientKind::Provider => b"provider",
    }
}

/// The PSK of a paired client: HKDF-SHA256 (no salt) of its secret, info
/// `"lp-broker/v2/psk\0" ‖ clientId`.
pub fn psk(secret: &[u8], client_id: &str) -> Zeroizing<[u8; 32]> {
    let mut info = b"lp-broker/v2/psk\0".to_vec();
    info.extend_from_slice(client_id.as_bytes());
    let key = hkdf_sha256(secret, &[], &info);
    Zeroizing::new(*key.as_bytes())
}

/// `"lp-broker/2\0" ‖ kind ‖ "\0" ‖ clientId`: binds the hello's kind and id to the handshake.
pub fn psk_prologue(kind: ClientKind, client_id: &str) -> Vec<u8> {
    let mut p = b"lp-broker/2\0".to_vec();
    p.extend_from_slice(kind_name(kind));
    p.push(0);
    p.extend_from_slice(client_id.as_bytes());
    p
}

/// `"lp-broker/2/pair\0" ‖ kind ‖ "\0" ‖ name`: binds the hello's kind and name (as sent) to the
/// pairing handshake.
pub fn pair_prologue(kind: ClientKind, name: &str) -> Vec<u8> {
    let mut p = b"lp-broker/2/pair\0".to_vec();
    p.extend_from_slice(kind_name(kind));
    p.push(0);
    p.extend_from_slice(name.as_bytes());
    p
}

/// The six digits both sides of a pairing show: HKDF-SHA256 (no salt) of the handshake hash with
/// info `"lp-broker/v2/sas\0"`, its first 8 bytes as a big-endian u64, modulo 10^6, zero-padded.
/// The bias of a 64-bit value modulo 10^6 is below 10^-13, so the code is uniform for all
/// purposes.
pub fn comparison_code(handshake_hash: &[u8]) -> String {
    let key = hkdf_sha256(handshake_hash, &[], b"lp-broker/v2/sas\0");
    let mut first = [0u8; 8];
    first.copy_from_slice(&key.as_bytes()[..8]);
    format!("{:06}", u64::from_be_bytes(first) % 1_000_000)
}

/// Starts a paired client's handshake (initiator) or the app's side of it (responder).
pub fn psk_handshake(
    initiator: bool,
    kind: ClientKind,
    client_id: &str,
    secret: &[u8],
) -> Result<HandshakeState, ChannelError> {
    let key = psk(secret, client_id);
    let prologue = psk_prologue(kind, client_id);
    let builder = Builder::new(PSK_PATTERN.parse().map_err(|_| ChannelError::Handshake)?)
        .psk(0, &key)
        .and_then(|b| b.prologue(&prologue))
        .map_err(|_| ChannelError::Handshake)?;
    if initiator {
        builder.build_initiator()
    } else {
        builder.build_responder()
    }
    .map_err(|_| ChannelError::Handshake)
}

/// Starts a pairing handshake (initiator: the new client; responder: the app).
pub fn pair_handshake(
    initiator: bool,
    kind: ClientKind,
    name: &str,
) -> Result<HandshakeState, ChannelError> {
    let prologue = pair_prologue(kind, name);
    let builder = Builder::new(PAIR_PATTERN.parse().map_err(|_| ChannelError::Handshake)?)
        .prologue(&prologue)
        .map_err(|_| ChannelError::Handshake)?;
    if initiator {
        builder.build_initiator()
    } else {
        builder.build_responder()
    }
    .map_err(|_| ChannelError::Handshake)
}

/// Writes this side's next handshake message as a frame (`0x00 ‖ message`).
pub fn handshake_frame(hs: &mut HandshakeState) -> Result<Vec<u8>, ChannelError> {
    let mut out = vec![0u8; MAX_HANDSHAKE];
    let n = hs
        .write_message(&[], &mut out)
        .map_err(|_| ChannelError::Handshake)?;
    let mut frame = Vec::with_capacity(n + 1);
    frame.push(TAG_HANDSHAKE);
    frame.extend_from_slice(&out[..n]);
    Ok(frame)
}

/// Reads the other side's handshake message from a frame. Fails on anything that is not a
/// handshake frame, and when the message does not authenticate (a wrong PSK or prologue).
pub fn read_handshake_frame(hs: &mut HandshakeState, frame: &[u8]) -> Result<(), ChannelError> {
    let Some((&TAG_HANDSHAKE, message)) = frame.split_first() else {
        return Err(ChannelError::Handshake);
    };
    if message.len() > MAX_HANDSHAKE {
        return Err(ChannelError::Handshake);
    }
    let mut payload = [0u8; MAX_HANDSHAKE];
    let n = hs
        .read_message(message, &mut payload)
        .map_err(|_| ChannelError::Handshake)?;
    // Neither side sends a handshake payload.
    if n != 0 {
        return Err(ChannelError::Handshake);
    }
    Ok(())
}

/// Splits a finished handshake into the sending and the receiving half.
pub fn split(hs: HandshakeState) -> Result<(Sealer, Opener), ChannelError> {
    if !hs.is_handshake_finished() {
        return Err(ChannelError::Handshake);
    }
    let transport = Arc::new(Mutex::new(
        hs.into_transport_mode()
            .map_err(|_| ChannelError::Handshake)?,
    ));
    Ok((
        Sealer {
            transport: transport.clone(),
        },
        Opener {
            transport,
            partial: Zeroizing::new(Vec::new()),
        },
    ))
}

/// Encrypts messages into transport frames (the sending half).
pub struct Sealer {
    transport: Arc<Mutex<TransportState>>,
}

impl Sealer {
    /// The frames of one message, in order. They must be written in this order, and no frame of
    /// another message in between.
    pub fn seal(&self, message: &[u8]) -> Result<Vec<Vec<u8>>, ChannelError> {
        if message.len() > MAX_MESSAGE {
            return Err(ChannelError::TooLarge);
        }
        let mut transport = self.transport.lock().unwrap_or_else(|e| e.into_inner());
        let mut frames = Vec::with_capacity(message.len() / MAX_CHUNK + 1);
        let mut chunks = message.chunks(MAX_CHUNK).peekable();
        // An empty message is one final chunk with nothing in it.
        let empty: &[u8] = &[];
        if chunks.peek().is_none() {
            frames.push(seal_chunk(&mut transport, FLAG_FINAL, empty)?);
        }
        while let Some(chunk) = chunks.next() {
            let flag = if chunks.peek().is_some() {
                FLAG_MORE
            } else {
                FLAG_FINAL
            };
            frames.push(seal_chunk(&mut transport, flag, chunk)?);
        }
        Ok(frames)
    }
}

fn seal_chunk(
    transport: &mut TransportState,
    flag: u8,
    chunk: &[u8],
) -> Result<Vec<u8>, ChannelError> {
    let mut plain = Zeroizing::new(Vec::with_capacity(chunk.len() + 1));
    plain.push(flag);
    plain.extend_from_slice(chunk);
    let mut frame = vec![0u8; 1 + plain.len() + TAG_LEN];
    frame[0] = TAG_TRANSPORT;
    let n = transport
        .write_message(&plain, &mut frame[1..])
        .map_err(|_| ChannelError::TooLarge)?;
    frame.truncate(1 + n);
    Ok(frame)
}

/// Decrypts transport frames and reassembles messages (the receiving half).
pub struct Opener {
    transport: Arc<Mutex<TransportState>>,
    partial: Zeroizing<Vec<u8>>,
}

impl Opener {
    /// Takes the next frame. `Ok(Some(message))` when it completed a message, `Ok(None)` when more
    /// chunks are to come. Any error is final: close the connection.
    pub fn open(&mut self, frame: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, ChannelError> {
        let Some((&TAG_TRANSPORT, ciphertext)) = frame.split_first() else {
            return Err(ChannelError::BadFrame);
        };
        if ciphertext.len() < TAG_LEN + 1 || ciphertext.len() > MAX_CHUNK + 1 + TAG_LEN {
            return Err(ChannelError::BadFrame);
        }
        let mut plain = Zeroizing::new(vec![0u8; ciphertext.len()]);
        let n = self
            .transport
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .read_message(ciphertext, &mut plain)
            .map_err(|_| ChannelError::Decrypt)?;
        let Some((&flag, chunk)) = plain[..n].split_first() else {
            return Err(ChannelError::BadFrame);
        };
        match flag {
            FLAG_FINAL => {}
            // An empty non-final chunk would let a peer send frames that never add up to anything.
            FLAG_MORE if !chunk.is_empty() => {}
            _ => return Err(ChannelError::BadFrame),
        }
        if self.partial.len() + chunk.len() > MAX_MESSAGE {
            return Err(ChannelError::TooLarge);
        }
        self.partial.extend_from_slice(chunk);
        if flag == FLAG_FINAL {
            Ok(Some(std::mem::take(&mut self.partial)))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair_of_channels(psk_mode: bool) -> ((Sealer, Opener), (Sealer, Opener), Vec<u8>) {
        let (mut client, mut server) = if psk_mode {
            (
                psk_handshake(true, ClientKind::Extension, "id", &[7; 32]).unwrap(),
                psk_handshake(false, ClientKind::Extension, "id", &[7; 32]).unwrap(),
            )
        } else {
            (
                pair_handshake(true, ClientKind::Extension, "Chrome").unwrap(),
                pair_handshake(false, ClientKind::Extension, "Chrome").unwrap(),
            )
        };
        let one = handshake_frame(&mut client).unwrap();
        read_handshake_frame(&mut server, &one).unwrap();
        let two = handshake_frame(&mut server).unwrap();
        read_handshake_frame(&mut client, &two).unwrap();
        let hash = client.get_handshake_hash().to_vec();
        assert_eq!(hash, server.get_handshake_hash());
        (split(client).unwrap(), split(server).unwrap(), hash)
    }

    #[test]
    fn a_wrong_secret_or_prologue_fails_the_handshake() {
        let mut client = psk_handshake(true, ClientKind::Extension, "id", &[7; 32]).unwrap();
        let mut server = psk_handshake(false, ClientKind::Extension, "id", &[8; 32]).unwrap();
        let one = handshake_frame(&mut client).unwrap();
        assert_eq!(
            read_handshake_frame(&mut server, &one),
            Err(ChannelError::Handshake)
        );
        // The same secret, another kind in the hello: also refused.
        let mut client = psk_handshake(true, ClientKind::Provider, "id", &[7; 32]).unwrap();
        let mut server = psk_handshake(false, ClientKind::Extension, "id", &[7; 32]).unwrap();
        let one = handshake_frame(&mut client).unwrap();
        assert!(read_handshake_frame(&mut server, &one).is_err());
        // A transport frame is not a handshake frame.
        let mut server = psk_handshake(false, ClientKind::Extension, "id", &[7; 32]).unwrap();
        let mut bad = handshake_frame(
            &mut psk_handshake(true, ClientKind::Extension, "id", &[7; 32]).unwrap(),
        )
        .unwrap();
        bad[0] = TAG_TRANSPORT;
        assert!(read_handshake_frame(&mut server, &bad).is_err());
    }

    #[test]
    fn the_psk_and_the_code_are_fixed_derivations() {
        // Different ids give different keys from the same secret.
        assert_ne!(*psk(&[1; 32], "a"), *psk(&[1; 32], "b"));
        assert_eq!(*psk(&[1; 32], "a"), *psk(&[1; 32], "a"));
        let code = comparison_code(&[0; 32]);
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
        assert_ne!(code, comparison_code(&[1; 32]));
    }

    #[test]
    fn messages_round_trip_in_chunks_and_any_change_is_refused() {
        for psk_mode in [true, false] {
            let ((client_tx, mut client_rx), (server_tx, mut server_rx), _) =
                pair_of_channels(psk_mode);
            let big: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
            let frames = client_tx.seal(&big).unwrap();
            assert_eq!(frames.len(), 3);
            assert!(server_rx.open(&frames[0]).unwrap().is_none());
            assert!(server_rx.open(&frames[1]).unwrap().is_none());
            assert_eq!(&*server_rx.open(&frames[2]).unwrap().unwrap(), &big);
            let empty = server_tx.seal(b"").unwrap();
            assert_eq!(empty.len(), 1);
            assert_eq!(&*client_rx.open(&empty[0]).unwrap().unwrap(), b"");

            // Replayed: the counter has moved on.
            let one = client_tx.seal(b"{}").unwrap();
            assert!(server_rx.open(&one[0]).unwrap().is_some());
            assert_eq!(server_rx.open(&one[0]), Err(ChannelError::Decrypt));
        }
        // Reordered.
        let ((tx, _), (_, mut rx), _) = pair_of_channels(true);
        let a = tx.seal(b"a").unwrap();
        let b = tx.seal(b"b").unwrap();
        assert_eq!(rx.open(&b[0]), Err(ChannelError::Decrypt));
        let _ = a;
        // Changed.
        let ((tx, _), (_, mut rx), _) = pair_of_channels(true);
        let mut f = tx.seal(b"{\"id\":1}").unwrap().remove(0);
        let last = f.len() - 1;
        f[last] ^= 1;
        assert_eq!(rx.open(&f), Err(ChannelError::Decrypt));
    }

    #[test]
    fn size_limits_hold_both_ways() {
        let ((tx, _), (_, mut rx), _) = pair_of_channels(true);
        assert_eq!(
            tx.seal(&vec![b'x'; MAX_MESSAGE + 1]).err(),
            Some(ChannelError::TooLarge)
        );
        // A peer that keeps sending "more" chunks is cut off at the limit.
        let mut transport = tx.transport.lock().unwrap();
        let chunk = vec![b'x'; MAX_CHUNK];
        let mut result = Ok(None);
        for _ in 0..(MAX_MESSAGE / MAX_CHUNK + 2) {
            let frame = seal_chunk(&mut transport, FLAG_MORE, &chunk).unwrap();
            result = rx.open(&frame);
            if result.is_err() {
                break;
            }
        }
        assert_eq!(result, Err(ChannelError::TooLarge));
        // Empty "more" chunks and unknown flags are refused.
        let ((tx, _), (_, mut rx), _) = pair_of_channels(true);
        let mut transport = tx.transport.lock().unwrap();
        let frame = seal_chunk(&mut transport, FLAG_MORE, b"").unwrap();
        assert_eq!(rx.open(&frame), Err(ChannelError::BadFrame));
        let ((tx, _), (_, mut rx), _) = pair_of_channels(true);
        let mut transport = tx.transport.lock().unwrap();
        let frame = seal_chunk(&mut transport, 7, b"x").unwrap();
        assert_eq!(rx.open(&frame), Err(ChannelError::BadFrame));
    }
}
