//! Initiator-side Ethereum RLPx transport (EIP-8 handshake and RLPx v5 frames).
//!
//! Wire format: <https://github.com/ethereum/devp2p/blob/master/rlpx.md>.
//! Handshake extensions: <https://eips.ethereum.org/EIPS/eip-8>.

use std::io::{self, Read, Write};

use aes::cipher::{BlockEncrypt, KeyInit, KeyIvInit, StreamCipher};
use aes::{Aes128, Aes256};
use hmac::{Hmac, Mac};
use k256::ecdh::{SharedSecret, diffie_hellman};
use k256::ecdsa::SigningKey;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{PublicKey, SecretKey};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use snap::raw::{Decoder, Encoder, decompress_len, max_compress_len};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::messages::P2p;
use crate::rlp::{self, Item};

const HANDSHAKE_VERSION: u64 = 4;
// EIP-8 recommends a random auth padding length in this inclusive range.
const MIN_AUTH_PADDING: u16 = 100;
const MAX_AUTH_PADDING: u16 = 300;
const ECIES_PUBLIC_KEY_LEN: usize = 65; // Uncompressed SEC1 key, including its prefix.
const ECIES_TAG_LEN: usize = 32; // HMAC-SHA256.
const BLOCK_LEN: usize = 16; // AES block size, including the ECIES IV.
const ECIES_OVERHEAD: usize = ECIES_PUBLIC_KEY_LEN + BLOCK_LEN + ECIES_TAG_LEN;
const SIZE_PREFIX_LEN: usize = 2; // EIP-8 u16 handshake size.
const FRAME_SIZE_LEN: usize = 3; // RLPx u24 frame-data size.
const MAX_FRAME_DATA: usize = (1 << (FRAME_SIZE_LEN * u8::BITS as usize)) - 1;
const FRAME_HEADER_LEN: usize = BLOCK_LEN;
const FRAME_MAC_LEN: usize = BLOCK_LEN;
const FRAME_OVERHEAD: usize = FRAME_HEADER_LEN + 2 * FRAME_MAC_LEN;
// RLP list [0, 0] followed by the header's zero padding.
const HEADER_DATA: [u8; FRAME_HEADER_LEN - FRAME_SIZE_LEN] =
    [0xc2, 0x80, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const MAX_CODE_LEN: usize = 1 + size_of::<u64>(); // RLP prefix plus uint64.

/// The RLPx cap on uncompressed message payloads.
pub const MAX_MESSAGE_PAYLOAD: usize = 16 * 1024 * 1024;

type FrameCipher = ctr::Ctr128BE<Aes256>;
type EciesCipher = ctr::Ctr128BE<Aes128>;
type EciesMac = Hmac<Sha256>;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Rlp(rlp::Error),
    Random(rand_core::Error),
    InvalidPublicKey,
    Signature,
    HandshakeSize,
    KeyDerivation,
    HandshakeMac,
    HeaderMac,
    FrameMac,
    FrameSize(usize),
    HeaderData,
    FramePadding,
    PayloadTooLarge { size: usize, limit: usize },
    Snappy(snap::Error),
    Cipher,
    Allocation(usize),
    Failed,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "RLPx I/O: {error}"),
            Self::Rlp(error) => write!(f, "RLPx RLP: {error}"),
            Self::Random(error) => write!(f, "RLPx randomness: {error}"),
            Self::Snappy(error) => write!(f, "RLPx Snappy: {error}"),
            reason => write!(f, "RLPx {reason:?}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Rlp(error) => Some(error),
            Self::Snappy(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<rlp::Error> for Error {
    fn from(error: rlp::Error) -> Self {
        Self::Rlp(error)
    }
}

impl From<snap::Error> for Error {
    fn from(error: snap::Error) -> Self {
        Self::Snappy(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageSize {
    /// Payload bytes before Snappy compression.
    pub raw: usize,
    /// Payload bytes on the wire, excluding the message code and frame envelope.
    pub compressed: usize,
    /// Full frame bytes, including the message code, padding, and authentication tags.
    pub wire: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Message {
    pub code: u64,
    pub payload: Vec<u8>,
    pub size: MessageSize,
}

/// A keyed RLPx connection. Receiving the first authenticated frame completes
/// remote authentication. The session layer performs Hello and capability negotiation.
pub struct Transport<T> {
    stream: T,
    ingress: Direction,
    egress: Direction,
    snappy: Option<Encoder>,
    state: StreamState,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamState {
    Open,
    ReadTimedOut,
    Closed,
}

impl<T: Read + Write> Transport<T> {
    /// Sends an EIP-8 auth packet and consumes the EIP-8 acknowledgement.
    /// The caller supplies an ordinary blocking stream and configures its deadlines.
    pub fn connect(mut stream: T, local: &SecretKey, remote: &PublicKey) -> Result<Self, Error> {
        let ephemeral = random_secret()?;
        let mut initiator_nonce = [0; 32];
        random(&mut initiator_nonce)?;

        let auth = encode_auth(local, remote, &ephemeral, &initiator_nonce)?;
        stream.write_all(&auth)?;
        stream.flush()?;

        let ack = read_handshake_packet(&mut stream)?;
        let (remote_ephemeral, recipient_nonce) = decode_ack(local, &ack)?;
        let ephemeral_shared = shared_secret(&ephemeral, &remote_ephemeral);
        let secrets = Secrets::derive(&ephemeral_shared, &initiator_nonce, &recipient_nonce);
        let ingress = Direction::new(&secrets, &initiator_nonce, &ack);
        let egress = Direction::new(&secrets, &recipient_nonce, &auth);
        Ok(Self {
            stream,
            ingress,
            egress,
            snappy: None,
            state: StreamState::Open,
        })
    }

    /// Enables RLPx raw-block Snappy after the session exchanges uncompressed Hello.
    pub fn set_snappy(&mut self, enabled: bool) {
        if enabled != self.snappy.is_some() {
            self.snappy = enabled.then(Encoder::new);
        }
    }

    /// Access the underlying stream to configure I/O, such as socket deadlines.
    /// Reading or writing bytes directly desynchronizes RLPx.
    pub fn io_mut(&mut self) -> &mut T {
        &mut self.stream
    }

    pub(crate) fn io(&self) -> &T {
        &self.stream
    }

    /// Reads one message, checking the caller's uncompressed payload cap before
    /// allocating a Snappy output buffer. Any error terminates frame processing.
    pub fn read_message_limited(&mut self, max_payload: usize) -> Result<Message, Error> {
        if self.state != StreamState::Open {
            return Err(Error::Failed);
        }
        let result = self.read_message_inner(max_payload.min(MAX_MESSAGE_PAYLOAD));
        match &result {
            Err(Error::Io(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                self.state = StreamState::ReadTimedOut;
            }
            Err(_) => self.state = StreamState::Closed,
            Ok(_) => {}
        }
        result
    }

    fn read_message_inner(&mut self, max_payload: usize) -> Result<Message, Error> {
        let max_frame_data = if self.snappy.is_some() {
            MAX_FRAME_DATA
        } else {
            MAX_FRAME_DATA.min(max_payload + MAX_CODE_LEN)
        };
        let mut frame_data = self.ingress.read_frame(&mut self.stream, max_frame_data)?;
        let wire = FRAME_OVERHEAD + frame_data.len().next_multiple_of(BLOCK_LEN);
        let (code, data) = Item::prefix(&frame_data)?;
        let code = code.uint()?;
        let compressed = data.len();
        let payload = if self.snappy.is_some() {
            decompress_payload(data, max_payload)?
        } else {
            check_payload_len(compressed, max_payload)?;
            let payload_offset = frame_data.len() - compressed;
            frame_data.copy_within(payload_offset.., 0);
            frame_data.truncate(compressed);
            frame_data
        };
        let size = MessageSize {
            raw: payload.len(),
            compressed,
            wire,
        };
        Ok(Message {
            code,
            payload,
            size,
        })
    }

    pub fn write_message(&mut self, code: u64, payload: &[u8]) -> Result<MessageSize, Error> {
        if self.state != StreamState::Open {
            return Err(Error::Failed);
        }
        self.write_message_inner(code, payload)
    }

    /// A receive timeout invalidates ingress, but leaves the independent
    /// egress state available for one best-effort Disconnect.
    pub(crate) fn write_disconnect(&mut self, payload: &[u8]) -> Result<MessageSize, Error> {
        if self.state == StreamState::Closed {
            return Err(Error::Failed);
        }
        let result = self.write_message_inner(P2p::DISCONNECT, payload);
        self.state = StreamState::Closed;
        result
    }

    fn write_message_inner(&mut self, code: u64, payload: &[u8]) -> Result<MessageSize, Error> {
        check_payload_len(payload.len(), MAX_MESSAGE_PAYLOAD)?;
        let compressed;
        let wire_payload = if let Some(encoder) = &mut self.snappy {
            compressed = compress_payload(encoder, payload)?;
            compressed.as_slice()
        } else {
            payload
        };
        let mut message_code = Vec::with_capacity(MAX_CODE_LEN);
        rlp::encode_uint(&mut message_code, code);
        let data_len = message_code.len() + wire_payload.len();
        let mut frame = prepare_frame(&message_code, wire_payload)?;
        let result = self
            .egress
            .seal_frame(&mut frame, data_len)
            .and_then(|()| self.stream.write_all(&frame).map_err(Error::from))
            .and_then(|()| self.stream.flush().map_err(Error::from));
        if result.is_err() {
            self.state = StreamState::Closed;
        }
        result?;
        Ok(MessageSize {
            raw: payload.len(),
            compressed: wire_payload.len(),
            wire: frame.len(),
        })
    }
}

fn check_payload_len(size: usize, limit: usize) -> Result<(), Error> {
    if size > limit {
        return Err(Error::PayloadTooLarge { size, limit });
    }
    Ok(())
}

fn zeroed_buffer(size: usize) -> Result<Vec<u8>, Error> {
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(size)
        .map_err(|_| Error::Allocation(size))?;
    buffer.resize(size, 0);
    Ok(buffer)
}

fn compress_payload(encoder: &mut Encoder, data: &[u8]) -> Result<Vec<u8>, Error> {
    // Callers already checked the RLPx uncompressed-size limit.
    let mut compressed = zeroed_buffer(max_compress_len(data.len()))?;
    let size = encoder.compress(data, &mut compressed)?;
    compressed.truncate(size);
    Ok(compressed)
}

fn decompress_payload(data: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    let size = decompress_len(data)?;
    check_payload_len(size, limit)?;
    let mut payload = zeroed_buffer(size)?;
    Decoder::new().decompress(data, &mut payload)?;
    Ok(payload)
}

fn random(bytes: &mut [u8]) -> Result<(), Error> {
    OsRng.try_fill_bytes(bytes).map_err(Error::Random)
}

fn random_secret() -> Result<SecretKey, Error> {
    // Draw uniformly from the valid secp256k1 scalars and surface RNG errors.
    let mut scalar = Zeroizing::new([0; 32]);
    loop {
        random(scalar.as_mut())?;
        if let Ok(secret) = SecretKey::from_slice(scalar.as_ref()) {
            return Ok(secret);
        }
    }
}

fn auth_padding_len() -> Result<usize, Error> {
    // Sample uniformly over the EIP-8 recommendation, discarding draws that
    // would bias the modulo reduction.
    let range = MAX_AUTH_PADDING - MIN_AUTH_PADDING + 1;
    let uniform_limit = (u32::from(u16::MAX) + 1) / u32::from(range) * u32::from(range);
    loop {
        let mut bytes = [0; size_of::<u16>()];
        random(&mut bytes)?;
        let draw = u16::from_be_bytes(bytes);
        if u32::from(draw) < uniform_limit {
            return Ok(usize::from(MIN_AUTH_PADDING + draw % range));
        }
    }
}

fn shared_secret(local: &SecretKey, remote: &PublicKey) -> SharedSecret {
    diffie_hellman(local.to_nonzero_scalar(), remote.as_affine())
}

fn encode_auth(
    local: &SecretKey,
    remote: &PublicKey,
    ephemeral: &SecretKey,
    nonce: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    let shared = shared_secret(local, remote);
    let mut challenge = Zeroizing::new(*nonce);
    for (byte, secret) in challenge.iter_mut().zip(shared.raw_secret_bytes()) {
        *byte ^= secret;
    }
    let (signature, recovery_id) = SigningKey::from(ephemeral)
        .sign_prehash_recoverable(challenge.as_ref())
        .map_err(|_| Error::Signature)?;
    let mut recoverable_signature = [0; 65];
    recoverable_signature[..64].copy_from_slice(&signature.to_bytes());
    recoverable_signature[64] = recovery_id.to_byte();

    let local_public = local.public_key().to_encoded_point(false);
    let mut fields = Vec::new();
    rlp::encode_bytes(&mut fields, &recoverable_signature);
    rlp::encode_bytes(&mut fields, &local_public.as_bytes()[1..]);
    rlp::encode_bytes(&mut fields, nonce);
    rlp::encode_uint(&mut fields, HANDSHAKE_VERSION);

    let mut plaintext = Vec::new();
    rlp::encode_list(&mut plaintext, &fields);
    let padding_offset = plaintext.len();
    plaintext.resize(padding_offset + auth_padding_len()?, 0);
    random(&mut plaintext[padding_offset..])?;
    seal_ecies(remote, &plaintext)
}

fn read_handshake_packet(stream: &mut impl Read) -> Result<Vec<u8>, Error> {
    let mut prefix = [0; SIZE_PREFIX_LEN];
    stream.read_exact(&mut prefix)?;
    let size = usize::from(u16::from_be_bytes(prefix));
    if size < ECIES_OVERHEAD {
        return Err(Error::HandshakeSize);
    }
    // The 16-bit EIP-8 prefix bounds this allocation, including before authentication.
    let mut packet = zeroed_buffer(SIZE_PREFIX_LEN + size)?;
    packet[..SIZE_PREFIX_LEN].copy_from_slice(&prefix);
    stream.read_exact(&mut packet[SIZE_PREFIX_LEN..])?;
    Ok(packet)
}

fn decode_ack(local: &SecretKey, packet: &[u8]) -> Result<(PublicKey, [u8; 32]), Error> {
    let plaintext = open_ecies(local, packet)?;
    // EIP-8 permits trailing padding, extra list entries and version mismatches.
    let (body, _) = Item::prefix(&plaintext)?;
    let mut fields = body.list()?;
    let ephemeral = fields.required()?.fixed::<64>()?;
    let nonce = fields.required()?.fixed::<32>()?;
    fields.required()?.bytes()?;

    let mut sec1 = [0; ECIES_PUBLIC_KEY_LEN];
    sec1[0] = 0x04; // SEC1 uncompressed-point tag.
    sec1[1..].copy_from_slice(&ephemeral);
    let ephemeral = PublicKey::from_sec1_bytes(&sec1).map_err(|_| Error::InvalidPublicKey)?;
    Ok((ephemeral, nonce))
}

fn ecies_context(
    local: &SecretKey,
    remote: &PublicKey,
    iv: &[u8; BLOCK_LEN],
) -> Result<(EciesCipher, EciesMac), Error> {
    let shared = shared_secret(local, remote);
    let mut key_material = Zeroizing::new([0; 32]);
    concat_kdf::derive_key_into::<Sha256>(shared.raw_secret_bytes(), &[], key_material.as_mut())
        .map_err(|_| Error::KeyDerivation)?;
    let (encryption_key, mac_key) = key_material.split_at(BLOCK_LEN);
    let cipher =
        EciesCipher::new_from_slices(encryption_key, iv).map_err(|_| Error::KeyDerivation)?;
    let mac_key = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(mac_key)));
    let mac =
        <EciesMac as Mac>::new_from_slice(mac_key.as_ref()).map_err(|_| Error::KeyDerivation)?;
    Ok((cipher, mac))
}

fn seal_ecies(remote: &PublicKey, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let encrypted_len = plaintext
        .len()
        .checked_add(ECIES_OVERHEAD)
        .and_then(|len| u16::try_from(len).ok())
        .ok_or(Error::HandshakeSize)?;
    let prefix = encrypted_len.to_be_bytes();
    let ephemeral = random_secret()?;
    let public = ephemeral.public_key().to_encoded_point(false);
    let mut iv = [0; BLOCK_LEN];
    random(&mut iv)?;

    let (mut cipher, mut mac) = ecies_context(&ephemeral, remote, &iv)?;
    let mut packet = Vec::with_capacity(SIZE_PREFIX_LEN + usize::from(encrypted_len));
    packet.extend_from_slice(&prefix);
    packet.extend_from_slice(public.as_bytes());
    packet.extend_from_slice(&iv);
    let cipher_offset = packet.len();
    packet.extend_from_slice(plaintext);
    cipher
        .try_apply_keystream(&mut packet[cipher_offset..])
        .map_err(|_| Error::Cipher)?;
    mac.update(&packet[cipher_offset - BLOCK_LEN..]);
    mac.update(&prefix);
    packet.extend_from_slice(&mac.finalize().into_bytes());
    Ok(packet)
}

fn open_ecies(local: &SecretKey, packet: &[u8]) -> Result<Vec<u8>, Error> {
    let (prefix, body) = packet
        .split_first_chunk::<SIZE_PREFIX_LEN>()
        .ok_or(Error::HandshakeSize)?;
    if usize::from(u16::from_be_bytes(*prefix)) != body.len() {
        return Err(Error::HandshakeSize);
    }
    let (public, encrypted) = body
        .split_first_chunk::<ECIES_PUBLIC_KEY_LEN>()
        .ok_or(Error::HandshakeSize)?;
    if public[0] != 0x04 {
        return Err(Error::InvalidPublicKey);
    }
    let remote = PublicKey::from_sec1_bytes(public).map_err(|_| Error::InvalidPublicKey)?;
    let (authenticated, tag) = encrypted
        .split_last_chunk::<ECIES_TAG_LEN>()
        .ok_or(Error::HandshakeSize)?;
    let (iv, ciphertext) = authenticated
        .split_first_chunk::<BLOCK_LEN>()
        .ok_or(Error::HandshakeSize)?;
    let (mut cipher, mut mac) = ecies_context(local, &remote, iv)?;
    mac.update(authenticated);
    mac.update(prefix);
    mac.verify_slice(tag).map_err(|_| Error::HandshakeMac)?;

    let mut plaintext = zeroed_buffer(ciphertext.len())?;
    plaintext.copy_from_slice(ciphertext);
    cipher
        .try_apply_keystream(&mut plaintext)
        .map_err(|_| Error::Cipher)?;
    Ok(plaintext)
}

struct Secrets {
    aes: Zeroizing<[u8; 32]>,
    mac: Zeroizing<[u8; 32]>,
}

impl Secrets {
    fn derive(
        ephemeral: &SharedSecret,
        initiator_nonce: &[u8; 32],
        recipient_nonce: &[u8; 32],
    ) -> Self {
        let nonce_hash = keccak256(recipient_nonce, initiator_nonce);
        let ephemeral = ephemeral.raw_secret_bytes();
        let shared = Zeroizing::new(keccak256(ephemeral, &nonce_hash));
        let aes = Zeroizing::new(keccak256(ephemeral, shared.as_ref()));
        let mac = Zeroizing::new(keccak256(ephemeral, aes.as_ref()));
        Self { aes, mac }
    }
}

fn keccak256(first: &[u8], second: &[u8]) -> [u8; 32] {
    let mut hash = Keccak256::new();
    hash.update(first);
    hash.update(second);
    hash.finalize().into()
}

struct Direction {
    cipher: FrameCipher,
    mac_cipher: Aes256,
    mac: Keccak256,
}

impl Direction {
    fn new(secrets: &Secrets, nonce: &[u8; 32], transcript: &[u8]) -> Self {
        let cipher = FrameCipher::new((&*secrets.aes).into(), (&[0; BLOCK_LEN]).into());
        let mac_cipher = Aes256::new((&*secrets.mac).into());
        let mut seed = Zeroizing::new(*nonce);
        for (byte, secret) in seed.iter_mut().zip(secrets.mac.iter()) {
            *byte ^= secret;
        }
        let mut mac = Keccak256::new();
        mac.update(seed.as_ref());
        mac.update(transcript);
        Self {
            cipher,
            mac_cipher,
            mac,
        }
    }

    fn read_frame(&mut self, stream: &mut impl Read, max_data: usize) -> Result<Vec<u8>, Error> {
        let mut envelope = [0; FRAME_HEADER_LEN + FRAME_MAC_LEN];
        stream.read_exact(&mut envelope)?;
        let (header, tag) = envelope.split_at_mut(FRAME_HEADER_LEN);
        if !bool::from(self.header_tag(header).as_slice().ct_eq(tag)) {
            return Err(Error::HeaderMac);
        }
        self.cipher
            .try_apply_keystream(header)
            .map_err(|_| Error::Cipher)?;
        if header[FRAME_SIZE_LEN..] != HEADER_DATA {
            return Err(Error::HeaderData);
        }
        let data_len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        if data_len == 0 || data_len > max_data {
            return Err(Error::FrameSize(data_len));
        }
        // The authenticated header and the 24-bit frame size bound this allocation.
        let padded_len = data_len.next_multiple_of(BLOCK_LEN);
        let mut frame = zeroed_buffer(padded_len + FRAME_MAC_LEN)?;
        stream.read_exact(&mut frame)?;
        let (body, tag) = frame.split_at_mut(padded_len);
        if !bool::from(self.frame_tag(body).as_slice().ct_eq(tag)) {
            return Err(Error::FrameMac);
        }
        self.cipher
            .try_apply_keystream(body)
            .map_err(|_| Error::Cipher)?;
        if body[data_len..].iter().any(|&byte| byte != 0) {
            return Err(Error::FramePadding);
        }
        frame.truncate(data_len);
        Ok(frame)
    }

    fn seal_frame(&mut self, frame: &mut [u8], data_len: usize) -> Result<(), Error> {
        // prepare_frame supplies a complete, padded envelope and a validated u24 size.
        let (header, body) = frame.split_at_mut(FRAME_HEADER_LEN);
        let (header_tag, body) = body.split_at_mut(FRAME_MAC_LEN);
        let (body, frame_tag) = body.split_at_mut(body.len() - FRAME_MAC_LEN);
        header[..FRAME_SIZE_LEN].copy_from_slice(&(data_len as u32).to_be_bytes()[1..]);
        header[FRAME_SIZE_LEN..].copy_from_slice(&HEADER_DATA);

        self.cipher
            .try_apply_keystream(header)
            .map_err(|_| Error::Cipher)?;
        header_tag.copy_from_slice(&self.header_tag(header));
        self.cipher
            .try_apply_keystream(body)
            .map_err(|_| Error::Cipher)?;
        frame_tag.copy_from_slice(&self.frame_tag(body));
        Ok(())
    }

    fn header_tag(&mut self, header: &[u8]) -> [u8; FRAME_MAC_LEN] {
        let digest = mac_prefix(&self.mac);
        self.update_mac(digest, header)
    }

    fn frame_tag(&mut self, body: &[u8]) -> [u8; FRAME_MAC_LEN] {
        self.mac.update(body);
        let digest = mac_prefix(&self.mac);
        self.update_mac(digest, &digest)
    }

    fn update_mac(&mut self, digest: [u8; FRAME_MAC_LEN], seed: &[u8]) -> [u8; FRAME_MAC_LEN] {
        let mut block = digest.into();
        self.mac_cipher.encrypt_block(&mut block);
        for (byte, seed_byte) in block.iter_mut().zip(seed) {
            *byte ^= seed_byte;
        }
        self.mac.update(block);
        mac_prefix(&self.mac)
    }
}

fn mac_prefix(hash: &Keccak256) -> [u8; FRAME_MAC_LEN] {
    let digest = hash.clone().finalize();
    let mut prefix = [0; FRAME_MAC_LEN];
    prefix.copy_from_slice(&digest[..FRAME_MAC_LEN]);
    prefix
}

fn prepare_frame(code: &[u8], payload: &[u8]) -> Result<Vec<u8>, Error> {
    // The message code is at most nine bytes, and payload has been bounded.
    let data_len = code.len() + payload.len();
    if data_len == 0 || data_len > MAX_FRAME_DATA {
        return Err(Error::FrameSize(data_len));
    }
    let mut frame = zeroed_buffer(FRAME_OVERHEAD + data_len.next_multiple_of(BLOCK_LEN))?;
    let data_offset = FRAME_HEADER_LEN + FRAME_MAC_LEN;
    let payload_offset = data_offset + code.len();
    frame[data_offset..payload_offset].copy_from_slice(code);
    frame[payload_offset..data_offset + data_len].copy_from_slice(payload);
    Ok(frame)
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
