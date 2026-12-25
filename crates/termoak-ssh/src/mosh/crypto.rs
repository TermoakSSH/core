//! Datagram encryption: AES-128 in OCB3 mode (RFC 7253) with a 128-bit tag.
//!
//! The nonce is a 63-bit counter with the direction in its top bit, sent in
//! clear in front of the ciphertext. A counter value is never used twice
//! with a key: a session is not stored or resumed by another process.

use aes::Aes128;
use base64::Engine;
use ocb3::aead::consts::U12;
use ocb3::aead::{Aead, KeyInit};
use ocb3::{Nonce, Ocb3};
use zeroize::Zeroize;

/// Who sends a datagram (the top bit of its nonce).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Direction {
    ToServer,
    ToClient,
}

const TO_CLIENT: u64 = 1 << 63;
/// Nonce sent in front, and the tag behind.
pub(super) const OVERHEAD: usize = 8 + 16;

/// The cipher of a session.
pub(super) struct Cipher(Ocb3<Aes128, U12>);

impl Cipher {
    /// The key as `mosh-server` prints it: 22 characters of base64 without
    /// its padding (16 bytes).
    pub fn from_text(text: &str) -> Option<Self> {
        if text.len() != 22 {
            return None;
        }
        let mut key = base64::engine::general_purpose::STANDARD
            .decode(format!("{text}=="))
            .ok()?;
        let cipher = Ocb3::new_from_slice(&key).ok().map(Self);
        key.zeroize();
        cipher
    }

    fn nonce(value: u64) -> Nonce<U12> {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&value.to_be_bytes());
        n.into()
    }

    pub fn seal(&self, direction: Direction, seq: u64, plain: &[u8]) -> Vec<u8> {
        let value = seq & !TO_CLIENT
            | if direction == Direction::ToClient {
                TO_CLIENT
            } else {
                0
            };
        let mut out = value.to_be_bytes().to_vec();
        let sealed = self
            .0
            .encrypt(&Self::nonce(value), plain)
            .expect("a datagram is far below the limit of the mode");
        out.extend_from_slice(&sealed);
        out
    }

    /// `None`: it is not from the other end of this session.
    pub fn open(&self, datagram: &[u8]) -> Option<(Direction, u64, Vec<u8>)> {
        if datagram.len() < OVERHEAD {
            return None;
        }
        let (head, sealed) = datagram.split_at(8);
        let value = u64::from_be_bytes(head.try_into().ok()?);
        let plain = self.0.decrypt(&Self::nonce(value), sealed).ok()?;
        let direction = if value & TO_CLIENT != 0 {
            Direction::ToClient
        } else {
            Direction::ToServer
        };
        Some((direction, value & !TO_CLIENT, plain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc_7253_vectors() {
        // Appendix A, those without associated data (Mosh has none).
        let cipher =
            Ocb3::<Aes128, U12>::new_from_slice(&hex("000102030405060708090A0B0C0D0E0F")).unwrap();
        for (nonce, plain, sealed) in [
            (
                "BBAA99887766554433221100",
                "",
                "785407BFFFC8AD9EDCC5520AC9111EE6",
            ),
            (
                "BBAA99887766554433221103",
                "0001020304050607",
                "45DD69F8F5AAE72414054CD1F35D82760B2CD00D2F99BFA9",
            ),
            (
                "BBAA99887766554433221106",
                "000102030405060708090A0B0C0D0E0F",
                "5CE88EC2E0692706A915C00AEB8B2396F40E1C743F52436BDF06D8FA1ECA343D",
            ),
        ] {
            let nonce: [u8; 12] = hex(nonce).try_into().unwrap();
            let got = cipher.encrypt(&nonce.into(), &hex(plain)[..]).unwrap();
            assert_eq!(got, hex(sealed));
        }
    }

    #[test]
    fn seals_and_opens() {
        let c = Cipher::from_text("AAECAwQFBgcICQoLDA0ODw").unwrap();
        let d = c.seal(Direction::ToClient, 7, b"hello");
        assert_eq!(d.len(), OVERHEAD + 5);
        assert_eq!(
            c.open(&d),
            Some((Direction::ToClient, 7, b"hello".to_vec()))
        );
        assert_eq!(
            c.open(&c.seal(Direction::ToServer, 7, b"")),
            Some((Direction::ToServer, 7, vec![]))
        );
        // Changed anywhere (also the direction or the counter), it is refused.
        for i in 0..d.len() {
            let mut bad = d.clone();
            bad[i] ^= if i == 0 { 0x80 } else { 1 };
            assert_eq!(c.open(&bad), None, "byte {i}");
        }
        assert_eq!(c.open(&d[..10]), None);
        let other = Cipher::from_text("AAECAwQFBgcICQoLDA0ODg").unwrap();
        assert_eq!(other.open(&d), None);
    }

    #[test]
    fn keys_as_printed() {
        assert!(Cipher::from_text("short").is_none());
        assert!(Cipher::from_text("!!ECAwQFBgcICQoLDA0ODw").is_none());
        assert!(Cipher::from_text("AAECAwQFBgcICQoLDA0ODwAA").is_none());
    }
}
