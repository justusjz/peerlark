//! XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03), for hidden handshakes
//! (see "Hidden Handshake" in docs/wire-format.md).
//!
//! aws-lc-rs has ChaCha20-Poly1305 but not the extended-nonce variant, so
//! HChaCha20 is here: it derives a subkey from the key and the nonce's first
//! 16 bytes, and ChaCha20-Poly1305 (RFC 8439) encrypts under that subkey with
//! the nonce `0x00000000 || nonce[16..24]`. Every random nonce makes a new
//! subkey, so random nonces never repeat in practice and need no counter.

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// The ChaCha quarter round on four words of `s`.
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// HChaCha20: ChaCha20's 20 rounds over the constants, the key and a 16-byte
/// input, without the final addition; the subkey is the first and the last
/// row.
fn hchacha20(key: &[u8; KEY_LEN], input: &[u8; 16]) -> Zeroizing<[u8; KEY_LEN]> {
    let mut s = Zeroizing::new([0u32; 16]);
    s[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    for (word, bytes) in s[4..12].iter_mut().zip(key.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    for (word, bytes) in s[12..].iter_mut().zip(input.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    for _ in 0..10 {
        quarter_round(&mut s, 0, 4, 8, 12);
        quarter_round(&mut s, 1, 5, 9, 13);
        quarter_round(&mut s, 2, 6, 10, 14);
        quarter_round(&mut s, 3, 7, 11, 15);
        quarter_round(&mut s, 0, 5, 10, 15);
        quarter_round(&mut s, 1, 6, 11, 12);
        quarter_round(&mut s, 2, 7, 8, 13);
        quarter_round(&mut s, 3, 4, 9, 14);
    }
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    for (bytes, word) in out
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(s[..4].iter().chain(&s[12..]))
    {
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// The ChaCha20-Poly1305 key and nonce for `key` and the extended `nonce`.
fn inner(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN]) -> (LessSafeKey, Nonce) {
    let subkey = hchacha20(key, nonce[..16].try_into().expect("16 bytes"));
    let key = UnboundKey::new(&CHACHA20_POLY1305, subkey.as_ref()).expect("valid key length");
    let mut inner = [0u8; 12];
    inner[4..].copy_from_slice(&nonce[16..]);
    (LessSafeKey::new(key), Nonce::assume_unique_for_key(inner))
}

/// Encrypt under `nonce`: `nonce || ciphertext || tag`.
pub fn seal_with_nonce(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    ad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let (aead, inner_nonce) = inner(key, nonce);
    let mut out = Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN);
    out.extend_from_slice(nonce);
    out.extend_from_slice(plaintext);
    let tag = aead
        .seal_in_place_separate_tag(inner_nonce, Aad::from(ad), &mut out[NONCE_LEN..])
        .expect("message within ChaCha20's limit");
    out.extend_from_slice(tag.as_ref());
    out
}

/// Encrypt under a random nonce: `nonce || ciphertext || tag`.
pub fn seal(key: &[u8; KEY_LEN], ad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; NONCE_LEN];
    aws_lc_rs::rand::fill(&mut nonce).expect("system randomness");
    seal_with_nonce(key, &nonce, ad, plaintext)
}

/// Decrypt `nonce || ciphertext || tag`; `None` if it doesn't authenticate.
pub fn open(key: &[u8; KEY_LEN], ad: &[u8], message: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if message.len() < NONCE_LEN + TAG_LEN {
        return None;
    }
    let (nonce, rest) = message.split_at(NONCE_LEN);
    let (aead, inner_nonce) = inner(key, nonce.try_into().expect("24 bytes"));
    let mut buffer = Zeroizing::new(rest.to_vec());
    let len = aead
        .open_in_place(inner_nonce, Aad::from(ad), &mut buffer)
        .ok()?
        .len();
    buffer.truncate(len);
    Some(buffer)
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

    /// draft-irtf-cfrg-xchacha-03, section 2.2.1 (checked against
    /// libsodium's `crypto_core_hchacha20`).
    #[test]
    fn hchacha20_test_vector() {
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let input: [u8; 16] = hex("000000090000004a0000000031415927").try_into().unwrap();
        assert_eq!(
            hchacha20(&key, &input).to_vec(),
            hex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
        );
    }

    /// draft-irtf-cfrg-xchacha-03, appendix A.3.1 (checked against
    /// libsodium's `crypto_aead_xchacha20poly1305_ietf_encrypt`).
    #[test]
    fn aead_test_vector() {
        let key: [u8; 32] = std::array::from_fn(|i| 0x80 + i as u8);
        let nonce: [u8; 24] = std::array::from_fn(|i| 0x40 + i as u8);
        let ad = hex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you \
                          only one tip for the future, sunscreen would be it.";
        let expected = hex(concat!(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb",
            "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452",
            "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9",
            "21f9664c97637da9768812f615c68b13b52e",
            "c0875924c1c7987947deafd8780acf49",
        ));
        let sealed = seal_with_nonce(&key, &nonce, &ad, plaintext);
        assert_eq!(&sealed[..24], &nonce);
        assert_eq!(&sealed[24..], &expected[..]);
        assert_eq!(open(&key, &ad, &sealed).unwrap().as_slice(), plaintext);
    }

    /// Empty plaintext, all-zero key and nonce (libsodium).
    #[test]
    fn empty_message() {
        let sealed = seal_with_nonce(&[0; 32], &[0; 24], b"", b"");
        assert_eq!(&sealed[24..], &hex("8f3b945a51906dc8600de9f8962d00e6")[..]);
    }

    #[test]
    fn tampering_fails() {
        let key = [7; 32];
        let sealed = seal(&key, b"ad", b"hello");
        assert!(open(&key, b"ad", &sealed).is_some());
        assert!(open(&key, b"other ad", &sealed).is_none());
        assert!(open(&[8; 32], b"ad", &sealed).is_none());
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(open(&key, b"ad", &bad).is_none(), "{i}");
        }
        assert!(open(&key, b"ad", &sealed[..sealed.len() - 1]).is_none());
        assert!(open(&key, b"ad", &sealed[..39]).is_none());
        // random nonces
        assert_ne!(seal(&key, b"ad", b"hello"), sealed);
    }
}
