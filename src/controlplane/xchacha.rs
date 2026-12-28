//! XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03), for hidden handshakes
//! (see "Hidden Handshake" in docs/wire-format.md), from aws-lc: aws-lc-rs
//! has ChaCha20-Poly1305 but doesn't wrap the extended-nonce variant, so
//! this calls aws-lc's `EVP_aead_xchacha20_poly1305` through aws-lc-sys.
//! Its 24-byte nonces are random: they never repeat in practice and need
//! no counter.

#![allow(unsafe_code)]

use aws_lc_sys::{
    EVP_AEAD_CTX, EVP_AEAD_CTX_free, EVP_AEAD_CTX_new, EVP_AEAD_CTX_open, EVP_AEAD_CTX_seal,
    EVP_aead_xchacha20_poly1305,
};
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// An aws-lc AEAD context for one key, freed (and with it the key, which
/// aws-lc clears) when dropped.
struct Context(*mut EVP_AEAD_CTX);

impl Context {
    fn new(key: &[u8; KEY_LEN]) -> Context {
        aws_lc_rs::init();
        // SAFETY: the AEAD is a static aws-lc object; the key is KEY_LEN
        // readable bytes, which aws-lc copies
        let ctx = unsafe {
            EVP_AEAD_CTX_new(
                EVP_aead_xchacha20_poly1305(),
                key.as_ptr(),
                KEY_LEN,
                TAG_LEN,
            )
        };
        assert!(!ctx.is_null(), "out of memory for an AEAD context");
        Context(ctx)
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: made by EVP_AEAD_CTX_new, freed once
        unsafe { EVP_AEAD_CTX_free(self.0) }
    }
}

/// Encrypt under `nonce`: `nonce || ciphertext || tag`.
pub fn seal_with_nonce(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    ad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let ctx = Context::new(key);
    let mut out = vec![0u8; NONCE_LEN + plaintext.len() + TAG_LEN];
    out[..NONCE_LEN].copy_from_slice(nonce);
    let mut len = 0;
    // SAFETY: `out` has room for the ciphertext and tag past the nonce
    // (max_out_len), and all inputs are readable for their lengths
    let ok = unsafe {
        EVP_AEAD_CTX_seal(
            ctx.0,
            out[NONCE_LEN..].as_mut_ptr(),
            &mut len,
            plaintext.len() + TAG_LEN,
            nonce.as_ptr(),
            NONCE_LEN,
            plaintext.as_ptr(),
            plaintext.len(),
            ad.as_ptr(),
            ad.len(),
        )
    };
    assert!(
        ok == 1 && len == plaintext.len() + TAG_LEN,
        "XChaCha20-Poly1305 failed"
    );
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
    let (nonce, sealed) = message.split_at(NONCE_LEN);
    let ctx = Context::new(key);
    let mut out = Zeroizing::new(vec![0u8; sealed.len() - TAG_LEN]);
    let mut len = 0;
    // SAFETY: `out` has room for the plaintext (max_out_len), and all
    // inputs are readable for their lengths
    let ok = unsafe {
        EVP_AEAD_CTX_open(
            ctx.0,
            out.as_mut_ptr(),
            &mut len,
            out.len(),
            nonce.as_ptr(),
            NONCE_LEN,
            sealed.as_ptr(),
            sealed.len(),
            ad.as_ptr(),
            ad.len(),
        )
    };
    if ok != 1 {
        return None;
    }
    out.truncate(len);
    Some(out)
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
