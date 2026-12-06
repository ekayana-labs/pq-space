//! The primitives the crate is built on, behind one small surface.
//!
//! `aws-lc` is the default and the choice for servers. `pure` is all Rust
//! and reaches targets aws-lc-rs cannot, such as `wasm32-unknown-unknown`.
//! Both speak the same wire formats, which the crate's tests hold them to.

use zeroize::Zeroizing;

use crate::error::Error;

pub(crate) const NONCE_LEN: usize = 12;
pub(crate) const SHARED_SECRET_LEN: usize = 32;

#[cfg(not(any(feature = "aws-lc", feature = "pure")))]
compile_error!("enable the `aws-lc` or the `pure` feature");

#[cfg(feature = "aws-lc")]
mod imp {
    use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
    use aws_lc_rs::{constant_time, digest, hkdf, kem, rand};

    use super::{Error, Zeroizing, NONCE_LEN, SHARED_SECRET_LEN};

    struct Len(usize);

    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }

    pub(crate) fn random(out: &mut [u8]) -> Result<(), Error> {
        rand::fill(out).map_err(|_| Error::Crypto)
    }

    pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(digest::digest(&digest::SHA256, data).as_ref());
        out
    }

    pub(crate) fn sha3_256(data: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(digest::digest(&digest::SHA3_256, data).as_ref());
        out
    }

    pub(crate) fn hkdf_sha256(
        salt: &[u8],
        secret: &[u8],
        info: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), Error> {
        hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
            .extract(secret)
            .expand(info, Len(out.len()))
            .and_then(|okm| okm.fill(out))
            .map_err(|_| Error::Crypto)
    }

    fn aead(key: &[u8; 32]) -> Result<LessSafeKey, Error> {
        UnboundKey::new(&AES_256_GCM, key)
            .map(LessSafeKey::new)
            .map_err(|_| Error::Crypto)
    }

    pub(crate) fn aes_seal(
        key: &[u8; 32],
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<(), Error> {
        aead(key)?
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), buffer)
            .map_err(|_| Error::Crypto)
    }

    pub(crate) fn aes_open(
        key: &[u8; 32],
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let len = aead(key)?
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), buffer)
            .map_err(|_| Error::Crypto)?
            .len();
        buffer.truncate(len);
        Ok(())
    }

    pub(crate) fn equal(a: &[u8], b: &[u8]) -> bool {
        constant_time::verify_slices_are_equal(a, b).is_ok()
    }

    pub(crate) struct KemSecret(kem::DecapsulationKey);

    impl KemSecret {
        pub(crate) fn generate() -> Result<(Self, Vec<u8>), Error> {
            let key =
                kem::DecapsulationKey::generate(&kem::ML_KEM_1024).map_err(|_| Error::Crypto)?;
            let public = key
                .encapsulation_key()
                .and_then(|public| public.key_bytes())
                .map_err(|_| Error::Crypto)?
                .as_ref()
                .to_vec();
            Ok((KemSecret(key), public))
        }

        pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
            kem::DecapsulationKey::new(&kem::ML_KEM_1024, bytes)
                .map(KemSecret)
                .map_err(|_| Error::Crypto)
        }

        pub(crate) fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
            let bytes = self.0.key_bytes().map_err(|_| Error::Crypto)?;
            Ok(Zeroizing::new(bytes.as_ref().to_vec()))
        }

        pub(crate) fn decapsulate(
            &self,
            ciphertext: &[u8],
        ) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, Error> {
            let secret = self
                .0
                .decapsulate(kem::Ciphertext::from(ciphertext))
                .map_err(|_| Error::Crypto)?;
            let mut out = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
            out.copy_from_slice(secret.as_ref());
            Ok(out)
        }
    }

    pub(crate) fn encapsulate(
        public: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>), Error> {
        let key =
            kem::EncapsulationKey::new(&kem::ML_KEM_1024, public).map_err(|_| Error::Crypto)?;
        let (ciphertext, secret) = key.encapsulate().map_err(|_| Error::Crypto)?;
        let mut out = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        out.copy_from_slice(secret.as_ref());
        Ok((ciphertext.as_ref().to_vec(), out))
    }
}

#[cfg(all(feature = "pure", not(feature = "aws-lc")))]
#[allow(deprecated)] // the expanded key form is this crate's stored format
mod imp {
    use aes_gcm::aead::{AeadInOut, KeyInit};
    use aes_gcm::Aes256Gcm;
    use hkdf::Hkdf;
    use ml_kem::kem::Decapsulate;
    use ml_kem::{DecapsulationKey, EncapsulationKey, ExpandedKeyEncoding, KeyExport, MlKem1024};
    use sha2::{Digest, Sha256};
    use sha3::Sha3_256;
    use subtle::ConstantTimeEq;

    use super::{Error, Zeroizing, NONCE_LEN, SHARED_SECRET_LEN};

    pub(crate) fn random(out: &mut [u8]) -> Result<(), Error> {
        getrandom::fill(out).map_err(|_| Error::Crypto)
    }

    pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    pub(crate) fn sha3_256(data: &[u8]) -> [u8; 32] {
        Sha3_256::digest(data).into()
    }

    pub(crate) fn hkdf_sha256(
        salt: &[u8],
        secret: &[u8],
        info: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), Error> {
        Hkdf::<Sha256>::new(Some(salt), secret)
            .expand_multi_info(info, out)
            .map_err(|_| Error::Crypto)
    }

    pub(crate) fn aes_seal(
        key: &[u8; 32],
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<(), Error> {
        Aes256Gcm::new(key.into())
            .encrypt_in_place(&nonce.into(), aad, buffer)
            .map_err(|_| Error::Crypto)
    }

    pub(crate) fn aes_open(
        key: &[u8; 32],
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<(), Error> {
        Aes256Gcm::new(key.into())
            .decrypt_in_place(&nonce.into(), aad, buffer)
            .map_err(|_| Error::Crypto)
    }

    pub(crate) fn equal(a: &[u8], b: &[u8]) -> bool {
        a.ct_eq(b).into()
    }

    pub(crate) struct KemSecret(DecapsulationKey<MlKem1024>);

    impl KemSecret {
        fn public(&self) -> Vec<u8> {
            self.0.encapsulation_key().to_bytes().to_vec()
        }

        pub(crate) fn generate() -> Result<(Self, Vec<u8>), Error> {
            let mut seed = Zeroizing::new([0u8; 64]);
            random(&mut seed[..])?;
            Ok(Self::from_seed(&seed))
        }

        // The same seed always gives the same key pair (FIPS 203, d || z)
        pub(crate) fn from_seed(seed: &[u8; 64]) -> (Self, Vec<u8>) {
            let key = KemSecret(DecapsulationKey::from_seed((*seed).into()));
            let public = key.public();
            (key, public)
        }

        pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
            let expanded = bytes.try_into().map_err(|_| Error::Crypto)?;
            DecapsulationKey::from_expanded_bytes(expanded)
                .map(KemSecret)
                .map_err(|_| Error::Crypto)
        }

        pub(crate) fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
            Ok(Zeroizing::new(self.0.to_expanded_bytes().to_vec()))
        }

        pub(crate) fn decapsulate(
            &self,
            ciphertext: &[u8],
        ) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, Error> {
            let ciphertext = ciphertext.try_into().map_err(|_| Error::Crypto)?;
            Ok(Zeroizing::new(self.0.decapsulate(ciphertext).into()))
        }
    }

    pub(crate) fn encapsulate(
        public: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>), Error> {
        let public = public.try_into().map_err(|_| Error::Crypto)?;
        let key = EncapsulationKey::<MlKem1024>::new(public).map_err(|_| Error::Crypto)?;
        let mut message = Zeroizing::new([0u8; 32]);
        random(&mut message[..])?;
        let (ciphertext, secret) = key.encapsulate_deterministic(&(*message).into());
        Ok((ciphertext.to_vec(), Zeroizing::new(secret.into())))
    }
}

pub(crate) use imp::*;
