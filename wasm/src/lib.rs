//! Sealing in the browser. The key pair lives in wasm memory and only its
//! public half, sealed blobs and unwrapped content keys cross into JS.

use pq_space::pq_ucan::codec;
use pq_space::{
    generate_content_key, open_blob, seal_blob, Error, SpaceKeyPair, WrappedContentKey,
};
use wasm_bindgen::prelude::*;

fn js(error: Error) -> JsError {
    JsError::new(&error.to_string())
}

fn wrapped(bytes: &[u8]) -> Result<WrappedContentKey, Error> {
    let ipld = codec::decode(bytes).map_err(|_| Error::Encoding("malformed wrapped key"))?;
    WrappedContentKey::from_ipld(&ipld)
}

// JsError only exists on wasm, so the work is done in plain functions the
// native tests can call, and the exported ones translate the error.
fn seal_to(public_key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Sealed, Error> {
    let content_key = generate_content_key()?;
    let wrap = WrappedContentKey::wrap(public_key, &content_key, aad)?;
    Ok(Sealed {
        blob: seal_blob(&content_key, plaintext, aad)?,
        wrapped_key: codec::encode(&wrap.to_ipld())
            .map_err(|_| Error::Encoding("could not encode the wrapped key"))?,
    })
}

fn wrap_for(public_key: &[u8], content_key: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let key: &[u8; 32] = content_key
        .try_into()
        .map_err(|_| Error::Encoding("the content key must be 32 bytes"))?;
    let wrap = WrappedContentKey::wrap(public_key, key, aad)?;
    codec::encode(&wrap.to_ipld()).map_err(|_| Error::Encoding("could not encode the wrapped key"))
}

fn content_key_of(pair: &SpaceKeyPair, wrap: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(wrapped(wrap)?.unwrap_key(pair, aad)?.to_vec())
}

fn open_with(pair: &SpaceKeyPair, wrap: &[u8], blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let key = wrapped(wrap)?.unwrap_key(pair, aad)?;
    open_blob(&key, blob, aad)
}

/// A blob sealed under a fresh content key, and that key wrapped to its owner.
#[wasm_bindgen]
pub struct Sealed {
    blob: Vec<u8>,
    wrapped_key: Vec<u8>,
}

#[wasm_bindgen]
impl Sealed {
    #[wasm_bindgen(getter)]
    pub fn blob(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.blob)
    }

    #[wasm_bindgen(getter, js_name = wrappedKey)]
    pub fn wrapped_key(&self) -> Vec<u8> {
        self.wrapped_key.clone()
    }
}

/// Seal `plaintext` to the holder of `public_key`. Both the blob and the
/// wrap are bound to `aad`, which must be presented again to open them.
#[wasm_bindgen]
pub fn seal(public_key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Sealed, JsError> {
    seal_to(public_key, plaintext, aad).map_err(js)
}

/// Wrap a content key to another reader, so they can open the same blob.
#[wasm_bindgen]
pub fn wrap(public_key: &[u8], content_key: &[u8], aad: &[u8]) -> Result<Vec<u8>, JsError> {
    wrap_for(public_key, content_key, aad).map_err(js)
}

#[wasm_bindgen]
pub struct KeyPair(SpaceKeyPair);

#[wasm_bindgen]
impl KeyPair {
    /// The same 64 byte seed always gives the same key pair.
    #[wasm_bindgen(js_name = fromSeed)]
    pub fn from_seed(seed: &[u8]) -> Result<KeyPair, JsError> {
        let seed: &[u8; 64] = seed
            .try_into()
            .map_err(|_| JsError::new("the seed must be 64 bytes"))?;
        Ok(KeyPair(SpaceKeyPair::from_seed(seed)))
    }

    #[wasm_bindgen(getter, js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        self.0.encapsulation_key_bytes().to_vec()
    }

    /// The key a blob was sealed under, to hand to someone who may read it.
    #[wasm_bindgen(js_name = contentKey)]
    pub fn content_key(&self, wrapped_key: &[u8], aad: &[u8]) -> Result<Vec<u8>, JsError> {
        content_key_of(&self.0, wrapped_key, aad).map_err(js)
    }

    pub fn open(&self, wrapped_key: &[u8], blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, JsError> {
        open_with(&self.0, wrapped_key, blob, aad).map_err(js)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AAD: &[u8] = b"private:7";

    #[test]
    fn a_seed_always_gives_the_same_key_and_opens_what_was_sealed_to_it() {
        let ours = SpaceKeyPair::from_seed(&[7u8; 64]);
        let again = SpaceKeyPair::from_seed(&[7u8; 64]);
        let other = SpaceKeyPair::from_seed(&[8u8; 64]);
        assert_eq!(
            ours.encapsulation_key_bytes(),
            again.encapsulation_key_bytes()
        );
        assert_ne!(
            ours.encapsulation_key_bytes(),
            other.encapsulation_key_bytes()
        );

        let sealed = seal_to(ours.encapsulation_key_bytes(), b"research data", AAD).unwrap();
        let (wrap, blob) = (&sealed.wrapped_key, &sealed.blob);
        assert_eq!(
            open_with(&again, wrap, blob, AAD).unwrap(),
            b"research data"
        );
        assert!(open_with(&other, wrap, blob, AAD).is_err());
        assert!(open_with(&ours, wrap, blob, b"private:8").is_err());
        assert!(open_with(&ours, b"not cbor", blob, AAD).is_err());

        // A reader given the content key opens the blob without the key pair
        let key: [u8; 32] = content_key_of(&ours, wrap, AAD)
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(open_blob(&key, blob, AAD).unwrap(), b"research data");

        // The owner wraps that key to another reader, who then opens the same blob
        let shared = wrap_for(other.encapsulation_key_bytes(), &key, AAD).unwrap();
        assert_eq!(
            open_with(&other, &shared, blob, AAD).unwrap(),
            b"research data"
        );
        assert!(open_with(&ours, &shared, blob, AAD).is_err());
        assert!(wrap_for(other.encapsulation_key_bytes(), &key[..31], AAD).is_err());
    }
}
