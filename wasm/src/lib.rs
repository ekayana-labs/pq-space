//! Sealing in the browser. The key pair lives in wasm memory and only its
//! public half, sealed blobs and unwrapped content keys cross into JS.

use pq_space::pq_ucan::codec;
use pq_space::{
    generate_content_key, open_blob, seal_blob, BlobOpener, BlobSealer, Error, SpaceKeyPair,
    WrappedContentKey,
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

fn sealer_to(public_key: &[u8], aad: &[u8]) -> Result<Sealer, Error> {
    let content_key = generate_content_key()?;
    let wrap = WrappedContentKey::wrap(public_key, &content_key, aad)?;
    Ok(Sealer {
        inner: BlobSealer::new(&content_key, aad)?,
        wrapped_key: codec::encode(&wrap.to_ipld())
            .map_err(|_| Error::Encoding("could not encode the wrapped key"))?,
    })
}

fn sealer_from(
    pair: &SpaceKeyPair,
    wrap: &[u8],
    header: &[u8],
    aad: &[u8],
    chunks: u32,
) -> Result<Sealer, Error> {
    let key = wrapped(wrap)?.unwrap_key(pair, aad)?;
    Ok(Sealer {
        inner: BlobSealer::resume(&key, header, aad, u64::from(chunks))?,
        wrapped_key: wrap.to_vec(),
    })
}

fn opener_with(pair: &SpaceKeyPair, wrap: &[u8], aad: &[u8]) -> Result<Opener, Error> {
    let key = wrapped(wrap)?.unwrap_key(pair, aad)?;
    Ok(Opener(BlobOpener::new(&key, aad)))
}

/// Seals a file a piece at a time, so one too large to hold can be sent
/// as it is read. The header goes first, then what each `push` and the
/// final `finish` return.
#[wasm_bindgen]
pub struct Sealer {
    inner: BlobSealer,
    wrapped_key: Vec<u8>,
}

#[wasm_bindgen]
impl Sealer {
    /// Start a blob sealed to the holder of `public_key`.
    pub fn start(public_key: &[u8], aad: &[u8]) -> Result<Sealer, JsError> {
        sealer_to(public_key, aad).map_err(js)
    }

    #[wasm_bindgen(getter, js_name = wrappedKey)]
    pub fn wrapped_key(&self) -> Vec<u8> {
        self.wrapped_key.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn header(&self) -> Vec<u8> {
        self.inner.header().to_vec()
    }

    pub fn push(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner.update(plaintext).map_err(js)
    }

    pub fn finish(self) -> Result<Vec<u8>, JsError> {
        self.inner.finish().map_err(js)
    }
}

/// Opens a sealed file a piece at a time. Nothing `push` returned may be
/// kept unless `finish` succeeds, which is when a file cut short shows.
#[wasm_bindgen]
pub struct Opener(BlobOpener);

#[wasm_bindgen]
impl Opener {
    pub fn push(&mut self, sealed: &[u8]) -> Result<Vec<u8>, JsError> {
        self.0.update(sealed).map_err(js)
    }

    pub fn finish(self) -> Result<Vec<u8>, JsError> {
        self.0.finish().map_err(js)
    }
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

    /// Opens a blob as it arrives.
    pub fn opener(&self, wrapped_key: &[u8], aad: &[u8]) -> Result<Opener, JsError> {
        opener_with(&self.0, wrapped_key, aad).map_err(js)
    }

    /// Carries on sealing a blob whose header and first `chunks` chunks
    /// were already written.
    pub fn sealer(
        &self,
        wrapped_key: &[u8],
        header: &[u8],
        aad: &[u8],
        chunks: u32,
    ) -> Result<Sealer, JsError> {
        sealer_from(&self.0, wrapped_key, header, aad, chunks).map_err(js)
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

    #[test]
    fn a_file_sealed_in_pieces_opens_whole_or_in_pieces_and_resumes() {
        use pq_space::{BLOB_CHUNK_LEN, BLOB_HEADER_LEN};

        let ours = SpaceKeyPair::from_seed(&[7u8; 64]);
        let plain: Vec<u8> = (0..3 * BLOB_CHUNK_LEN + 11)
            .map(|i| (i % 251) as u8)
            .collect();

        let mut sealer = sealer_to(ours.encapsulation_key_bytes(), AAD).unwrap();
        let wrap = sealer.wrapped_key.clone();
        let mut blob = sealer.inner.header().to_vec();
        for piece in plain.chunks(50_000) {
            blob.extend(sealer.inner.update(piece).unwrap());
        }
        blob.extend(sealer.inner.finish().unwrap());
        assert_eq!(open_with(&ours, &wrap, &blob, AAD).unwrap(), plain);

        let mut opener = opener_with(&ours, &wrap, AAD).unwrap();
        let mut opened = Vec::new();
        for piece in blob.chunks(70_000) {
            opened.extend(opener.0.update(piece).unwrap());
        }
        opened.extend(opener.0.finish().unwrap());
        assert_eq!(opened, plain);

        // Sealing again from the second chunk writes the same bytes
        let header = &blob[..BLOB_HEADER_LEN];
        let mut resumed = sealer_from(&ours, &wrap, header, AAD, 2).unwrap();
        let mut tail = resumed.inner.update(&plain[2 * BLOB_CHUNK_LEN..]).unwrap();
        tail.extend(resumed.inner.finish().unwrap());
        assert!(blob.ends_with(&tail));
        assert_eq!(
            blob.len(),
            BLOB_HEADER_LEN + 2 * (BLOB_CHUNK_LEN + 16) + tail.len()
        );

        let other = SpaceKeyPair::from_seed(&[8u8; 64]);
        assert!(opener_with(&other, &wrap, AAD).is_err());
        assert!(sealer_from(&ours, &wrap, header, b"private:8", 0).is_err());
    }
}
