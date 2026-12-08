//! Blobs sealed under a content key.
//!
//! A sealed blob is a header followed by AES-256-GCM chunks.
//!
//! ```text
//! "PQSB" | version 0x01 | salt (32) | commitment (32) | chunk*
//! ```
//!
//! HKDF-SHA256 over the content key and the salt gives the chunk key and
//! the commitment. AES-GCM alone does not commit to its key, so one
//! ciphertext can be made to open under two keys (Dodis, Grubbs,
//! Ristenpart and Woodage, CRYPTO 2018; Len, Grubbs and Ristenpart, USENIX
//! Security 2021). The commitment is checked before any chunk is opened,
//! so a blob opens under one content key only.
//!
//! The plaintext is cut into 64 KiB chunks, each sealed with its own
//! nonce, a counter followed by a byte that marks the last chunk, as in
//! STREAM (Hoang, Reyhanitabar, Rogaway and Vizar, CRYPTO 2015). Chunks
//! cannot be reordered, dropped or cut off at the end without the open
//! failing.

use zeroize::Zeroizing;

use crate::backend::{self, NONCE_LEN};
use crate::error::Error;
use crate::space::CONTENT_KEY_LEN;

/// Length in bytes of the plaintext in every chunk but the last.
pub const BLOB_CHUNK_LEN: usize = 64 * 1024;

/// Length in bytes of the header that precedes the chunks.
pub const BLOB_HEADER_LEN: usize = MAGIC.len() + 1 + SALT_LEN + COMMITMENT_LEN;

const MAGIC: &[u8; 4] = b"PQSB";
const VERSION: u8 = 1;
const SALT_LEN: usize = 32;
const COMMITMENT_LEN: usize = 32;
const TAG_LEN: usize = 16;
const SEALED_CHUNK_LEN: usize = BLOB_CHUNK_LEN + TAG_LEN;

const KEY_INFO: &[u8] = b"pq-space/v1/blob/key";
const COMMITMENT_INFO: &[u8] = b"pq-space/v1/blob/commitment";

/// A fresh content key from the system's random source. It wipes itself
/// when dropped.
pub fn generate_content_key() -> Result<Zeroizing<[u8; CONTENT_KEY_LEN]>, Error> {
    let mut key = Zeroizing::new([0u8; CONTENT_KEY_LEN]);
    backend::random(&mut key[..])?;
    Ok(key)
}

fn derive(
    content_key: &[u8; CONTENT_KEY_LEN],
    salt: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, [u8; COMMITMENT_LEN]), Error> {
    let mut key = Zeroizing::new([0u8; 32]);
    backend::hkdf_sha256(salt, content_key, &[KEY_INFO], &mut key[..])?;
    let mut commitment = [0u8; COMMITMENT_LEN];
    backend::hkdf_sha256(salt, content_key, &[COMMITMENT_INFO], &mut commitment)?;
    Ok((key, commitment))
}

// The key is fresh for every blob, so the nonce only has to be unique
// within one. It is the chunk's index and the last chunk flag.
fn nonce(index: u64, last: bool) -> [u8; NONCE_LEN] {
    let mut bytes = [0u8; NONCE_LEN];
    bytes[3..11].copy_from_slice(&index.to_be_bytes());
    bytes[11] = u8::from(last);
    bytes
}

/// Seal `plaintext` under `content_key`.
///
/// `aad` must be presented unchanged when opening. It is not stored in
/// the blob.
pub fn seal_blob(
    content_key: &[u8; CONTENT_KEY_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut salt = [0u8; SALT_LEN];
    backend::random(&mut salt)?;
    let (key, commitment) = derive(content_key, &salt)?;

    let chunks = plaintext.len().div_ceil(BLOB_CHUNK_LEN).max(1);
    let mut sealed = Vec::with_capacity(BLOB_HEADER_LEN + plaintext.len() + chunks * TAG_LEN);
    sealed.extend_from_slice(MAGIC);
    sealed.push(VERSION);
    sealed.extend_from_slice(&salt);
    sealed.extend_from_slice(&commitment);

    // An empty blob is one empty chunk, so it still carries a tag.
    let mut rest = plaintext;
    let mut buffer = Zeroizing::new(Vec::with_capacity(
        SEALED_CHUNK_LEN.min(plaintext.len() + TAG_LEN),
    ));
    for index in 0..chunks {
        let (chunk, tail) = rest.split_at(rest.len().min(BLOB_CHUNK_LEN));
        rest = tail;
        buffer.clear();
        buffer.extend_from_slice(chunk);
        backend::aes_seal(
            &key,
            nonce(index as u64, index + 1 == chunks),
            aad,
            &mut buffer,
        )?;
        sealed.extend_from_slice(&buffer);
    }
    Ok(sealed)
}

/// Open what [`seal_blob`] produced, given the same `aad`.
///
/// Nothing is returned unless every chunk opens.
pub fn open_blob(
    content_key: &[u8; CONTENT_KEY_LEN],
    sealed: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    let Some((header, body)) = sealed.split_at_checked(BLOB_HEADER_LEN) else {
        return Err(Error::Encoding("sealed blob is shorter than its header"));
    };
    let (magic, header) = header.split_at(MAGIC.len());
    if magic != MAGIC {
        return Err(Error::Encoding("not a sealed blob"));
    }
    if header[0] != VERSION {
        return Err(Error::Encoding("unsupported sealed blob version"));
    }
    let (salt, commitment) = header[1..].split_at(SALT_LEN);
    // Every chunk ends in a tag, and only the first may be otherwise empty.
    let last_len = body.len() % SEALED_CHUNK_LEN;
    if body.is_empty() || (last_len != 0 && last_len < TAG_LEN) {
        return Err(Error::Encoding("sealed blob has a truncated chunk"));
    }
    if last_len == TAG_LEN && body.len() != TAG_LEN {
        return Err(Error::Encoding("sealed blob has an empty last chunk"));
    }

    let (key, expected) = derive(content_key, salt)?;
    if !backend::equal(commitment, &expected) {
        return Err(Error::Crypto);
    }

    let chunks = body.len().div_ceil(SEALED_CHUNK_LEN);
    let mut plaintext = Zeroizing::new(Vec::with_capacity(body.len() - chunks * TAG_LEN));
    let mut buffer = Zeroizing::new(Vec::with_capacity(SEALED_CHUNK_LEN.min(body.len())));
    for (index, chunk) in body.chunks(SEALED_CHUNK_LEN).enumerate() {
        buffer.clear();
        buffer.extend_from_slice(chunk);
        backend::aes_open(
            &key,
            nonce(index as u64, index + 1 == chunks),
            aad,
            &mut buffer,
        )?;
        plaintext.extend_from_slice(&buffer);
    }
    Ok(std::mem::take(&mut *plaintext))
}

fn parse_header(header: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let (magic, rest) = header.split_at(MAGIC.len());
    if magic != MAGIC {
        return Err(Error::Encoding("not a sealed blob"));
    }
    if rest[0] != VERSION {
        return Err(Error::Encoding("unsupported sealed blob version"));
    }
    Ok(rest[1..].split_at(SALT_LEN))
}

/// Seals a blob a piece at a time, for data too large to hold at once.
///
/// [`BlobSealer::header`] followed by everything [`BlobSealer::update`]
/// and [`BlobSealer::finish`] return is a blob [`open_blob`] opens.
pub struct BlobSealer {
    key: Zeroizing<[u8; 32]>,
    aad: Vec<u8>,
    header: [u8; BLOB_HEADER_LEN],
    index: u64,
    // The newest chunk is held back until it is known not to be the last
    pending: Zeroizing<Vec<u8>>,
}

impl BlobSealer {
    /// Start a blob under `content_key`. `aad` is bound to every chunk.
    pub fn new(content_key: &[u8; CONTENT_KEY_LEN], aad: &[u8]) -> Result<Self, Error> {
        let mut salt = [0u8; SALT_LEN];
        backend::random(&mut salt)?;
        let (key, commitment) = derive(content_key, &salt)?;
        let mut header = [0u8; BLOB_HEADER_LEN];
        header[..MAGIC.len()].copy_from_slice(MAGIC);
        header[MAGIC.len()] = VERSION;
        header[MAGIC.len() + 1..][..SALT_LEN].copy_from_slice(&salt);
        header[BLOB_HEADER_LEN - COMMITMENT_LEN..].copy_from_slice(&commitment);
        Ok(Self::with(key, aad, header, 0))
    }

    /// Carry on a blob whose `header` and first `chunks` sealed chunks are
    /// already written. The plaintext passed to [`BlobSealer::update`]
    /// must continue from byte `chunks * BLOB_CHUNK_LEN`.
    ///
    /// A chunk sealed twice must hold the same plaintext both times,
    /// because both use the same key and nonce.
    pub fn resume(
        content_key: &[u8; CONTENT_KEY_LEN],
        header: &[u8],
        aad: &[u8],
        chunks: u64,
    ) -> Result<Self, Error> {
        let header: [u8; BLOB_HEADER_LEN] = header
            .try_into()
            .map_err(|_| Error::Encoding("sealed blob header has the wrong length"))?;
        let (salt, commitment) = parse_header(&header)?;
        let (key, expected) = derive(content_key, salt)?;
        if !backend::equal(commitment, &expected) {
            return Err(Error::Crypto);
        }
        Ok(Self::with(key, aad, header, chunks))
    }

    fn with(
        key: Zeroizing<[u8; 32]>,
        aad: &[u8],
        header: [u8; BLOB_HEADER_LEN],
        index: u64,
    ) -> Self {
        Self {
            key,
            aad: aad.to_vec(),
            header,
            index,
            pending: Zeroizing::new(Vec::with_capacity(BLOB_CHUNK_LEN)),
        }
    }

    /// The bytes that precede the chunks.
    pub fn header(&self) -> &[u8; BLOB_HEADER_LEN] {
        &self.header
    }

    fn seal_chunk(&mut self, chunk: &[u8], last: bool, out: &mut Vec<u8>) -> Result<(), Error> {
        let mut buffer = Zeroizing::new(Vec::with_capacity(chunk.len() + TAG_LEN));
        buffer.extend_from_slice(chunk);
        backend::aes_seal(&self.key, nonce(self.index, last), &self.aad, &mut buffer)?;
        out.extend_from_slice(&buffer);
        self.index += 1;
        Ok(())
    }

    /// Seal the next piece of plaintext and return the chunks it
    /// completes. Pieces may be of any length.
    pub fn update(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(
            (self.pending.len() + plaintext.len()) / BLOB_CHUNK_LEN * SEALED_CHUNK_LEN,
        );
        let mut rest = plaintext;
        if !self.pending.is_empty() {
            let take = (BLOB_CHUNK_LEN - self.pending.len()).min(rest.len());
            self.pending.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if rest.is_empty() {
                return Ok(out);
            }
            let chunk = std::mem::replace(
                &mut self.pending,
                Zeroizing::new(Vec::with_capacity(BLOB_CHUNK_LEN)),
            );
            self.seal_chunk(&chunk, false, &mut out)?;
        }
        while rest.len() > BLOB_CHUNK_LEN {
            let (chunk, tail) = rest.split_at(BLOB_CHUNK_LEN);
            self.seal_chunk(chunk, false, &mut out)?;
            rest = tail;
        }
        self.pending.extend_from_slice(rest);
        Ok(out)
    }

    /// Seal what is left as the last chunk.
    pub fn finish(mut self) -> Result<Vec<u8>, Error> {
        // Only a blob with nothing in it ends on an empty chunk
        if self.pending.is_empty() && self.index > 0 {
            return Err(Error::Encoding("nothing follows the resumed chunks"));
        }
        let chunk = std::mem::take(&mut self.pending);
        let mut out = Vec::with_capacity(chunk.len() + TAG_LEN);
        self.seal_chunk(&chunk, true, &mut out)?;
        Ok(out)
    }
}

/// Opens a blob a piece at a time, for data too large to hold at once.
///
/// Each chunk is authenticated before its plaintext is returned, but a
/// blob cut short is only noticed by [`BlobOpener::finish`]. Discard what
/// [`BlobOpener::update`] returned unless `finish` succeeds.
pub struct BlobOpener {
    content_key: Zeroizing<[u8; CONTENT_KEY_LEN]>,
    key: Option<Zeroizing<[u8; 32]>>,
    aad: Vec<u8>,
    index: u64,
    pending: Vec<u8>,
}

impl BlobOpener {
    /// Open a blob sealed under `content_key` with the same `aad`.
    pub fn new(content_key: &[u8; CONTENT_KEY_LEN], aad: &[u8]) -> Self {
        Self {
            content_key: Zeroizing::new(*content_key),
            key: None,
            aad: aad.to_vec(),
            index: 0,
            pending: Vec::new(),
        }
    }

    fn open_chunk(
        key: &[u8; 32],
        index: &mut u64,
        aad: &[u8],
        chunk: &[u8],
        last: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        let mut buffer = Zeroizing::new(Vec::with_capacity(chunk.len()));
        buffer.extend_from_slice(chunk);
        backend::aes_open(key, nonce(*index, last), aad, &mut buffer)?;
        out.extend_from_slice(&buffer);
        *index += 1;
        Ok(())
    }

    /// Take the next piece of the sealed blob, header included, and
    /// return the plaintext of the chunks it completes.
    pub fn update(&mut self, sealed: &[u8]) -> Result<Vec<u8>, Error> {
        self.pending.extend_from_slice(sealed);
        let mut at = 0;
        if self.key.is_none() {
            if self.pending.len() < BLOB_HEADER_LEN {
                return Ok(Vec::new());
            }
            let (salt, commitment) = parse_header(&self.pending[..BLOB_HEADER_LEN])?;
            let (key, expected) = derive(&self.content_key, salt)?;
            if !backend::equal(commitment, &expected) {
                return Err(Error::Crypto);
            }
            self.key = Some(key);
            at = BLOB_HEADER_LEN;
        }
        let Some(key) = &self.key else {
            return Err(Error::Crypto);
        };
        let mut out = Vec::with_capacity(self.pending.len() - at);
        // A chunk is opened once more bytes follow it, so it is not the last
        while self.pending.len() - at > SEALED_CHUNK_LEN {
            let chunk = &self.pending[at..at + SEALED_CHUNK_LEN];
            Self::open_chunk(key, &mut self.index, &self.aad, chunk, false, &mut out)?;
            at += SEALED_CHUNK_LEN;
        }
        self.pending.drain(..at);
        Ok(out)
    }

    /// Open what is left as the last chunk. Fails when the blob was cut
    /// short.
    pub fn finish(mut self) -> Result<Vec<u8>, Error> {
        let Some(key) = self.key.take() else {
            return Err(Error::Encoding("sealed blob is shorter than its header"));
        };
        if self.pending.len() < TAG_LEN {
            return Err(Error::Encoding("sealed blob has a truncated chunk"));
        }
        if self.pending.len() == TAG_LEN && self.index > 0 {
            return Err(Error::Encoding("sealed blob has an empty last chunk"));
        }
        let mut out = Vec::with_capacity(self.pending.len() - TAG_LEN);
        Self::open_chunk(
            &key,
            &mut self.index,
            &self.aad,
            &self.pending,
            true,
            &mut out,
        )?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use testresult::TestResult;

    const KEY: [u8; CONTENT_KEY_LEN] = [7; CONTENT_KEY_LEN];

    #[test]
    fn a_blob_of_any_length_round_trips() -> TestResult {
        for len in [
            0,
            1,
            BLOB_CHUNK_LEN - 1,
            BLOB_CHUNK_LEN,
            BLOB_CHUNK_LEN + 1,
            3 * BLOB_CHUNK_LEN,
        ] {
            let plaintext: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let sealed = seal_blob(&KEY, &plaintext, b"aad")?;
            let chunks = len.div_ceil(BLOB_CHUNK_LEN).max(1);
            assert_eq!(sealed.len(), BLOB_HEADER_LEN + len + chunks * TAG_LEN);
            assert_eq!(open_blob(&KEY, &sealed, b"aad")?, plaintext);
        }
        Ok(())
    }

    #[test]
    fn sealing_twice_gives_different_bytes() -> TestResult {
        assert_ne!(
            seal_blob(&KEY, b"data", b"")?,
            seal_blob(&KEY, b"data", b"")?
        );
        Ok(())
    }

    #[test]
    fn the_wrong_key_or_aad_does_not_open() -> TestResult {
        let sealed = seal_blob(&KEY, b"data", b"aad")?;
        assert_eq!(
            open_blob(&[8; CONTENT_KEY_LEN], &sealed, b"aad"),
            Err(Error::Crypto)
        );
        assert_eq!(open_blob(&KEY, &sealed, b"other"), Err(Error::Crypto));
        Ok(())
    }

    #[test]
    fn any_flipped_byte_fails() -> TestResult {
        let sealed = seal_blob(&KEY, b"some data", b"")?;
        for index in 0..sealed.len() {
            let mut tampered = sealed.clone();
            tampered[index] ^= 1;
            assert!(open_blob(&KEY, &tampered, b"").is_err(), "byte {index}");
        }
        Ok(())
    }

    #[test]
    fn chunks_cannot_be_dropped_reordered_or_cut_off() -> TestResult {
        let plaintext = vec![1u8; 3 * BLOB_CHUNK_LEN];
        let sealed = seal_blob(&KEY, &plaintext, b"")?;
        let (header, body) = sealed.split_at(BLOB_HEADER_LEN);
        let chunks: Vec<&[u8]> = body.chunks(SEALED_CHUNK_LEN).collect();
        let build = |order: &[usize]| {
            let mut blob = header.to_vec();
            for index in order {
                blob.extend_from_slice(chunks[*index]);
            }
            blob
        };

        assert_eq!(open_blob(&KEY, &build(&[0, 1, 2]), b"")?, plaintext);
        // Without the last chunk the blob ends on a chunk not marked last.
        assert_eq!(open_blob(&KEY, &build(&[0, 1]), b""), Err(Error::Crypto));
        assert_eq!(open_blob(&KEY, &build(&[1, 0, 2]), b""), Err(Error::Crypto));
        assert_eq!(open_blob(&KEY, &build(&[0, 2]), b""), Err(Error::Crypto));
        assert_eq!(
            open_blob(&KEY, &build(&[0, 1, 2, 2]), b""),
            Err(Error::Crypto)
        );
        Ok(())
    }

    #[test]
    fn a_malformed_blob_fails_with_a_reason() -> TestResult {
        let sealed = seal_blob(&KEY, b"data", b"")?;

        assert_eq!(
            open_blob(&KEY, &sealed[..BLOB_HEADER_LEN - 1], b""),
            Err(Error::Encoding("sealed blob is shorter than its header"))
        );
        let mut magic = sealed.clone();
        magic[0] = b'X';
        assert_eq!(
            open_blob(&KEY, &magic, b""),
            Err(Error::Encoding("not a sealed blob"))
        );
        let mut version = sealed.clone();
        version[MAGIC.len()] = 2;
        assert_eq!(
            open_blob(&KEY, &version, b""),
            Err(Error::Encoding("unsupported sealed blob version"))
        );
        let truncated = Err(Error::Encoding("sealed blob has a truncated chunk"));
        assert_eq!(open_blob(&KEY, &sealed[..BLOB_HEADER_LEN], b""), truncated);
        assert_eq!(
            open_blob(&KEY, &sealed[..BLOB_HEADER_LEN + TAG_LEN - 1], b""),
            truncated
        );

        // A full chunk followed by an empty one is not something seal makes.
        let mut padded = seal_blob(&KEY, &vec![0u8; BLOB_CHUNK_LEN], b"")?;
        padded.extend_from_slice(&[0u8; TAG_LEN]);
        assert_eq!(
            open_blob(&KEY, &padded, b""),
            Err(Error::Encoding("sealed blob has an empty last chunk"))
        );
        Ok(())
    }

    fn pieces(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    const LENGTHS: [usize; 7] = [
        0,
        1,
        BLOB_CHUNK_LEN - 1,
        BLOB_CHUNK_LEN,
        BLOB_CHUNK_LEN + 1,
        2 * BLOB_CHUNK_LEN,
        3 * BLOB_CHUNK_LEN + 5,
    ];
    const PIECES: [usize; 5] = [
        1000,
        BLOB_CHUNK_LEN - 1,
        BLOB_CHUNK_LEN,
        BLOB_CHUNK_LEN + 1,
        5 * BLOB_CHUNK_LEN,
    ];

    #[test]
    fn a_blob_sealed_in_pieces_is_the_blob_sealed_at_once() -> TestResult {
        for len in LENGTHS {
            let plaintext = pieces(len);
            let whole = seal_blob(&KEY, &plaintext, b"aad")?;
            for piece in PIECES {
                // The same header gives the same key, so the bytes must match
                let mut sealer = BlobSealer::resume(&KEY, &whole[..BLOB_HEADER_LEN], b"aad", 0)?;
                let mut sealed = sealer.header().to_vec();
                for part in plaintext.chunks(piece) {
                    sealed.extend(sealer.update(part)?);
                }
                sealed.extend(sealer.finish()?);
                assert_eq!(sealed, whole, "length {len} in pieces of {piece}");
            }

            let mut sealer = BlobSealer::new(&KEY, b"aad")?;
            let mut sealed = sealer.header().to_vec();
            sealed.extend(sealer.update(&plaintext)?);
            sealed.extend(sealer.finish()?);
            assert_eq!(open_blob(&KEY, &sealed, b"aad")?, plaintext);
        }
        Ok(())
    }

    #[test]
    fn sealing_resumes_after_any_whole_chunk() -> TestResult {
        let plaintext = pieces(3 * BLOB_CHUNK_LEN + 5);
        let whole = seal_blob(&KEY, &plaintext, b"aad")?;
        for chunks in 0..=3 {
            let written = BLOB_HEADER_LEN + chunks * SEALED_CHUNK_LEN;
            let mut sealer =
                BlobSealer::resume(&KEY, &whole[..BLOB_HEADER_LEN], b"aad", chunks as u64)?;
            let mut sealed = whole[..written].to_vec();
            sealed.extend(sealer.update(&plaintext[chunks * BLOB_CHUNK_LEN..])?);
            sealed.extend(sealer.finish()?);
            assert_eq!(sealed, whole, "resumed after {chunks} chunks");
        }

        let header = &whole[..BLOB_HEADER_LEN];
        assert!(matches!(
            BlobSealer::resume(&[8; CONTENT_KEY_LEN], header, b"aad", 0),
            Err(Error::Crypto)
        ));
        assert!(BlobSealer::resume(&KEY, &header[1..], b"aad", 0).is_err());
        assert!(BlobSealer::resume(&KEY, header, b"aad", 1)?
            .finish()
            .is_err());
        Ok(())
    }

    #[test]
    fn a_blob_opens_in_pieces() -> TestResult {
        for len in LENGTHS {
            let plaintext = pieces(len);
            let sealed = seal_blob(&KEY, &plaintext, b"aad")?;
            for piece in PIECES.into_iter().chain([1, 7, sealed.len()]) {
                // One byte at a time is only worth the wait on a short blob
                if piece < 100 && len > 1 {
                    continue;
                }
                let mut opener = BlobOpener::new(&KEY, b"aad");
                let mut opened = Vec::new();
                for part in sealed.chunks(piece.max(1)) {
                    opened.extend(opener.update(part)?);
                }
                opened.extend(opener.finish()?);
                assert_eq!(opened, plaintext, "length {len} in pieces of {piece}");
            }
        }
        Ok(())
    }

    #[test]
    fn opening_in_pieces_refuses_what_open_blob_refuses() -> TestResult {
        let open = |sealed: &[u8], key: &[u8; CONTENT_KEY_LEN], aad: &[u8]| {
            let mut opener = BlobOpener::new(key, aad);
            let mut opened = Vec::new();
            for part in sealed.chunks(4096) {
                opened.extend(opener.update(part)?);
            }
            opened.extend(opener.finish()?);
            Ok::<_, Error>(opened)
        };
        let plaintext = pieces(2 * BLOB_CHUNK_LEN + 9);
        let sealed = seal_blob(&KEY, &plaintext, b"aad")?;
        assert_eq!(open(&sealed, &KEY, b"aad")?, plaintext);
        assert_eq!(
            open(&sealed, &[8; CONTENT_KEY_LEN], b"aad"),
            Err(Error::Crypto)
        );
        assert_eq!(open(&sealed, &KEY, b"other"), Err(Error::Crypto));

        // Cut after a whole chunk, the blob ends on one not marked last
        let cut = BLOB_HEADER_LEN + 2 * SEALED_CHUNK_LEN;
        assert_eq!(open(&sealed[..cut], &KEY, b"aad"), Err(Error::Crypto));
        assert!(open(&sealed[..cut + 3], &KEY, b"aad").is_err());
        assert!(open(&sealed[..BLOB_HEADER_LEN - 1], &KEY, b"aad").is_err());
        assert!(open(&sealed[..BLOB_HEADER_LEN], &KEY, b"aad").is_err());

        for index in [0, 4, 40, BLOB_HEADER_LEN, cut - 1, sealed.len() - 1] {
            let mut tampered = sealed.clone();
            tampered[index] ^= 1;
            assert!(open(&tampered, &KEY, b"aad").is_err(), "byte {index}");
        }

        let mut padded = seal_blob(&KEY, &vec![0u8; BLOB_CHUNK_LEN], b"")?;
        padded.extend_from_slice(&[0u8; TAG_LEN]);
        assert!(open(&padded, &KEY, b"").is_err());
        Ok(())
    }

    #[test]
    fn a_generated_content_key_is_fresh() -> TestResult {
        assert_ne!(*generate_content_key()?, *generate_content_key()?);
        Ok(())
    }
}
