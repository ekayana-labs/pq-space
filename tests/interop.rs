//! A file sealed by one backend must open under the other. The vectors
//! were written once by each backend and are opened here by whichever one
//! is compiled in, so running the suite under both proves both directions.

use pq_space::{open_blob, seal_blob, SpaceKeyPair, WrappedContentKey};
use pq_ucan::codec;
use testresult::TestResult;

const AAD: &[u8] = b"pq-space interop";
const PLAINTEXT: &[u8] = b"Tau accumulates at synapses.";

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// A vector is three lines of hex: the decapsulation key, the wrapped
// content key as DAG-CBOR and the sealed blob.
fn opens(vector: &str) -> TestResult {
    let mut lines = vector.lines().map(unhex);
    let (key, wrapped, blob) = (
        lines.next().expect("key"),
        lines.next().expect("wrap"),
        lines.next().expect("blob"),
    );
    let pair = SpaceKeyPair::from_decapsulation_key_bytes(&key)?;
    let wrapped = WrappedContentKey::from_ipld(&codec::decode(&wrapped)?)?;
    let content_key = wrapped.unwrap_key(&pair, AAD)?;
    assert_eq!(open_blob(&content_key, &blob, AAD)?, PLAINTEXT);
    assert!(wrapped.unwrap_key(&pair, b"another aad").is_err());
    Ok(())
}

#[test]
fn opens_what_aws_lc_sealed() -> TestResult {
    opens(include_str!("vectors/aws_lc.hex"))
}

#[test]
fn opens_what_the_pure_backend_sealed() -> TestResult {
    opens(include_str!("vectors/pure.hex"))
}

// Run with PQ_SPACE_WRITE_VECTOR=<path> to write this backend's vector.
#[test]
fn writes_a_vector_on_request() -> TestResult {
    let Ok(path) = std::env::var("PQ_SPACE_WRITE_VECTOR") else {
        return Ok(());
    };
    let pair = SpaceKeyPair::generate()?;
    let content_key = pq_space::generate_content_key()?;
    let wrapped = WrappedContentKey::wrap(pair.encapsulation_key_bytes(), &content_key, AAD)?;
    let lines = [
        hex(&pair.decapsulation_key_bytes()?),
        hex(&codec::encode(&wrapped.to_ipld())?),
        hex(&seal_blob(&content_key, PLAINTEXT, AAD)?),
    ];
    std::fs::write(path, lines.join("\n") + "\n")?;
    Ok(())
}
