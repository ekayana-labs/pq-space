# pq-space

[![CI](https://github.com/ekayana-labs/pq-space/actions/workflows/main.yml/badge.svg)](https://github.com/ekayana-labs/pq-space/actions/workflows/main.yml)
[![crates.io](https://img.shields.io/crates/v/pq-space.svg)](https://crates.io/crates/pq-space)
[![docs.rs](https://img.shields.io/docsrs/pq-space)](https://docs.rs/pq-space)
[![MSRV](https://img.shields.io/crates/msrv/pq-space)](Cargo.toml)
[![license](https://img.shields.io/crates/l/pq-space)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/ekayana-labs/pq-space/badge)](https://scorecard.dev/viewer/?uri=github.com/ekayana-labs/pq-space)

Post-quantum private space primitives for storage built on UCAN. The crate
adds `did:bio` principals to pq-ucan, so they share one chain with Ed25519
and ML-DSA-87 `did:key` principals. It also wraps content keys with
ML-KEM-1024 and delegates the wrap inside the UCAN itself.

Built on [pq-ucan] for UCAN 1.0 delegation, invocation and proof chain
validation, and on [did-bio-core] for `did:bio` identities. The post-quantum
cryptography is FIPS 203 and 204, through [aws-lc-rs] by default or through
the RustCrypto crates where aws-lc does not build.

## The idea

Private space storage encrypts each blob under a fresh content key. Today
that key is usually escrowed with a custody service, Lit Protocol or a KMS,
whose access control rests on classical cryptography. This crate replaces
custody with delegation. The key wrap is post-quantum, and so is every hop
signed by an ML-DSA key. A `did:bio` issuer still signs with its Ed25519
subject key, so a chain rooted in one is classical at the root.

Delegating a content key takes three steps.

1. The space owner wraps the 32 byte content key to the recipient's
   ML-KEM-1024 encapsulation key with `WrappedContentKey::wrap`. The AAD
   from `space_aad_for` binds the wrap to the delegation's subject and
   command, and `space_aad_to` binds its audience as well. The wrapping
   key also depends on the recipient's encapsulation key and on the ML-KEM
   ciphertext.
2. The wrap rides in the UCAN delegation's `meta` map under `"space/key"`
   and is signed by the issuer. The issuer may be a `did:bio` researcher
   identity, a classical Ed25519 `did:key` or an ML-DSA-87 `did:key`.
3. The recipient verifies the delegation and decapsulates the content key.
   `did:bio` and `did:key` both resolve from the identifier itself, so
   checking a chain costs no network round trip. The same token carries
   the capability and the key that decrypts the blob.

## Pieces

| Type | What it is |
|---|---|
| `BioSigner` | Signs pq-ucan tokens as a `did:bio` identity with its Ed25519 subject key |
| `BioResolver` | A pq-ucan `Resolver` for `did:bio`, deferring `did:key` to pq-ucan, for `Delegation::verify` and `Validator` |
| `SpaceKeyPair` | A recipient's ML-KEM-1024 key pair, with helpers to generate it, persist it and publish its encapsulation key |
| `WrappedContentKey` | `ML-KEM-1024 -> HKDF-SHA256 -> AES-256-GCM` wrap of a content key, with IPLD encoding, `meta` helpers and `rewrap` for sharing onward |
| `seal_blob`, `open_blob` | AES-256-GCM over 64 KiB chunks under a content key, with a key commitment |
| `BlobSealer`, `BlobOpener` | The same blob sealed or opened a piece at a time |

The crate level example and
[`tests/delegation_flow.rs`](tests/delegation_flow.rs) show the whole flow.
A researcher delegates to a device that holds post-quantum keys, and the
device exercises the grant through a validated chain.

## Backends

Two features pick where the cryptography comes from.

| Feature | Cryptography | Use it for |
|---|---|---|
| `aws-lc` (default) | [aws-lc-rs] | Servers and native tools |
| `pure` | RustCrypto `ml-kem`, `aes-gcm`, `hkdf` and `sha2` | Targets aws-lc does not build for, such as `wasm32-unknown-unknown` |

Both write the same bytes, and [`tests/interop.rs`](tests/interop.rs) opens
with one what the other sealed. With both enabled, `aws-lc` is used.
ML-DSA `did:key` principals need `aws-lc`.

`pure` on its own adds `SpaceKeyPair::from_seed`, which derives the key
pair from a 64 byte seed. A caller that keeps the seed, for example wrapped
under a passphrase, gets the same key pair on every device.

```toml
pq-space = { version = "0.4", default-features = false, features = ["pure"] }
```

## In the browser

[`wasm/`](wasm) wraps the `pure` backend for JavaScript. `seal` encrypts
bytes to a public key and returns the blob with its wrapped key, `wrap`
wraps an existing content key for another reader, and `KeyPair.fromSeed`
gives `open` and `contentKey`. It is not published to crates.io.

```sh
cd wasm && wasm-pack build --target web --release
```

## Publishing the encapsulation key

A wrapper needs the recipient's encapsulation key before it can wrap
anything. `encode_encapsulation_key` renders it as a multibase string for a
DID document service entry typed `SpaceEncapsulationKey`.
`decode_encapsulation_key` reads it back and rejects a wrong multicodec or a
truncated key rather than deferring the failure to encapsulation time.

## Sealing a blob

`generate_content_key` makes the key, `seal_blob` encrypts under it and
`open_blob` reverses that. The plaintext is cut into 64 KiB chunks. Each
chunk has its own nonce, a counter and a last chunk flag, so chunks cannot
be reordered, dropped or cut off at the end. The header carries a salt and
a commitment to the key, both derived with HKDF-SHA256. AES-GCM does not
commit to its key on its own, and the commitment makes a blob open under
one content key only.

![How a file is sealed and its key wrapped](docs/sealing.svg)

## Encodings

- The ML-DSA-87 `did:key` uses the registered multicodec `mldsa-87-pub`
  (`0x1212`). It is `did:key:z...` over `0x92 0x24 || pk`.
- The ML-KEM-1024 encapsulation key uses the registered multicodec
  `mlkem-1024-pub` (`0x120d`). It is multibase `z...` over
  `0x8d 0x24 || pk`.
- A wrapped key is an IPLD map of `alg`, `ct`, `iv` and `key`. `alg` is
  `ML-KEM-1024+HKDF-SHA256+A256GCM/v2`. Wraps made before 0.3 carry the
  name without `/v2` and still open.
- A sealed blob is `"PQSB" || 0x01 || salt (32) || commitment (32)`
  followed by the chunks, each ending in its 16 byte tag.
- The varsig header for ML-DSA-87 is the tag `0x1212` with no config
  segments. It stays provisional until the varsig registry includes it. The
  header belongs to pq-ucan.

## Status

`BioResolver` resolves generatively, from the subject key inside the
identifier. A registered `did:bio` may have rotated its keys since then,
and an owned subject has no key in its identifier at all. Where that
matters, resolve the DID document through `did-bio-core` and build a
resolver on it.

The `aws-lc` feature enables pq-ucan's `ml-dsa`, so ML-DSA-44 and ML-DSA-65
`did:key` principals resolve as well. The tests and examples use
ML-DSA-87.

The crate has not received an external audit, and the provisional varsig
header means a token signed today may not verify once the registry assigns
one.

## License

MIT

[pq-ucan]: https://github.com/ekayana-labs/pq-ucan
[did-bio-core]: https://github.com/ekayana-labs/did-bio-core
[aws-lc-rs]: https://github.com/aws/aws-lc-rs
