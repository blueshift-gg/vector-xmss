# XMSS for Vector

A [Vector](https://github.com/blueshift-gg/vector) account controlled by a hash-based key that signs 256 times: post-quantum security from a hash function alone, with far fewer key changes than [Winternitz](https://github.com/blueshift-gg/vector-winternitz). Verified onchain by [`solana-xmss`](https://github.com/blueshift-gg/solana-xmss), a generalized XMSS tree of DKKW25 one-time keys. It is not compatible with RFC 8391.

> [!WARNING]
> Unaudited, and not deployed. The program ID is a placeholder.

| | |
|---|---|
| Program ID | `DYXnVKwsUcbwMqiCSoQK8tJeYyRRPn9A8eCx4iw9aG9P` |
| Identity | 45 bytes: the 41-byte public key, then the lowest leaf that may sign next |
| Signature | 1,037 bytes |
| Next key | 45 bytes, in every `Verify` |
| The key signs | the SHA-256 of `"vector:" \|\| message` |
| Compute units | 38.0K, with the `Advance` |

## Use it

A key is a tree of 256 leaves, and each leaf signs once. `identity` makes what the account stores:

```rust
use solana_vector_xmss_sdk::{identity, ID as XMSS};

let first = identity(&public_key, 0);
let signer = AdvanceSigner {
    // The same key, at the leaf after the one that signs now.
    next_key: &identity(&public_key, key.next_leaf() + 1),
    ..AdvanceSigner::new(&XMSS, &first)
};
```

```ts
import { XMSS, xmssIdentity, xmssNextKey, signMessageXmss } from "@blueshift-gg/vector/xmss";

const advance = signAdvanceInstructions(
  { verifier: XMSS, identity: xmssIdentity(firstPublicKey), nonce, nextKey: xmssNextKey(publicKey, signer.nextLeaf() + 1) },
  (message) => signMessageXmss(signer, message),
  [],
  [passthrough]
);
```

The identity is always the *first* key at leaf 0, which the address comes from. Sign with a persistent signer that records a leaf as used before it signs: `SigningKey` of `solana-xmss`, or of `@blueshift-gg/solana-xmss/signer`. Bring it up to the account first, with `requireNextLeafAtLeast`.

A `Verify` is too large for a legacy transaction. It needs a [V1 transaction](https://github.com/blueshift-gg/vector/blob/master/docs/protocol.md#transactions), which the SDK builds by default.

`passthrough` is what the account does. Creating an account, and everything else that is the same for every verifier, is in the [Vector Readme](https://github.com/blueshift-gg/vector#use-it).

## Rotation

Every `Verify` carries what the account holds next: the same key at the leaf after the one that signed, or another key at leaf 0. Nothing else is accepted. A signer may skip leaves. The last leaf can only be spent on a new key.

| Code | Name | |
|---|---|---|
| 0 | `LeafUsed` | the signature's leaf has signed before |
| 1 | `TreeExhausted` | the last leaf signed, and the key was not replaced |

## Signing safely

**A signature is spent when it leaves the signer, not when it lands.** Two signatures by the same leaf give an attacker what they need to forge a third: about 2^45 Keccak-256 hashes for two random ones (2^35 to 2^57, depending on the pair), within reach of a GPU farm. The program can't see what you sign offchain. So:

- **Only ever rebroadcast.** If a transaction fails, expires or is dropped, send the same bytes again. Never sign a changed or refreshed one with the same leaf.
- **Save before you sign.** Persist the leaf counter before a signature leaves the signer. Never sign from a lost or restored record.
- **Don't let it expire.** With every other scheme, set an expiry. Here, an expired signature has used up its leaf, and strands the account. Use none, or a generous one. The price is that a transaction nobody landed can be sent later.
- **One transaction in flight.** Never sign over two nonces at once, such as the vector's own and a [nonce account](https://github.com/blueshift-gg/vector/blob/master/docs/signing.md#run-transactions-in-parallel)'s.
- **Sign last** among several signers. If another's nonce moves first, the transaction is void and its leaf is spent.
- **Use fresh keys.** The program accepts any next key, including an old one, which would reopen every leaf it used, and a malformed one locks the account.
- **Closing gives up the address.** Anyone can create the account again, and it starts over at its first key and leaf 0. Only a signer that kept its record of used leaves may sign for it.

A permanently failing transaction can't be repaired by signing another. Simulate before you sign.

## This repository

```text
program/    the verifier: one `verify` function on solana-vector-verifier
sdk/        solana-vector-xmss-sdk: its address and lengths, which the program uses too
```

```sh
cargo build-sbf --arch v0 --manifest-path program/Cargo.toml
cargo test --workspace
```

The tests run this program with Vector's, through Vector's [test harness](https://github.com/blueshift-gg/vector/tree/master/crates/testing).

## License

[MIT](LICENSE)
