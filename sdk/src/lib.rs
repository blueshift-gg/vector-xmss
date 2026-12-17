//! The SDK of the XMSS verifier for Vector accounts.
//!
//! A key signs once per leaf of its tree, so every advance moves the lowest
//! leaf that may sign. The identity is that leaf, then the key, and the
//! update the next leaf. A signature is over the SHA-256 of
//! `"vector:" || digest`.
#![cfg_attr(not(feature = "client"), no_std)]

use pinocchio::error::ProgramError;
use solana_address::declare_id;
#[cfg(feature = "client")]
use vector_signer::{signed_hash, SignError, VectorSigner};

#[cfg(feature = "idl")]
codama::codama_program!(name = "vector-xmss");
declare_id!("xmssJw63Hfa9EfEjaWf4ukGsBp2XNRYoMeyxQb1HmFt");

/// Length of a public key.
pub const PUBLIC_KEY_LEN: usize = 41;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 1_037;

/// What an update writes: the leaf at the start of the identity.
pub const MUTABLE_LEN: u16 = 4;

/// The program's own errors, as `ProgramError::Custom(code)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "idl", derive(codama::CodamaErrors))]
#[repr(u32)]
pub enum XmssError {
    /// The signature's leaf has signed before.
    #[cfg_attr(
        feature = "idl",
        codama(error("The signature's leaf has signed before"))
    )]
    LeafUsed,
}

impl From<XmssError> for ProgramError {
    fn from(error: XmssError) -> Self {
        ProgramError::Custom(error as u32)
    }
}

/// The identity of `public_key` when `leaf` is the lowest that may sign:
/// `leaf (u32 LE) || public_key`. An account is created with leaf zero.
pub fn identity(public_key: &[u8; PUBLIC_KEY_LEN], leaf: u32) -> [u8; 4 + PUBLIC_KEY_LEN] {
    let mut identity = [0; 4 + PUBLIC_KEY_LEN];
    identity[..4].copy_from_slice(&leaf.to_le_bytes());
    identity[4..].copy_from_slice(public_key);
    identity
}

/// The signer of the account of `public_key`, for everything in
/// `vector-signer`. `sign` signs at `leaf`, no lower than the account's
/// lowest: the update moves that to the leaf after it.
///
/// `sign` signs the 32-byte digest it is given. Use a signer that records each
/// leaf as used before it returns, such as `solana_xmss`'s `SigningKey`. The
/// signature spends its leaf even if the transaction never lands: send the
/// same one again, or sign at a higher leaf, and never sign another message
/// with that leaf. Sign the last leaf only for Vector's `Migrate` to another
/// key: after it, the key never signs again.
#[cfg(feature = "client")]
pub fn signer<'a>(
    public_key: &[u8; PUBLIC_KEY_LEN],
    leaf: u32,
    mut sign: impl FnMut(&[u8; 32]) -> Result<[u8; SIGNATURE_LEN], SignError> + 'a,
) -> VectorSigner<'a> {
    VectorSigner::new(ID, &identity(public_key, 0), SIGNATURE_LEN, move |digest| {
        Ok(sign(&signed_hash(digest))?.to_vec())
    })
    .with_mutable_len(MUTABLE_LEN)
    .with_update((leaf + 1).to_le_bytes().to_vec())
}

/// Check that the key in the identity signed `digest` at a leaf no lower
/// than the identity's, and that `next_leaf` is the one after it. Vector's
/// `Advance`, right after it, checks that the digest is the transaction, and
/// stores `next_leaf` at the start of the identity.
#[allow(dead_code)]
#[cfg_attr(
    feature = "idl",
    derive(codama::CodamaInstruction),
    codama(account(
        name = "vector",
        docs = "The vector account, which stores the identity"
    )),
    codama(account(
        name = "digest",
        docs = "The digest, as an address: no account is there"
    ))
)]
struct Verify {
    /// Length of `next_leaf`: 4.
    #[cfg_attr(feature = "idl", codama(type = number(u16)))]
    update_len: [u8; 2],
    /// The leaf after the signature's.
    #[cfg_attr(feature = "idl", codama(type = number(u32)))]
    next_leaf: [u8; 4],
    signature: [u8; 1037],
}
const _: () = assert!(size_of::<Verify>() == 2 + MUTABLE_LEN as usize + SIGNATURE_LEN);
