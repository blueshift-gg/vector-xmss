//! The DKKW25 XMSS verifier for Vector accounts.
//!
//! A key signs once per leaf of its tree, so every `Advance` moves the
//! lowest leaf that may sign (see [`vector_interface`]). The identity is the
//! SHA-256 of the key and that leaf:
//!
//! ```text
//! identity: SHA-256(key (41) || leaf (u32 LE))
//! Verify:   data key || leaf || signature (1037)
//!           accounts vector, digest, instructions sysvar
//! ```
//!
//! `Verify` checks that the key and the leaf are the ones the identity
//! commits to, and the signature with the key, over the SHA-256 of
//! `"vector:" || digest`, at a leaf no lower. `next` must be the identity of
//! the key and the leaf after the signature's, which the `Advance` stores.
//! It writes nothing: a signature copied from a broadcast transaction moves
//! no leaf. A leaf whose transaction never landed is skipped, not used again.
//!
//! The key never changes: another key is another identity, which the vector
//! account takes with Vector's `Migrate`. A vector account that signs with
//! the tree's last leaf and does not migrate can never sign again.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_nostd_sha256::{hash, hashv};
use solana_xmss::{Signature, VerifyingKey};
use vector_interface::{signed, Entry};

pinocchio::program_entrypoint_with_r2!(process_instruction);
// Nothing allocates: every buffer is on the stack. An allocation panics.
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

pub use vector_xmss::ID;
use vector_xmss::{XmssError, PUBLIC_KEY_LEN, SIGNATURE_LEN};

// The lengths clients build with are the keys' own.
const _: () = assert!(PUBLIC_KEY_LEN == solana_xmss::PUBLIC_KEY_LEN);
const _: () = assert!(SIGNATURE_LEN == size_of::<Signature>());

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    vector_interface::verify(program_id, accounts, instruction_data, verify)
}

/// Check that the key `identity` commits to signed `entry`'s digest at a leaf
/// no lower than the one it commits to, and that its `next` commits to the leaf
/// after that.
pub fn verify(identity: &[u8], entry: Entry) -> ProgramResult {
    let identity: &[u8; 32] = identity
        .try_into()
        .map_err(|_| ProgramError::InvalidAccountData)?;
    // The key changes at every signature, and this verifier has no account
    // of its own.
    let [sysvar] = entry.accounts else {
        return Err(ProgramError::InvalidArgument);
    };
    let Some(next) = vector_interface::next(sysvar)? else {
        return Err(ProgramError::InvalidArgument);
    };
    let (key, rest) = entry
        .signature
        .split_first_chunk::<PUBLIC_KEY_LEN>()
        .ok_or(ProgramError::InvalidInstructionData)?;
    let (lowest, signature) = rest
        .split_first_chunk::<4>()
        .ok_or(ProgramError::InvalidInstructionData)?;
    // Read in place: a signature is too big for the stack.
    let signature =
        Signature::ref_from_bytes(signature).map_err(|_| ProgramError::InvalidInstructionData)?;
    // The data is not signed: a key or leaf that is not the identity's is a
    // signature that does not check.
    if hashv(&[key, lowest]) != *identity {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let leaf = signature.leaf();
    if leaf < u32::from_le_bytes(*lowest) {
        return Err(XmssError::LeafUsed.into());
    }
    VerifyingKey::ref_from_bytes(key)
        .map_err(|_| ProgramError::InvalidInstructionData)?
        .verify(&hash(&signed(entry.digest)), signature)
        .map_err(|_| ProgramError::MissingRequiredSignature)?;
    // A leaf that verified is in the tree: the one after it fits a u32.
    if hashv(&[key, &(leaf + 1).to_le_bytes()]) != next {
        return Err(ProgramError::InvalidArgument);
    }
    Ok(())
}
