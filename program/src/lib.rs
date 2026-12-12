//! The DKKW25 XMSS verifier for Vector accounts.
//!
//! A key signs once per leaf of its tree. The identity is `key || next_leaf`
//! (u32 LE): the key, and the lowest leaf that may sign next. Every
//! `Advance` replaces it, with the same key and the leaf after the one that
//! signed, or with another key at leaf 0. After the last leaf the key must
//! change. What is signed is the SHA-256 of `"vector:" || message`.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_nostd_sha256::hash;
use solana_vector_verifier::{signed, Entry};
use solana_xmss::{Signature, VerifyingKey, LEAVES};

pinocchio::program_entrypoint!(process_instruction);
// Nothing allocates: every buffer is on the stack. An allocation panics.
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

pub use solana_vector_xmss_sdk::ID;
use solana_vector_xmss_sdk::{XmssError, PUBLIC_KEY_LEN, SIGNATURE_LEN};

// The lengths clients build with are the keys' own.
const _: () = assert!(PUBLIC_KEY_LEN == solana_xmss::PUBLIC_KEY_LEN);
const _: () = assert!(SIGNATURE_LEN == size_of::<Signature>());

/// `Verify`, the program's one instruction: see [`solana_vector_verifier::verify`].
pub fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    solana_vector_verifier::verify(accounts, instruction_data, verify)
}

/// Check that the key of `identity` signed `entry`'s message with a leaf not
/// used before, and that the next identity moves past that leaf or starts
/// another key.
pub fn verify(identity: &[u8], entry: &Entry) -> ProgramResult {
    let (key, next_leaf) = identity
        .split_last_chunk::<4>()
        .ok_or(ProgramError::InvalidAccountData)?;
    // Read in place: a signature is too big for the stack.
    let signature = Signature::ref_from_bytes(entry.signature)
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    if signature.leaf() < u32::from_le_bytes(*next_leaf) {
        return Err(XmssError::LeafUsed.into());
    }
    VerifyingKey::ref_from_bytes(key)
        .map_err(|_| ProgramError::InvalidAccountData)?
        .verify(&hash(&signed(entry.message)), signature)
        .map_err(|_| ProgramError::MissingRequiredSignature)?;

    // The next leaf always moves: there is always a next identity.
    let (next_key, next) = entry
        .next_key
        .and_then(|next_key| next_key.split_last_chunk::<4>())
        .ok_or(ProgramError::InvalidInstructionData)?;
    // This key moves to its next leaf; another starts at its first.
    let expected = if next_key == key {
        signature.leaf() + 1
    } else {
        0
    };
    if expected >= LEAVES {
        return Err(XmssError::TreeExhausted.into());
    }
    if u32::from_le_bytes(*next) != expected {
        return Err(ProgramError::InvalidInstructionData);
    }
    Ok(())
}
