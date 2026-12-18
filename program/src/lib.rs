//! The DKKW25 XMSS verifier for Vector accounts.
//!
//! A key signs once per leaf of its tree, so every `Advance` moves the
//! lowest leaf that may sign (see [`vector_interface`]). The identity is that
//! leaf, the state, then the key:
//!
//! ```text
//! identity: leaf (u32 LE) || key (41)
//! Verify:   data 4 (u16 LE) || next leaf (u32 LE) || signature (1037)
//!           accounts vector, digest
//! ```
//!
//! `Verify` checks the signature with the key, over the SHA-256 of
//! `"vector:" || digest`, at a leaf no lower than the identity's, and that the
//! next state is the leaf after the signature's: the `Advance` stores it, and the
//! digest covers it. It writes nothing: a signature copied from a broadcast
//! transaction moves no leaf. A leaf whose transaction never landed is
//! skipped, not used again.
//!
//! The key never changes: another key is another identity, which the vector
//! account takes with Vector's `Migrate`. A vector account that signs with
//! the tree's last leaf and does not migrate can never sign again.
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use solana_nostd_sha256::hash;
use solana_xmss::{Signature, VerifyingKey};
use vector_interface::{signed, Entry};

pinocchio::program_entrypoint_with_r2!(process_instruction);
// Nothing allocates: every buffer is on the stack. An allocation panics.
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

pub use vector_xmss::ID;
use vector_xmss::{XmssError, PUBLIC_KEY_LEN, SIGNATURE_LEN, STATE_LEN};

// The lengths clients build with are the keys' own.
const _: () = assert!(PUBLIC_KEY_LEN == solana_xmss::PUBLIC_KEY_LEN);
const _: () = assert!(SIGNATURE_LEN == size_of::<Signature>());

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    vector_interface::verify(program_id, STATE_LEN, accounts, instruction_data, verify)
}

/// Check that the key in `identity` signed `entry`'s digest at a leaf no
/// lower than the identity's, and that the state its updates make is the leaf
/// after it.
pub fn verify(identity: &[u8], entry: Entry) -> ProgramResult {
    let (lowest, key) = identity
        .split_first_chunk::<4>()
        .ok_or(ProgramError::InvalidAccountData)?;
    let key = VerifyingKey::ref_from_bytes(key).map_err(|_| ProgramError::InvalidAccountData)?;
    // Read in place: a signature is too big for the stack.
    let signature = Signature::ref_from_bytes(entry.signature)
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    let leaf = signature.leaf();
    if leaf < u32::from_le_bytes(*lowest) {
        return Err(XmssError::LeafUsed.into());
    }
    key.verify(&hash(&signed(entry.digest)), signature)
        .map_err(|_| ProgramError::MissingRequiredSignature)?;
    // The state the updates make is the leaf after it: one that verified is
    // in the tree, so it fits a u32.
    let mut next = *lowest;
    entry
        .updates
        .apply(&mut next)
        .ok_or(ProgramError::InvalidInstructionData)?;
    if next != (leaf + 1).to_le_bytes() {
        return Err(ProgramError::InvalidArgument);
    }
    Ok(())
}
