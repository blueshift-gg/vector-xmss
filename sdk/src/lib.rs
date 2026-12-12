//! The XMSS verifier for Vector accounts: its address, its lengths, its
//! errors, and the identity of a key.
//!
//! A key signs once per leaf of its tree. The identity is the key and the
//! lowest leaf that may sign next, and every advance carries the one after
//! it: see [`identity`]. A signature is over the SHA-256 of
//! `"vector:" || message`.
#![no_std]

use pinocchio::error::ProgramError;
use solana_address::declare_id;

// A placeholder until the program has its deployment key.
declare_id!("DYXnVKwsUcbwMqiCSoQK8tJeYyRRPn9A8eCx4iw9aG9P");

/// Length of a public key.
pub const PUBLIC_KEY_LEN: usize = 41;

/// Length of the identity: the key, then the lowest leaf that may sign next.
pub const IDENTITY_LEN: usize = PUBLIC_KEY_LEN + 4;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 1_037;

/// What an account stores: `public_key`, and `next_leaf`, the lowest leaf of
/// it that may sign next. An advance signed with leaf `n` carries the same
/// key with `n + 1`, or another key with 0. An account is created with its
/// first key at leaf 0.
pub fn identity(public_key: &[u8; PUBLIC_KEY_LEN], next_leaf: u32) -> [u8; IDENTITY_LEN] {
    let mut identity = [0; IDENTITY_LEN];
    identity[..PUBLIC_KEY_LEN].copy_from_slice(public_key);
    identity[PUBLIC_KEY_LEN..].copy_from_slice(&next_leaf.to_le_bytes());
    identity
}

/// The program's own errors, as `ProgramError::Custom(code)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum XmssError {
    /// The signature's leaf has signed before.
    LeafUsed,
    /// The tree's last leaf signed, and the key was not replaced.
    TreeExhausted,
}

impl From<XmssError> for ProgramError {
    fn from(error: XmssError) -> Self {
        ProgramError::Custom(error as u32)
    }
}
