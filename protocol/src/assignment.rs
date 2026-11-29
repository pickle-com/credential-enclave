//! The pools of an env and the assignment: which node of a pool holds the delegation of an
//! account.
//!
//! The assignment of an account is one node of each of the pools `call-a`, `call-b` and
//! `reserve`. It is not stored: the node program and the backend compute it from the id of the
//! account with the same function.
//!
//! ```text
//! seed(pool, user_id)          = the first 8 bytes of SHA-256(UTF-8("pickle.secure.v4.assign\n" + pool + "\n" + user_id))
//!                                as a big-endian unsigned 64-bit integer
//! assign(pool, user_id, count) = jump(seed(pool, user_id), count)
//!
//! jump(key, count):                                  (count is an integer of 1 or more)
//!     b = -1
//!     j = 0
//!     while j < count:
//!         b = j
//!         key = (key * 2862933555777941757 + 1) mod 2^64
//!         j = floor((b + 1) * (2147483648.0 / ((key >> 33) + 1)))
//!     return b
//! ```
//!
//! `jump` is the jump consistent hash of Lamping and Veach. The multiplication and the
//! division of the line that gives `j` are done in IEEE 754 double precision: `(b + 1)` and
//! `((key >> 33) + 1)` are turned into doubles first, and the result is cut toward zero.
//!
//! The function spreads the accounts evenly over the nodes of a pool. When `count` grows by
//! one, only the accounts that move to the node of the new ordinal change their assignment.
//! The name of the pool is part of the seed, so the accounts that share a node in one pool are
//! spread over the nodes of another pool.

use sha2::{Digest, Sha256};

use crate::binding::Role;
use crate::purpose;

/// The names of the pools of an env. `call-a` and `call-b` are the two pools of the call role,
/// `reserve` is the pool of the reserve role and `send` the pool of the send role. A node of a
/// pool has an ordinal that starts at 0.
pub const POOLS: [&str; 4] = ["call-a", "call-b", "reserve", "send"];

/// The pools whose nodes hold delegations: the three pools an assignment names a node of.
pub const DELEGATION_POOLS: [&str; 3] = ["call-a", "call-b", "reserve"];

/// The role of the nodes of a pool. `None` for a text that is no pool name.
pub fn pool_role(pool: &str) -> Option<Role> {
    match pool {
        "call-a" | "call-b" => Some(Role::Call),
        "reserve" => Some(Role::Reserve),
        "send" => Some(Role::Send),
        _ => None,
    }
}

/// The multiplier of the linear congruential step of the jump consistent hash.
const MULTIPLIER: u64 = 2_862_933_555_777_941_757;

/// `seed(pool, user_id)`.
pub fn seed(pool: &str, user_id: &str) -> u64 {
    let mut hashed = Sha256::new();
    hashed.update(purpose::ASSIGN.as_bytes());
    hashed.update(pool.as_bytes());
    hashed.update(b"\n");
    hashed.update(user_id.as_bytes());
    let digest = hashed.finalize();
    let mut first = [0u8; 8];
    for (byte, digest_byte) in first.iter_mut().zip(digest.iter()) {
        *byte = *digest_byte;
    }
    u64::from_be_bytes(first)
}

/// `jump(key, count)`. `None` for a count of 0: no node has an ordinal then.
pub fn jump(mut key: u64, count: u64) -> Option<u64> {
    if count == 0 {
        return None;
    }
    // `bucket` is `b` after the first round, and `next` is `j`.
    let mut bucket = 0u64;
    let mut next = 0u64;
    while next < count {
        bucket = next;
        key = key.wrapping_mul(MULTIPLIER).wrapping_add(1);
        // The cast of a double to an integer cuts toward zero, and a value above the largest
        // integer becomes that integer, which is not below `count` either.
        next = ((bucket + 1) as f64 * (2_147_483_648.0 / ((key >> 33) + 1) as f64)) as u64;
    }
    Some(bucket)
}

/// The ordinal of the node of `pool` that holds the delegation of the account `user_id`, when
/// the pool assigns to `count` nodes. `None` for a count of 0.
pub fn assign(pool: &str, user_id: &str, count: u64) -> Option<u64> {
    jump(seed(pool, user_id), count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_values_of_the_reference_computation() {
        // The table of the design, computed by its Python reference.
        for (pool, user_id, count, ordinal) in [
            ("call-a", "user-7f3a", 3, 1),
            ("call-a", "user-7f3a", 64, 38),
            ("call-a", "0", 1000, 965),
            ("call-b", "user-7f3a", 64, 37),
            ("call-b", "계정", 1000, 553),
            ("reserve", "user-7f3a", 64, 48),
            ("reserve", "0", 3, 2),
            ("reserve", "계정", 1000, 797),
        ] {
            assert_eq!(
                assign(pool, user_id, count),
                Some(ordinal),
                "{pool} {user_id} {count}"
            );
        }
        assert_eq!(assign("call-a", "user-7f3a", 1), Some(0));
        assert_eq!(assign("call-a", "user-7f3a", 0), None);
    }

    #[test]
    fn a_node_more_moves_accounts_to_the_new_ordinal_only() {
        for pool in DELEGATION_POOLS {
            for count in [1u64, 2, 3, 16, 257] {
                let mut moved = 0u64;
                for account in 0..2_000 {
                    let user_id = format!("user-{account:07}");
                    let before = assign(pool, &user_id, count).unwrap();
                    let after = assign(pool, &user_id, count + 1).unwrap();
                    assert!(before < count);
                    assert!(after == before || after == count);
                    moved += u64::from(after != before);
                }
                // About one account in `count + 1` moves.
                let expected = 2_000 / (count + 1);
                assert!(
                    moved.abs_diff(expected) <= expected / 2 + 40,
                    "{pool} {count} {moved}"
                );
            }
        }
    }

    #[test]
    fn pools_and_their_roles() {
        assert_eq!(pool_role("call-a"), Some(Role::Call));
        assert_eq!(pool_role("call-b"), Some(Role::Call));
        assert_eq!(pool_role("reserve"), Some(Role::Reserve));
        assert_eq!(pool_role("send"), Some(Role::Send));
        assert_eq!(pool_role("forward"), None);
        assert!(POOLS.iter().all(|pool| pool_role(pool).is_some()));
    }
}
