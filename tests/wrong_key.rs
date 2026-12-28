//! tests for telling a wrong key from a damaged file in the formats without a header HMAC (KDBX3, KDB)
#![forbid(unsafe_code)]
#![allow(clippy::indexing_slicing)]

use keepass::error::{CryptographyError, DatabaseKeyError, DatabaseOpenError};
use keepass::{Database, DatabaseKey};

const KDBX3: &[u8] = include_bytes!("resources/test_db_with_password.kdbx");
const KDB: &[u8] = include_bytes!("resources/test_db_kdb_with_password.kdb");

/// Data decrypted with a wrong key has invalid padding nearly always, and valid padding about once in 256
/// times. Either way the error must be the same.
fn assert_wrong_passwords_give_incorrect_key(data: &[u8], attempts: usize) {
    for i in 0..attempts {
        let res = Database::parse(data, DatabaseKey::new().with_password(&format!("wrong-{}", i)));
        assert!(
            matches!(res, Err(DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey))),
            "password {}: unexpected result: {:?}",
            i,
            res
        );
    }
}

/// Change the last byte of the padding: in CBC mode, a bit flipped in a block of the ciphertext flips the
/// same bit in the next block of the plaintext.
fn with_broken_padding(data: &[u8]) -> Vec<u8> {
    let mut data = data.to_vec();
    let last_of_previous_block = data.len() - 17;
    data[last_of_previous_block] ^= 0x80;
    data
}

/// A KDB file with a single block of payload
fn tiny_kdb(cipher_flag: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&0x9AA2_D903u32.to_le_bytes());
    data.extend_from_slice(&0xB54B_FB65u32.to_le_bytes());
    data.extend_from_slice(&cipher_flag.to_le_bytes());
    data.extend_from_slice(&0x0003_0002u32.to_le_bytes());
    data.extend_from_slice(&[1; 16]); // master seed
    data.extend_from_slice(&[2; 16]); // encryption IV
    data.extend_from_slice(&0u32.to_le_bytes()); // number of groups
    data.extend_from_slice(&0u32.to_le_bytes()); // number of entries
    data.extend_from_slice(&[3; 32]); // contents hash
    data.extend_from_slice(&[4; 32]); // transform seed
    data.extend_from_slice(&1u32.to_le_bytes()); // transform rounds
    data.extend_from_slice(&[5; 16]); // payload
    data
}

#[test]
fn kdbx3_wrong_password() {
    assert_wrong_passwords_give_incorrect_key(KDBX3, 8);
}

#[test]
fn kdbx3_broken_padding() {
    let data = with_broken_padding(KDBX3);

    let res = Database::parse(&data, DatabaseKey::new().with_password("demopass"));
    assert!(
        matches!(
            res,
            Err(DatabaseOpenError::Cryptography(
                CryptographyError::InvalidPadding(_)
            ))
        ),
        "unexpected result: {:?}",
        res
    );

    assert_wrong_passwords_give_incorrect_key(&data, 1);
}

#[test]
fn kdb_wrong_password() {
    assert_wrong_passwords_give_incorrect_key(KDB, 8);
}

#[test]
fn kdb_wrong_password_with_tiny_payload() {
    // enough attempts for some of them to end in valid padding
    assert_wrong_passwords_give_incorrect_key(&tiny_kdb(2), 2000); // AES
    assert_wrong_passwords_give_incorrect_key(&tiny_kdb(8), 2000); // Twofish
}
