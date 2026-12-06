use std::convert::TryInto;

use aes::Aes256;
use argon2::Argon2;
use cipher::{BlockCipherEncrypt, KeyInit};
use hybrid_array::{typenum::U32, Array as GenericArray};
use sha2::{Digest, Sha256};

use super::CryptographyError;

pub(crate) trait Kdf {
    fn transform_key(
        &self,
        composite_key: &GenericArray<u8, U32>,
    ) -> Result<GenericArray<u8, U32>, CryptographyError>;
}

pub struct AesKdf {
    pub seed: Vec<u8>,
    pub rounds: u64,
}

impl Kdf for AesKdf {
    #[allow(clippy::indexing_slicing)] // Slicing is safe because composite_key is always 32 bytes
    fn transform_key(
        &self,
        composite_key: &GenericArray<u8, U32>,
    ) -> Result<GenericArray<u8, U32>, CryptographyError> {
        let seed_arr = self
            .seed
            .as_slice()
            .try_into()
            .map_err(|_| CryptographyError::InvalidLength(cipher::InvalidLength))?;
        let cipher = Aes256::new(&seed_arr);
        let mut block1: GenericArray<u8, _> = composite_key[..16]
            .try_into()
            .map_err(|_| CryptographyError::InvalidLength(cipher::InvalidLength))?;
        let mut block2: GenericArray<u8, _> = composite_key[16..]
            .try_into()
            .map_err(|_| CryptographyError::InvalidLength(cipher::InvalidLength))?;
        for _ in 0..self.rounds {
            cipher.encrypt_block(&mut block1);
            cipher.encrypt_block(&mut block2);
        }

        let mut digest = Sha256::new();

        digest.update(block1);
        digest.update(block2);

        Ok(digest.finalize())
    }
}

pub struct Argon2Kdf {
    pub memory: u32,
    pub salt: Vec<u8>,
    pub iterations: u32,
    pub parallelism: u32,
    pub version: argon2::Version,
    pub algorithm: argon2::Algorithm,
}

impl Kdf for Argon2Kdf {
    fn transform_key(
        &self,
        composite_key: &GenericArray<u8, U32>,
    ) -> Result<GenericArray<u8, U32>, CryptographyError> {
        let params = argon2::Params::new(
            self.memory / 1024,
            self.iterations,
            self.parallelism,
            None, // defaults to 32
        )?;

        let argon2 = Argon2::new(self.algorithm, self.version, params);

        let mut key = vec![0; 32];
        argon2.hash_password_into(composite_key, &self.salt, &mut key)?;

        key.as_slice()
            .try_into()
            .map_err(|_| CryptographyError::InvalidLength(cipher::InvalidLength))
    }
}

#[cfg(test)]
mod tests {
    use argon2::{Algorithm, Argon2, Params, Version};
    use hybrid_array::{typenum::U32, Array as GenericArray};

    use super::{Argon2Kdf, Kdf};

    #[test]
    fn argon2_memory_is_interpreted_as_bytes() {
        let composite_key = GenericArray::<u8, U32>::from([7_u8; 32]);
        let salt = vec![9_u8; 32];

        let params = Params::new(
            64, // 64 KiB
            1, 1, None, // defaults to 32
        )
        .unwrap();
        let kdf = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut expected = vec![0_u8; 32];
        kdf.hash_password_into(&composite_key, &salt, &mut expected)
            .unwrap();

        let kdf = Argon2Kdf {
            memory: 64 * 1024, // 64 KiB, expressed in bytes by KdfConfig
            salt,
            iterations: 1,
            parallelism: 1,
            version: Version::V0x13,
            algorithm: Algorithm::Argon2id,
        };
        let actual = kdf
            .transform_key(&composite_key)
            .expect("argon2 kdf should derive successfully");

        assert_eq!(actual.as_slice(), expected.as_slice());
    }
}
