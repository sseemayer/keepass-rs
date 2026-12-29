//! Parse the kdbx4 format

use std::convert::{TryFrom, TryInto};

use byteorder::{ByteOrder, LittleEndian};
use thiserror::Error;

use crate::{
    config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig},
    crypt::{self, ciphers::Cipher},
    db::{Database, DatabaseFormatError, DatabaseOpenError, Value},
    format::{
        hmac_block_stream,
        kdbx4::{
            KDBX4OuterHeader, HEADER_COMMENT, HEADER_COMPRESSION_ID, HEADER_ENCRYPTION_IV, HEADER_END,
            HEADER_KDF_PARAMS, HEADER_MASTER_SEED, HEADER_OUTER_ENCRYPTION_ID, HEADER_PUBLIC_CUSTOM_DATA,
            INNER_HEADER_BINARY_ATTACHMENTS, INNER_HEADER_END, INNER_HEADER_RANDOM_STREAM_ID,
            INNER_HEADER_RANDOM_STREAM_KEY,
        },
        variant_dictionary::VariantDictionary,
        DatabaseVersion,
    },
    key::{DatabaseKey, DatabaseKeyError},
};

use super::KDBX4InnerHeader;

/// Open, decrypt and parse a KeePass database from a source and key elements
pub(crate) fn parse_kdbx4(data: &[u8], db_key: &DatabaseKey) -> Result<Database, DatabaseOpenError> {
    let (config, header_attachments, mut inner_decryptor, xml) = decrypt_kdbx4(data, db_key)?;

    let mut db = crate::format::xml_db::parse_xml(&xml, &header_attachments, &mut *inner_decryptor)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::Xml(e))))?;

    db.config = config;

    Ok(db)
}

/// Open and decrypt a KeePass KDBX4 database from a source and key elements
#[allow(clippy::type_complexity)]
pub(crate) fn decrypt_kdbx4(
    data: &[u8],
    db_key: &DatabaseKey,
) -> Result<(DatabaseConfig, Vec<Value<Vec<u8>>>, Box<dyn Cipher>, Vec<u8>), DatabaseOpenError> {
    let version = DatabaseVersion::parse(data)?;

    // parse header
    let (outer_header, inner_header_start) = parse_outer_header(data)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::OuterHeader(e))))?;

    // split file into segments:
    //      header_data         - The outer header data
    //      header_sha256       - A Sha256 hash of header_data (for verification of header integrity)
    //      header_hmac         - A HMAC of the header_data (for verification of the key_elements)
    //      hmac_block_stream   - A HMAC-verified block stream of encrypted and compressed blocks
    #[allow(clippy::indexing_slicing)] // inner_header_start is provided by parse_outer_header
    let header_data = &data[0..inner_header_start];

    let header_sha256 = data
        .get(inner_header_start..(inner_header_start + 32))
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    let header_hmac = data
        .get((inner_header_start + 32)..(inner_header_start + 64))
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    let hmac_block_stream = data
        .get((inner_header_start + 64)..)
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    // verify header
    if header_sha256 != crypt::calculate_sha256(&[header_data]).as_slice() {
        return Err(DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(
            Kdbx4OpenError::HeaderHashMismatch,
        )));
    }

    #[cfg(feature = "challenge_response")]
    let db_key = db_key.clone().perform_challenge(&outer_header.kdf_seed)?;

    // derive master key from composite key, transform_seed, transform_rounds and master_seed
    let key_elements = db_key.get_key_elements()?;
    let key_elements: Vec<&[u8]> = key_elements.iter().map(|v| &v[..]).collect();
    let composite_key = crypt::calculate_sha256(&key_elements);
    let transformed_key = outer_header
        .kdf_config
        .get_kdf_seeded(&outer_header.kdf_seed)
        .transform_key(&composite_key)?;
    let master_key = crypt::calculate_sha256(&[outer_header.master_seed.as_ref(), &transformed_key]);

    // verify credentials
    let hmac_key = crypt::calculate_sha512(&[
        &outer_header.master_seed,
        &transformed_key,
        &hmac_block_stream::HMAC_KEY_END,
    ]);
    let header_hmac_key = hmac_block_stream::get_hmac_block_key(u64::MAX, &hmac_key);

    #[allow(clippy::expect_used)] // HMAC block key is always correctly sized, so this can't fail
    if header_hmac
        != crypt::calculate_hmac(&[header_data], &header_hmac_key)
            .expect("HMAC block key always correctly sized")
            .as_slice()
    {
        return Err(DatabaseKeyError::IncorrectKey.into());
    }

    // read encrypted payload from hmac-verified block stream
    let payload_encrypted = hmac_block_stream::read_hmac_block_stream(hmac_block_stream, &hmac_key)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::BlockStream(e))))?;

    // Decrypt and decompress encrypted payload
    let payload_compressed = outer_header
        .outer_cipher_config
        .get_cipher(&master_key, &outer_header.outer_iv)?
        .decrypt(&payload_encrypted)?;

    let payload = outer_header
        .compression_config
        .get_compression()
        .decompress(&payload_compressed)?;

    // KDBX4 has inner header, too - parse it
    let (header_attachments, inner_header, body_start) = parse_inner_header(&payload)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::InnerHeader(e))))?;

    // after inner header is one XML document
    let xml = payload
        .get(body_start..)
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    // initialize the inner decryptor
    let inner_decryptor = inner_header
        .inner_random_stream
        .get_cipher(&inner_header.inner_random_stream_key)?;

    let config = DatabaseConfig {
        version,
        outer_cipher_config: outer_header.outer_cipher_config,
        compression_config: outer_header.compression_config,
        inner_cipher_config: inner_header.inner_random_stream,
        kdf_config: outer_header.kdf_config,
        public_custom_data: outer_header.public_custom_data,
    };

    Ok((config, header_attachments, inner_decryptor, xml.to_vec()))
}

fn parse_outer_header(data: &[u8]) -> Result<(KDBX4OuterHeader, usize), Kdbx4OuterHeaderError> {
    // skip over the version header
    let mut pos = DatabaseVersion::get_version_header_size();

    let mut outer_cipher: Option<OuterCipherConfig> = None;
    let mut compression_config: Option<CompressionConfig> = None;
    let mut master_seed: Option<Vec<u8>> = None;
    let mut outer_iv: Option<Vec<u8>> = None;
    let mut kdf_config: Option<KdfConfig> = None;
    let mut kdf_seed: Option<Vec<u8>> = None;
    let mut public_custom_data: Option<VariantDictionary> = None;

    // parse header
    loop {
        // parse header blocks.
        //
        // every block is a triplet of (3 + entry_length) bytes with this structure:
        //
        // (
        //   entry_type: u8,                        // a numeric entry type identifier
        //   entry_length: u32,                     // length of the entry buffer
        //   entry_buffer: [u8; entry_length]       // the entry buffer
        // )

        let entry_type = data.get(pos).ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;
        let len_start = pos.checked_add(1).ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;
        let buf_start = pos.checked_add(5).ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;
        let entry_length = data
            .get(len_start..buf_start)
            .ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;

        let entry_length: usize = LittleEndian::read_u32(entry_length) as usize;
        let buf_end = buf_start
            .checked_add(entry_length)
            .ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;

        let entry_buffer = data
            .get(buf_start..buf_end)
            .ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;

        pos = buf_end;

        match *entry_type {
            HEADER_END => {
                break;
            }

            HEADER_COMMENT => {}

            HEADER_OUTER_ENCRYPTION_ID => {
                outer_cipher = Some(OuterCipherConfig::try_from(entry_buffer)?);
            }

            HEADER_COMPRESSION_ID => {
                if entry_buffer.len() != 4 {
                    return Err(Kdbx4OuterHeaderError::InvalidEntry(*entry_type));
                }
                compression_config = Some(CompressionConfig::try_from(LittleEndian::read_u32(entry_buffer))?);
            }

            HEADER_MASTER_SEED => master_seed = Some(entry_buffer.to_vec()),

            HEADER_ENCRYPTION_IV => outer_iv = Some(entry_buffer.to_vec()),

            HEADER_KDF_PARAMS => {
                if kdf_config.is_some() {
                    return Err(Kdbx4OuterHeaderError::InvalidEntry(*entry_type));
                }
                let vd =
                    VariantDictionary::parse(entry_buffer).map_err(Kdbx4OuterHeaderError::ParseKdfConfig)?;

                let (kconf, kseed) = vd.try_into()?;
                kdf_config = Some(kconf);
                kdf_seed = Some(kseed)
            }

            HEADER_PUBLIC_CUSTOM_DATA => {
                let vd =
                    VariantDictionary::parse(entry_buffer).map_err(Kdbx4OuterHeaderError::ParseCustomData)?;

                public_custom_data = Some(vd)
            }

            _ => return Err(Kdbx4OuterHeaderError::InvalidEntry(*entry_type)),
        };
    }

    // at this point, the header needs to be fully defined - unwrap options and return errors if
    // something is missing

    fn get_or_err<T>(v: Option<T>, err: &'static str) -> Result<T, Kdbx4OuterHeaderError> {
        v.ok_or(Kdbx4OuterHeaderError::Incomplete(err))
    }

    let outer_cipher_config = get_or_err(outer_cipher, "Outer Cipher ID")?;
    let compression_config = get_or_err(compression_config, "Compression ID")?;
    let master_seed = get_or_err(master_seed, "Master seed")?;
    let outer_iv = get_or_err(outer_iv, "Outer IV")?;
    let kdf_config = get_or_err(kdf_config, "Key Derivation Function Parameters")?;
    let kdf_seed = get_or_err(kdf_seed, "Key Derivation Function Seed")?;

    Ok((
        KDBX4OuterHeader {
            outer_cipher_config,
            compression_config,
            master_seed,
            outer_iv,
            kdf_config,
            kdf_seed,
            public_custom_data,
        },
        pos,
    ))
}

/// Errors that can occur while parsing the KDBX4 outer header
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Kdbx4OuterHeaderError {
    /// The file ended unexpectedly while parsing the outer header
    #[error("Unexpected end of file while parsing outer header")]
    UnexpectedEof,

    /// Errors related to the outer cipher configuration
    #[error(transparent)]
    OuterCipherConfig(#[from] crate::config::OuterCipherConfigError),

    /// Errors related to the compression configuration
    #[error(transparent)]
    CompressionConfig(#[from] crate::config::CompressionConfigError),

    /// Errors related to parsing the key derivation function configuration
    #[error("error parsing KDF config: {0}")]
    ParseKdfConfig(#[source] crate::format::variant_dictionary::VariantDictionaryError),

    /// Errors related to parsing the public custom data
    #[error("error parsing public custom data: {0}")]
    ParseCustomData(#[source] crate::format::variant_dictionary::VariantDictionaryError),

    /// Errors related to the key derivation function configuration
    #[error(transparent)]
    KdfConfig(#[from] crate::config::KdfConfigError),

    /// The outer header contains an entry with an unrecognized or invalid entry type identifier
    #[error("Invalid outer header entry: {0}")]
    InvalidEntry(u8),

    /// The outer header is missing a required field
    #[error("Outer header incomplete - missing {0}")]
    Incomplete(&'static str),
}

#[allow(clippy::type_complexity)]
fn parse_inner_header(
    data: &[u8],
) -> Result<(Vec<Value<Vec<u8>>>, KDBX4InnerHeader, usize), Kdbx4InnerHeaderError> {
    let mut pos = 0;

    let mut inner_random_stream = None;
    let mut inner_random_stream_key = None;
    let mut header_attachments = Vec::new();

    loop {
        let entry_type = *data.get(pos).ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;
        let len_start = pos.checked_add(1).ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;
        let buf_start = pos.checked_add(5).ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;

        let entry_length = data
            .get(len_start..buf_start)
            .ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;
        let entry_length: usize = LittleEndian::read_u32(entry_length) as usize;
        let buf_end = buf_start
            .checked_add(entry_length)
            .ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;

        let entry_buffer = data
            .get(buf_start..buf_end)
            .ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;

        pos = buf_end;

        match entry_type {
            INNER_HEADER_END => break,

            INNER_HEADER_RANDOM_STREAM_ID => {
                if entry_buffer.len() != 4 {
                    return Err(Kdbx4InnerHeaderError::InvalidEntry(entry_type));
                }
                inner_random_stream = Some(InnerCipherConfig::try_from(LittleEndian::read_u32(entry_buffer))?);
            }

            INNER_HEADER_RANDOM_STREAM_KEY => inner_random_stream_key = Some(entry_buffer.to_vec()),

            #[allow(clippy::indexing_slicing)] // we check entry buffer length at the beginning of the block
            INNER_HEADER_BINARY_ATTACHMENTS => {
                if entry_buffer.is_empty() {
                    return Err(Kdbx4InnerHeaderError::UnexpectedEof);
                }

                let flags = entry_buffer[0];
                let data = entry_buffer[1..].to_vec();

                let protected = flags & 0x01 != 0;

                let data = if protected {
                    Value::protected(data)
                } else {
                    Value::unprotected(data)
                };

                header_attachments.push(data);
            }

            _ => {
                return Err(Kdbx4InnerHeaderError::InvalidEntry(entry_type));
            }
        }
    }

    fn get_or_err<T>(v: Option<T>, err: &'static str) -> Result<T, Kdbx4InnerHeaderError> {
        v.ok_or(Kdbx4InnerHeaderError::Incomplete(err))
    }

    let inner_random_stream = get_or_err(inner_random_stream, "Inner random stream")?;
    let inner_random_stream_key = get_or_err(inner_random_stream_key, "Inner random stream key")?;

    let inner_header = KDBX4InnerHeader {
        inner_random_stream,
        inner_random_stream_key,
    };

    Ok((header_attachments, inner_header, pos))
}

/// Errors that can occur while parsing the KDBX4 inner header
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Kdbx4InnerHeaderError {
    /// Errors related to the inner cipher configuration
    #[error(transparent)]
    InnerCipherConfig(#[from] crate::config::InnerCipherConfigError),

    /// Encountered an invalid header entry
    #[error("Invalid inner header entry: {0}")]
    InvalidEntry(u8),

    /// The inner header is missing a required field
    #[error("Inner header incomplete - missing {0}")]
    Incomplete(&'static str),

    /// The file ended unexpectedly while parsing the inner header
    #[error("Unexpected end of file while parsing inner header")]
    UnexpectedEof,
}

/// Errors that can occur while parsing a KDBX4 database
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Kdbx4OpenError {
    /// Errors related to XML parsing of the inner database
    #[error(transparent)]
    Xml(#[from] crate::format::xml_db::ParseXmlError),

    /// Errors related to parsing the outer header of the KDBX4 file
    #[error(transparent)]
    OuterHeader(#[from] Kdbx4OuterHeaderError),

    /// Errors related to parsing the inner header of the KDBX4 file
    #[error(transparent)]
    InnerHeader(#[from] Kdbx4InnerHeaderError),

    /// The SHA256 hash of the outer header did not match the expected value, indicating that the
    /// header may be corrupted or tampered with.
    #[error("Header hash mismatch - the header may be corrupted")]
    HeaderHashMismatch,

    /// Errors related to the HMAC-verified block stream of the KDBX4 file
    #[error(transparent)]
    BlockStream(#[from] hmac_block_stream::BlockStreamError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_short_inner_header_random_stream_id_without_panic() {
        // INNER_HEADER_RANDOM_STREAM_ID (0x01) with length 2 (< 4) followed by INNER_HEADER_END
        let malformed = [0x01u8, 2, 0, 0, 0, 0x03, 0x00, 0x00, 0, 0, 0, 0];
        let res = parse_inner_header(&malformed);
        assert!(matches!(res, Err(Kdbx4InnerHeaderError::InvalidEntry(0x01))));
    }

    #[test]
    fn rejects_short_outer_header_compression_id_without_panic() {
        // 12-byte KDBX4 magic/version + HEADER_COMPRESSION_ID (0x03) with length 1 (< 4) + END
        let mut malformed = vec![0u8; 12];
        malformed.extend_from_slice(&[0x03, 1, 0, 0, 0, 0x01, 0x00, 0, 0, 0, 0]);
        let res = parse_outer_header(&malformed);
        assert!(matches!(res, Err(Kdbx4OuterHeaderError::InvalidEntry(0x03))));
    }
}
