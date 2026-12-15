use flate2::read::GzDecoder;
#[cfg(feature = "save_kdbx4")]
use flate2::write::GzEncoder;
#[cfg(feature = "save_kdbx4")]
use flate2::Compression as Flate2Compression;
use std::io::Read;
#[cfg(feature = "save_kdbx4")]
use std::io::Write;

pub trait Compression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;
}

pub struct NoCompression;

impl Compression for NoCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
}

/// Maximum allowed size of a decompressed KDBX payload or attachment (64 MiB).
pub(crate) const MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

pub struct GZipCompression;

impl GZipCompression {
    pub(crate) fn decompress_with_limit(in_buffer: &[u8], max_bytes: usize) -> Result<Vec<u8>, std::io::Error> {
        let mut res = Vec::new();
        let decoder = GzDecoder::new(in_buffer);
        decoder
            .take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut res)?;
        if res.len() > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "decompressed payload exceeds maximum allowed size",
            ));
        }
        Ok(res)
    }
}

impl Compression for GZipCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut res = Vec::new();
        let mut encoder = GzEncoder::new(&mut res, Flate2Compression::default());
        encoder.write_all(in_buffer)?;
        encoder.flush()?;
        encoder.finish()?;
        Ok(res)
    }
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Self::decompress_with_limit(in_buffer, MAX_DECOMPRESSED_BYTES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression as Flate2Compression;
    use std::io::Write;

    #[test]
    fn rejects_gzip_decompression_bomb() {
        let mut compressed = Vec::new();
        {
            let mut encoder = GzEncoder::new(&mut compressed, Flate2Compression::best());
            let chunk = vec![0u8; 64 * 1024];
            let chunks = (MAX_DECOMPRESSED_BYTES / chunk.len()) + 2;
            for _ in 0..chunks {
                assert!(encoder.write_all(&chunk).is_ok());
            }
            assert!(encoder.finish().is_ok());
        }
        assert!(compressed.len() < 256 * 1024);
        let err = GZipCompression.decompress(&compressed);
        assert!(err.is_err());
    }
}
