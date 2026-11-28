use flate2::read::GzDecoder;
#[cfg(feature = "save_kdbx4")]
use flate2::write::GzEncoder;
#[cfg(feature = "save_kdbx4")]
use flate2::Compression as Flate2Compression;
use std::io::Read;
#[cfg(feature = "save_kdbx4")]
use std::io::Write;

use crate::limits::size_error;

pub trait Compression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;
    fn decompress(&self, in_buffer: &[u8], remaining: &mut usize) -> Result<Vec<u8>, std::io::Error>;
}

pub struct NoCompression;

impl Compression for NoCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
    fn decompress(&self, in_buffer: &[u8], remaining: &mut usize) -> Result<Vec<u8>, std::io::Error> {
        *remaining = remaining.checked_sub(in_buffer.len()).ok_or_else(size_error)?;
        Ok(in_buffer.to_vec())
    }
}

pub struct GZipCompression;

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
    fn decompress(&self, in_buffer: &[u8], remaining: &mut usize) -> Result<Vec<u8>, std::io::Error> {
        let mut res = Vec::new();
        let mut decoder = GzDecoder::new(in_buffer);
        (&mut decoder).take(*remaining as u64).read_to_end(&mut res)?;
        if decoder.read(&mut [0])? != 0 {
            return Err(size_error());
        }
        *remaining -= res.len();
        Ok(res)
    }
}

#[cfg(all(test, feature = "save_kdbx4"))]
#[test]
fn localpass_expansion_budget_is_shared_between_streams() {
    let compressed = GZipCompression.compress(&[b'x'; 1024]).unwrap();
    let mut remaining = 2047;
    assert_eq!(GZipCompression.decompress(&compressed, &mut remaining).unwrap().len(), 1024);
    assert_eq!(remaining, 1023);
    let error = GZipCompression.decompress(&compressed, &mut remaining).unwrap_err();
    assert!(error.to_string().contains("import limit"));
    assert_eq!(remaining, 1023);
    let mut exact = 1024;
    assert_eq!(GZipCompression.decompress(&compressed, &mut exact).unwrap().len(), 1024);
    assert_eq!(exact, 0);
}
