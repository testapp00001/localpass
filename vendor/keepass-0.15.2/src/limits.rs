use std::io;

use crate::config::KdfConfig;
use crate::db::DatabaseOpenError;

/// Maximum KeePass input size, in bytes.
pub const MAX_DATABASE_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_EXPANDED_BYTES: usize = 256 * 1024 * 1024;
pub(crate) const MAX_DEPTH: usize = 64;
pub(crate) const MAX_RECORDS: usize = 100_000;
const MAX_XML_ELEMENTS: usize = 1_000_000;

pub(crate) fn size_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "KeePass decompressed data exceeds the 256 MiB import limit",
    )
}

pub(crate) fn check_input(n: usize) -> Result<(), DatabaseOpenError> {
    if n > MAX_DATABASE_BYTES {
        return Err(DatabaseOpenError::Limit("KeePass input exceeds 64 MiB"));
    }
    Ok(())
}

pub(crate) fn check_kdf(config: &KdfConfig) -> Result<(), DatabaseOpenError> {
    let excess = match config {
        KdfConfig::Aes { rounds } if *rounds > 10_000_000 => "AES-KDF rounds exceed 10 million",
        KdfConfig::Argon2 { memory, .. } | KdfConfig::Argon2id { memory, .. }
            if *memory > 256 * 1024 * 1024 =>
        {
            "Argon2 memory exceeds 256 MiB"
        }
        KdfConfig::Argon2 { iterations, .. } | KdfConfig::Argon2id { iterations, .. }
            if *iterations > 10 =>
        {
            "Argon2 iterations exceed 10"
        }
        KdfConfig::Argon2 { parallelism, .. } | KdfConfig::Argon2id { parallelism, .. }
            if *parallelism > 8 =>
        {
            "Argon2 lanes exceed 8"
        }
        _ => return Ok(()),
    };
    Err(DatabaseOpenError::Limit(excess))
}

pub(crate) fn check_xml(data: &[u8], attachments: usize) -> Result<(), &'static str> {
    use quick_xml::{events::Event, Reader};

    // Scan without allocating a recursive XML tree, including content that Serde ignores.
    let mut reader = Reader::from_reader(data);
    let mut depth = 0usize;
    let mut elements = 0;
    let mut records = attachments;
    loop {
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(_) => return Err("KeePass XML is malformed"),
        };
        match event {
            Event::Start(ref tag) | Event::Empty(ref tag) => {
                if depth >= MAX_DEPTH {
                    return Err("KeePass XML nesting exceeds 64 levels");
                }
                elements += 1;
                if elements > MAX_XML_ELEMENTS {
                    return Err("KeePass XML exceeds one million elements");
                }
                if matches!(tag.local_name().as_ref(), "Group" | "Entry" | "Binary" | "DeletedObject") {
                    records += 1;
                    if records > MAX_RECORDS {
                        return Err("KeePass database exceeds 100,000 records");
                    }
                }
                if matches!(event, Event::Start(_)) {
                    depth += 1;
                }
            }
            Event::End(_) => depth = depth.saturating_sub(1),
            Event::Eof => return Ok(()),
            _ => {}
        }
    }
}
