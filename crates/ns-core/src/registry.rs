//! Locked uncompressed binary registry headers, record layouts, and `memmap2` loader.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bytemuck::{Pod, Zeroable};
use memmap2::Mmap;
use thiserror::Error;

const _: () = assert!(cfg!(target_endian = "little"));

pub const NSRG_MAGIC: [u8; 6] = *b"NSRG\x00\x01";
pub const NSRG_HEADER_LEN: usize = 96;

static REG_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RegistryKind {
    RetractionIndex = 1,
    VenueIntegrity = 2,
    LexiconAutomaton = 3,
    IclacCellosaurus = 4,
}

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("bad magic header")]
    BadMagic,
    #[error("registry kind mismatch: expected {expected}, found {found}")]
    KindMismatch { expected: u16, found: u16 },
    #[error("header+payload BLAKE3 integrity mismatch")]
    ChecksumMismatch,
    #[error("truncated registry file")]
    Truncated,
    #[error("payload length/alignment mismatch for typed records")]
    InvalidPayloadLayout,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct PackedDate {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct RetractionEntry {
    pub doi_hash_lo: u64,
    pub doi_hash_hi: u64,
    pub reason_bitmask: u64,
    pub pmid: u32,
    pub retraction_date: PackedDate,
    pub pub_date: PackedDate,
    pub nature: u8,
    pub source_mask: u8,
    pub _reserved: [u8; 2],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct VenueIntegrityEntry {
    pub issn_u32: u32,
    pub flags: u16,
    pub _reserved: u16,
    pub legitimate_host_hash: u64,
    pub hijacker_host_hash: u64,
}

const _: () = assert!(core::mem::size_of::<RetractionEntry>() == 40);
const _: () = assert!(core::mem::align_of::<RetractionEntry>() == 8);
const _: () = assert!(core::mem::size_of::<VenueIntegrityEntry>() == 24);
const _: () = assert!(core::mem::align_of::<VenueIntegrityEntry>() == 8);
const _: () = assert!(NSRG_HEADER_LEN.is_multiple_of(16));

#[derive(Debug)]
pub struct MappedRegistry {
    mmap: Mmap,
    kind: RegistryKind,
    version: u32,
    row_count: u64,
    source_blake3: [u8; 32],
    built_unix_ns: i64,
}

fn compute_registry_digest(header_prefix: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(header_prefix);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// Atomically writes a verified `NSRG\x00\x01` registry file (96-byte header + raw payload).
/// Integrity digest at bytes `64..96` covers `header[0..64] || payload`.
pub fn write_registry_file(
    path: &Path,
    kind: RegistryKind,
    version: u32,
    row_count: u64,
    source_blake3: [u8; 32],
    payload: &[u8],
) -> Result<(), RegistryError> {
    let parent_dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::create_dir_all(p)?;
            p
        }
        _ => Path::new("."),
    };

    let built_unix_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos().min(i64::MAX as u128) as i64);

    let mut header = [0u8; NSRG_HEADER_LEN];
    header[0..6].copy_from_slice(&NSRG_MAGIC);
    header[6..8].copy_from_slice(&(kind as u16).to_le_bytes());
    header[8..12].copy_from_slice(&version.to_le_bytes());
    header[16..24].copy_from_slice(&row_count.to_le_bytes());
    header[24..32].copy_from_slice(&built_unix_ns.to_le_bytes());
    header[32..64].copy_from_slice(&source_blake3);
    let combined_digest = compute_registry_digest(&header[0..64], payload);
    header[64..96].copy_from_slice(&combined_digest);

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("registry.bin");
    let seq = REG_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent_dir.join(format!("{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&header)?;
        f.write_all(payload)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, path)?;
        let dir_fd = File::open(parent_dir)?;
        dir_fd.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(RegistryError::Io(err));
    }
    Ok(())
}

impl MappedRegistry {
    pub fn open(path: &Path, expected_kind: RegistryKind) -> Result<Self, RegistryError> {
        let file = File::open(path)?;
        // SAFETY: Registry files are written atomically via temp-file rename and opened read-only.
        #[allow(unsafe_code)]
        let mmap = unsafe { Mmap::map(&file)? };
        if mmap.len() < NSRG_HEADER_LEN {
            return Err(RegistryError::Truncated);
        }
        if mmap[0..6] != NSRG_MAGIC {
            return Err(RegistryError::BadMagic);
        }
        let found_kind = u16::from_le_bytes([mmap[6], mmap[7]]);
        if found_kind != expected_kind as u16 {
            return Err(RegistryError::KindMismatch {
                expected: expected_kind as u16,
                found: found_kind,
            });
        }
        let expected_digest = &mmap[64..96];
        let actual_digest = compute_registry_digest(&mmap[0..64], &mmap[NSRG_HEADER_LEN..]);
        if actual_digest.as_slice() != expected_digest {
            return Err(RegistryError::ChecksumMismatch);
        }
        let version = u32::from_le_bytes([mmap[8], mmap[9], mmap[10], mmap[11]]);
        let row_count = u64::from_le_bytes([
            mmap[16], mmap[17], mmap[18], mmap[19], mmap[20], mmap[21], mmap[22], mmap[23],
        ]);
        let built_unix_ns = i64::from_le_bytes([
            mmap[24], mmap[25], mmap[26], mmap[27], mmap[28], mmap[29], mmap[30], mmap[31],
        ]);
        let mut source_blake3 = [0u8; 32];
        source_blake3.copy_from_slice(&mmap[32..64]);
        Ok(Self {
            mmap,
            kind: expected_kind,
            version,
            row_count,
            source_blake3,
            built_unix_ns,
        })
    }

    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.mmap[NSRG_HEADER_LEN..]
    }

    pub fn payload_as<T: Pod>(&self) -> Result<&[T], RegistryError> {
        let bytes = self.payload();
        let expected_bytes = usize::try_from(self.row_count)
            .ok()
            .and_then(|n| n.checked_mul(core::mem::size_of::<T>()))
            .ok_or(RegistryError::InvalidPayloadLayout)?;
        if bytes.len() != expected_bytes {
            return Err(RegistryError::InvalidPayloadLayout);
        }
        bytemuck::try_cast_slice::<u8, T>(bytes).map_err(|_| RegistryError::InvalidPayloadLayout)
    }

    #[must_use]
    pub const fn kind(&self) -> RegistryKind {
        self.kind
    }

    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    #[must_use]
    pub const fn row_count(&self) -> u64 {
        self.row_count
    }

    #[must_use]
    pub const fn source_blake3(&self) -> [u8; 32] {
        self.source_blake3
    }

    #[must_use]
    pub const fn built_unix_ns(&self) -> i64 {
        self.built_unix_ns
    }
}
