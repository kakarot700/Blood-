//! BLAKE3 + zstd Content-Addressed Store (CAS) with 1-byte framing headers
//! and atomic temp-file + rename writes.

use blood_core::{BlobHash, BloodError, Result, TreeManifest};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Default maximum decompressed blob size (50 MiB) to guard against zstd decompression bombs.
pub const DEFAULT_MAX_BLOB_BYTES: u64 = 50 * 1024 * 1024;

/// Domain-separation prefix for `0x02` [`TreeManifest`] CAS blobs so a regular file whose raw
/// bytes happen to equal a `TreeManifest` JSON can never collide with a manifest hash.
const MANIFEST_HASH_DOMAIN: &[u8] = b"blood-manifest-v1\0";

/// Computes the domain-separated BLAKE3 hash for a `0x02` manifest payload.
fn hash_manifest_bytes(json_bytes: &[u8]) -> BlobHash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MANIFEST_HASH_DOMAIN);
    hasher.update(json_bytes);
    let hex = hasher.finalize().to_hex().to_string();
    // blake3 hex output is always 64 lowercase hex chars.
    BlobHash::parse(hex).unwrap_or_else(|_| BlobHash::hash_bytes(json_bytes))
}

/// Returns `true` if `data` begins with a known already-compressed format header
/// (PNG, JPEG, ZIP/JAR, GZIP, ZSTD, PDF, WOFF2) where zstd re-compression wastes CPU.
fn is_already_compressed(data: &[u8]) -> bool {
    data.starts_with(b"\x89PNG\r\n\x1a\n")
        || data.starts_with(b"\xff\xd8\xff")
        || data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x07\x08")
        || data.starts_with(b"\x1f\x8b")
        || data.starts_with(b"\x28\xb5\x2f\xfd")
        || data.starts_with(b"%PDF-")
        || data.starts_with(b"wOF2")
}

/// 1-byte framing header stored as the first byte of every CAS object file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum BlobFrame {
    /// Raw uncompressed payload bytes.
    Raw = 0x00,
    /// Zstandard-compressed payload bytes.
    Zstd = 0x01,
    /// Structured JSON tree/chunk manifest.
    Manifest = 0x02,
}

impl BlobFrame {
    /// Decodes a framing header byte.
    pub fn from_byte(hash: &BlobHash, byte: u8) -> Result<Self> {
        match byte {
            0x00 => Ok(Self::Raw),
            0x01 => Ok(Self::Zstd),
            0x02 => Ok(Self::Manifest),
            other => Err(BloodError::InvalidBlobFrame {
                hash: hash.clone(),
                frame: other,
            }),
        }
    }
}

/// Summary of verifying all objects in the CAS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasVerifyReport {
    pub checked_blobs: usize,
    pub corrupt_blobs: Vec<String>,
}

/// Sharded content-addressed blob store rooted at `.blood/objects/`.
#[derive(Debug, Clone)]
pub struct CasStore {
    root: PathBuf,
    compression_level: i32,
    compression_threshold_bytes: usize,
    max_blob_bytes: u64,
    fsync_objects: bool,
}

impl CasStore {
    /// Creates a [`CasStore`] handle rooted at `root` (typically `.blood/objects`).
    #[must_use]
    pub fn new(root: PathBuf, compression_level: i32, compression_threshold_bytes: usize) -> Self {
        Self {
            root,
            compression_level,
            compression_threshold_bytes,
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
            fsync_objects: false,
        }
    }

    /// Configures whether each CAS object temp file calls `sync_all()` before atomic rename.
    /// Defaults to `false` so bulk `blood init` / `checkpoint` operations avoid per-file fsync
    /// overhead while SQLite WAL commits provide transactional durability.
    #[must_use]
    pub const fn with_fsync_objects(mut self, sync: bool) -> Self {
        self.fsync_objects = sync;
        self
    }

    /// Configures the maximum decompressed blob size in bytes.
    #[must_use]
    pub fn with_max_blob_bytes(mut self, max_blob_bytes: u64) -> Self {
        self.max_blob_bytes = max_blob_bytes;
        self
    }

    /// Returns the configured maximum decompressed blob size in bytes.
    #[must_use]
    pub fn max_blob_bytes(&self) -> u64 {
        self.max_blob_bytes
    }

    /// Returns the root objects directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Ensures the root objects directory exists.
    pub fn ensure_dir(&self) -> Result<()> {
        fs::create_dir_all(&self.root)?;
        Ok(())
    }

    /// Computes the sharded filesystem path `.blood/objects/<2-hex>/<62-hex>`.
    #[must_use]
    pub fn object_path(&self, hash: &BlobHash) -> PathBuf {
        self.root
            .join(hash.shard_prefix())
            .join(hash.shard_suffix())
    }

    /// Returns `true` if the blob is present in the CAS.
    #[must_use]
    pub fn exists(&self, hash: &BlobHash) -> bool {
        self.object_path(hash).is_file()
    }

    /// Stores raw bytes, compressing with zstd (`0x01`) when above threshold, not already
    /// compressed, and smaller, or storing raw (`0x00`) otherwise. Returns the BLAKE3 hash and
    /// whether a new blob was written.
    pub fn put_bytes(&self, data: &[u8]) -> Result<(BlobHash, bool)> {
        let hash = BlobHash::hash_bytes(data);
        let path = self.object_path(&hash);
        if path.is_file() {
            return Ok((hash, false));
        }

        if data.len() >= self.compression_threshold_bytes && !is_already_compressed(data) {
            let compressed = zstd::stream::encode_all(data, self.compression_level)
                .map_err(|e| BloodError::Storage(format!("zstd compress failed: {e}")))?;
            if compressed.len() < data.len() {
                self.write_framed_atomic(&hash, BlobFrame::Zstd, &compressed)?;
                return Ok((hash, true));
            }
        }

        self.write_framed_atomic(&hash, BlobFrame::Raw, data)?;
        Ok((hash, true))
    }

    /// Stores a structured [`TreeManifest`] using the `0x02` manifest framing header
    /// with a domain-separated BLAKE3 digest.
    pub fn put_manifest(&self, manifest: &TreeManifest) -> Result<(BlobHash, bool)> {
        let json_bytes = serde_json::to_vec(manifest)?;
        let hash = hash_manifest_bytes(&json_bytes);
        let path = self.object_path(&hash);
        if path.is_file() {
            return Ok((hash, false));
        }
        self.write_framed_atomic(&hash, BlobFrame::Manifest, &json_bytes)?;
        Ok((hash, true))
    }

    fn write_framed_atomic(&self, hash: &BlobHash, frame: BlobFrame, payload: &[u8]) -> Result<()> {
        let shard_dir = self.root.join(hash.shard_prefix());
        fs::create_dir_all(&shard_dir)?;

        let final_path = shard_dir.join(hash.shard_suffix());
        let (tmp_path, mut file) = loop {
            let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = shard_dir.join(format!(".tmp.{}.{seq}", std::process::id()));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(f) => break (candidate, f),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(BloodError::Io(e)),
            }
        };

        let write_result = (|| -> Result<()> {
            file.write_all(&[frame as u8])?;
            file.write_all(payload)?;
            if self.fsync_objects {
                file.sync_all()?;
            }
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if final_path.is_file() {
            let _ = fs::remove_file(&tmp_path);
            return Ok(());
        }

        if let Err(err) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            if !final_path.is_file() {
                return Err(BloodError::Io(err));
            }
        }

        Ok(())
    }

    /// Reads, decodes (with bounded zstd decompression), and verifies the BLAKE3 hash of a stored blob.
    pub fn get(&self, hash: &BlobHash) -> Result<(BlobFrame, Vec<u8>)> {
        let path = self.object_path(hash);
        if !path.is_file() {
            return Err(BloodError::NotFound {
                entity: "blob",
                id: hash.to_string(),
            });
        }

        let raw = fs::read(&path)?;
        let Some((&first, body)) = raw.split_first() else {
            return Err(BloodError::InvalidBlobFrame {
                hash: hash.clone(),
                frame: 0xff,
            });
        };

        let frame = BlobFrame::from_byte(hash, first)?;
        let decoded = match frame {
            BlobFrame::Raw | BlobFrame::Manifest => body.to_vec(),
            BlobFrame::Zstd => {
                let decoder = zstd::stream::read::Decoder::new(body).map_err(|e| {
                    BloodError::Storage(format!("zstd decoder init failed for {hash}: {e}"))
                })?;
                let limit = self.max_blob_bytes.saturating_add(1);
                let mut out = Vec::new();
                decoder.take(limit).read_to_end(&mut out).map_err(|e| {
                    BloodError::Storage(format!("zstd decompress failed for {hash}: {e}"))
                })?;
                if (out.len() as u64) > self.max_blob_bytes {
                    return Err(BloodError::Storage(format!(
                        "zstd blob {hash} exceeds max_blob_bytes limit ({} bytes)",
                        self.max_blob_bytes
                    )));
                }
                out
            }
        };

        let actual = match frame {
            BlobFrame::Manifest => hash_manifest_bytes(&decoded),
            BlobFrame::Raw | BlobFrame::Zstd => BlobHash::hash_bytes(&decoded),
        };
        if &actual != hash {
            return Err(BloodError::CorruptBlob {
                expected: hash.clone(),
                actual: actual.to_string(),
            });
        }

        Ok((frame, decoded))
    }

    /// Reads and verifies raw payload bytes for a blob.
    pub fn get_bytes(&self, hash: &BlobHash) -> Result<Vec<u8>> {
        let (_, bytes) = self.get(hash)?;
        Ok(bytes)
    }

    /// Reads, verifies, and deserializes a [`TreeManifest`] (`0x02` frame).
    pub fn get_manifest(&self, hash: &BlobHash) -> Result<TreeManifest> {
        let (frame, bytes) = self.get(hash)?;
        if frame != BlobFrame::Manifest {
            return Err(BloodError::InvalidBlobFrame {
                hash: hash.clone(),
                frame: frame as u8,
            });
        }
        let manifest: TreeManifest = serde_json::from_slice(&bytes)?;
        Ok(manifest)
    }

    /// Lists all valid sharded blob hashes on disk along with their on-disk byte size.
    pub fn list_all_hashes(&self) -> Result<Vec<(BlobHash, u64)>> {
        let entries = self.list_all_hashes_with_mtime()?;
        Ok(entries.into_iter().map(|(h, sz, _)| (h, sz)).collect())
    }

    /// Lists all valid sharded blob hashes on disk along with their byte size and modification time.
    pub fn list_all_hashes_with_mtime(&self) -> Result<Vec<(BlobHash, u64, SystemTime)>> {
        if !self.root.is_dir() {
            return Ok(Vec::new());
        }

        let mut results = Vec::new();
        for shard_entry in fs::read_dir(&self.root)? {
            let shard_entry = shard_entry?;
            let shard_path = shard_entry.path();
            if !shard_path.is_dir() {
                continue;
            }
            let Some(prefix) = shard_entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if prefix.len() != 2 {
                continue;
            }
            for obj_entry in fs::read_dir(&shard_path)? {
                let obj_entry = obj_entry?;
                let obj_path = obj_entry.path();
                if !obj_path.is_file() {
                    continue;
                }
                let Some(suffix) = obj_entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if suffix.starts_with('.') {
                    continue;
                }
                let full_hex = format!("{prefix}{suffix}");
                if let Ok(hash) = BlobHash::parse(full_hex) {
                    let meta = obj_entry.metadata()?;
                    let size = meta.len();
                    let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                    results.push((hash, size, mtime));
                }
            }
        }
        results.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(results)
    }

    /// Deletes a blob from disk, returning the number of bytes reclaimed.
    ///
    /// Note: shard directories are intentionally NOT pruned to avoid racing with concurrent
    /// writers creating temp files inside the shard directory.
    pub fn delete(&self, hash: &BlobHash) -> Result<u64> {
        let path = self.object_path(hash);
        if !path.is_file() {
            return Ok(0);
        }
        let size = fs::metadata(&path)?.len();
        fs::remove_file(&path)?;
        Ok(size)
    }

    /// Verifies every blob stored in the CAS against its BLAKE3 digest and framing header.
    pub fn verify_all(&self) -> Result<CasVerifyReport> {
        let entries = self.list_all_hashes()?;
        let mut corrupt_blobs = Vec::new();
        for (hash, _) in &entries {
            if let Err(err) = self.get(hash) {
                corrupt_blobs.push(format!("{hash}: {err}"));
            }
        }
        Ok(CasVerifyReport {
            checked_blobs: entries.len(),
            corrupt_blobs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blood_core::FileEntry;
    use tempfile::tempdir;

    #[test]
    fn cas_raw_zstd_manifest_framing_and_verification() -> Result<()> {
        let dir = tempdir()?;
        let cas = CasStore::new(dir.path().join("objects"), 3, 64);

        // Small payload -> raw (0x00)
        let small = b"hello blood";
        let (small_hash, created) = cas.put_bytes(small)?;
        assert!(created);
        let (_, created_again) = cas.put_bytes(small)?;
        assert!(!created_again);

        let (frame, decoded) = cas.get(&small_hash)?;
        assert_eq!(frame, BlobFrame::Raw);
        assert_eq!(decoded, small);

        // Highly compressible payload >= 64 bytes -> zstd (0x01)
        let repetitive = "blood-vcr-flight-recorder-".repeat(40);
        let (zstd_hash, created) = cas.put_bytes(repetitive.as_bytes())?;
        assert!(created);
        let (frame, decoded) = cas.get(&zstd_hash)?;
        assert_eq!(frame, BlobFrame::Zstd);
        assert_eq!(decoded, repetitive.as_bytes());

        // Manifest -> 0x02
        let mut manifest = TreeManifest::empty();
        manifest.entries.insert(
            "a.txt".to_owned(),
            FileEntry {
                path: "a.txt".to_owned(),
                blob_hash: small_hash.clone(),
                size: small.len() as u64,
                mode: 0o644,
                executable: false,
            },
        );
        let (manifest_hash, _) = cas.put_manifest(&manifest)?;
        let (frame, _) = cas.get(&manifest_hash)?;
        assert_eq!(frame, BlobFrame::Manifest);
        let loaded = cas.get_manifest(&manifest_hash)?;
        assert_eq!(loaded, manifest);

        // Verify all healthy
        let report = cas.verify_all()?;
        assert_eq!(report.checked_blobs, 3);
        assert!(report.corrupt_blobs.is_empty());

        // Corrupt a blob on disk and verify detection
        let path = cas.object_path(&small_hash);
        fs::write(&path, b"\x00tampered-data")?;
        let err = cas.get(&small_hash);
        assert!(matches!(err, Err(BloodError::CorruptBlob { .. })));

        let bad_report = cas.verify_all()?;
        assert_eq!(bad_report.corrupt_blobs.len(), 1);
        Ok(())
    }
}
