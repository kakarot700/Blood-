//! BLAKE3 + zstd Content-Addressed Store (CAS) with 1-byte framing headers
//! and atomic temp-file + rename writes.

use blood_core::{BlobHash, BloodError, Result, TreeManifest};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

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
}

impl CasStore {
    /// Creates a [`CasStore`] handle rooted at `root` (typically `.blood/objects`).
    #[must_use]
    pub fn new(root: PathBuf, compression_level: i32, compression_threshold_bytes: usize) -> Self {
        Self {
            root,
            compression_level,
            compression_threshold_bytes,
        }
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

    /// Stores raw bytes, compressing with zstd (`0x01`) when above threshold and smaller,
    /// or storing raw (`0x00`) otherwise. Returns the BLAKE3 hash and whether a new blob was written.
    pub fn put_bytes(&self, data: &[u8]) -> Result<(BlobHash, bool)> {
        let hash = BlobHash::hash_bytes(data);
        let path = self.object_path(&hash);
        if path.is_file() {
            return Ok((hash, false));
        }

        let (frame, payload): (BlobFrame, Vec<u8>) =
            if data.len() >= self.compression_threshold_bytes {
                let compressed = zstd::stream::encode_all(data, self.compression_level)
                    .map_err(|e| BloodError::Storage(format!("zstd compress failed: {e}")))?;
                if compressed.len() < data.len() {
                    (BlobFrame::Zstd, compressed)
                } else {
                    (BlobFrame::Raw, data.to_vec())
                }
            } else {
                (BlobFrame::Raw, data.to_vec())
            };

        self.write_framed_atomic(&hash, frame, &payload)?;
        Ok((hash, true))
    }

    /// Stores a structured [`TreeManifest`] using the `0x02` manifest framing header.
    pub fn put_manifest(&self, manifest: &TreeManifest) -> Result<(BlobHash, bool)> {
        let json_bytes = serde_json::to_vec(manifest)?;
        let hash = BlobHash::hash_bytes(&json_bytes);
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
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = shard_dir.join(format!(".tmp.{}.{seq}", std::process::id()));

        let write_result = (|| -> Result<()> {
            let mut file = File::create(&tmp_path)?;
            file.write_all(&[frame as u8])?;
            file.write_all(payload)?;
            file.sync_all()?;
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

    /// Reads, decodes, and verifies the BLAKE3 hash of a stored blob.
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
            BlobFrame::Zstd => zstd::stream::decode_all(body).map_err(|e| {
                BloodError::Storage(format!("zstd decompress failed for {hash}: {e}"))
            })?,
        };

        let actual = BlobHash::hash_bytes(&decoded);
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
                    let size = obj_entry.metadata()?.len();
                    results.push((hash, size));
                }
            }
        }
        results.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(results)
    }

    /// Deletes a blob from disk, returning the number of bytes reclaimed.
    pub fn delete(&self, hash: &BlobHash) -> Result<u64> {
        let path = self.object_path(hash);
        if !path.is_file() {
            return Ok(0);
        }
        let size = fs::metadata(&path)?.len();
        fs::remove_file(&path)?;
        // Prune shard dir if empty (ignore errors if non-empty).
        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir(parent);
        }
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
