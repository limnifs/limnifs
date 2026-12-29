//! #594 — custom transport (`Locator`) extension point.
//!
//! A third-party `Locator` for a custom URI scheme (`mem://`) is
//! registered in a `MultiLocator`, embedded into slab locators by the
//! writer (`with_slab_uri_prefix` accepts any RFC 3986 scheme), and
//! served through `ImageReader::open_manifest_only_with_locator`:
//! per-frame ranged reads, `RemoteFetchBudget` enforcement, drop
//! verification, and `RemoteErrorClass` error classification.
#![cfg(feature = "http")]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use limnifs_core::fetch::{
    classify_remote_error, Locator, LocatorError, LocatorPositionedReader, MultiLocator,
    RemoteErrorClass,
};
use limnifs_core::locator::local_sidecar_name;
use limnifs_core::paged_slab::{
    PagedSlabSet, PositionedReader, DEFAULT_REMOTE_MAX_FETCH_BYTES, DEFAULT_REMOTE_MAX_TOTAL_BYTES,
    PAGED_PAGE_SIZE,
};
use limnifs_core::read::{ImageReader, ReadConfig, RemoteFetchBudget, RemoteLocatorEndpoints};
use limnifs_core::seekable::DROP_FLAG_SEEKABLE;
use limnifs_core::verify;
use limnifs_format::DropId;
use limnifs_write::{WriteArtifact, WriteConfig};

/// A toy third-party transport for the custom `mem://` scheme: an
/// in-memory object map implementing the public `Locator` trait, with
/// native range fetches (like a real object store).
#[derive(Clone)]
struct MemLocator {
    scheme: &'static str,
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    calls: Arc<AtomicU64>,
    served_bytes: Arc<AtomicU64>,
    down: Arc<AtomicBool>,
}

impl MemLocator {
    fn new(scheme: &'static str) -> Self {
        Self {
            scheme,
            objects: Arc::new(Mutex::new(HashMap::new())),
            calls: Arc::new(AtomicU64::new(0)),
            served_bytes: Arc::new(AtomicU64::new(0)),
            down: Arc::new(AtomicBool::new(false)),
        }
    }

    fn insert(&self, uri: &str, bytes: Vec<u8>) {
        self.objects
            .lock()
            .expect("lock")
            .insert(uri.to_owned(), bytes);
    }

    fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::Release);
    }

    fn calls(&self) -> u64 {
        self.calls.load(Ordering::Acquire)
    }

    fn served_bytes(&self) -> u64 {
        self.served_bytes.load(Ordering::Acquire)
    }

    fn lookup(&self, uri: &str) -> Result<Vec<u8>, LocatorError> {
        if self.down.load(Ordering::Acquire) {
            return Err(LocatorError::Io(std::io::Error::other(
                "mem backend unavailable",
            )));
        }
        self.objects
            .lock()
            .expect("lock")
            .get(uri)
            .cloned()
            .ok_or(LocatorError::NotFound)
    }
}

impl Locator for MemLocator {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, LocatorError> {
        self.lookup(uri)
    }

    fn fetch_range(&self, uri: &str, offset: u64, length: u64) -> Result<Vec<u8>, LocatorError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        let data = self.lookup(uri)?;
        let total = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let start = offset.min(total);
        let end = start.saturating_add(length).min(total);
        let start_us = usize::try_from(start).unwrap_or(usize::MAX);
        let end_us = usize::try_from(end).unwrap_or(usize::MAX);
        let slice = data[start_us..end_us].to_vec();
        self.served_bytes
            .fetch_add(u64::try_from(slice.len()).unwrap_or(0), Ordering::AcqRel);
        Ok(slice)
    }

    fn scheme(&self) -> &'static str {
        self.scheme
    }
}

fn alphabet_text(len: usize, mut state: u64) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push(ALPHABET[(state & 63) as usize]);
    }
    out.truncate(len);
    out
}

fn xorshift_block(len: usize, mut state: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn read_window(file: &limnifs_core::read::FileReader<'_>, offset: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    let n = file.read_at(offset, &mut buf).expect("read_at");
    buf.truncate(n);
    buf
}

/// A single-slab image whose one 2 MiB file is a single zstd seekable
/// drop (8 × 256 KiB frames), with a `mem://` remote slab locator
/// appended by the writer.
struct SeekableFixture {
    _dir: tempfile::TempDir,
    manifest_path: std::path::PathBuf,
    artifact: WriteArtifact,
    uri: String,
    content: Vec<u8>,
}

fn seekable_fixture() -> SeekableFixture {
    let content = alphabet_text(2 * 1024 * 1024, 0x5945_4D45_4D00_0001);
    let src = tempfile::tempdir().expect("src tempdir");
    std::fs::write(src.path().join("big.bin"), &content).expect("write source");

    let mut cfg = WriteConfig::default_v0_1();
    cfg.chunking.min_chunk_size = 2 * 1024 * 1024;
    cfg.chunking.avg_chunk_size = 3 * 1024 * 1024;
    cfg.chunking.max_chunk_size = 6 * 1024 * 1024;
    cfg.tournament.codecs = vec!["zstd".into()];
    let artifact = limnifs_write::write_directory_with_config(src.path(), &cfg).expect("write");
    assert_eq!(artifact.slabs.len(), 1, "single slab expected");
    let artifact = artifact
        .with_slab_uri_prefix("mem://vault/slabs")
        .expect("writer accepts a custom RFC 3986 scheme");
    let name = local_sidecar_name(&artifact.slabs[0].locator)
        .expect("flat slab locator")
        .to_owned();
    let uri = format!("mem://vault/slabs/{name}");

    let dir = tempfile::tempdir().expect("manifest-only dir");
    let manifest_path = dir.path().join("image.lim");
    std::fs::write(&manifest_path, &artifact.bytes).expect("write manifest");
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let meta_name = local_sidecar_name(&sidecar.locator).expect("flat metadata locator");
        std::fs::write(dir.path().join(meta_name), &sidecar.bytes).expect("metadata sidecar");
    }
    assert!(
        !dir.path().join(name).exists(),
        "manifest-only dir must hold no slab sidecars"
    );
    SeekableFixture {
        _dir: dir,
        manifest_path,
        artifact,
        uri,
        content,
    }
}

fn multi_with(mem: &MemLocator) -> Arc<dyn Locator> {
    let mut multi = MultiLocator::new();
    multi.register(Box::new(mem.clone()));
    Arc::new(multi)
}

fn expect_open_err(
    result: Result<ImageReader, limnifs_core::CoreError>,
) -> limnifs_core::CoreError {
    match result {
        Ok(_) => panic!("expected the open to fail closed"),
        Err(e) => e,
    }
}

#[test]
fn custom_mem_locator_serves_manifest_only_reads_by_frame() {
    let fx = seekable_fixture();
    let mem = MemLocator::new("mem");
    mem.insert(&fx.uri, fx.artifact.slabs[0].bytes.clone());
    let multi = multi_with(&mem);
    assert!(multi.supports_scheme("mem"));
    assert!(!multi.supports_scheme("gs"));
    assert_eq!(multi.scheme(), "multi");

    // The manifest alone verifies against its recorded root.
    let report = verify::manifest_root(&fx.artifact.bytes).expect("manifest-root walk");
    assert_eq!(report.root, fx.artifact.merkle_root);
    assert_eq!(report.extra_bytes_remaining, 0);

    let reader = ImageReader::open_manifest_only_with_locator(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
        &RemoteLocatorEndpoints::default(),
        multi,
    )
    .expect("open manifest-only image through the custom locator");
    assert!(
        mem.calls() > 0,
        "opening must fetch the slab record table through the custom locator"
    );

    let view = limnifs_core::parse_slab(&fx.artifact.slabs[0].bytes).expect("slab parses");
    let record = view
        .drop_records()
        .iter()
        .find(|r| r.flags & DROP_FLAG_SEEKABLE != 0)
        .expect("seekable drop");
    let window_len = u64::from(record.len_in_window);
    assert!(
        window_len > 3 * PAGED_PAGE_SIZE,
        "compressed seekable window must span several pages (got {window_len})"
    );

    // Cold window in frame 4: only the footer (tail + entry table) and
    // this frame's page(s) may be fetched — never the whole window.
    let file = reader.file("/big.bin").expect("file");
    let off = 1_048_576u64;
    let calls_before = mem.calls();
    let bytes_before = mem.served_bytes();
    let got = read_window(&file, off, 8192);
    let start = usize::try_from(off).expect("offset fits usize");
    assert_eq!(got, &fx.content[start..start + 8192]);
    let calls_delta = mem.calls() - calls_before;
    let bytes_delta = mem.served_bytes() - bytes_before;
    assert!(
        bytes_delta < window_len,
        "per-frame fetch must serve less than the full window: {bytes_delta} vs {window_len}"
    );
    assert!(
        bytes_delta <= 3 * PAGED_PAGE_SIZE,
        "footer page + covering frame should fit a few pages, served {bytes_delta} bytes"
    );
    assert!(
        calls_delta <= 3,
        "footer + covering frame should be at most 3 range calls, got {calls_delta}"
    );

    // A repeat window is served from the frame cache: zero fetches.
    let calls_before = mem.calls();
    assert_eq!(read_window(&file, off, 8192), got);
    assert_eq!(mem.calls(), calls_before);

    // Another frame decodes byte-exact too, and so does the whole file.
    assert_eq!(
        read_window(&file, 200_000, 4096),
        &fx.content[200_000..204_096]
    );
    let mut whole = Vec::new();
    std::io::Read::read_to_end(&mut reader.file("/big.bin").expect("file"), &mut whole)
        .expect("read_to_end");
    assert_eq!(whole, fx.content);
}

#[test]
fn custom_locator_feeds_drop_verification() {
    let fx = seekable_fixture();
    let mem = MemLocator::new("mem");
    mem.insert(&fx.uri, fx.artifact.slabs[0].bytes.clone());

    let reader: Arc<dyn PositionedReader> = Arc::new(LocatorPositionedReader::new(
        Arc::new(mem.clone()),
        fx.uri.clone(),
    ));
    let set = PagedSlabSet::open(vec![reader]).expect("open paged slab set");
    let ids: Vec<DropId> = set
        .slab(0)
        .expect("slab 0")
        .drop_records()
        .iter()
        .map(|record| DropId::from_bytes(*record.drop_id.as_bytes()))
        .collect();
    assert_eq!(ids.len(), 1, "one seekable drop");

    let report = verify::verify_drops(&set, &ids);
    assert!(
        report.is_ok(),
        "custom locator feeds drop verification: {report:?}"
    );
    assert_eq!(report.verified, 1);
    assert_eq!(report.plaintext_bytes, fx.content.len() as u64);
    assert!(
        mem.calls() > 0,
        "verification fetched through the custom locator"
    );

    // Tampering with the served slab makes verification fail.
    let mut broken = fx.artifact.slabs[0].bytes.clone();
    let mid = broken.len() / 2;
    broken[mid] ^= 0xFF;
    let bad_mem = MemLocator::new("mem");
    bad_mem.insert(&fx.uri, broken);
    let bad_reader: Arc<dyn PositionedReader> = Arc::new(LocatorPositionedReader::new(
        Arc::new(bad_mem),
        fx.uri.clone(),
    ));
    let bad_set = PagedSlabSet::open(vec![bad_reader]).expect("open paged slab set");
    let bad_report = verify::verify_drops(&bad_set, &ids);
    assert!(!bad_report.is_ok(), "tampered drop must fail verification");
    assert_eq!(bad_report.failed, ids);
}

#[test]
#[allow(clippy::too_many_lines)]
fn custom_locator_budget_is_enforced_and_errors_are_classified() {
    // FastCDC chunks in [600 KiB, 1 MiB] over 1.2 MB of incompressible
    // bytes → STORE drops spanning several 256 KiB pages.
    let content = xorshift_block(1_200_000, 0x0BAD_F00D_DEAD_BEEF);
    let src = tempfile::tempdir().expect("src tempdir");
    std::fs::write(src.path().join("noise.bin"), &content).expect("write source");
    let mut cfg = WriteConfig::default_v0_1();
    cfg.chunking.min_chunk_size = 600 * 1024;
    cfg.chunking.avg_chunk_size = 800 * 1024;
    cfg.chunking.max_chunk_size = 1024 * 1024;
    cfg.tournament.codecs = vec!["lz4".into()];
    let artifact =
        limnifs_write::write_directory_with_config(src.path(), &cfg).expect("write image");
    assert!(!artifact.slabs.is_empty());
    let base_manifest = artifact.bytes.clone();
    let artifact = artifact
        .with_slab_uri_prefix("mem://vault/slabs")
        .expect("custom scheme prefix");

    let mem = MemLocator::new("mem");
    for slab in &artifact.slabs {
        let name = local_sidecar_name(&slab.locator).expect("flat");
        mem.insert(&format!("mem://vault/slabs/{name}"), slab.bytes.clone());
    }
    let dir = tempfile::tempdir().expect("manifest-only dir");
    let manifest_path = dir.path().join("image.lim");
    std::fs::write(&manifest_path, &artifact.bytes).expect("write manifest");
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let meta_name = local_sidecar_name(&sidecar.locator).expect("flat metadata locator");
        std::fs::write(dir.path().join(meta_name), &sidecar.bytes).expect("metadata sidecar");
    }
    let open = |budget: RemoteFetchBudget, multi: Arc<dyn Locator>| {
        ImageReader::open_manifest_only_with_locator(
            &manifest_path,
            ReadConfig::default(),
            budget,
            &RemoteLocatorEndpoints::default(),
            multi,
        )
    };

    // 1. Per-fetch ceiling: one page. Opening (page 0) fits; a
    //    multi-page drop fetch is refused before the transport is
    //    touched and classifies as BudgetExhausted.
    let one_page = usize::try_from(PAGED_PAGE_SIZE).expect("page size fits usize");
    let budget = RemoteFetchBudget::new(one_page, DEFAULT_REMOTE_MAX_TOTAL_BYTES);
    let reader = open(budget, multi_with(&mem)).expect("open within per-fetch ceiling");
    let calls_after_open = mem.calls();
    let noise = reader.file("/noise.bin").expect("file");
    let mut buf = vec![0u8; 4096];
    let err = noise
        .read_at(0, &mut buf)
        .expect_err("over-budget fetch must fail closed");
    assert_eq!(
        classify_remote_error(&err),
        RemoteErrorClass::BudgetExhausted,
        "per-fetch refusal: {err:?}"
    );
    if let limnifs_core::CoreError::Corrupt { reason } = &err {
        assert!(
            reason.contains("per-fetch budget"),
            "expected per-fetch budget message, got: {reason}"
        );
    } else {
        panic!("expected Corrupt, got {err:?}");
    }
    assert_eq!(
        mem.calls(),
        calls_after_open,
        "an over-budget fetch must never reach the custom locator"
    );

    // 2. Lifetime budget: exactly one page, consumed by opening.
    let budget = RemoteFetchBudget::new(DEFAULT_REMOTE_MAX_FETCH_BYTES, PAGED_PAGE_SIZE);
    let reader = open(budget, multi_with(&mem)).expect("open within lifetime budget");
    let noise = reader.file("/noise.bin").expect("file");
    let err = noise
        .read_at(0, &mut buf)
        .expect_err("lifetime-exhausted fetch must fail closed");
    assert_eq!(
        classify_remote_error(&err),
        RemoteErrorClass::BudgetExhausted
    );
    if let limnifs_core::CoreError::Corrupt { reason } = &err {
        assert!(
            reason.contains("lifetime budget"),
            "expected lifetime budget message, got: {reason}"
        );
    }

    // 3. NotFound: the backend lacks the object.
    let empty = MemLocator::new("mem");
    let err = expect_open_err(open(RemoteFetchBudget::default(), multi_with(&empty)));
    assert_eq!(
        classify_remote_error(&err),
        RemoteErrorClass::NotFound,
        "{err:?}"
    );

    // 4. Unavailable: the backend is down.
    let down = MemLocator::new("mem");
    down.set_down(true);
    let err = expect_open_err(open(RemoteFetchBudget::default(), multi_with(&down)));
    assert_eq!(
        classify_remote_error(&err),
        RemoteErrorClass::Unavailable,
        "{err:?}"
    );

    // 5. Corrupt: the backend serves bytes that are not a slab.
    let garbage = MemLocator::new("mem");
    for slab in &artifact.slabs {
        let name = local_sidecar_name(&slab.locator).expect("flat");
        garbage.insert(&format!("mem://vault/slabs/{name}"), b"not a slab".to_vec());
    }
    let err = expect_open_err(open(RemoteFetchBudget::default(), multi_with(&garbage)));
    assert_eq!(
        classify_remote_error(&err),
        RemoteErrorClass::Corrupt,
        "{err:?}"
    );

    // 6. Unsupported: the manifest names a scheme no registered locator
    //    serves (a `gs://` prefix, only a `mem://` locator registered).
    let (gs_manifest_bytes, _gs_root) =
        limnifs_write::rewrite_with_slab_uri_prefix(&base_manifest, "gs://bucket/slabs")
            .expect("gs:// prefix");
    let gs_dir = tempfile::tempdir().expect("gs manifest dir");
    let gs_manifest = gs_dir.path().join("image.lim");
    std::fs::write(&gs_manifest, &gs_manifest_bytes).expect("write manifest");
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let meta_name = local_sidecar_name(&sidecar.locator).expect("flat metadata locator");
        std::fs::write(gs_dir.path().join(meta_name), &sidecar.bytes).expect("metadata sidecar");
    }
    let err = expect_open_err(ImageReader::open_manifest_only_with_locator(
        &gs_manifest,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
        &RemoteLocatorEndpoints::default(),
        multi_with(&mem),
    ));
    assert_eq!(
        classify_remote_error(&err),
        RemoteErrorClass::Unsupported,
        "{err:?}"
    );
}
