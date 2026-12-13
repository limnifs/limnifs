//! Inode metadata superset integration (#320, spec §4.4 / bit-level/33):
//! birthtime, BSD flags, Windows attributes, security descriptors, and
//! ACLs ride under `system`/`limnifs.meta.*` so stock v1 readers open
//! the image untouched, rewrites/adoptions never drop cross-OS
//! attributes, and the fidelity API exposes the exact lossless/lossy
//! boundary per file.

use std::path::{Path, PathBuf};

use limnifs_core::metadata_ext::{assess_tree_fidelity, ExtendedMetadata, Platform};
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::vault::{adopt_manifest, VaultIndex};
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, query, verify, ManifestCursor,
};
use limnifs_write::{write_directory_with_config, WriteArtifact, WriteConfig};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "limnifs-meta-ext-{name}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

fn write_artifact(artifact: &WriteArtifact, manifest: &Path) {
    let dir = manifest.parent().expect("parent");
    std::fs::write(manifest, &artifact.bytes).expect("manifest");
    for slab in &artifact.slabs {
        let name = slab.locator.rsplit(['/', ':']).next().expect("name");
        std::fs::write(dir.join(name), &slab.bytes).expect("slab");
    }
}

fn parse_blob(manifest: &[u8]) -> (limnifs_core::MetadataBlob, u64) {
    let mut c = ManifestCursor::new(manifest);
    parse_manifest_header(&mut c).expect("header");
    parse_feature_flags_section(&mut c).expect("flags");
    let mr = parse_metadata_reference(&mut c).expect("meta ref");
    let raw = mr.inline_metadata.expect("inline");
    let blob = parse_metadata_blob(&mut ManifestCursor::new(&raw)).expect("blob");
    let root = blob.root_inode_number().expect("root");
    (blob, root)
}

#[test]
fn extended_metadata_captures_round_trips_and_survives_vault_adoption() {
    let work = workdir("capture");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    std::fs::write(tree.join("doc.txt"), b"hello metadata superset").expect("doc");
    std::fs::write(tree.join("big.bin"), vec![0x5Au8; 64_000]).expect("big");

    let mut cfg = WriteConfig::default_v0_1();
    cfg.capture_extended_metadata = true;
    let artifact = write_directory_with_config(&tree, &cfg).expect("write");
    let manifest = work.join("image.lim");
    write_artifact(&artifact, &manifest);

    // Stock v1 verification + ImageReader open the image untouched.
    let report = verify::manifest_root(&artifact.bytes).expect("verify");
    assert_eq!(report.root, artifact.merkle_root);
    assert_eq!(report.extra_bytes_remaining, 0);
    let reader = ImageReader::open(&manifest, ReadConfig::default()).expect("open");
    assert_eq!(reader.file("doc.txt").expect("doc").size(), 23);

    let (blob, root) = parse_blob(&artifact.bytes);
    let paths = query::path_map(&blob, root).expect("paths");
    let doc_ino = paths.get(Path::new("doc.txt")).expect("doc").inode_number;
    let doc_inode = blob.inode_by_number(doc_ino).expect("inode");
    let ext = ExtendedMetadata::from_inode(doc_inode);

    #[cfg(any(target_os = "macos", windows))]
    {
        assert!(
            ext.birthtime_ns.is_some(),
            "macOS/Windows must record birthtime in limnifs.meta.birthtime"
        );
        assert!(doc_inode
            .xattrs
            .iter()
            .any(limnifs_core::metadata_ext::is_reserved_meta_xattr));
    }

    // Fidelity report on the current OS is lossless for captured
    // fields (birthtime on Linux is read-only, so check platform-
    // appropriately).
    let fidelity = assess_tree_fidelity(&blob, root, Platform::current()).expect("fidelity");
    #[cfg(any(target_os = "macos", windows))]
    assert!(
        fidelity.is_lossless(),
        "source OS tree must be lossless on itself: {:?}",
        fidelity.lossy_entries
    );
    let _ = fidelity;

    // Vault adoption MUST preserve all limnifs.meta.* xattrs verbatim.
    let mut vault = VaultIndex::new();
    let adopted = adopt_manifest(&manifest, &mut vault).expect("adopt");
    let (thin_blob, thin_root) = parse_blob(&adopted.thin_manifest);
    let thin_paths = query::path_map(&thin_blob, thin_root).expect("thin paths");
    let thin_ino = thin_paths
        .get(Path::new("doc.txt"))
        .expect("thin doc")
        .inode_number;
    let thin_ext = ExtendedMetadata::from_inode(thin_blob.inode_by_number(thin_ino).expect("ino"));
    assert_eq!(
        thin_ext, ext,
        "vault adoption must preserve extended metadata verbatim"
    );
}
