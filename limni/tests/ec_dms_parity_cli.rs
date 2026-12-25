//! #521 — the CLI agrees with every EC/DMS writer path on the
//! `ManifestRoot`: `limni verify` reports the root the writer
//! recorded, and `limni verify --deep` is clean, for
//!
//! - a `limni limn --ec-k 4 --ec-m 2` build (the CLI writer path),
//! - a layer built over an EC+DMS base (the layer's
//!   `delta_linkage.base_root` must be the base's *reader* root —
//!   the layer writer re-derives it from the base manifest), and
//! - a turnover/compaction rebuild of an EC+DMS image (EC is dropped
//!   with the re-encoded slab, DMS is carried verbatim).

use std::path::{Path, PathBuf};
use std::process::Command;

use limnifs_core::verify;
use limnifs_write::{
    write_directory_with_config, write_layer, DmsConfig, DmsShareConfig, EcConfig, WriteArtifact,
    WriteConfig,
};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "limni-ec-dms-parity-{name}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

fn payload(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.push(u8::try_from(x >> 24).expect("shifted bits fit u8"));
    }
    out
}

fn ec_dms_config() -> WriteConfig {
    let mut cfg = WriteConfig::default_v0_1();
    cfg.ec = Some(EcConfig { k: 4, m: 2 });
    cfg.dms = Some(DmsConfig {
        k: 2,
        n: 3,
        shares: vec![
            DmsShareConfig {
                custodian_id: "alice".into(),
                share_data: vec![0x01; 32],
            },
            DmsShareConfig {
                custodian_id: "bob".into(),
                share_data: vec![0x02; 32],
            },
            DmsShareConfig {
                custodian_id: "carol".into(),
                share_data: vec![0x03; 32],
            },
        ],
        reconstruction_hint: Some("combine any two shares".into()),
    });
    cfg
}

/// Write manifest + slab sidecars + `.ec` parity sidecars next to
/// `manifest`, the same on-disk layout `limni limn` produces.
fn write_files(artifact: &WriteArtifact, manifest: &Path) {
    let dir = manifest.parent().expect("parent");
    std::fs::write(manifest, &artifact.bytes).expect("manifest");
    for slab in &artifact.slabs {
        let name = slab.locator.rsplit(['/', ':']).next().expect("slab name");
        std::fs::write(dir.join(name), &slab.bytes).expect("slab");
    }
    for parity in &artifact.ec_parity {
        let name = parity
            .locator
            .rsplit(['/', ':'])
            .next()
            .expect("parity name");
        std::fs::write(dir.join(name), &parity.bytes).expect("parity");
    }
}

fn limni() -> &'static str {
    env!("CARGO_BIN_EXE_limni")
}

fn run(args: &[&std::ffi::OsStr]) -> std::process::Output {
    let out = Command::new(limni())
        .args(args)
        .output()
        .expect("run limni");
    assert!(
        out.status.success(),
        "limni {:?} failed:\n{}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// The root `limni verify --json` reports for `image`.
fn verify_json_root(image: &Path) -> String {
    let out = run(&[
        std::ffi::OsStr::new("verify"),
        std::ffi::OsStr::new("--json"),
        image.as_os_str(),
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let needle = "\"merkle_root\":\"";
    let start = stdout
        .find(needle)
        .unwrap_or_else(|| panic!("no merkle_root in verify --json output: {stdout}"));
    let rest = &stdout[start + needle.len()..];
    let end = rest.find('"').expect("closing quote");
    rest[..end].to_string()
}

fn verify_deep(image: &Path) {
    run(&[
        std::ffi::OsStr::new("verify"),
        std::ffi::OsStr::new("--deep"),
        image.as_os_str(),
    ]);
}

/// The `ManifestRoot` `limni limn` prints for `output`
/// (`<output>: wrote N bytes, <root>` — the slab sidecar lines also say
/// "wrote", so anchor on the manifest path).
fn writer_root_from_limn(stdout: &str, output: &Path) -> String {
    let prefix = format!("{}: wrote ", output.display());
    let root = stdout
        .lines()
        .find(|line| line.starts_with(&prefix))
        .and_then(|line| line.rsplit(", ").next())
        .unwrap_or_else(|| {
            panic!(
                "limn did not report a root for {}: {stdout}",
                output.display()
            )
        })
        .to_string();
    assert!(root.starts_with("b3:"), "got: {root}");
    root
}

#[test]
fn cli_verify_agrees_with_every_ec_dms_writer_path() {
    let work = workdir("e2e");

    // 1. `limni limn --ec-k 4 --ec-m 2` — the CLI writer path.
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let base_payload = payload(0x1234_5678, 200_000);
    std::fs::write(src.join("base.bin"), &base_payload).expect("base payload");
    std::fs::write(src.join("note.txt"), b"ec base note").expect("note");
    let base = work.join("base.lim");
    let packed = run(&[
        std::ffi::OsStr::new("limn"),
        std::ffi::OsStr::new("--ec-k"),
        std::ffi::OsStr::new("4"),
        std::ffi::OsStr::new("--ec-m"),
        std::ffi::OsStr::new("2"),
        src.as_os_str(),
        base.as_os_str(),
    ]);
    let writer_root = writer_root_from_limn(&String::from_utf8_lossy(&packed.stdout), &base);
    assert_eq!(verify_json_root(&base), writer_root);
    verify_deep(&base);

    // 2. A layer over the EC+DMS base. `limni layer` takes no EC
    //    flags, so build it through the library; the layer content is
    //    disjoint from the base so the image is self-contained and
    //    `verify --deep` can hash every referenced drop. The reader
    //    root of the base (EC+DMS slots hashed) must be what the layer
    //    anchors in `delta_linkage.base_root`.
    let base_tree = work.join("base-tree");
    std::fs::create_dir_all(&base_tree).expect("base tree");
    std::fs::write(base_tree.join("base.bin"), &base_payload).expect("base payload");
    let base_artifact = write_directory_with_config(&base_tree, &ec_dms_config()).expect("base");
    let base_lib = work.join("base-lib.lim");
    write_files(&base_artifact, &base_lib);
    let base_reader_root = verify::manifest_root(&base_artifact.bytes)
        .expect("base reader root")
        .root;
    assert_eq!(base_reader_root, base_artifact.merkle_root);
    assert_eq!(
        verify_json_root(&base_lib),
        base_artifact.merkle_root.to_string()
    );
    verify_deep(&base_lib);

    let layer_tree = work.join("layer-tree");
    std::fs::create_dir_all(&layer_tree).expect("layer tree");
    let layer_payload = payload(0x0BAD_C0DE, 190_000);
    std::fs::write(layer_tree.join("layer.bin"), &layer_payload).expect("layer payload");
    let layer_artifact =
        write_layer(&base_lib, &layer_tree, &WriteConfig::default_v0_1()).expect("layer");
    let layer = work.join("layer.lim");
    write_files(&layer_artifact, &layer);
    let layer_reader = verify::manifest_root(&layer_artifact.bytes).expect("layer reader root");
    assert_eq!(layer_reader.root, layer_artifact.merkle_root);
    assert_eq!(layer_reader.extra_bytes_remaining, 0);
    assert_eq!(
        verify_json_root(&layer),
        layer_artifact.merkle_root.to_string()
    );
    verify_deep(&layer);

    // `base_root` bytes live in the layer's delta-linkage section.
    assert!(
        layer_artifact
            .bytes
            .windows(32)
            .any(|w| w == base_reader_root.as_bytes()),
        "layer must anchor the base's reader root"
    );

    // The chain extracts byte-exact through the base.
    let out = work.join("out");
    run(&[
        std::ffi::OsStr::new("extract"),
        std::ffi::OsStr::new("--base"),
        base_lib.as_os_str(),
        layer.as_os_str(),
        out.as_os_str(),
    ]);
    assert_eq!(
        std::fs::read(out.join("layer.bin")).expect("layer file"),
        layer_payload
    );

    // 3. Turnover rebuild of the EC+DMS image: the compacted slab has
    //    no parity, so the output drops the EC flag with the section
    //    and carries DMS verbatim; the CLI must agree on its root and
    //    hash every drop clean.
    let slab_bytes = base_artifact.slab_bytes().expect("single slab");
    let turnover =
        limnifs_write::turnover::run(&base_artifact.bytes, slab_bytes).expect("turnover");
    let turned = work.join("turned.lim");
    std::fs::write(&turned, &turnover.manifest_bytes).expect("turnover manifest");
    std::fs::write(
        work.join("slab-0.bin"),
        turnover.slab_bytes.as_deref().expect("compacted slab"),
    )
    .expect("turnover slab");
    let turned_reader = verify::manifest_root(&turnover.manifest_bytes).expect("turnover root");
    assert_eq!(turned_reader.root, turnover.merkle_root);
    assert_eq!(verify_json_root(&turned), turnover.merkle_root.to_string());
    verify_deep(&turned);

    std::fs::remove_dir_all(&work).ok();
}

#[test]
fn cli_signed_ec_image_round_trips_the_root() {
    // `.limsig` signs the `ManifestRoot`; a signed EC image must verify
    // against the same root the reader computes from the EC sections.
    let work = workdir("signed");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), payload(0x51ED, 180_000)).expect("payload");

    let keys = work.join("keys");
    std::fs::create_dir_all(&keys).expect("keys dir");
    run(&[
        std::ffi::OsStr::new("sign-keygen"),
        std::ffi::OsStr::new("--out-dir"),
        keys.as_os_str(),
    ]);
    let private = keys.join("signing.pem");
    let public = keys.join("signing-pub.pem");
    assert!(
        private.is_file() && public.is_file(),
        "keygen writes both PEMs"
    );

    let image = work.join("signed-ec.lim");
    let packed = run(&[
        std::ffi::OsStr::new("limn"),
        std::ffi::OsStr::new("--ec-k"),
        std::ffi::OsStr::new("4"),
        std::ffi::OsStr::new("--ec-m"),
        std::ffi::OsStr::new("2"),
        std::ffi::OsStr::new("--sign-key"),
        private.as_os_str(),
        src.as_os_str(),
        image.as_os_str(),
    ]);
    let writer_root = writer_root_from_limn(&String::from_utf8_lossy(&packed.stdout), &image);
    assert!(
        PathBuf::from(format!("{}.limsig", image.display())).is_file(),
        ".limsig written"
    );

    // The signature verifies against the root the reader computes —
    // the same root the writer recorded.
    assert_eq!(verify_json_root(&image), writer_root);
    run(&[
        std::ffi::OsStr::new("verify-sig"),
        image.as_os_str(),
        std::ffi::OsStr::new("--pubkey"),
        public.as_os_str(),
    ]);
    verify_deep(&image);

    std::fs::remove_dir_all(&work).ok();
}
