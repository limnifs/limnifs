//! Inode metadata superset (#320, spec §4.4 / `bit-level/33-inode.md`):
//! birthtime, BSD user flags, Windows DOS attributes + security
//! descriptors, ACLs, and NTFS alternate data streams, carried in the
//! existing `system` (`0x02`) xattr namespace under the reserved
//! `limnifs.meta.` prefix.
//!
//! Why reserved `system` xattrs instead of new inode flag bits:
//! - Stock v1 readers parse and retain unknown xattrs opaquely —
//!   zero reserved-bit errors, zero wire-version bump.
//! - Zero byte overhead on files without extended metadata; repeated
//!   key names compress near-free inside the Brotli metadata blob.
//! - Cross-OS preservation is structural: unknown-platform attributes
//!   stay in `inode.xattrs` untouched when rewriting, adopting, or
//!   layering an image on a different OS, while [`assess_fidelity`]
//!   reports the exact lossless/lossy boundary for any target OS.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::error::CoreError;
use crate::inode::{Inode, XAttr};
use crate::live_tree::{walk_live_tree, LiveTreeSink};
use crate::metadata::MetadataBlob;

/// Wire xattr namespaces (`bit-level/33-inode.md`).
pub const XATTR_NS_USER: u8 = 0x00;
pub const XATTR_NS_TRUSTED: u8 = 0x01;
pub const XATTR_NS_SYSTEM: u8 = 0x02;
pub const XATTR_NS_SECURITY: u8 = 0x03;

/// Reserved key prefix under `XATTR_NS_SYSTEM`. Extractors MUST NOT
/// pass entries matching this prefix to literal host `setxattr`.
pub const META_KEY_PREFIX: &str = "limnifs.meta.";

/// File creation time (`u64 LE` nanoseconds since Unix epoch).
pub const KEY_BIRTHTIME: &str = "limnifs.meta.birthtime";
/// macOS / BSD `st_flags` (`u32 LE`: `UF_IMMUTABLE`, `UF_HIDDEN`, etc.).
pub const KEY_BSD_FLAGS: &str = "limnifs.meta.bsd_flags";
/// Windows `FILE_ATTRIBUTE_*` bitmask (`u32 LE`).
pub const KEY_WIN_ATTRS: &str = "limnifs.meta.win_attrs";
/// Opaque Windows self-relative `SECURITY_DESCRIPTOR` bytes.
pub const KEY_WIN_SD: &str = "limnifs.meta.win_sd";
/// Platform-tagged ACL record: `[kind: u8][raw bytes]`.
pub const KEY_ACL: &str = "limnifs.meta.acl";
/// Prefix for NTFS Alternate Data Streams (`limnifs.meta.ads.<stream>`).
pub const KEY_ADS_PREFIX: &str = "limnifs.meta.ads.";

/// True iff `xattr` is a reserved `limnifs.meta.*` superset entry
/// (must be intercepted by extractors rather than set as a literal
/// host xattr).
#[must_use]
pub fn is_reserved_meta_xattr(xattr: &XAttr) -> bool {
    xattr.namespace == XATTR_NS_SYSTEM && xattr.key.starts_with(META_KEY_PREFIX)
}

/// ACL wire kind tag (first byte of `limnifs.meta.acl` value).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum AclKind {
    PosixAccess,
    PosixDefault,
    Darwin,
    NfsV4,
    Unknown(u8),
}

impl AclKind {
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::PosixAccess => 0x01,
            Self::PosixDefault => 0x02,
            Self::Darwin => 0x03,
            Self::NfsV4 => 0x04,
            Self::Unknown(v) => v,
        }
    }

    #[must_use]
    pub const fn from_byte(b: u8) -> Self {
        match b {
            0x01 => Self::PosixAccess,
            0x02 => Self::PosixDefault,
            0x03 => Self::Darwin,
            0x04 => Self::NfsV4,
            other => Self::Unknown(other),
        }
    }
}

/// One platform-tagged ACL payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AclRecord {
    pub kind: AclKind,
    pub raw: Vec<u8>,
}

/// Typed view of an inode's `limnifs.meta.*` extended metadata.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ExtendedMetadata {
    /// File creation time, nanoseconds since Unix epoch.
    pub birthtime_ns: Option<u64>,
    /// macOS / BSD `st_flags` bitmask.
    pub bsd_flags: Option<u32>,
    /// Windows `FILE_ATTRIBUTE_*` bitmask.
    pub win_attrs: Option<u32>,
    /// Opaque Windows self-relative `SECURITY_DESCRIPTOR`.
    pub win_security_descriptor: Option<Vec<u8>>,
    /// Platform-tagged ACL records.
    pub acls: Vec<AclRecord>,
    /// NTFS Alternate Data Streams (`(stream_name, bytes)`).
    pub alternate_data_streams: Vec<(String, Vec<u8>)>,
    /// Forward-compatible unknown `limnifs.meta.*` subkeys retained
    /// verbatim so round-trips never drop future fields.
    pub unknown_meta: Vec<(String, Vec<u8>)>,
}

impl ExtendedMetadata {
    /// True when no extended metadata fields are populated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.birthtime_ns.is_none()
            && self.bsd_flags.is_none()
            && self.win_attrs.is_none()
            && self.win_security_descriptor.is_none()
            && self.acls.is_empty()
            && self.alternate_data_streams.is_empty()
            && self.unknown_meta.is_empty()
    }

    /// Decode typed extended metadata from an inode's xattr list.
    /// Malformed or unknown subkeys are preserved in `unknown_meta`
    /// rather than dropped or failing closed.
    #[must_use]
    pub fn from_xattrs(xattrs: &[XAttr]) -> Self {
        let mut out = Self::default();
        for x in xattrs {
            if !is_reserved_meta_xattr(x) {
                continue;
            }
            match x.key.as_str() {
                KEY_BIRTHTIME if x.value.len() == 8 => {
                    let bytes: [u8; 8] = x.value.as_slice().try_into().expect("8 bytes");
                    out.birthtime_ns = Some(u64::from_le_bytes(bytes));
                }
                KEY_BSD_FLAGS if x.value.len() == 4 => {
                    let bytes: [u8; 4] = x.value.as_slice().try_into().expect("4 bytes");
                    out.bsd_flags = Some(u32::from_le_bytes(bytes));
                }
                KEY_WIN_ATTRS if x.value.len() == 4 => {
                    let bytes: [u8; 4] = x.value.as_slice().try_into().expect("4 bytes");
                    out.win_attrs = Some(u32::from_le_bytes(bytes));
                }
                KEY_WIN_SD => {
                    out.win_security_descriptor = Some(x.value.clone());
                }
                KEY_ACL if !x.value.is_empty() => {
                    out.acls.push(AclRecord {
                        kind: AclKind::from_byte(x.value[0]),
                        raw: x.value[1..].to_vec(),
                    });
                }
                key if key.starts_with(KEY_ADS_PREFIX) => {
                    let stream = key[KEY_ADS_PREFIX.len()..].to_owned();
                    out.alternate_data_streams.push((stream, x.value.clone()));
                }
                _ => {
                    out.unknown_meta.push((x.key.clone(), x.value.clone()));
                }
            }
        }
        out
    }

    /// Convenience helper reading extended metadata directly from an [`Inode`].
    #[must_use]
    pub fn from_inode(inode: &Inode) -> Self {
        Self::from_xattrs(&inode.xattrs)
    }

    /// Encode into deterministic wire [`XAttr`] entries (namespace
    /// `XATTR_NS_SYSTEM`, sorted by key).
    #[must_use]
    pub fn to_xattrs(&self) -> Vec<XAttr> {
        let mut out = Vec::new();
        for acl in &self.acls {
            let mut val = Vec::with_capacity(1 + acl.raw.len());
            val.push(acl.kind.to_byte());
            val.extend_from_slice(&acl.raw);
            out.push(XAttr {
                namespace: XATTR_NS_SYSTEM,
                key: KEY_ACL.to_owned(),
                value: val,
            });
        }
        let mut ads = self.alternate_data_streams.clone();
        ads.sort_by(|a, b| a.0.cmp(&b.0));
        for (stream, data) in ads {
            out.push(XAttr {
                namespace: XATTR_NS_SYSTEM,
                key: format!("{KEY_ADS_PREFIX}{stream}"),
                value: data,
            });
        }
        if let Some(ns) = self.birthtime_ns {
            out.push(XAttr {
                namespace: XATTR_NS_SYSTEM,
                key: KEY_BIRTHTIME.to_owned(),
                value: ns.to_le_bytes().to_vec(),
            });
        }
        if let Some(flags) = self.bsd_flags {
            out.push(XAttr {
                namespace: XATTR_NS_SYSTEM,
                key: KEY_BSD_FLAGS.to_owned(),
                value: flags.to_le_bytes().to_vec(),
            });
        }
        if let Some(attrs) = self.win_attrs {
            out.push(XAttr {
                namespace: XATTR_NS_SYSTEM,
                key: KEY_WIN_ATTRS.to_owned(),
                value: attrs.to_le_bytes().to_vec(),
            });
        }
        if let Some(ref sd) = self.win_security_descriptor {
            out.push(XAttr {
                namespace: XATTR_NS_SYSTEM,
                key: KEY_WIN_SD.to_owned(),
                value: sd.clone(),
            });
        }
        let mut unk = self.unknown_meta.clone();
        unk.sort_by(|a, b| a.0.cmp(&b.0));
        for (key, value) in unk {
            out.push(XAttr {
                namespace: XATTR_NS_SYSTEM,
                key,
                value,
            });
        }
        out.sort_by(|a, b| a.key.cmp(&b.key).then_with(|| a.value.cmp(&b.value)));
        out
    }

    /// Merge into an inode's xattr vector: replaces prior
    /// `limnifs.meta.*` entries while preserving ALL host xattrs
    /// (user/trusted/security/other-OS) untouched.
    pub fn merge_into_xattrs(&self, xattrs: &mut Vec<XAttr>) {
        xattrs.retain(|x| !is_reserved_meta_xattr(x));
        xattrs.extend(self.to_xattrs());
    }
}

/// Capture platform-native extended metadata from a live filesystem
/// path using safe stdlib APIs (best-effort; unsupported fields stay
/// `None`).
#[must_use]
pub fn capture_from_path(path: &Path) -> ExtendedMetadata {
    let mut out = ExtendedMetadata::default();
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return out;
    };
    if let Ok(created) = meta.created() {
        if let Ok(dur) = created.duration_since(std::time::UNIX_EPOCH) {
            out.birthtime_ns = u64::try_from(dur.as_nanos()).ok();
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as _;
        let flags = meta.st_flags();
        if flags != 0 {
            out.bsd_flags = Some(flags);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        let attrs = meta.file_attributes();
        if attrs != 0 {
            out.win_attrs = Some(attrs);
        }
    }
    out
}

/// Target operating system for restore-fidelity assessment.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Platform {
    MacOs,
    Linux,
    Windows,
    Other,
}

impl Platform {
    /// Platform of the current build target.
    #[must_use]
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(windows)]
        {
            Self::Windows
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
        {
            Self::Other
        }
    }
}

/// One attribute that cannot be applied natively on the target OS.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FidelityLoss {
    pub attribute: String,
    pub reason: String,
}

/// Per-file fidelity assessment for restoring an inode onto a target
/// [`Platform`]. Attributes remain preserved in the image regardless;
/// this reports what the target OS kernel can actually materialize.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FileFidelity {
    pub lossless_fields: Vec<String>,
    pub losses: Vec<FidelityLoss>,
}

impl FileFidelity {
    /// True iff every metadata attribute on the inode applies cleanly
    /// on the target platform.
    #[must_use]
    pub fn is_lossless(&self) -> bool {
        self.losses.is_empty()
    }
}

/// Assess the lossless vs lossy boundary for restoring `inode` onto
/// `target`.
#[must_use]
pub fn assess_inode_fidelity(inode: &Inode, target: Platform) -> FileFidelity {
    let mut report = FileFidelity::default();
    let ext = ExtendedMetadata::from_inode(inode);

    if ext.birthtime_ns.is_some() {
        match target {
            Platform::MacOs | Platform::Windows => {
                report.lossless_fields.push("birthtime".into());
            }
            Platform::Linux | Platform::Other => {
                report.losses.push(FidelityLoss {
                    attribute: "birthtime".into(),
                    reason: "target kernel does not expose writable birthtime".into(),
                });
            }
        }
    }

    if ext.bsd_flags.is_some() {
        if target == Platform::MacOs {
            report.lossless_fields.push("bsd_flags".into());
        } else {
            report.losses.push(FidelityLoss {
                attribute: "bsd_flags".into(),
                reason: "BSD st_flags are macOS/BSD-specific".into(),
            });
        }
    }

    if ext.win_attrs.is_some() {
        if target == Platform::Windows {
            report.lossless_fields.push("win_attrs".into());
        } else {
            report.losses.push(FidelityLoss {
                attribute: "win_attrs".into(),
                reason: "Windows FILE_ATTRIBUTE_* bitmask is Windows-specific".into(),
            });
        }
    }

    if ext.win_security_descriptor.is_some() {
        if target == Platform::Windows {
            report.lossless_fields.push("win_sd".into());
        } else {
            report.losses.push(FidelityLoss {
                attribute: "win_sd".into(),
                reason: "Windows SECURITY_DESCRIPTOR is Windows-specific".into(),
            });
        }
    }

    for acl in &ext.acls {
        let supported = matches!(
            (acl.kind, target),
            (
                AclKind::PosixAccess | AclKind::PosixDefault,
                Platform::Linux
            ) | (AclKind::Darwin, Platform::MacOs)
                | (AclKind::NfsV4, Platform::MacOs | Platform::Linux)
        );
        let label = format!("acl:{:?}", acl.kind);
        if supported {
            report.lossless_fields.push(label);
        } else {
            report.losses.push(FidelityLoss {
                attribute: label,
                reason: format!("ACL kind {:?} is not native on {target:?}", acl.kind),
            });
        }
    }

    for (stream, _) in &ext.alternate_data_streams {
        let label = format!("ads:{stream}");
        if target == Platform::Windows {
            report.lossless_fields.push(label);
        } else {
            report.losses.push(FidelityLoss {
                attribute: label,
                reason: "NTFS Alternate Data Streams are Windows-specific".into(),
            });
        }
    }

    // Platform-specific ordinary xattrs (never dropped from the
    // image, flagged explicitly when restoring cross-OS).
    for x in &inode.xattrs {
        if is_reserved_meta_xattr(x) {
            continue;
        }
        let loss_reason = if x.key.starts_with("com.apple.") && target != Platform::MacOs {
            Some("macOS com.apple.* extended attribute (resource fork / Finder metadata)")
        } else if (x.key.starts_with("security.") || x.key.starts_with("system.posix_acl_"))
            && target != Platform::Linux
        {
            Some("Linux security/POSIX-ACL extended attribute")
        } else if target == Platform::Windows {
            Some("POSIX extended attribute has no direct Windows equivalent")
        } else {
            None
        };
        if let Some(reason) = loss_reason {
            report.losses.push(FidelityLoss {
                attribute: format!("xattr:{}", x.key),
                reason: reason.into(),
            });
        } else {
            report.lossless_fields.push(format!("xattr:{}", x.key));
        }
    }

    for (key, _) in &ext.unknown_meta {
        report.losses.push(FidelityLoss {
            attribute: key.clone(),
            reason: "unrecognized limnifs.meta.* field (preserved opaquely)".into(),
        });
    }

    report
}

/// Whole-tree restore-fidelity summary for a target [`Platform`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TreeFidelityReport {
    pub target: Option<Platform>,
    pub total_entries: usize,
    pub lossless_entries: usize,
    pub lossy_entries: BTreeMap<PathBuf, Vec<FidelityLoss>>,
}

impl TreeFidelityReport {
    /// True iff every entry in the tree restores losslessly on the
    /// target platform.
    #[must_use]
    pub fn is_lossless(&self) -> bool {
        self.lossy_entries.is_empty()
    }
}

/// Assess restore fidelity across every live entry in a parsed
/// [`MetadataBlob`].
///
/// # Errors
///
/// Propagates live-tree walk errors.
pub fn assess_tree_fidelity(
    blob: &MetadataBlob,
    root_inode: u64,
    target: Platform,
) -> Result<TreeFidelityReport, CoreError> {
    let mut sink = FidelitySink {
        target,
        report: TreeFidelityReport {
            target: Some(target),
            ..Default::default()
        },
    };
    walk_live_tree(blob, root_inode, &mut sink)?;
    Ok(sink.report)
}

struct FidelitySink {
    target: Platform,
    report: TreeFidelityReport,
}

impl FidelitySink {
    fn check(&mut self, abs_path: &Path, inode: &Inode) {
        self.report.total_entries += 1;
        let f = assess_inode_fidelity(inode, self.target);
        if f.is_lossless() {
            self.report.lossless_entries += 1;
        } else {
            self.report
                .lossy_entries
                .insert(abs_path.to_path_buf(), f.losses);
        }
    }
}

impl LiveTreeSink for FidelitySink {
    fn on_directory(&mut self, _abs_path: &Path) -> Result<(), CoreError> {
        Ok(())
    }

    fn on_directory_inode(&mut self, abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        self.check(abs_path, inode);
        Ok(())
    }

    fn on_regular_file(&mut self, abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        self.check(abs_path, inode);
        Ok(())
    }

    fn on_symlink(&mut self, _abs_path: &Path, _target: &str) -> Result<(), CoreError> {
        Ok(())
    }

    fn on_symlink_inode(
        &mut self,
        abs_path: &Path,
        inode: &Inode,
        _target: &str,
    ) -> Result<(), CoreError> {
        self.check(abs_path, inode);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inode::{ContentHandle, S_IFREG};

    fn sample_inode(xattrs: Vec<XAttr>) -> Inode {
        Inode {
            number: 1,
            mode: S_IFREG | 0o644,
            uid: 1000,
            gid: 1000,
            mtime_ns: 1_700_000_000_000_000_000,
            ctime_ns: 1_700_000_000_000_000_000,
            nlink: 1,
            atime_ns: None,
            xattrs,
            content_handle: ContentHandle::InlineData(b"hi".to_vec()),
        }
    }

    #[test]
    fn extended_metadata_round_trips_and_preserves_host_xattrs() {
        let mut xattrs = vec![
            XAttr {
                namespace: XATTR_NS_USER,
                key: "com.apple.ResourceFork".into(),
                value: vec![1, 2, 3, 4],
            },
            XAttr {
                namespace: XATTR_NS_SECURITY,
                key: "security.capability".into(),
                value: vec![0xAA, 0xBB],
            },
        ];
        let ext = ExtendedMetadata {
            birthtime_ns: Some(1_700_000_123_456_789_000),
            bsd_flags: Some(0x0000_8002), // UF_HIDDEN | UF_IMMUTABLE
            win_attrs: Some(0x22),        // ARCHIVE | HIDDEN
            win_security_descriptor: Some(vec![0x01, 0x00, 0x04, 0x80]),
            acls: vec![
                AclRecord {
                    kind: AclKind::PosixAccess,
                    raw: b"posix-acl-bytes".to_vec(),
                },
                AclRecord {
                    kind: AclKind::Darwin,
                    raw: b"darwin-acl-bytes".to_vec(),
                },
            ],
            alternate_data_streams: vec![("Zone.Identifier".into(), b"[ZoneTransfer]".to_vec())],
            unknown_meta: vec![("limnifs.meta.future_field".into(), vec![9, 8, 7])],
        };
        ext.merge_into_xattrs(&mut xattrs);

        // Both original host xattrs survived untouched.
        assert!(xattrs.iter().any(|x| x.key == "com.apple.ResourceFork"));
        assert!(xattrs.iter().any(|x| x.key == "security.capability"));
        // All reserved keys are recognized as reserved so extractors
        // never write them as literal host xattrs.
        let reserved_count = xattrs.iter().filter(|x| is_reserved_meta_xattr(x)).count();
        assert_eq!(reserved_count, 8);

        let decoded = ExtendedMetadata::from_xattrs(&xattrs);
        assert_eq!(decoded, ext);
    }

    #[test]
    fn os_fixtures_are_lossless_on_source_os_and_report_losses_cross_os() {
        // macOS fixture: birthtime + BSD flags + Darwin ACL + ResourceFork.
        let mac_ext = ExtendedMetadata {
            birthtime_ns: Some(1_700_000_000_000_000_000),
            bsd_flags: Some(0x8000),
            acls: vec![AclRecord {
                kind: AclKind::Darwin,
                raw: vec![1, 2, 3],
            }],
            ..Default::default()
        };
        let mut mac_xattrs = vec![XAttr {
            namespace: XATTR_NS_USER,
            key: "com.apple.ResourceFork".into(),
            value: vec![0xDE, 0xAD],
        }];
        mac_ext.merge_into_xattrs(&mut mac_xattrs);
        let mac_inode = sample_inode(mac_xattrs);
        assert!(assess_inode_fidelity(&mac_inode, Platform::MacOs).is_lossless());
        let mac_on_linux = assess_inode_fidelity(&mac_inode, Platform::Linux);
        assert!(!mac_on_linux.is_lossless());
        assert_eq!(mac_on_linux.losses.len(), 4);

        // Linux fixture: POSIX access ACL + security.capability.
        let lin_ext = ExtendedMetadata {
            acls: vec![AclRecord {
                kind: AclKind::PosixAccess,
                raw: vec![2, 0, 0, 0],
            }],
            ..Default::default()
        };
        let mut lin_xattrs = vec![XAttr {
            namespace: XATTR_NS_SECURITY,
            key: "security.capability".into(),
            value: vec![1, 2, 3],
        }];
        lin_ext.merge_into_xattrs(&mut lin_xattrs);
        let lin_inode = sample_inode(lin_xattrs);
        assert!(assess_inode_fidelity(&lin_inode, Platform::Linux).is_lossless());
        let lin_on_macos = assess_inode_fidelity(&lin_inode, Platform::MacOs);
        assert!(!lin_on_macos.is_lossless());
        assert_eq!(lin_on_macos.losses.len(), 2);

        // Windows fixture: birthtime + win_attrs + win_sd + ADS.
        let win_ext = ExtendedMetadata {
            birthtime_ns: Some(1_700_000_000_000_000_000),
            win_attrs: Some(0x02),
            win_security_descriptor: Some(vec![1, 0, 4, 128]),
            alternate_data_streams: vec![("Zone.Identifier".into(), b"data".to_vec())],
            ..Default::default()
        };
        let win_inode = sample_inode(win_ext.to_xattrs());
        assert!(assess_inode_fidelity(&win_inode, Platform::Windows).is_lossless());
        let win_on_linux = assess_inode_fidelity(&win_inode, Platform::Linux);
        assert!(!win_on_linux.is_lossless());
        assert_eq!(win_on_linux.losses.len(), 4);
    }

    #[test]
    fn capture_from_path_reads_birthtime_on_supported_os() {
        let p = std::env::temp_dir().join(format!(
            "limnifs-meta-ext-capture-{}.tmp",
            std::process::id()
        ));
        std::fs::write(&p, b"capture").expect("write");
        let captured = capture_from_path(&p);
        let _ = std::fs::remove_file(&p);
        #[cfg(any(target_os = "macos", windows))]
        assert!(
            captured.birthtime_ns.is_some(),
            "macOS/Windows must capture birthtime"
        );
        let _ = captured;
    }
}
