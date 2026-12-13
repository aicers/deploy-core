//! Product and component manifest types.
//!
//! A manifest describes which components make up a product stack (for example
//! Bootroot + `REview` + aice-web-next for Clumit Security) together with their
//! versions and per-product namespaces. That broader product/component manifest
//! format is still reserved space; this module currently defines the **payload
//! manifest** that describes the artifacts carried in a bootler payload trailer
//! (see the `payload` module and RFC 0001 §3).
//!
//! The payload manifest lives here rather than in `payload` so the same format
//! can later serve both the bootler payload and the Roxyd module-package path.

use std::collections::BTreeSet;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::image::{ImageDeclaration, ImageDeclarationError};
use crate::module_spec::{ModuleSpec, ModuleSpecError, ReloadSpec};

/// `format_version` a producer stamps into every manifest it writes.
///
/// Stamped unconditionally, never derived from a manifest's contents: a
/// manifest's version is the producer's, not a function of which optional
/// variables its templates happen to name.
///
/// # Readers first
///
/// A format change ships in two steps. First, a release whose readers (roxyd,
/// `REview`) understand version *V* while every writer still stamps *V − 1*,
/// so [`MAX_MANIFEST_FORMAT_VERSION`] leads this constant by one; then, in a
/// later release, writers stamp *V* and the two meet again. A reader that is
/// already deployed — the Host Agent applying its own update package among
/// them — therefore never meets a manifest it cannot read. Content introduced
/// at *V* is refused in a manifest stamped below *V*, so a writer that still
/// stamps *V − 1* cannot emit it either. The first step may be skipped only
/// when no versioned product (bootler) release has shipped a reader whose
/// ceiling is below *V*. The ceiling therefore equals this constant or exceeds
/// it by exactly one, and never falls below it, since a build never stamps a
/// version it cannot read; a test holds the pair to that at compile time.
///
/// The current stamp and ceiling are both 10; the reader floor remains 3.
pub const MANIFEST_FORMAT_VERSION: u32 = 10;

/// Inclusive floor of the `format_version` range this build accepts.
///
/// Behind [`MANIFEST_FORMAT_VERSION`] because the schema growth since is
/// **additive**: a manifest written at this floor is exactly what an earlier
/// build of this crate produced, and it decodes, validates and renders here
/// unchanged. Moving the floor to meet the producer would make every already
/// published payload at it unreadable and force a republish of release assets
/// that are otherwise correct, so it moves only for a change an older manifest
/// genuinely cannot express.
pub const MIN_MANIFEST_FORMAT_VERSION: u32 = 3;

/// Inclusive ceiling of the `format_version` range this build accepts.
///
/// Leads [`MANIFEST_FORMAT_VERSION`] by at most one, under the readers-first
/// rule stated there: it equals the producer's stamp, or exceeds it by one in
/// the release that teaches readers a version before any writer stamps it, and
/// never falls below it. A manifest naming anything newer is refused for its
/// version alone rather than failing as an opaque decode error somewhere
/// inside it.
pub const MAX_MANIFEST_FORMAT_VERSION: u32 = 10;

/// First `format_version` at which a container image artifact carries an
/// [`ImageDeclaration`].
///
/// At this version and above the declaration is required on every
/// [`ArtifactKind::ContainerImage`] artifact and its key is refused on every
/// other kind. Below it — formats [`MIN_MANIFEST_FORMAT_VERSION`] up to this
/// one, and the pre-versioned baseline — an image artifact is legacy: it
/// carries no declaration, and an `image` key on any artifact is refused
/// whatever its value, so no legacy manifest can be read as declaring one.
pub const IMAGE_DECLARATION_FORMAT_VERSION: u32 = 6;

/// First `format_version` at which a unit template may declare
/// [`UnitTemplate::supplementary_groups`](crate::module_spec::UnitTemplate::supplementary_groups).
///
/// A manifest stamped below it that declares a non-empty list is refused,
/// because a reader of that format would not know the field: content
/// introduced at a version is never carried in a manifest stamped below it.
pub const SUPPLEMENTARY_GROUPS_FORMAT_VERSION: u32 = 8;

// A reader must understand every version whose content it gates, or the gate
// would refuse content this build cannot read in the first place.
const _: () = assert!(SUPPLEMENTARY_GROUPS_FORMAT_VERSION <= MAX_MANIFEST_FORMAT_VERSION);

/// First `format_version` at which a unit template may declare
/// [`UnitTemplate::privilege_profiles`](crate::module_spec::UnitTemplate::privilege_profiles).
///
/// A manifest stamped below it that declares a non-empty list is refused,
/// because a reader of that format would not know the field: content
/// introduced at a version is never carried in a manifest stamped below it.
pub const PRIVILEGE_PROFILES_FORMAT_VERSION: u32 = 9;

// As for the groups gate: a reader must understand the version it gates.
const _: () = assert!(PRIVILEGE_PROFILES_FORMAT_VERSION <= MAX_MANIFEST_FORMAT_VERSION);

/// First `format_version` at which an artifact may be built for an operating
/// system other than Linux, through [`PayloadArtifact::target_os`].
///
/// A manifest stamped below it — the pre-versioned baseline included — whose
/// artifact names [`TargetOs::Macos`] is refused, because a reader of that
/// format would not know the key and would read the artifact as Linux. An
/// absent key, which reads as [`TargetOs::Linux`], is what every version can
/// express.
pub const TARGET_OS_FORMAT_VERSION: u32 = 10;

// As for the groups gate: a reader must understand the version it gates.
const _: () = assert!(TARGET_OS_FORMAT_VERSION <= MAX_MANIFEST_FORMAT_VERSION);

/// First `format_version` at which a registration may declare the
/// content-free reloads [`ReloadSpec::Restart`] and [`ReloadSpec::None`].
///
/// A manifest stamped below it that declares either is refused, because a
/// reader of that format would not know the variant.
pub const CONTENT_FREE_RELOAD_FORMAT_VERSION: u32 = 10;

// As for the groups gate: a reader must understand the version it gates.
const _: () = assert!(CONTENT_FREE_RELOAD_FORMAT_VERSION <= MAX_MANIFEST_FORMAT_VERSION);

/// First manifest format that can declare a launchd template.
pub const LAUNCHD_FORMAT_VERSION: u32 = 10;

const _: () = assert!(LAUNCHD_FORMAT_VERSION <= MAX_MANIFEST_FORMAT_VERSION);

/// Reports whether a reader ceiling of `max` may ship beside a producer stamp
/// of `current` under the readers-first rule stated on
/// [`MANIFEST_FORMAT_VERSION`]: the two are equal, or the ceiling leads by
/// exactly one. A ceiling below the stamp is refused, since a build never
/// stamps a version it cannot read.
#[cfg(test)]
const fn is_readers_first_window(max: u32, current: u32) -> bool {
    max == current || matches!(current.checked_add(1), Some(next) if next == max)
}

/// Container footer version the pre-versioned baseline payloads were written
/// at.
///
/// Frozen to the literal `1` on purpose: it is neither an alias of the
/// `payload` module's `FORMAT_VERSION` nor a comparison against it. That
/// constant moves when the container layout grows, and a baseline path written
/// against it would follow the bump forward and become reachable by a package
/// written at the newer container version — the exact bypass the conjunction in
/// `is_pre_versioned_baseline` exists to prevent.
pub const LEGACY_UNVERSIONED_FOOTER_VERSION: u8 = 1;

/// Number of hex characters in a full git commit SHA-1.
pub const GIT_COMMIT_HEX_LEN: usize = 40;

/// Number of hex characters in a container image digest with its `sha256:`
/// prefix stripped.
pub const IMAGE_DIGEST_HEX_LEN: usize = 64;

/// Number of hex characters in [`SpecDigest::short_hex`].
///
/// The short form is for names only. A consumer that needs exact identity
/// compares [`SpecDigest`] values, never short forms, since two digests may
/// share a prefix.
pub const SPEC_DIGEST_SHORT_LEN: usize = 12;

/// Label of the document [`PayloadManifest::spec_digest`] hashes.
///
/// It names the canonical form. A change that moves the digest of any manifest
/// that does not use a new spec field takes a new label
/// (`deploy-core.spec-digest.v2`) and a breaking release.
const SPEC_DIGEST_LABEL: &str = "deploy-core.spec-digest.v1";

/// Number of hex characters in [`SpecDigest::to_hex`].
const SPEC_DIGEST_HEX_LEN: usize = 64;

/// Target CPU architecture a payload artifact is built for.
///
/// One release binary is produced per target architecture (RFC 0001 §3), so the
/// set is finite and modelled as an enum rather than a free string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TargetArch {
    /// 64-bit x86 (`x86_64`).
    #[serde(rename = "x86_64")]
    X86_64,
    /// 64-bit ARM (`aarch64`).
    #[serde(rename = "aarch64")]
    Aarch64,
}

/// Operating system a payload artifact is built for.
///
/// Spelled `linux` and `macos` in the manifest. An artifact whose entry
/// carries no `target_os` key is a Linux artifact, and a Linux artifact is
/// written without the key, so a Linux-only manifest's bytes do not depend on
/// this field existing. [`TargetOs::Macos`] is refused in a manifest stamped
/// below [`TARGET_OS_FORMAT_VERSION`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetOs {
    /// Linux, managed by systemd (`linux`).
    Linux,
    /// macOS, managed by launchd (`macos`).
    Macos,
}

impl TargetOs {
    /// Returns the manifest spelling of this operating system.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Macos => "macos",
        }
    }
}

impl std::fmt::Display for TargetOs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl TargetArch {
    /// Returns the manifest spelling of this architecture.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }
}

impl std::fmt::Display for TargetArch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The value an absent `target_os` key reads as.
fn linux_target_os() -> TargetOs {
    TargetOs::Linux
}

/// Reports whether `os` is the value an absent key reads as, so the writer
/// omits it.
// `skip_serializing_if` hands the field by reference, so `&TargetOs` is the
// signature serde dictates rather than one this crate chose.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_linux_target_os(os: &TargetOs) -> bool {
    *os == TargetOs::Linux
}

/// A host target: the operating system and the architecture an artifact must
/// be built for to run there.
///
/// An artifact matches a target only when both halves agree; see
/// [`PayloadManifest::artifacts_for`] and
/// [`verify_contents_for_target`](crate::package::verify_contents_for_target).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TargetPlatform {
    /// The operating system.
    pub os: TargetOs,
    /// The architecture.
    pub arch: TargetArch,
}

impl TargetPlatform {
    /// Returns the Linux target for `arch`, which is what every
    /// architecture-only entry point of this crate means.
    #[must_use]
    pub fn linux(arch: TargetArch) -> Self {
        Self {
            os: TargetOs::Linux,
            arch,
        }
    }

    /// Reports whether `artifact` is built for this target: its operating
    /// system and its architecture both agree.
    #[must_use]
    pub fn matches(self, artifact: &PayloadArtifact) -> bool {
        artifact.target_platform() == self
    }
}

impl std::fmt::Display for TargetPlatform {
    /// Writes `<os>/<arch>` in manifest spellings, for example
    /// `macos/aarch64`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.os, self.arch)
    }
}

/// Kind of artifact a payload entry carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactKind {
    /// A standalone executable installed directly on a host.
    NativeBinary,
    /// A container image loaded from a `docker save` tarball.
    ContainerImage,
    /// A compose stack (compose file plus its referenced images).
    ComposeBundle,
    /// A bundle of static assets (for example a web front end).
    StaticAssets,
}

/// What bootler does with an artifact on a target.
///
/// An artifact carries one or more dispositions; the empty set is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Disposition {
    /// bootler installs the artifact on a placement host.
    Install,
    /// bootler places the artifact in `REview`'s module store for later
    /// distribution.
    Stage,
}

/// One entry in a payload manifest: a single artifact and where its bytes live.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadArtifact {
    /// Component the artifact belongs to (for example `roxyd`).
    pub component: String,
    /// Version string of the built component.
    pub version: String,
    /// Immutable build identity of the artifact (see [`is_valid_commit`]): a
    /// full 40-hex git commit SHA for an artifact built from a clone.
    ///
    /// In a component package at [`IMAGE_DECLARATION_FORMAT_VERSION`] or
    /// later, a dependency image — a third-party image included in that
    /// component's package — carries the **consumer build's** commit like
    /// every other artifact of the package, and its own origin is recorded in
    /// [`ImageDeclaration::provenance`] instead. The 64-hex width, an image
    /// digest with its `sha256:` prefix stripped, remains accepted for the
    /// legacy use of naming a third-party image by digest.
    ///
    /// `None` only on an artifact read off a pre-versioned baseline payload
    /// (see [`PayloadManifest::parse`]); it is never synthesized and never
    /// given a sentinel, because a placeholder would collapse every legacy
    /// build of a component onto one store key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// Architecture the artifact is built for.
    pub target_arch: TargetArch,
    /// Operating system the artifact is built for.
    ///
    /// An absent key reads as [`TargetOs::Linux`], and [`TargetOs::Linux`] is
    /// omitted when serializing, so a Linux artifact is written exactly as it
    /// was before the field existed. [`TargetOs::Macos`] is refused in a
    /// manifest stamped below [`TARGET_OS_FORMAT_VERSION`], the pre-versioned
    /// baseline included.
    #[serde(
        default = "linux_target_os",
        skip_serializing_if = "is_linux_target_os"
    )]
    pub target_os: TargetOs,
    /// Kind of artifact.
    pub kind: ArtifactKind,
    /// One or more dispositions; the empty set is invalid.
    pub dispositions: BTreeSet<Disposition>,
    /// Path of this artifact's member inside the tar archive. Must be a safe
    /// relative path and unique within a manifest.
    pub archive_path: String,
    /// Lowercase hex SHA-256 over the artifact bytes, verified on extraction.
    pub sha256: String,
    /// How this artifact is installed, declared by the package itself rather
    /// than hardcoded per component by an engine.
    ///
    /// Optional per artifact: `None` means the package declares nothing and a
    /// consumer falls back to whatever it did before, which is the state every
    /// artifact shipping today is in. When present it is validated by
    /// [`crate::module_spec::validate_for_os`], against this artifact's
    /// [`Self::target_os`], on every read path, so a malformed spec
    /// never reaches the root daemon that executes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<ModuleSpec>,
    /// What a container image artifact declares about itself: its owner,
    /// dependency, public references, platform, config digest, reference
    /// lifecycle and provenance.
    ///
    /// Required on an [`ArtifactKind::ContainerImage`] artifact of a manifest
    /// at [`IMAGE_DECLARATION_FORMAT_VERSION`] or later, and `None` on every
    /// other artifact: a non-image artifact and every artifact of an older
    /// manifest carry no declaration, and a legacy image is never given one.
    /// The writer omits the key when `None`, and every manifest read door
    /// refuses the key — whatever its value, `null` included — where no
    /// declaration belongs.
    ///
    /// Decoding a lone `PayloadArtifact` checks nothing about this field
    /// beyond its shape, exactly as it checks nothing about `commit` or
    /// `spec`: those rules depend on the manifest's `format_version`, so the
    /// manifest is the door that enforces them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<ImageDeclaration>,
}

impl PayloadArtifact {
    /// Returns the target this artifact is built for: its operating system
    /// and its architecture.
    #[must_use]
    pub fn target_platform(&self) -> TargetPlatform {
        TargetPlatform {
            os: self.target_os,
            arch: self.target_arch,
        }
    }
}

/// One member of the archive block, named and sized as the archive stores it.
///
/// The ordered list of these is what binds the archive's *shape* to the
/// manifest: how many members it holds, what they are called, in what order, and
/// how long each one is. Every other manifest field is per-artifact, so without
/// this list the enumeration is only ever *derived* — from a reader's own
/// cross-checks agreeing — rather than stated by the producer and covered by
/// whatever eventually signs the manifest block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveMember {
    /// Member's stored name in the archive, byte-for-byte as the reader
    /// resolves it — the same string an artifact's `archive_path` is matched
    /// against, and identical to the raw `ustar` header name because a member
    /// whose two names disagree is already refused.
    pub name: String,
    /// Member's **uncompressed** data byte length: the `tar` entry's data size.
    ///
    /// Deliberately not a compressed size. The archive block is one `zstd`
    /// stream, so a per-member compressed length is not well defined.
    pub length: u64,
}

/// Errors raised while validating a payload manifest.
#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    /// An artifact carried no dispositions.
    #[error("artifact `{0}` has an empty disposition set")]
    EmptyDispositions(String),
    /// Two artifacts shared the same `archive_path`.
    #[error("duplicate archive path `{0}`")]
    DuplicateArchivePath(String),
    /// An artifact used an unsafe `archive_path` — absolute, containing a `..`
    /// or `.` component, or with no normal component.
    #[error("unsafe archive path `{0}`")]
    UnsafeArchivePath(String),
    /// The manifest block was not decodable JSON, or its body did not match the
    /// shape this build expects. Distinct from
    /// [`ManifestError::UnsupportedManifestFormat`]: the manifest declared a
    /// version this build implements and still failed to decode.
    #[error("failed to decode payload manifest: {0}")]
    Decode(#[source] serde_json::Error),
    /// The manifest carried no `format_version` and did not match the
    /// pre-versioned baseline shape.
    #[error("payload manifest carries no `format_version`")]
    MissingFormatVersion,
    /// `format_version` was present but was not a `u32` — a string, a float, a
    /// negative number, or an integer too large for the field. Like
    /// [`ManifestError::UnsupportedManifestFormat`] this is a refusal made from
    /// the version alone, before the body is decoded; it is separate because no
    /// `found: u32` can carry the offending value.
    #[error("payload manifest `format_version` is not a 32-bit unsigned integer")]
    MalformedFormatVersion,
    /// The manifest declared a `format_version` outside the range this build
    /// implements.
    #[error("unsupported manifest format version {found} (this build accepts {min}..={max})")]
    UnsupportedManifestFormat {
        /// Version read from the manifest.
        found: u32,
        /// Inclusive floor this build accepts.
        min: u32,
        /// Inclusive ceiling this build accepts.
        max: u32,
    },
    /// An artifact in a current-format manifest carried no `commit`.
    #[error("artifact `{0}` carries no `commit`")]
    MissingCommit(String),
    /// A current-format manifest carried no `archive_members`, so it states
    /// nothing about the archive block's shape.
    #[error("payload manifest carries no `archive_members`")]
    MissingArchiveMembers,
    /// An artifact's `commit` was not a 40- or 64-character lowercase-hex
    /// identifier (see [`is_valid_commit`]).
    #[error("artifact `{archive_path}` has an invalid `commit` identifier `{commit}`")]
    InvalidCommit {
        /// `archive_path` of the offending artifact.
        archive_path: String,
        /// The rejected identifier.
        commit: String,
    },
    /// A manifest carrying no `format_version` had an artifact with a `commit`,
    /// so it is not the pre-versioned baseline shape.
    #[error("manifest carries no `format_version` yet artifact `{0}` carries a `commit`")]
    BaselineWithCommit(String),
    /// A manifest carrying no `format_version` had an artifact with a `spec`,
    /// so it is not the pre-versioned baseline shape.
    #[error("manifest carries no `format_version` yet artifact `{0}` carries a `spec`")]
    BaselineWithSpec(String),
    /// A manifest carrying no `format_version` had a `trust_set`, so it is not
    /// the pre-versioned baseline shape.
    #[error("manifest carries no `format_version` yet carries a `trust_set`")]
    BaselineWithTrustSet,
    /// A manifest carrying no `format_version` had an `archive_members`, so it
    /// is not the pre-versioned baseline shape.
    #[error("manifest carries no `format_version` yet carries an `archive_members`")]
    BaselineWithArchiveMembers,
    /// An artifact violates a [`ModuleSpec`] rule or the macOS artifact-kind rule.
    #[error("artifact `{archive_path}` declares an invalid spec")]
    InvalidSpec {
        /// `archive_path` of the offending artifact.
        archive_path: String,
        /// The rule that was violated.
        #[source]
        source: ModuleSpecError,
    },
    /// A spec declared launchd below the format that introduced it.
    #[error(
        "artifact `{archive_path}` carries launchd, which manifest format {format_version} cannot declare"
    )]
    LaunchdBeforeFormat {
        /// The offending artifact's archive path.
        archive_path: String,
        /// The manifest format that was read.
        format_version: u32,
    },
    /// The `trust_set` value was not valid base64.
    #[error("manifest `trust_set` is not valid base64: {0}")]
    TrustSetNotBase64(#[source] base64::DecodeError),
    /// The `trust_set` value decoded to zero bytes.
    #[error("manifest `trust_set` decodes to zero bytes")]
    EmptyTrustSet,
    /// A manifest carrying no `format_version` had an artifact with an
    /// `image` key, whatever its value.
    #[error("manifest carries no `format_version` yet artifact `{0}` carries an `image`")]
    BaselineWithImage(String),
    /// A manifest below [`IMAGE_DECLARATION_FORMAT_VERSION`] had an artifact
    /// with an `image` key, whatever its value.
    #[error(
        "artifact `{archive_path}` carries an `image`, which manifest format version {format_version} cannot declare"
    )]
    ImageBeforeDeclarationFormat {
        /// `archive_path` of the offending artifact.
        archive_path: String,
        /// The manifest's `format_version`.
        format_version: u32,
    },
    /// A manifest below [`SUPPLEMENTARY_GROUPS_FORMAT_VERSION`] had an
    /// artifact whose unit declares supplementary groups.
    #[error(
        "artifact `{archive_path}` declares supplementary groups, which manifest format version {format_version} cannot carry"
    )]
    SupplementaryGroupsBeforeFormat {
        /// `archive_path` of the offending artifact.
        archive_path: String,
        /// The manifest's `format_version`.
        format_version: u32,
    },
    /// A manifest below [`PRIVILEGE_PROFILES_FORMAT_VERSION`] had an artifact
    /// whose unit declares privilege profiles.
    #[error(
        "artifact `{archive_path}` declares privilege profiles, which manifest format version {format_version} cannot carry"
    )]
    PrivilegeProfilesBeforeFormat {
        /// `archive_path` of the offending artifact.
        archive_path: String,
        /// The manifest's `format_version`.
        format_version: u32,
    },
    /// A manifest carrying no `format_version` had an artifact built for an
    /// operating system only [`TARGET_OS_FORMAT_VERSION`] can name.
    #[error(
        "manifest carries no `format_version` yet artifact `{archive_path}` is built for {target_os}"
    )]
    BaselineWithTargetOs {
        /// `archive_path` of the offending artifact.
        archive_path: String,
        /// The operating system the artifact names.
        target_os: TargetOs,
    },
    /// A manifest below [`TARGET_OS_FORMAT_VERSION`] had an artifact built for
    /// an operating system other than Linux.
    #[error(
        "artifact `{archive_path}` is built for {target_os}, which manifest format version {format_version} cannot carry"
    )]
    TargetOsBeforeFormat {
        /// `archive_path` of the offending artifact.
        archive_path: String,
        /// The operating system the artifact names.
        target_os: TargetOs,
        /// The manifest's `format_version`.
        format_version: u32,
    },
    /// A manifest below [`CONTENT_FREE_RELOAD_FORMAT_VERSION`] had an artifact
    /// whose registration declares a `restart` or `none` reload.
    #[error(
        "artifact `{archive_path}` declares a `{reload}` reload, which manifest format version {format_version} cannot carry"
    )]
    ReloadBeforeFormat {
        /// `archive_path` of the offending artifact.
        archive_path: String,
        /// The reload's manifest spelling, `restart` or `none`.
        reload: &'static str,
        /// The manifest's `format_version`.
        format_version: u32,
    },
    /// An artifact that is not a container image carried an `image` key,
    /// whatever its value.
    #[error("artifact `{archive_path}` of kind {kind:?} carries an `image`")]
    ImageOnNonImageArtifact {
        /// `archive_path` of the offending artifact.
        archive_path: String,
        /// The artifact's kind.
        kind: ArtifactKind,
    },
    /// A container image artifact of a manifest at
    /// [`IMAGE_DECLARATION_FORMAT_VERSION`] or later carried no `image`, or an
    /// explicit `null` one.
    #[error("container image artifact `{0}` carries no image declaration")]
    MissingImageDeclaration(String),
    /// An artifact's `image` did not decode as an [`ImageDeclaration`]: a
    /// missing or unknown field, an unknown enum value, a mixed provenance
    /// arm, or a value of the wrong type.
    #[error("artifact `{archive_path}` has an undecodable image declaration")]
    ImageDecode {
        /// `archive_path` of the offending artifact.
        archive_path: String,
        /// The underlying decode failure.
        #[source]
        source: serde_json::Error,
    },
    /// An artifact's [`ImageDeclaration`] decoded and violates a syntax rule.
    #[error("artifact `{archive_path}` declares an invalid image")]
    InvalidImageDeclaration {
        /// `archive_path` of the offending artifact.
        archive_path: String,
        /// The rule that was violated.
        #[source]
        source: ImageDeclarationError,
    },
}

/// Reports whether `value` is a valid artifact build identifier: exactly
/// [`GIT_COMMIT_HEX_LEN`] or exactly [`IMAGE_DIGEST_HEX_LEN`] lowercase-hex
/// characters.
///
/// Both shapes are path-safe canonical identifiers, which is what lets
/// `(package-id, version, commit)` serve as a module-store key and a
/// withdrawn-build key. Every other length is rejected, so an abbreviation such
/// as `abc1234` is not a valid `commit` anywhere in the ecosystem; uppercase hex
/// is rejected too, so one build has exactly one identifier.
///
/// A producer legitimately accepts only one of the two widths per artifact and
/// narrows using the two constants rather than restating the literals. An
/// artifact built from a clone is always the git width. The digest width is the
/// legacy way of naming a third-party image by its digest; in a component
/// package at [`IMAGE_DECLARATION_FORMAT_VERSION`] or later a dependency image
/// instead carries the consumer build's git-width commit, with its origin in
/// the image declaration's provenance. This validator is not narrowed for
/// that: it still admits both widths on every artifact.
#[must_use]
pub fn is_valid_commit(value: &str) -> bool {
    if value.len() != GIT_COMMIT_HEX_LEN && value.len() != IMAGE_DIGEST_HEX_LEN {
        return false;
    }
    value
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Reports whether `path` is a safe, canonical relative archive path: it is
/// relative and made up solely of plain name segments — no empty, `.`, or `..`
/// segment, and no OS-absolute or platform-prefix root.
///
/// The reader applies the same rule to untrusted tar members on extraction, so
/// enforcing it here keeps a validated [`PayloadManifest`] free of paths that
/// could escape an extraction root. Rejecting `.` segments additionally keeps
/// the manifest path byte-identical to the archive member the tar writer
/// stores: the `tar` crate normalizes `.` segments away, so a path like
/// `./bin/roxyd` (or `bin/./roxyd`) would be recorded in the manifest yet
/// stored as `bin/roxyd`, breaking the deterministic manifest-to-member
/// mapping. The raw `/`-separated segments are inspected directly rather than
/// [`Path::components`], which itself normalizes interior `.` away.
#[must_use]
pub fn is_safe_archive_path(path: &str) -> bool {
    // Reject OS-absolute paths and platform prefixes (e.g. a Windows drive or
    // UNC root) that a segment scan alone would miss.
    if Path::new(path).components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return false;
    }
    path.split('/')
        .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

/// Wire codec for the `trust_set` field: standard-alphabet base64 with padding,
/// over the opaque signed generation container bytes.
///
/// The engine is the one [`crate::roxyd_trust`] already uses, so the crate
/// carries exactly one base64 convention and no new dependency.
mod trust_set_codec {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::Serializer;

    use super::ManifestError;

    // `serialize_with` hands the field by reference, so `&Option<Vec<u8>>` is
    // the signature serde dictates rather than one this crate chose.
    #[allow(clippy::ref_option)]
    pub(super) fn serialize<S: Serializer>(
        value: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_str(&STANDARD.encode(bytes)),
            // Unreachable through `PayloadManifest`, which skips the field when
            // it is `None`; kept total so the codec cannot be a second door.
            None => serializer.serialize_none(),
        }
    }

    /// Decodes the wire string into the container bytes.
    ///
    /// The wire form is decoded here rather than in a `Deserialize` impl so an
    /// undecodable value surfaces as a [`ManifestError`] variant of its own
    /// rather than a generic serde error.
    pub(super) fn decode(value: Option<&str>) -> Result<Option<Vec<u8>>, ManifestError> {
        value
            .map(|encoded| {
                STANDARD
                    .decode(encoded)
                    .map_err(ManifestError::TrustSetNotBase64)
            })
            .transpose()
    }
}

/// The whole payload trailer manifest: the schema version, the pin-set digest
/// the payload was built from, whether the producer recorded it as a release
/// build (`release_build`), the release-signing trust-set generation the
/// installer seeds from, the ordered archive member list, plus an ordered list
/// of artifacts.
///
/// `release_build` is written only when it is true, so an unmarked manifest
/// serializes exactly as it did before the field existed; see
/// [`PayloadManifest::is_release_build`] for what the record means.
///
/// Constructed through [`PayloadManifest::new`], which enforces the manifest
/// invariants (non-empty dispositions, unique `archive_path`, a valid `commit`
/// per artifact). Deserialization runs the same validation, so a manifest read
/// back from JSON is always valid.
///
/// This is the one validated type that models `archive_members`, and it models
/// it as an `Option` so the pre-versioned baseline shape — the only shape that
/// carries no list — remains expressible. Nothing downstream re-models it: a
/// second optional member list is a second place that could disagree about what
/// absence means.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawManifest")]
pub struct PayloadManifest {
    #[serde(skip_serializing_if = "Option::is_none")]
    format_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pinset: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    release_build: bool,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "trust_set_codec::serialize"
    )]
    trust_set: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_members: Option<Vec<ArchiveMember>>,
    artifacts: Vec<PayloadArtifact>,
}

/// Unvalidated wire form used only as the deserialization source.
///
/// `pinset` is `#[serde(default)]` rather than required, and no
/// `deny_unknown_fields` is set, so the two directions of format skew both read
/// cleanly: a payload published before the stamp existed still parses (its
/// absence is reported by `verify-manifest` as an actionable mismatch, not a
/// serde error, and the install path — which shares this parsing — is unaffected),
/// and a reader predating the field ignores it.
///
/// `format_version` is `#[serde(default)]` here so the raw form can express its
/// absence, but [`TryFrom<RawManifest>`] rejects that absence unconditionally: a
/// `Deserialize` impl cannot see the container footer, so it cannot evaluate the
/// baseline conjunction and must not become a laxer second door into the
/// baseline shape. The only door is [`PayloadManifest::parse`].
///
/// `trust_set` is carried as its wire string rather than decoded bytes so an
/// undecodable value is reported as a [`ManifestError`], not a serde error.
///
/// `archive_members` is `#[serde(default)]` for the same reason
/// `format_version` is: the unvalidated wire form has to be able to *see* the
/// key's absence in order to reject it. That is not a second validated type
/// modelling the field — validation happens in `from_parts`, where an absent
/// list on a versioned manifest is [`ManifestError::MissingArchiveMembers`].
///
/// `release_build` is `#[serde(default)]` for the same skew reason as
/// `pinset`: an absent key reads as `false`, a test build, and a reader
/// predating the field ignores it. It is not a term of the pre-versioned
/// baseline conjunction. A value that is not a JSON boolean fails the typed
/// decode like any other mistyped field.
#[derive(Deserialize)]
struct RawManifest {
    #[serde(default)]
    format_version: Option<u32>,
    #[serde(default)]
    pinset: Option<String>,
    #[serde(default)]
    release_build: bool,
    #[serde(default)]
    trust_set: Option<String>,
    #[serde(default)]
    archive_members: Option<Vec<ArchiveMember>>,
    artifacts: Vec<RawArtifact>,
}

/// Unvalidated wire form of one artifact, used only as a deserialization
/// source.
///
/// Identical to [`PayloadArtifact`] in every field but `image`, which is held
/// as the raw JSON value together with whether the key was present at all.
/// `Option<ImageDeclaration>` would read an absent key and an explicit `null`
/// alike, and would decode the declaration here, ahead of the artifact's other
/// checks; this form lets `from_parts` refuse the key by presence and decode
/// it at the one point the validation order places it.
#[derive(Deserialize)]
struct RawArtifact {
    component: String,
    version: String,
    #[serde(default)]
    commit: Option<String>,
    target_arch: TargetArch,
    #[serde(default = "linux_target_os")]
    target_os: TargetOs,
    kind: ArtifactKind,
    dispositions: BTreeSet<Disposition>,
    archive_path: String,
    sha256: String,
    #[serde(default)]
    spec: Option<ModuleSpec>,
    #[serde(default, deserialize_with = "present_value")]
    image: Option<serde_json::Value>,
}

/// Reads a key that is present, `null` included, as `Some`; an absent key
/// falls to the field's `default` of `None`.
fn present_value<'de, D>(deserializer: D) -> Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    serde_json::Value::deserialize(deserializer).map(Some)
}

/// Where an artifact's image declaration comes from on its way into
/// `from_parts`.
enum ImageSource {
    /// No `image` key on the wire, or `None` on a producer's artifact.
    Absent,
    /// An `image` key on the wire, not yet decoded; `null` included.
    Wire(serde_json::Value),
    /// A producer's typed declaration, validated without being serialized.
    Typed(Box<ImageDeclaration>),
}

impl RawArtifact {
    /// Splits the wire form into the typed artifact, still without its
    /// declaration, and the raw `image` it carried.
    fn into_parts(self) -> (PayloadArtifact, ImageSource) {
        let image = self.image.map_or(ImageSource::Absent, ImageSource::Wire);
        (
            PayloadArtifact {
                component: self.component,
                version: self.version,
                commit: self.commit,
                target_arch: self.target_arch,
                target_os: self.target_os,
                kind: self.kind,
                dispositions: self.dispositions,
                archive_path: self.archive_path,
                sha256: self.sha256,
                spec: self.spec,
                image: None,
            },
            image,
        )
    }
}

/// Splits producer artifacts into the form `from_parts` validates, taking each
/// typed declaration out so it is validated in the artifact's place in the
/// order.
fn typed_parts(artifacts: Vec<PayloadArtifact>) -> Vec<(PayloadArtifact, ImageSource)> {
    artifacts
        .into_iter()
        .map(|mut artifact| {
            let image = artifact.image.take().map_or(ImageSource::Absent, |image| {
                ImageSource::Typed(Box::new(image))
            });
            (artifact, image)
        })
        .collect()
}

fn raw_parts(artifacts: Vec<RawArtifact>) -> Vec<(PayloadArtifact, ImageSource)> {
    artifacts.into_iter().map(RawArtifact::into_parts).collect()
}

/// Refuses an artifact built for an operating system its manifest's
/// `format_version` cannot name, right after the artifact's `commit` checks in
/// `from_parts`.
///
/// Only [`TargetOs::Macos`] is ever refused: [`TargetOs::Linux`] is what an
/// absent key reads as, which every version and the pre-versioned baseline can
/// express.
fn check_target_os_format(
    artifact: &PayloadArtifact,
    format_version: Option<u32>,
) -> Result<(), ManifestError> {
    if artifact.target_os == TargetOs::Linux {
        return Ok(());
    }
    match format_version {
        None => Err(ManifestError::BaselineWithTargetOs {
            archive_path: artifact.archive_path.clone(),
            target_os: artifact.target_os,
        }),
        Some(format_version) if format_version < TARGET_OS_FORMAT_VERSION => {
            Err(ManifestError::TargetOsBeforeFormat {
                archive_path: artifact.archive_path.clone(),
                target_os: artifact.target_os,
                format_version,
            })
        }
        Some(_) => Ok(()),
    }
}

/// Refuses launchd below its format gate before checking the OS pairing.
fn check_launchd_format(
    spec: &ModuleSpec,
    format_version: Option<u32>,
    archive_path: &str,
) -> Result<(), ManifestError> {
    if let Some(format_version) = format_version
        && format_version < LAUNCHD_FORMAT_VERSION
        && spec.launchd.is_some()
    {
        return Err(ManifestError::LaunchdBeforeFormat {
            archive_path: archive_path.to_string(),
            format_version,
        });
    }
    Ok(())
}

/// Refuses a spec declaring content its manifest's `format_version` is
/// stamped below, right after the spec validator in `from_parts`: non-empty
/// supplementary groups, then non-empty privilege profiles, then a
/// content-free reload.
fn check_spec_format(
    spec: &ModuleSpec,
    format_version: Option<u32>,
    archive_path: &str,
) -> Result<(), ManifestError> {
    let Some(format_version) = format_version else {
        return Ok(());
    };
    if let Some(unit) = spec.unit.as_ref() {
        if format_version < SUPPLEMENTARY_GROUPS_FORMAT_VERSION
            && !unit.supplementary_groups.is_empty()
        {
            return Err(ManifestError::SupplementaryGroupsBeforeFormat {
                archive_path: archive_path.to_string(),
                format_version,
            });
        }
        if format_version < PRIVILEGE_PROFILES_FORMAT_VERSION && !unit.privilege_profiles.is_empty()
        {
            return Err(ManifestError::PrivilegeProfilesBeforeFormat {
                archive_path: archive_path.to_string(),
                format_version,
            });
        }
    }
    if format_version < CONTENT_FREE_RELOAD_FORMAT_VERSION {
        let reload = match spec.registration.reload {
            ReloadSpec::Restart => Some("restart"),
            ReloadSpec::None => Some("none"),
            ReloadSpec::Sighup { .. } | ReloadSpec::DockerSighup { .. } => None,
        };
        if let Some(reload) = reload {
            return Err(ManifestError::ReloadBeforeFormat {
                archive_path: archive_path.to_string(),
                reload,
                format_version,
            });
        }
    }
    Ok(())
}

/// Resolves an artifact's image declaration at the end of that artifact's
/// checks in `from_parts`.
///
/// Format, kind and key presence are decided first, from the key alone; only
/// a declaration the manifest is allowed to carry is then decoded and
/// validated.
fn resolve_image(
    format_version: Option<u32>,
    artifact: &PayloadArtifact,
    source: ImageSource,
) -> Result<Option<ImageDeclaration>, ManifestError> {
    let present = !matches!(source, ImageSource::Absent);
    let Some(format_version) = format_version else {
        return if present {
            Err(ManifestError::BaselineWithImage(
                artifact.archive_path.clone(),
            ))
        } else {
            Ok(None)
        };
    };
    if format_version < IMAGE_DECLARATION_FORMAT_VERSION {
        return if present {
            Err(ManifestError::ImageBeforeDeclarationFormat {
                archive_path: artifact.archive_path.clone(),
                format_version,
            })
        } else {
            Ok(None)
        };
    }
    if artifact.kind != ArtifactKind::ContainerImage {
        return if present {
            Err(ManifestError::ImageOnNonImageArtifact {
                archive_path: artifact.archive_path.clone(),
                kind: artifact.kind,
            })
        } else {
            Ok(None)
        };
    }
    let declaration = match source {
        ImageSource::Absent | ImageSource::Wire(serde_json::Value::Null) => {
            return Err(ManifestError::MissingImageDeclaration(
                artifact.archive_path.clone(),
            ));
        }
        ImageSource::Wire(value) => decode_declaration(&artifact.archive_path, value)?,
        ImageSource::Typed(declaration) => *declaration,
    };
    declaration
        .validate()
        .map_err(|source| ManifestError::InvalidImageDeclaration {
            archive_path: artifact.archive_path.clone(),
            source,
        })?;
    Ok(Some(declaration))
}

/// Decodes a wire `image` value.
///
/// A `schema` other than the one this build reads is reported as such before
/// the typed decode, so a future declaration whose fields this build does not
/// know is refused for its schema rather than for its first unknown field.
fn decode_declaration(
    archive_path: &str,
    value: serde_json::Value,
) -> Result<ImageDeclaration, ManifestError> {
    if let Some(found) = value.get("schema").and_then(serde_json::Value::as_u64)
        && found != u64::from(crate::image::IMAGE_DECLARATION_SCHEMA)
    {
        return Err(ManifestError::InvalidImageDeclaration {
            archive_path: archive_path.to_string(),
            source: ImageDeclarationError::UnsupportedSchema { found },
        });
    }
    serde_json::from_value(value).map_err(|source| ManifestError::ImageDecode {
        archive_path: archive_path.to_string(),
        source,
    })
}

impl TryFrom<RawManifest> for PayloadManifest {
    type Error = ManifestError;

    fn try_from(raw: RawManifest) -> Result<Self, Self::Error> {
        let format_version = raw
            .format_version
            .ok_or(ManifestError::MissingFormatVersion)?;
        let trust_set = trust_set_codec::decode(raw.trust_set.as_deref())?;
        Self::from_parts(
            Some(format_version),
            raw.pinset,
            raw.release_build,
            raw.archive_members,
            raw_parts(raw.artifacts),
            trust_set,
        )
    }
}

/// Reads `format_version` off the stage-1 generic document.
///
/// A missing key and an explicit `null` both read as absent, matching how the
/// typed decode treats them, so the two stages cannot disagree about which
/// manifests are unversioned. This is the opposite reading from the presence-only
/// fingerprint terms in [`artifact_with_key`] and [`has_trust_set`], and it is
/// the safe direction for each: null-as-absent here routes the manifest *into*
/// the strict baseline conjunction, where null-as-absent would have widened it.
fn read_format_version(document: &serde_json::Value) -> Result<Option<u32>, ManifestError> {
    match document.get("format_version") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .and_then(|found| u32::try_from(found).ok())
            .map(Some)
            .ok_or(ManifestError::MalformedFormatVersion),
    }
}

/// Reads the `format_version` a manifest block declares, running **stage one**
/// of [`PayloadManifest::parse`] and nothing else.
///
/// A verifier has to decide the version question before the body is decoded and
/// before it applies a floor of its own, which is a decision the two-stage parse
/// makes internally and reports only as a rejection. This exposes the same
/// stage-one reading rather than letting a second caller decode the document its
/// own way: an explicit `null` reads as absent here exactly as it does there, so
/// the two cannot disagree about which manifests are unversioned.
///
/// # Errors
///
/// Returns [`ManifestError::Decode`] when the block is not decodable JSON, and
/// [`ManifestError::MalformedFormatVersion`] when the key is present but is not
/// a `u32`.
pub(crate) fn parse_format_version(manifest_bytes: &[u8]) -> Result<Option<u32>, ManifestError> {
    let document: serde_json::Value =
        serde_json::from_slice(manifest_bytes).map_err(ManifestError::Decode)?;
    read_format_version(&document)
}

/// Returns the `archive_path` of the first artifact in the stage-1 document
/// carrying `key`, or its index when that entry has no string `archive_path`.
///
/// Only the presence of the key is read, never its value: an explicit
/// `"commit": null` or `"spec": null` counts as carrying it. The baseline terms
/// do not ask what an artifact declares, they ask whether the document was
/// written by a producer that knew about the schema bump — and every field of
/// that bump is `skip_serializing_if = "Option::is_none"`, so a pre-bump
/// producer could not have emitted the key in any form. The key itself is the
/// fingerprint. This is why the stage-2 decode still reads a `null` value as
/// absence and the two are not in conflict: they answer different questions.
fn artifact_with_key(document: &serde_json::Value, key: &str) -> Option<String> {
    let artifacts = document.get("artifacts")?.as_array()?;
    artifacts.iter().enumerate().find_map(|(index, artifact)| {
        artifact.get(key)?;
        Some(
            artifact
                .get("archive_path")
                .and_then(serde_json::Value::as_str)
                .map_or_else(|| format!("#{index}"), str::to_string),
        )
    })
}

/// Returns the `archive_path` of the first artifact carrying a `commit`.
fn artifact_with_commit(document: &serde_json::Value) -> Option<String> {
    artifact_with_key(document, "commit")
}

/// Returns the `archive_path` of the first artifact carrying a `spec`.
///
/// `spec` lands in the same schema bump as `commit` and `trust_set`, so it is a
/// term of the baseline conjunction on exactly the same grounds and reads
/// presence only, through the same helper.
fn artifact_with_spec(document: &serde_json::Value) -> Option<String> {
    artifact_with_key(document, "spec")
}

/// Reports whether the stage-1 `document` carries a `trust_set`. Presence only,
/// on the same grounds as [`artifact_with_key`], so all four fingerprint terms
/// of the conjunction read the document the same way.
fn has_trust_set(document: &serde_json::Value) -> bool {
    document.get("trust_set").is_some()
}

/// Reports whether the stage-1 `document` carries an `archive_members`, read
/// exactly as [`has_trust_set`] reads its key: presence alone, an explicit
/// `null` counting as carrying it.
fn has_archive_members(document: &serde_json::Value) -> bool {
    document.get("archive_members").is_some()
}

/// Reports whether a manifest is the pre-existing, pre-versioned baseline: it
/// carries no `format_version`, no artifact `commit`, no `trust_set`, no
/// artifact `spec` and no `archive_members`, and it sits in a container whose
/// footer version is [`LEGACY_UNVERSIONED_FOOTER_VERSION`].
///
/// The core payloads already published as release assets were assembled before
/// any of those fields existed, and a required CI preflight reads exactly
/// those assets, so they have to keep opening. The allowance is a conjunction
/// rather than "any manifest missing `format_version`" precisely so it cannot
/// widen: every field of a schema bump lands together, so a manifest carrying
/// one of them without `format_version` was never written by a producer and is
/// corrupt or hand-edited. `spec` is a term for that reason and for one more:
/// without it, a hand-edited manifest could hand a root daemon an instruction
/// set that bypassed the version gate entirely. `archive_members` is a term for
/// that reason and for one more too: an unversioned manifest carrying a member
/// list would otherwise reach the path where the member-list check is skipped,
/// leaving the list either honoured or dropped depending on how the parse
/// happens to be written.
///
/// Note the asymmetry this does *not* create: a `trust_set` on a current-format
/// manifest is normal, and its absence is normal on every manifest — only its
/// presence *without* `format_version` is a rejection.
///
/// **Removal condition**: this predicate, [`LEGACY_UNVERSIONED_FOOTER_VERSION`]
/// and the `Option` on `format_version` and `PayloadArtifact::commit` all go
/// away once every published payload a supported release can be asked to read
/// has been rebuilt at [`MANIFEST_FORMAT_VERSION`] or later.
fn is_pre_versioned_baseline(footer_version: u8, document: &serde_json::Value) -> bool {
    document
        .get("format_version")
        .is_none_or(serde_json::Value::is_null)
        && footer_version == LEGACY_UNVERSIONED_FOOTER_VERSION
        && artifact_with_commit(document).is_none()
        && !has_trust_set(document)
        && artifact_with_spec(document).is_none()
        && !has_archive_members(document)
}

/// Names which field made an unversioned manifest fail the baseline
/// conjunction, so a hand-edited manifest is actionable rather than reported as
/// a bare missing `format_version`.
fn non_baseline_reason(document: &serde_json::Value) -> ManifestError {
    if let Some(archive_path) = artifact_with_commit(document) {
        ManifestError::BaselineWithCommit(archive_path)
    } else if has_trust_set(document) {
        ManifestError::BaselineWithTrustSet
    } else if let Some(archive_path) = artifact_with_spec(document) {
        ManifestError::BaselineWithSpec(archive_path)
    } else if has_archive_members(document) {
        ManifestError::BaselineWithArchiveMembers
    } else {
        ManifestError::MissingFormatVersion
    }
}

impl PayloadManifest {
    /// Creates a manifest at [`MANIFEST_FORMAT_VERSION`], rejecting an empty
    /// disposition set, a duplicate `archive_path`, or an artifact with a
    /// missing or malformed `commit`.
    ///
    /// `pinset` is the `bootler.pinset.v1` digest of the recipe the payload was
    /// assembled from; `None` records a payload built before the stamp existed.
    ///
    /// This is the *producer* constructor: it stamps the format version itself
    /// rather than taking one, so no call site chooses a version, and it cannot
    /// express a pre-versioned baseline manifest. The trust-set generation is
    /// attached afterwards through [`PayloadManifest::with_trust_set`].
    ///
    /// `archive_members` is an ordinary required parameter, and it is required
    /// because every constructor routes through the one validation point, where
    /// a versioned manifest carrying no member list is refused — a constructor
    /// that could not be given one could never return a valid manifest. A
    /// hand-assembled manifest is paired with no archive, so a list it carries
    /// misdescribes nothing; a list becomes a claim about real bytes only when
    /// an archive is written, and
    /// [`append_trailer`](crate::payload::append_trailer) derives its own there
    /// rather than accepting one.
    ///
    /// # Errors
    ///
    /// Returns [`ManifestError`] when an artifact carries no dispositions, uses
    /// an unsafe `archive_path`, shares an `archive_path` with another artifact,
    /// carries no valid `commit`, uses a non-native-binary kind on macOS
    /// ([`ManifestError::InvalidSpec`]), declares a [`ModuleSpec`] that violates
    /// a spec rule, is a container image without a valid [`ImageDeclaration`]
    /// ([`ManifestError::MissingImageDeclaration`],
    /// [`ManifestError::InvalidImageDeclaration`]), or is any other kind and
    /// carries one ([`ManifestError::ImageOnNonImageArtifact`]). The checks run
    /// per artifact, in that order, exactly as the read side runs them.
    pub fn new(
        pinset: Option<String>,
        archive_members: Vec<ArchiveMember>,
        artifacts: Vec<PayloadArtifact>,
    ) -> Result<Self, ManifestError> {
        Self::from_parts(
            Some(MANIFEST_FORMAT_VERSION),
            pinset,
            false,
            Some(archive_members),
            typed_parts(artifacts),
            None,
        )
    }

    /// Attaches the signed trust-set generation container `generation` carries,
    /// returning the manifest.
    ///
    /// The bytes are stored verbatim and opaquely: this crate checks only that
    /// they are non-empty (and, on the read side, that they decoded as base64).
    /// It does not open the container, check its signature, parse the document,
    /// or read its `epoch` — that is the shared verifier's and the seeding
    /// path's work.
    ///
    /// This is the only way to attach a value, so the producer path runs the
    /// same rejection as the read path.
    ///
    /// It takes no member-list parameter: it consumes a manifest that already
    /// carries a list and forwards that field unchanged, exactly as it forwards
    /// `format_version`, `pinset`, the release-build mark and `artifacts`. A
    /// parameter here would let a caller replace the list an already-validated
    /// manifest holds.
    ///
    /// # Errors
    ///
    /// Returns [`ManifestError::EmptyTrustSet`] when `generation` is empty, or
    /// [`ManifestError::BaselineWithTrustSet`] when applied to a manifest read
    /// off the pre-versioned baseline path.
    pub fn with_trust_set(self, generation: &[u8]) -> Result<Self, ManifestError> {
        Self::from_parts(
            self.format_version,
            self.pinset,
            self.release_build,
            self.archive_members,
            typed_parts(self.artifacts),
            Some(generation.to_vec()),
        )
    }

    /// Marks the manifest as a release build, returning it.
    ///
    /// The producer that builds the component decides whether a build is a
    /// release build; this records its answer and validates nothing, since
    /// the mark has no invariant. Calling it again changes nothing, and there
    /// is no way to clear the mark: a producer that does not mark a build
    /// simply does not call it. It commutes with
    /// [`PayloadManifest::with_trust_set`]. See
    /// [`PayloadManifest::is_release_build`] for what the record means.
    #[must_use]
    pub fn with_release_build(mut self) -> Self {
        self.release_build = true;
        self
    }

    /// Reads a manifest block that sits in a container whose footer declared
    /// `footer_version`.
    ///
    /// This is a two-stage parse, and that is the contract rather than an
    /// implementation detail. **Stage 1** decodes the block into a permissive
    /// generic document and reads `format_version`; when it is present the range
    /// decision is made from that value alone, before any other key is inspected
    /// and before the typed decode, so a future manifest whose *body* this build
    /// cannot make sense of is refused for its version rather than as a generic
    /// decode error. When it is absent there is no version to gate, and stage 1
    /// additionally reads the presence flags
    /// `is_pre_versioned_baseline` takes — whether any artifact carries a
    /// `commit` or a `spec`, and whether a `trust_set` or an `archive_members`
    /// is present — which is the one
    /// sanctioned exception to the version-gate rule. **Stage 2** decodes the
    /// typed manifest, and only once a decision has been made.
    ///
    /// This is the only door in the crate that can return a manifest whose
    /// [`PayloadManifest::format_version`] or
    /// [`PayloadManifest::archive_members`] is `None`.
    ///
    /// # Errors
    ///
    /// Returns [`ManifestError::Decode`] when the block is not decodable JSON or
    /// its body does not match the shape this build expects,
    /// [`ManifestError::UnsupportedManifestFormat`] when `format_version` falls
    /// outside [`MIN_MANIFEST_FORMAT_VERSION`]`..=`[`MAX_MANIFEST_FORMAT_VERSION`],
    /// [`ManifestError::MissingFormatVersion`],
    /// [`ManifestError::BaselineWithCommit`],
    /// [`ManifestError::BaselineWithSpec`],
    /// [`ManifestError::BaselineWithTrustSet`] or
    /// [`ManifestError::BaselineWithArchiveMembers`] when an unversioned
    /// manifest is not the baseline shape,
    /// [`ManifestError::MissingArchiveMembers`] when a manifest carries a
    /// `format_version` but binds no member list,
    /// [`ManifestError::BaselineWithImage`] or
    /// [`ManifestError::ImageBeforeDeclarationFormat`] when an artifact of a
    /// manifest below [`IMAGE_DECLARATION_FORMAT_VERSION`] carries an `image`
    /// key, [`ManifestError::ImageDecode`] when a declaration does not decode,
    /// [`ManifestError::SupplementaryGroupsBeforeFormat`] when a unit of a
    /// manifest below [`SUPPLEMENTARY_GROUPS_FORMAT_VERSION`] declares
    /// supplementary groups,
    /// [`ManifestError::PrivilegeProfilesBeforeFormat`] when a unit of a
    /// manifest below [`PRIVILEGE_PROFILES_FORMAT_VERSION`] declares privilege
    /// profiles, [`ManifestError::TargetOsBeforeFormat`] or
    /// [`ManifestError::BaselineWithTargetOs`] when an artifact of a manifest
    /// below [`TARGET_OS_FORMAT_VERSION`], or of an unversioned one, is built
    /// for macOS, [`ManifestError::LaunchdBeforeFormat`] when a spec in a
    /// manifest below [`LAUNCHD_FORMAT_VERSION`] declares launchd,
    /// [`ManifestError::ReloadBeforeFormat`] when a registration in a
    /// manifest below [`CONTENT_FREE_RELOAD_FORMAT_VERSION`] declares a
    /// `restart` or `none` reload, or any validation error
    /// [`PayloadManifest::new`] raises.
    ///
    /// The `image` key is not a term of the baseline conjunction: stage 1 is
    /// unchanged by it, and an unversioned manifest carrying one is refused at
    /// the same per-artifact point every image rule is decided, after that
    /// artifact's other checks. Neither is the `target_os` key: an absent key
    /// and `linux` read alike, and `macos` on an unversioned manifest is
    /// refused at the per-artifact point the version gate runs at.
    ///
    /// [`ManifestError::MissingArchiveMembers`] is not among the errors that
    /// closing catch-all covers: [`PayloadManifest::new`] takes its member list
    /// as a required non-`Option` parameter, so it can never be handed the
    /// shape that refusal rejects. Both halves of the field's rule are raised
    /// on the read side instead — a versioned manifest binding no list here and
    /// in the derived `Deserialize`, both of which validate through the same
    /// place, and a baseline one binding a list only here, since `Deserialize`
    /// refuses an absent `format_version` before any baseline check.
    pub fn parse(manifest_bytes: &[u8], footer_version: u8) -> Result<Self, ManifestError> {
        let document: serde_json::Value =
            serde_json::from_slice(manifest_bytes).map_err(ManifestError::Decode)?;

        let format_version = read_format_version(&document)?;
        if let Some(found) = format_version {
            // The range decision is made from this value alone, before any
            // other key is inspected and before the typed decode.
            if !(MIN_MANIFEST_FORMAT_VERSION..=MAX_MANIFEST_FORMAT_VERSION).contains(&found) {
                return Err(ManifestError::UnsupportedManifestFormat {
                    found,
                    min: MIN_MANIFEST_FORMAT_VERSION,
                    max: MAX_MANIFEST_FORMAT_VERSION,
                });
            }
        } else if !is_pre_versioned_baseline(footer_version, &document) {
            // Only on the absent-`format_version` path does stage 1 read the
            // extra presence flags the baseline predicate takes.
            return Err(non_baseline_reason(&document));
        }

        let raw: RawManifest = serde_json::from_value(document).map_err(ManifestError::Decode)?;
        let trust_set = trust_set_codec::decode(raw.trust_set.as_deref())?;
        Self::from_parts(
            format_version,
            raw.pinset,
            raw.release_build,
            raw.archive_members,
            raw_parts(raw.artifacts),
            trust_set,
        )
    }

    /// Validates and assembles a manifest from its parts.
    ///
    /// Private on purpose: it is the one place the invariants live, and every
    /// public constructor — the producer [`PayloadManifest::new`], the builder
    /// [`PayloadManifest::with_trust_set`], the read-side
    /// [`PayloadManifest::parse`], and the derived `Deserialize` — routes
    /// through it, so none of them can validate differently from another.
    fn from_parts(
        format_version: Option<u32>,
        pinset: Option<String>,
        release_build: bool,
        archive_members: Option<Vec<ArchiveMember>>,
        artifacts: Vec<(PayloadArtifact, ImageSource)>,
        trust_set: Option<Vec<u8>>,
    ) -> Result<Self, ManifestError> {
        if let Some(found) = format_version
            && !(MIN_MANIFEST_FORMAT_VERSION..=MAX_MANIFEST_FORMAT_VERSION).contains(&found)
        {
            return Err(ManifestError::UnsupportedManifestFormat {
                found,
                min: MIN_MANIFEST_FORMAT_VERSION,
                max: MAX_MANIFEST_FORMAT_VERSION,
            });
        }

        // The same conditional shape `MissingCommit` is raised under, so the
        // two doors that reach this point — `TryFrom<RawManifest>`, which
        // cannot see the container footer, and `PayloadManifest::parse` — are
        // equally strict with one implementation. `None` therefore means the
        // pre-existing-baseline path and nothing else.
        match (&archive_members, format_version) {
            (None, Some(_)) => return Err(ManifestError::MissingArchiveMembers),
            (Some(_), None) => return Err(ManifestError::BaselineWithArchiveMembers),
            _ => {}
        }

        let mut seen = BTreeSet::new();
        let mut validated = Vec::with_capacity(artifacts.len());
        for (mut artifact, image) in artifacts {
            if artifact.dispositions.is_empty() {
                return Err(ManifestError::EmptyDispositions(
                    artifact.archive_path.clone(),
                ));
            }
            if !is_safe_archive_path(&artifact.archive_path) {
                return Err(ManifestError::UnsafeArchivePath(
                    artifact.archive_path.clone(),
                ));
            }
            if !seen.insert(artifact.archive_path.clone()) {
                return Err(ManifestError::DuplicateArchivePath(
                    artifact.archive_path.clone(),
                ));
            }
            match (artifact.commit.as_deref(), format_version) {
                (Some(commit), Some(_)) if !is_valid_commit(commit) => {
                    return Err(ManifestError::InvalidCommit {
                        archive_path: artifact.archive_path.clone(),
                        commit: commit.to_string(),
                    });
                }
                (None, Some(_)) => {
                    return Err(ManifestError::MissingCommit(artifact.archive_path.clone()));
                }
                (Some(_), None) => {
                    return Err(ManifestError::BaselineWithCommit(
                        artifact.archive_path.clone(),
                    ));
                }
                _ => {}
            }
            check_target_os_format(&artifact, format_version)?;
            if artifact.target_os == TargetOs::Macos && artifact.kind != ArtifactKind::NativeBinary
            {
                return Err(ManifestError::InvalidSpec {
                    archive_path: artifact.archive_path.clone(),
                    source: ModuleSpecError::UnsupportedKindOnMacos(artifact.kind),
                });
            }
            if let Some(spec) = &artifact.spec {
                if format_version.is_none() {
                    return Err(ManifestError::BaselineWithSpec(
                        artifact.archive_path.clone(),
                    ));
                }
                check_launchd_format(spec, format_version, &artifact.archive_path)?;
                crate::module_spec::validate_for_os(
                    spec,
                    &artifact.component,
                    artifact.kind,
                    artifact.target_os,
                )
                .map_err(|source| ManifestError::InvalidSpec {
                    archive_path: artifact.archive_path.clone(),
                    source,
                })?;
                check_spec_format(spec, format_version, &artifact.archive_path)?;
            }
            // Last of this artifact's checks, and before the next artifact's
            // first: an earlier artifact's fault or an earlier check on this
            // one wins over the image, and the image wins over anything later.
            artifact.image = resolve_image(format_version, &artifact, image)?;
            validated.push(artifact);
        }
        let artifacts = validated;

        if let Some(bytes) = &trust_set {
            if bytes.is_empty() {
                return Err(ManifestError::EmptyTrustSet);
            }
            if format_version.is_none() {
                return Err(ManifestError::BaselineWithTrustSet);
            }
        }

        Ok(Self {
            format_version,
            pinset,
            release_build,
            trust_set,
            archive_members,
            artifacts,
        })
    }

    /// Returns the manifest schema version, or `None` for a manifest read off
    /// the pre-versioned baseline path.
    ///
    /// `None` means exactly that and nothing else. A consumer that requires a
    /// version refuses it with a typed error of its own rather than defaulting
    /// it to [`MANIFEST_FORMAT_VERSION`].
    #[must_use]
    pub fn format_version(&self) -> Option<u32> {
        self.format_version
    }

    /// Returns the pin-set digest the payload was assembled from, or `None` for
    /// a payload that predates the stamp.
    #[must_use]
    pub fn pinset(&self) -> Option<&str> {
        self.pinset.as_deref()
    }

    /// Returns whether the producer recorded this manifest as a release
    /// build.
    ///
    /// `true` means the producer recorded that the build was made from the
    /// commit the component's version tag points at, the tag name being the
    /// build's version in `MAJOR.MINOR.PATCH` form. `false` — the key absent
    /// from the manifest — means a test build. This crate neither decides nor
    /// checks the record: it inspects no tag and no version form, and treats a
    /// marked manifest no differently anywhere.
    ///
    /// The record states provenance, not safety, and it is only as trustworthy
    /// as the manifest that carries it. It is meaningful only on a manifest
    /// whose package signatures verified — the one
    /// [`verify_upload`](crate::package::verify_upload) or
    /// [`verify_package`](crate::verify::verify_package) returns — and not on
    /// one read with [`PayloadManifest::parse`] or `Deserialize` alone, nor on
    /// that of a payload read with [`payload::open`](crate::payload::open) or
    /// its siblings, which parse the manifest without checking any signature.
    #[must_use]
    pub fn is_release_build(&self) -> bool {
        self.release_build
    }

    /// Returns the signed trust-set generation container the installer seeds
    /// from, or `None` when this payload carries none.
    ///
    /// The bytes are opaque to this crate. `None` means "this payload carries no
    /// generation", not "this payload is old": a payload assembled before
    /// release-ops minted a generation legitimately carries none. Whether a
    /// payload *must* carry one to seed an install is the installer's rule.
    #[must_use]
    pub fn trust_set(&self) -> Option<&[u8]> {
        self.trust_set.as_deref()
    }

    /// Returns the ordered archive member list the manifest binds, or `None`
    /// for a manifest read off the pre-versioned baseline path.
    ///
    /// What this reports is the shape the manifest was read in, never that the
    /// member-list check passed: that check compares a real archive walk
    /// against this list and lives in
    /// [`Payload::extract_to`](crate::payload::Payload::extract_to), where the
    /// bytes are.
    #[must_use]
    pub fn archive_members(&self) -> Option<&[ArchiveMember]> {
        self.archive_members.as_deref()
    }

    /// Returns the artifacts described by this manifest.
    #[must_use]
    pub fn artifacts(&self) -> &[PayloadArtifact] {
        &self.artifacts
    }

    /// Returns the artifacts built for `target`, in manifest order: those
    /// whose operating system and architecture both match it.
    ///
    /// Selection only — nothing is refused. A caller that must refuse a
    /// package carrying any other artifact verifies it with
    /// [`verify_contents_for_target`](crate::package::verify_contents_for_target).
    pub fn artifacts_for(
        &self,
        target: TargetPlatform,
    ) -> impl Iterator<Item = &PayloadArtifact> + use<'_> {
        self.artifacts
            .iter()
            .filter(move |artifact| target.matches(artifact))
    }

    /// Computes the digest of the module specs this manifest declares.
    ///
    /// It is the SHA-256 of the canonical JSON bytes of the document
    /// `{"label":"deploy-core.spec-digest.v1","specs":[…]}`, where `specs`
    /// holds one `{"archive_path": …, "component": …, "spec": …}` entry for
    /// every artifact that declares a [`ModuleSpec`], sorted by
    /// `archive_path` compared as bytes. `spec` is the spec in its manifest
    /// wire form. The bytes are written by converting the document to a
    /// [`serde_json::Value`], sorting every object's keys at every depth with
    /// [`serde_json::Value::sort_all_objects`], and writing the sorted value
    /// without whitespace. So the digest depends neither on artifact order,
    /// nor on the order in which a spec type declares its fields, nor on
    /// whether `serde_json`'s `preserve_order` feature is on in the build.
    ///
    /// Only module specs are covered. An artifact without a spec contributes
    /// nothing, and no other field of an artifact or of the manifest is
    /// included: `version` and `commit` already belong to a consumer's key,
    /// and the rest follow from the build or change on every rebuild. A
    /// manifest without any spec — a pre-versioned baseline manifest among
    /// them — therefore has the fixed digest of the document whose `specs`
    /// is empty. List order inside a spec is significant: no list is sorted
    /// or deduplicated, and only object keys are.
    ///
    /// The digest is computed on each call from [`Self::artifacts`] and is a
    /// pure function of this manifest, so it is only as trustworthy as the
    /// manifest. A consumer that keys a store or a name on it takes it from a
    /// verified package's manifest
    /// ([`VerifiedUpload::manifest`](crate::package::VerifiedUpload::manifest)
    /// or
    /// [`VerifiedContents::manifest`](crate::package::VerifiedContents::manifest)),
    /// never from one it parsed without verifying.
    ///
    /// # Stability
    ///
    /// Programs built against different releases of this crate compute this
    /// digest for the same package and must agree, so for a manifest that does
    /// not use a new spec field it does not move between releases. A change
    /// that moves it — a new spec field that is serialized at its default, or a
    /// changed key, value representation or variant wire string — is a
    /// breaking change for every consumer. It needs a new label
    /// (`deploy-core.spec-digest.v2`) and a breaking release, not a routine
    /// edit.
    ///
    /// # Panics
    ///
    /// Never in practice: the document holds no map with non-string keys and
    /// no `Serialize` implementation that can fail, so converting it to JSON
    /// cannot fail.
    #[must_use]
    pub fn spec_digest(&self) -> SpecDigest {
        let digest = Sha256::digest(self.spec_digest_bytes());
        SpecDigest(digest.into())
    }

    /// Returns the canonical bytes [`Self::spec_digest`] hashes.
    fn spec_digest_bytes(&self) -> Vec<u8> {
        let mut specs: Vec<SpecDigestEntry<'_>> = self
            .artifacts
            .iter()
            .filter_map(|artifact| {
                artifact.spec.as_ref().map(|spec| SpecDigestEntry {
                    archive_path: &artifact.archive_path,
                    component: &artifact.component,
                    spec,
                })
            })
            .collect();
        // `archive_path` is unique within a manifest, so the order is total.
        specs.sort_unstable_by(|a, b| a.archive_path.as_bytes().cmp(b.archive_path.as_bytes()));
        let document = SpecDigestDocument {
            label: SPEC_DIGEST_LABEL,
            specs,
        };
        let mut value = serde_json::to_value(&document).expect(
            "the spec digest document holds only string-keyed structs, enums, sequences, \
             strings, integers and booleans, none of which fails to serialize",
        );
        // Without `preserve_order` a `Map` is already sorted and this does
        // nothing; with it, this is what makes the bytes equal.
        value.sort_all_objects();
        serde_json::to_vec(&value).expect("writing a `serde_json::Value` cannot fail")
    }
}

/// The document whose canonical bytes [`PayloadManifest::spec_digest`]
/// hashes.
#[derive(Serialize)]
struct SpecDigestDocument<'a> {
    /// Always [`SPEC_DIGEST_LABEL`].
    label: &'static str,
    /// One entry per artifact that declares a spec, sorted by `archive_path`.
    specs: Vec<SpecDigestEntry<'a>>,
}

/// One artifact's contribution to a [`SpecDigestDocument`].
#[derive(Serialize)]
struct SpecDigestEntry<'a> {
    /// The artifact's `archive_path`.
    archive_path: &'a str,
    /// The artifact's `component`.
    component: &'a str,
    /// The artifact's declared spec, in its wire form.
    spec: &'a ModuleSpec,
}

/// A SHA-256 digest of the module specs a manifest declares, as computed by
/// [`PayloadManifest::spec_digest`].
///
/// Compared, ordered and hashed by its bytes. [`Display`](std::fmt::Display)
/// writes [`Self::to_hex`], and [`Self::from_hex`] reads that form back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SpecDigest([u8; 32]);

impl SpecDigest {
    /// Returns the digest's 32 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Returns the digest as 64 lowercase hex characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        crate::payload::to_hex(&self.0)
    }

    /// Returns the first [`SPEC_DIGEST_SHORT_LEN`] characters of
    /// [`Self::to_hex`], for use in names.
    ///
    /// Two digests may share a short form, so exact identity is compared on
    /// [`SpecDigest`] values, never on short forms.
    #[must_use]
    pub fn short_hex(&self) -> String {
        let mut hex = self.to_hex();
        hex.truncate(SPEC_DIGEST_SHORT_LEN);
        hex
    }

    /// Parses a digest from exactly 64 lowercase hex characters, the form
    /// [`Self::to_hex`] writes.
    ///
    /// Nothing else is accepted: no uppercase digit, no prefix, no
    /// surrounding whitespace.
    ///
    /// # Errors
    ///
    /// Returns [`SpecDigestParseError::Length`] when `value` is not 64
    /// characters long, and [`SpecDigestParseError::InvalidCharacter`] naming
    /// the first character that is not a lowercase hex digit otherwise.
    pub fn from_hex(value: &str) -> Result<Self, SpecDigestParseError> {
        let length = value.chars().count();
        if length != SPEC_DIGEST_HEX_LEN {
            return Err(SpecDigestParseError::Length(length));
        }
        if let Some((position, character)) = value
            .chars()
            .enumerate()
            .find(|(_, character)| !matches!(character, '0'..='9' | 'a'..='f'))
        {
            return Err(SpecDigestParseError::InvalidCharacter {
                position,
                character,
            });
        }
        // Every character is now an ASCII hex digit, so the 64 characters are
        // 64 bytes and make exactly 32 pairs.
        let mut bytes = [0_u8; 32];
        let (pairs, _) = value.as_bytes().as_chunks::<2>();
        for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
            *byte = (lower_hex_nibble(*high) << 4) | lower_hex_nibble(*low);
        }
        Ok(Self(bytes))
    }
}

impl std::fmt::Display for SpecDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Returns the value of a lowercase hex digit already checked to be one.
fn lower_hex_nibble(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        // `from_hex` admits only `0-9` and `a-f`.
        _ => digit - b'a' + 10,
    }
}

/// Errors raised by [`SpecDigest::from_hex`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpecDigestParseError {
    /// The value was not 64 characters long.
    #[error("spec digest is {0} characters long, expected 64")]
    Length(usize),
    /// A character was not a lowercase hex digit.
    #[error("spec digest has {character:?} at position {position}, expected a lowercase hex digit")]
    InvalidCharacter {
        /// Zero-based character position of the first offending character.
        position: usize,
        /// The offending character.
        character: char,
    },
}

#[cfg(test)]
mod tests {
    use super::{
        ArchiveMember, ArtifactKind, Disposition, GIT_COMMIT_HEX_LEN,
        IMAGE_DECLARATION_FORMAT_VERSION, IMAGE_DIGEST_HEX_LEN, LEGACY_UNVERSIONED_FOOTER_VERSION,
        MANIFEST_FORMAT_VERSION, MAX_MANIFEST_FORMAT_VERSION, MIN_MANIFEST_FORMAT_VERSION,
        ManifestError, ModuleSpec, PRIVILEGE_PROFILES_FORMAT_VERSION, PayloadArtifact,
        PayloadManifest, SUPPLEMENTARY_GROUPS_FORMAT_VERSION, TargetArch, TargetOs,
        is_pre_versioned_baseline, is_readers_first_window, is_valid_commit,
    };
    use crate::executor::ServiceAccount;
    use crate::image::{
        ImageArchitecture, ImageDeclaration, ImageDeclarationError, ImageOs, ImageOwner,
        ImagePlatform, ImageProvenance, ProductBuildProvenance, ReferenceLifecycle, SegmentField,
    };
    use crate::module_spec::{
        Arg, Capability, MemlockLimit, ModuleSpecError, PlacementClass, PrivilegeProfile,
        PrivilegeProfileName, RegistrationTemplate, ReloadSpec, RenderVar, RestartPolicy, RunAs,
        SupplementaryGroup, SystemdTarget, UnitTemplate,
    };
    use crate::render::{RenderContext, RenderError, render_unit};

    /// Length every member of a fixture archive is given, where the value under
    /// test is something other than the member list itself.
    const FIXTURE_MEMBER_LEN: u64 = 12;

    /// Names one member per artifact, in the same order — the shape
    /// `append_trailer` produces, since both lists come from one `inputs` slice.
    /// A test whose subject *is* the member list states its list outright
    /// instead.
    fn members_for(artifacts: &[PayloadArtifact]) -> Vec<ArchiveMember> {
        artifacts
            .iter()
            .map(|artifact| ArchiveMember {
                name: artifact.archive_path.clone(),
                length: FIXTURE_MEMBER_LEN,
            })
            .collect()
    }

    /// [`PayloadManifest::new`] with the member list derived by
    /// [`members_for`], so a test that is not about the list does not restate
    /// it.
    fn manifest_of(
        pinset: Option<String>,
        artifacts: Vec<PayloadArtifact>,
    ) -> Result<PayloadManifest, ManifestError> {
        let members = members_for(&artifacts);
        PayloadManifest::new(pinset, members, artifacts)
    }

    /// Builds an artifact of `kind`, giving a container image the declaration
    /// a current-format manifest requires of it and every other kind none.
    fn artifact(
        archive_path: &str,
        kind: ArtifactKind,
        dispositions: &[Disposition],
    ) -> PayloadArtifact {
        PayloadArtifact {
            image: (kind == ArtifactKind::ContainerImage).then(declaration),
            ..bare_artifact(archive_path, kind, dispositions)
        }
    }

    /// [`artifact`] with no image declaration whatever its kind.
    fn bare_artifact(
        archive_path: &str,
        kind: ArtifactKind,
        dispositions: &[Disposition],
    ) -> PayloadArtifact {
        PayloadArtifact {
            component: "example".to_string(),
            version: "1.2.3".to_string(),
            commit: Some(GIT_COMMIT.to_string()),
            target_arch: TargetArch::X86_64,
            target_os: TargetOs::Linux,
            kind,
            dispositions: dispositions.iter().copied().collect(),
            archive_path: archive_path.to_string(),
            sha256: "00".repeat(32),
            spec: None,
            image: None,
        }
    }

    /// A `bootler.pinset.v1` digest, in the 64-hex-character form the release
    /// tool stamps. This layer stores the stamp opaquely and deliberately does
    /// not validate its form — computing and checking it is `release-tool`'s job.
    const PINSET: &str = "656add7928cb1eee2d46a23546c477c9447ceb2afe78734239e21a785ddb9aec";

    /// A full 40-hex git commit SHA — the width an artifact built from a clone
    /// carries.
    const GIT_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    /// A 64-hex image digest with its `sha256:` prefix stripped — the width a
    /// third-party container image carries.
    const IMAGE_DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// A synthetic config digest.
    const CONFIG_DIGEST: &str =
        "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    /// A valid image declaration for the `example` component.
    fn declaration() -> ImageDeclaration {
        ImageDeclaration {
            schema: 1,
            owner: ImageOwner {
                namespace: "example-product".to_string(),
                component: "example".to_string(),
            },
            dependency: "web".to_string(),
            public_refs: vec!["ghcr.io/example/example:1.2.3".to_string()],
            platform: ImagePlatform {
                os: ImageOs::Linux,
                architecture: ImageArchitecture::Amd64,
                variant: None,
            },
            config_digest: CONFIG_DIGEST.to_string(),
            reference_lifecycle: ReferenceLifecycle::SharedExternal,
            provenance: ImageProvenance::ProductBuild(ProductBuildProvenance {
                repository: "https://example.invalid/example.git".to_string(),
                commit: GIT_COMMIT.to_string(),
            }),
        }
    }

    /// [`declaration`]'s wire JSON.
    fn declaration_json() -> String {
        serde_json::to_string(&declaration()).expect("a declaration serializes")
    }

    /// Opaque stand-in for the signed trust-set generation container. This
    /// crate never looks inside it, so arbitrary bytes are a faithful fixture.
    const GENERATION: &[u8] = b"a signed generation container, opaque to this crate";

    /// Renders one artifact entry as wire JSON. `commit` is written only when
    /// `Some`, so the baseline shape can be expressed.
    fn entry_json(archive_path: &str, commit: Option<&str>) -> String {
        let commit = commit.map_or_else(String::new, |value| format!(r#""commit":"{value}","#));
        format!(
            r#"{{"component":"c","version":"1",{commit}"target_arch":"x86_64","kind":"native-binary","dispositions":["install"],"archive_path":"{archive_path}","sha256":"00"}}"#
        )
    }

    /// The `archive_members` fragment a versioned wire fixture carries, naming
    /// the one `bin/c` member [`entry_json`] writes, with its trailing comma.
    const MEMBERS_JSON: &str = r#""archive_members":[{"name":"bin/c","length":12}],"#;

    /// Wire JSON for a manifest carrying `format_version`, the member list every
    /// versioned manifest must bind, and one current-format artifact.
    fn versioned_json(version: u32) -> String {
        let entry = entry_json("bin/c", Some(GIT_COMMIT));
        format!(r#"{{"format_version":{version},{MEMBERS_JSON}"artifacts":[{entry}]}}"#)
    }

    /// Renders the same entry as [`entry_json`] with `spec` spliced in, so the
    /// read-path spec tests exercise the wire form a producer writes.
    fn entry_json_with_spec(archive_path: &str, commit: Option<&str>, spec: &str) -> String {
        let entry = entry_json(archive_path, commit);
        let body = entry.strip_suffix('}').expect("an entry ends with a brace");
        format!(r#"{body},"spec":{spec}}}"#)
    }

    /// Splices `"key":value` into a wire artifact entry, as its last field.
    fn with_key(entry: &str, key: &str, value: &str) -> String {
        let body = entry.strip_suffix('}').expect("an entry ends with a brace");
        format!(r#"{body},"{key}":{value}}}"#)
    }

    /// Rewrites a wire artifact entry's kind.
    fn with_kind(entry: &str, kind: &str) -> String {
        entry.replace(r#""kind":"native-binary""#, &format!(r#""kind":"{kind}""#))
    }

    /// Wire JSON for a manifest at `version` carrying `entries`, binding one
    /// member per distinct `archive_path` named in them.
    fn manifest_json_at(version: u32, entries: &[String]) -> String {
        let artifacts = entries.join(",");
        format!(r#"{{"format_version":{version},"archive_members":[],"artifacts":[{artifacts}]}}"#)
    }

    /// Reads `json` through both manifest doors — the footer-aware parse and
    /// the derived `Deserialize` — and returns both refusals, asserting they
    /// name the same fault.
    fn refused_by_both_doors(json: &str) -> ManifestError {
        let parsed = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect_err("the parse must refuse this manifest");
        let decoded = serde_json::from_str::<PayloadManifest>(json)
            .expect_err("the serde door must be no laxer");
        assert!(
            decoded.to_string().contains(&parsed.to_string()),
            "the doors disagree: parse {parsed}, serde {decoded}"
        );
        parsed
    }

    /// Wire JSON of a spec for the `c` component `entry_json` writes, carrying
    /// `unit` verbatim so a test can vary only the unit template.
    fn spec_json(unit: &str) -> String {
        format!(
            r#"{{"unit":{unit},"registration":{{"package_id":"c","service_name":"c","reload":{{"sighup":{{"process_path":"/opt/c"}}}}}},"placement":"core-hosts"}}"#
        )
    }

    /// Wire JSON of a unit template whose `exec_start`/`exec_reload` block is
    /// `exec` verbatim; every other field is a valid fixed value.
    fn unit_json(exec: &str) -> String {
        format!(
            r#"{{"description":"C","after":[],"wants":[],"wanted_by":["multi-user"],{exec},"environment":[],"restart":"always","restart_sec":5,"protect_home":false,"private_tmp":false,"no_new_privileges":false}}"#
        )
    }

    /// The `exec_start` a valid unit template carries.
    const VALID_EXEC_START: &str = r#""exec_start":[{"var":"artifact-path"}]"#;

    /// A spec a `native-binary` artifact of component `example` may declare.
    fn module_spec() -> ModuleSpec {
        ModuleSpec {
            launchd: None,
            unit: Some(UnitTemplate {
                description: "Example module".to_string(),
                after: vec![SystemdTarget::NetworkOnline],
                wants: vec![SystemdTarget::NetworkOnline],
                wanted_by: vec![SystemdTarget::MultiUser],
                exec_start: vec![
                    Arg::Var(RenderVar::ArtifactPath),
                    Arg::Literal("-c".to_string()),
                    Arg::Var(RenderVar::ConfigPath),
                ],
                exec_reload: Some(vec![
                    Arg::Literal("/bin/kill".to_string()),
                    Arg::Literal("-HUP".to_string()),
                    Arg::Var(RenderVar::MainPid),
                ]),
                working_directory: Some(Arg::Var(RenderVar::DataDir)),
                environment: vec![
                    ("RUST_LOG".to_string(), Arg::Literal("info".to_string())),
                    ("HOST".to_string(), Arg::Var(RenderVar::Hostname)),
                ],
                restart: RestartPolicy::Always,
                restart_sec: 5,
                limit_nofile: Some(8000),
                run_as: Some(RunAs::Root),
                supplementary_groups: Vec::new(),
                protect_home: true,
                private_tmp: true,
                no_new_privileges: true,
                privilege_profiles: Vec::new(),
            }),
            registration: RegistrationTemplate {
                package_id: "example".to_string(),
                service_name: "example".to_string(),
                reload: ReloadSpec::DockerSighup {
                    container: "example".to_string(),
                },
                cert_group_gid: Some(1000),
            },
            placement: PlacementClass::ModuleHosts,
        }
    }

    #[test]
    fn round_trips_through_serde_covering_all_kinds_and_both_dispositions() {
        let manifest = manifest_of(
            Some(PINSET.to_string()),
            vec![
                artifact(
                    "bin/native",
                    ArtifactKind::NativeBinary,
                    &[Disposition::Install],
                ),
                artifact(
                    "images/roxyd.tar",
                    ArtifactKind::ContainerImage,
                    &[Disposition::Install, Disposition::Stage],
                ),
                artifact(
                    "compose/stack.tar",
                    ArtifactKind::ComposeBundle,
                    &[Disposition::Stage],
                ),
                artifact(
                    "assets/web.tar",
                    ArtifactKind::StaticAssets,
                    &[Disposition::Install],
                ),
            ],
        )
        .expect("manifest should be valid");

        let json = serde_json::to_string(&manifest).expect("serialization should succeed");
        let restored: PayloadManifest =
            serde_json::from_str(&json).expect("deserialization should succeed");

        assert_eq!(manifest, restored);
        assert_eq!(restored.artifacts().len(), 4);
        assert_eq!(restored.pinset(), Some(PINSET));
    }

    #[test]
    fn a_manifest_with_no_pinset_deserializes_and_reports_none() {
        // A payload published before the stamp existed must still parse: the
        // install path and `rewrap` share this parsing, so an absent stamp is an
        // actionable `verify-manifest` mismatch, never a serde error.
        let json = versioned_json(MANIFEST_FORMAT_VERSION);
        let manifest: PayloadManifest =
            serde_json::from_str(&json).expect("a pinset-less manifest must deserialize");
        assert_eq!(manifest.pinset(), None);
        assert_eq!(manifest.artifacts().len(), 1);
    }

    #[test]
    fn a_pinset_less_manifest_serializes_without_the_field() {
        // `RawManifest` carries no `deny_unknown_fields`, so a reader predating
        // the field ignores it; omitting it when absent additionally keeps such a
        // manifest's wire form byte-identical to the pre-stamp format.
        let manifest = manifest_of(
            None,
            vec![artifact(
                "bin/native",
                ArtifactKind::NativeBinary,
                &[Disposition::Install],
            )],
        )
        .expect("manifest should be valid");
        let json = serde_json::to_string(&manifest).expect("serialization should succeed");
        assert!(!json.contains("pinset"), "got: {json}");
    }

    #[test]
    fn an_unknown_manifest_field_is_ignored() {
        // The forward-compatibility half of the same rule: a manifest carrying a
        // field this build does not know must not fail to parse.
        let json = format!(
            r#"{{"format_version":{MANIFEST_FORMAT_VERSION},"pinset":"abc","surprise":true,"archive_members":[],"artifacts":[]}}"#
        );
        let manifest: PayloadManifest =
            serde_json::from_str(&json).expect("an unknown field must be ignored");
        assert_eq!(manifest.pinset(), Some("abc"));
    }

    /// The unmarked fixture manifest's serialized form, recorded by running
    /// `serde_json::to_string` over [`fixed_manifest`]'s input on the base
    /// commit before the release-build field existed. It pins the bytes an
    /// unmarked manifest had then, with only the producer stamp updated,
    /// independently of the serializer under test.
    const UNMARKED_FIXED_JSON: &str = r#"{"format_version":10,"pinset":"656add7928cb1eee2d46a23546c477c9447ceb2afe78734239e21a785ddb9aec","trust_set":"YSBzaWduZWQgZ2VuZXJhdGlvbiBjb250YWluZXIsIG9wYXF1ZSB0byB0aGlzIGNyYXRl","archive_members":[{"name":"bin/native","length":12}],"artifacts":[{"component":"example","version":"1.2.3","commit":"0123456789abcdef0123456789abcdef01234567","target_arch":"x86_64","kind":"native-binary","dispositions":["install"],"archive_path":"bin/native","sha256":"abababababababababababababababababababababababababababababababab"}]}"#;

    // Recorded Linux-only writer bytes from before the format-10 stamp.
    const FORMAT_NINE_FIXED_JSON: &str = r#"{"format_version":9,"pinset":"656add7928cb1eee2d46a23546c477c9447ceb2afe78734239e21a785ddb9aec","trust_set":"YSBzaWduZWQgZ2VuZXJhdGlvbiBjb250YWluZXIsIG9wYXF1ZSB0byB0aGlzIGNyYXRl","archive_members":[{"name":"bin/native","length":12}],"artifacts":[{"component":"example","version":"1.2.3","commit":"0123456789abcdef0123456789abcdef01234567","target_arch":"x86_64","kind":"native-binary","dispositions":["install"],"archive_path":"bin/native","sha256":"abababababababababababababababababababababababababababababababab"}]}"#;

    /// A manifest built from fixed input only, with `release_build` applied
    /// before the trust set when `marked`: [`PINSET`], [`GENERATION`], one
    /// member and one artifact whose every field is stated here.
    fn fixed_manifest(marked: bool) -> PayloadManifest {
        let artifact = PayloadArtifact {
            component: "example".to_string(),
            version: "1.2.3".to_string(),
            commit: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
            target_arch: TargetArch::X86_64,
            target_os: TargetOs::Linux,
            kind: ArtifactKind::NativeBinary,
            dispositions: [Disposition::Install].into_iter().collect(),
            archive_path: "bin/native".to_string(),
            sha256: "ab".repeat(32),
            spec: None,
            image: None,
        };
        let manifest = PayloadManifest::new(
            Some(PINSET.to_string()),
            vec![ArchiveMember {
                name: "bin/native".to_string(),
                length: 12,
            }],
            vec![artifact],
        )
        .expect("the fixed manifest is valid");
        let manifest = if marked {
            manifest.with_release_build()
        } else {
            manifest
        };
        manifest
            .with_trust_set(GENERATION)
            .expect("the fixed generation is non-empty")
    }

    #[test]
    fn a_release_build_round_trips() {
        let manifest = manifest_of(
            Some(PINSET.to_string()),
            vec![artifact(
                "bin/native",
                ArtifactKind::NativeBinary,
                &[Disposition::Install],
            )],
        )
        .expect("manifest should be valid")
        .with_release_build();
        assert!(manifest.is_release_build());

        let json = serde_json::to_vec(&manifest).expect("serialization should succeed");
        let decoded: PayloadManifest =
            serde_json::from_slice(&json).expect("a marked manifest deserializes");
        assert_eq!(decoded, manifest);
        assert!(decoded.is_release_build());

        let parsed = PayloadManifest::parse(&json, crate::payload::FORMAT_VERSION)
            .expect("a marked manifest parses");
        assert_eq!(parsed, manifest);
        assert!(parsed.is_release_build());
    }

    #[test]
    fn a_new_manifest_is_not_a_release_build() {
        let manifest = manifest_of(
            None,
            vec![artifact(
                "bin/native",
                ArtifactKind::NativeBinary,
                &[Disposition::Install],
            )],
        )
        .expect("manifest should be valid");
        assert!(!manifest.is_release_build());
        let twice = manifest.clone().with_release_build().with_release_build();
        assert_eq!(twice, manifest.with_release_build());
    }

    #[test]
    fn an_unmarked_manifest_keeps_its_serialized_bytes() {
        let unmarked =
            serde_json::to_string(&fixed_manifest(false)).expect("serialization should succeed");
        assert_eq!(unmarked, UNMARKED_FIXED_JSON);

        let pinset_entry = format!(r#""pinset":"{PINSET}","#);
        let marked_expected = UNMARKED_FIXED_JSON.replacen(
            &pinset_entry,
            &format!(r#"{pinset_entry}"release_build":true,"#),
            1,
        );
        assert_ne!(marked_expected, UNMARKED_FIXED_JSON);
        let marked =
            serde_json::to_string(&fixed_manifest(true)).expect("serialization should succeed");
        assert_eq!(marked, marked_expected);
    }

    #[test]
    fn an_unmarked_manifest_serializes_without_the_field() {
        let manifest = manifest_of(
            Some(PINSET.to_string()),
            vec![artifact(
                "bin/native",
                ArtifactKind::NativeBinary,
                &[Disposition::Install],
            )],
        )
        .expect("manifest should be valid");
        let json = serde_json::to_string(&manifest).expect("serialization should succeed");
        assert!(!json.contains("release_build"), "got: {json}");
    }

    #[test]
    fn the_release_build_key_reads_as_written() {
        let entry = entry_json("bin/c", Some(GIT_COMMIT));
        let with_key = |value: Option<&str>| {
            let key =
                value.map_or_else(String::new, |value| format!(r#""release_build":{value},"#));
            format!(
                r#"{{"format_version":{MANIFEST_FORMAT_VERSION},{key}{MEMBERS_JSON}"artifacts":[{entry}]}}"#
            )
        };
        for (value, expected) in [(None, false), (Some("false"), false), (Some("true"), true)] {
            let json = with_key(value);
            let parsed = PayloadManifest::parse(json.as_bytes(), crate::payload::FORMAT_VERSION)
                .expect("a boolean or absent mark parses");
            assert_eq!(parsed.is_release_build(), expected, "{json}");
            let decoded: PayloadManifest =
                serde_json::from_str(&json).expect("a boolean or absent mark deserializes");
            assert_eq!(decoded.is_release_build(), expected, "{json}");
            // An explicit `false` is dropped when the manifest is written again.
            let again = serde_json::to_string(&parsed).expect("serialization should succeed");
            assert_eq!(again.contains("release_build"), expected, "{again}");
        }
        for value in ["null", r#""true""#, "1"] {
            let json = with_key(Some(value));
            let error = PayloadManifest::parse(json.as_bytes(), crate::payload::FORMAT_VERSION)
                .expect_err("a non-boolean mark is refused");
            assert!(
                matches!(error, ManifestError::Decode(_)),
                "{value}: {error:?}"
            );
            assert!(
                serde_json::from_str::<PayloadManifest>(&json).is_err(),
                "{value} must not deserialize"
            );
        }
    }

    #[test]
    fn marking_and_the_trust_set_commute() {
        let base = manifest_of(
            Some(PINSET.to_string()),
            vec![artifact(
                "bin/native",
                ArtifactKind::NativeBinary,
                &[Disposition::Install],
            )],
        )
        .expect("manifest should be valid");
        let mark_first = base
            .clone()
            .with_release_build()
            .with_trust_set(GENERATION)
            .expect("the generation is non-empty");
        let trust_first = base
            .with_trust_set(GENERATION)
            .expect("the generation is non-empty")
            .with_release_build();
        assert_eq!(mark_first, trust_first);
        assert!(mark_first.is_release_build());
        assert_eq!(
            serde_json::to_vec(&mark_first).expect("serialization should succeed"),
            serde_json::to_vec(&trust_first).expect("serialization should succeed"),
        );
    }

    #[test]
    fn kinds_and_dispositions_use_kebab_case_strings() {
        let manifest = manifest_of(
            Some(PINSET.to_string()),
            vec![artifact(
                "images/roxyd.tar",
                ArtifactKind::ContainerImage,
                &[Disposition::Install, Disposition::Stage],
            )],
        )
        .expect("manifest should be valid");

        let json = serde_json::to_string(&manifest).expect("serialization should succeed");
        assert!(json.contains("\"container-image\""), "got: {json}");
        assert!(json.contains("\"install\""), "got: {json}");
        assert!(json.contains("\"stage\""), "got: {json}");
        assert!(json.contains("\"x86_64\""), "got: {json}");
    }

    #[test]
    fn new_rejects_empty_disposition_set() {
        let bad = artifact("bin/native", ArtifactKind::NativeBinary, &[]);
        let error = manifest_of(None, vec![bad]).expect_err("empty dispositions must be rejected");
        assert!(matches!(error, ManifestError::EmptyDispositions(_)));
    }

    #[test]
    fn deserialization_rejects_empty_disposition_set() {
        let json = format!(
            r#"{{"format_version":{MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{{"component":"c","version":"1","commit":"{GIT_COMMIT}","target_arch":"x86_64","kind":"native-binary","dispositions":[],"archive_path":"bin/c","sha256":"00"}}]}}"#
        );
        let result: Result<PayloadManifest, _> = serde_json::from_str(&json);
        assert!(
            result.is_err(),
            "empty dispositions must fail to deserialize"
        );
    }

    #[test]
    fn new_rejects_duplicate_archive_path() {
        let error = manifest_of(
            None,
            vec![
                artifact(
                    "bin/dup",
                    ArtifactKind::NativeBinary,
                    &[Disposition::Install],
                ),
                artifact("bin/dup", ArtifactKind::StaticAssets, &[Disposition::Stage]),
            ],
        )
        .expect_err("duplicate archive_path must be rejected");
        assert!(matches!(error, ManifestError::DuplicateArchivePath(path) if path == "bin/dup"));
    }

    #[test]
    fn deserialization_rejects_duplicate_archive_path() {
        let entry = entry_json("bin/dup", Some(GIT_COMMIT));
        let json = format!(
            r#"{{"format_version":{MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{entry},{entry}]}}"#
        );
        let result: Result<PayloadManifest, _> = serde_json::from_str(&json);
        assert!(
            result.is_err(),
            "duplicate archive_path must fail to deserialize"
        );
    }

    #[test]
    fn new_rejects_unsafe_archive_path() {
        for bad in [
            "../escape",
            "/abs/path",
            "bin/../../etc",
            "..",
            "",
            "./bin/roxyd",
            ".",
            "bin/./roxyd",
        ] {
            let error = manifest_of(
                None,
                vec![artifact(
                    bad,
                    ArtifactKind::NativeBinary,
                    &[Disposition::Install],
                )],
            )
            .expect_err("unsafe archive_path must be rejected");
            assert!(
                matches!(error, ManifestError::UnsafeArchivePath(_)),
                "path {bad:?} got: {error:?}"
            );
        }
    }

    #[test]
    fn deserialization_rejects_unsafe_archive_path() {
        let entry = entry_json("../escape", Some(GIT_COMMIT));
        let json = format!(
            r#"{{"format_version":{MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{entry}]}}"#
        );
        let result: Result<PayloadManifest, _> = serde_json::from_str(&json);
        assert!(
            result.is_err(),
            "unsafe archive_path must fail to deserialize"
        );
    }

    #[test]
    fn empty_manifest_is_valid() {
        let manifest = manifest_of(None, Vec::new()).expect("empty manifest is valid");
        assert_eq!(manifest.artifacts(), []);
    }

    #[test]
    fn readers_first_the_ceiling_meets_the_producer_or_leads_it_by_one() {
        // Readers learn a version one release before any writer stamps it, so
        // the ceiling may lead the producer by one; it may never trail it — a
        // build never stamps a version it would then refuse to read — and the
        // floor sits strictly below the producer, so the window admits more
        // than one version. Pinned rather than left implicit because a later
        // bump that moved all three together would close the window again and
        // silently strand every payload published at the older version.
        //
        // All of this holds at compile time, so it is stated that way: a bump
        // that broke the rule fails the build rather than one test run.
        const _: () = assert!(is_readers_first_window(
            MAX_MANIFEST_FORMAT_VERSION,
            MANIFEST_FORMAT_VERSION
        ));
        const _: () = assert!(MIN_MANIFEST_FORMAT_VERSION < MANIFEST_FORMAT_VERSION);
        // Image declarations begin inside the window and above its floor, so
        // the window holds both legacy image formats and the declaring one.
        const _: () = assert!(MIN_MANIFEST_FORMAT_VERSION < IMAGE_DECLARATION_FORMAT_VERSION);
        const _: () = assert!(IMAGE_DECLARATION_FORMAT_VERSION <= MANIFEST_FORMAT_VERSION);
        // Supplementary groups begin above the floor too, so the window holds
        // formats that cannot carry them as well as the ones that can.
        const _: () = assert!(MIN_MANIFEST_FORMAT_VERSION < SUPPLEMENTARY_GROUPS_FORMAT_VERSION);
        // And so do privilege profiles.
        const _: () = assert!(MIN_MANIFEST_FORMAT_VERSION < PRIVILEGE_PROFILES_FORMAT_VERSION);
    }

    #[test]
    fn the_readers_first_window_admits_an_equal_or_one_ahead_ceiling_only() {
        const CURRENT: u32 = 8;
        assert!(is_readers_first_window(CURRENT, CURRENT));
        assert!(is_readers_first_window(CURRENT + 1, CURRENT));
        assert!(!is_readers_first_window(CURRENT + 2, CURRENT));
        assert!(!is_readers_first_window(CURRENT - 1, CURRENT));
        // The stamp at the top of the range has no successor to lead it, and
        // asking must not overflow.
        assert!(is_readers_first_window(u32::MAX, u32::MAX));
        assert!(!is_readers_first_window(0, u32::MAX));
        assert!(is_readers_first_window(1, 0));
        // The shipped pair is one the rule admits.
        assert!(is_readers_first_window(
            MAX_MANIFEST_FORMAT_VERSION,
            MANIFEST_FORMAT_VERSION
        ));
    }

    #[test]
    fn linux_writer_bytes_change_only_the_format_stamp() {
        let json = serde_json::to_string(&fixed_manifest(false)).expect("serializes");
        assert_eq!(
            json,
            FORMAT_NINE_FIXED_JSON.replacen(r#""format_version":9"#, r#""format_version":10"#, 1)
        );
        assert!(!json.contains("target_os"));
        let old = PayloadManifest::parse(
            FORMAT_NINE_FIXED_JSON.as_bytes(),
            LEGACY_UNVERSIONED_FOOTER_VERSION,
        )
        .expect("format 9 still parses");
        assert_eq!(
            serde_json::to_string(&old).expect("serializes"),
            FORMAT_NINE_FIXED_JSON
        );
    }

    #[test]
    fn new_stamps_the_current_format_version() {
        let manifest = manifest_of(
            None,
            vec![artifact(
                "bin/native",
                ArtifactKind::NativeBinary,
                &[Disposition::Install],
            )],
        )
        .expect("manifest should be valid");
        assert_eq!(manifest.format_version(), Some(10));
        assert_eq!(manifest.trust_set(), None);
    }

    #[test]
    fn the_commit_validator_accepts_both_widths_and_nothing_else() {
        assert!(is_valid_commit(GIT_COMMIT));
        assert!(is_valid_commit(IMAGE_DIGEST));

        // An abbreviation, an over-long value, uppercase hex, and a non-hex
        // string of an accepted length are all rejected.
        assert!(!is_valid_commit("abc1234"));
        assert!(!is_valid_commit(&format!("{GIT_COMMIT}a")));
        assert!(!is_valid_commit(&GIT_COMMIT.to_uppercase()));
        assert!(!is_valid_commit(&"z".repeat(GIT_COMMIT.len())));
        assert!(!is_valid_commit(""));
    }

    #[test]
    fn the_two_accepted_widths_are_exported_so_a_consumer_narrows_without_the_literal() {
        // A producer accepts exactly one width per artifact — the git width for
        // an artifact built from a clone, the digest width for a third-party
        // image — and must be able to say so through the constants rather than
        // by restating `40` or `64`.
        assert_eq!(GIT_COMMIT.len(), GIT_COMMIT_HEX_LEN);
        assert_eq!(IMAGE_DIGEST.len(), IMAGE_DIGEST_HEX_LEN);
        assert_ne!(GIT_COMMIT_HEX_LEN, IMAGE_DIGEST_HEX_LEN);

        let narrowed_to_git =
            |value: &str| is_valid_commit(value) && value.len() == GIT_COMMIT_HEX_LEN;
        assert!(narrowed_to_git(GIT_COMMIT));
        assert!(!narrowed_to_git(IMAGE_DIGEST));

        let narrowed_to_digest =
            |value: &str| is_valid_commit(value) && value.len() == IMAGE_DIGEST_HEX_LEN;
        assert!(narrowed_to_digest(IMAGE_DIGEST));
        assert!(!narrowed_to_digest(GIT_COMMIT));
    }

    #[test]
    fn an_image_digest_width_commit_is_accepted_on_a_manifest_artifact() {
        // The validator covers both widths; this pins that the manifest-level
        // check accepts the digest width too. A dependency image in a current
        // component package carries the consumer build's git-width commit, but
        // the outer identifier rule is not narrowed for it: the legacy digest
        // width is still accepted on a declared image.
        let mut digest_artifact = artifact(
            "images/vendor.tar",
            ArtifactKind::ContainerImage,
            &[Disposition::Install],
        );
        digest_artifact.commit = Some(IMAGE_DIGEST.to_string());
        let manifest = manifest_of(None, vec![digest_artifact])
            .expect("a digest-width commit must be accepted");
        assert_eq!(
            manifest
                .artifacts()
                .first()
                .expect("one artifact")
                .commit
                .as_deref(),
            Some(IMAGE_DIGEST)
        );
    }

    #[test]
    fn a_current_format_manifest_rejects_a_missing_or_malformed_commit() {
        let mut without = artifact(
            "bin/native",
            ArtifactKind::NativeBinary,
            &[Disposition::Install],
        );
        without.commit = None;
        let error = manifest_of(None, vec![without])
            .expect_err("a current-format artifact must carry a commit");
        assert!(
            matches!(error, ManifestError::MissingCommit(ref path) if path == "bin/native"),
            "got: {error:?}"
        );

        let mut abbreviated = artifact(
            "bin/native",
            ArtifactKind::NativeBinary,
            &[Disposition::Install],
        );
        abbreviated.commit = Some("abc1234".to_string());
        let error = manifest_of(None, vec![abbreviated])
            .expect_err("an abbreviated commit must be rejected");
        assert!(
            matches!(error, ManifestError::InvalidCommit { ref archive_path, .. } if archive_path == "bin/native"),
            "got: {error:?}"
        );
    }

    #[test]
    fn the_read_path_rejects_a_versioned_artifact_with_no_commit() {
        // `new` enforces this on the producer side, but the invariant a
        // consumer relies on is the read-side one: every artifact of a manifest
        // that is not on the baseline path carries a `commit`. A missing key
        // and an explicit `null` are the same absence.
        let absent = entry_json("bin/c", None);
        let explicit_null =
            absent.replace(r#""component":"c""#, r#""component":"c","commit":null"#);
        for entry in [absent, explicit_null] {
            let json = format!(
                r#"{{"format_version":{MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{entry}]}}"#
            );
            let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect_err("a current-format artifact must carry a commit");
            assert!(
                matches!(error, ManifestError::MissingCommit(ref path) if path == "bin/c"),
                "entry {entry}: got {error:?}"
            );
        }
    }

    #[test]
    fn the_read_path_rejects_a_malformed_commit() {
        let entry = entry_json("bin/c", Some("abc1234"));
        let json = format!(
            r#"{{"format_version":{MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{entry}]}}"#
        );
        let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect_err("an abbreviated commit must be rejected on read too");
        assert!(
            matches!(
                error,
                ManifestError::InvalidCommit { ref archive_path, ref commit }
                    if archive_path == "bin/c" && commit == "abc1234"
            ),
            "got: {error:?}"
        );
    }

    #[test]
    fn a_trust_set_round_trips_through_the_wire_encoding() {
        let manifest = manifest_of(
            Some(PINSET.to_string()),
            vec![artifact(
                "bin/native",
                ArtifactKind::NativeBinary,
                &[Disposition::Install],
            )],
        )
        .expect("manifest should be valid")
        .with_trust_set(GENERATION)
        .expect("a non-empty generation is accepted");
        assert_eq!(manifest.trust_set(), Some(GENERATION));

        let json = serde_json::to_string(&manifest).expect("serialization should succeed");
        // The wire form is a padded standard-alphabet base64 string.
        assert!(json.contains(r#""trust_set":"YSBzaWdu"#), "got: {json}");
        let restored: PayloadManifest =
            serde_json::from_str(&json).expect("deserialization should succeed");
        assert_eq!(restored.trust_set(), Some(GENERATION));
        assert_eq!(restored, manifest);
        // It is a payload-level field, never an artifact entry.
        assert_eq!(restored.artifacts().len(), 1);
    }

    #[test]
    fn a_manifest_without_a_trust_set_emits_no_key() {
        let manifest = manifest_of(None, Vec::new()).expect("empty manifest is valid");
        let json = serde_json::to_string(&manifest).expect("serialization should succeed");
        assert!(!json.contains("trust_set"), "got: {json}");
        let restored: PayloadManifest =
            serde_json::from_str(&json).expect("deserialization should succeed");
        assert_eq!(restored.trust_set(), None);
    }

    #[test]
    fn an_undecodable_trust_set_is_rejected_with_its_own_variant() {
        let entry = entry_json("bin/c", Some(GIT_COMMIT));
        let json = format!(
            r#"{{"format_version":{MANIFEST_FORMAT_VERSION},"trust_set":"not base64!!",{MEMBERS_JSON}"artifacts":[{entry}]}}"#
        );
        let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect_err("a non-base64 trust_set must be rejected");
        assert!(
            matches!(error, ManifestError::TrustSetNotBase64(_)),
            "got: {error:?}"
        );
    }

    #[test]
    fn an_empty_trust_set_is_rejected_on_both_sides() {
        // Read side: a value that decodes to zero bytes.
        let entry = entry_json("bin/c", Some(GIT_COMMIT));
        let json = format!(
            r#"{{"format_version":{MANIFEST_FORMAT_VERSION},"trust_set":"",{MEMBERS_JSON}"artifacts":[{entry}]}}"#
        );
        let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect_err("an empty trust_set must be rejected");
        assert!(
            matches!(error, ManifestError::EmptyTrustSet),
            "got: {error:?}"
        );

        // Producer side: the same rejection, through the same check.
        let error = manifest_of(None, Vec::new())
            .expect("empty manifest is valid")
            .with_trust_set(b"")
            .expect_err("an empty generation must be rejected");
        assert!(
            matches!(error, ManifestError::EmptyTrustSet),
            "got: {error:?}"
        );
    }

    #[test]
    fn a_baseline_manifest_refuses_a_trust_set_through_the_builder_too() {
        // The builder is the only way to attach a value, so it runs the same
        // conjunction the read path does: a manifest that came off the baseline
        // path cannot gain a generation without also gaining a
        // `format_version`, which no constructor can give it.
        let entry = entry_json("bin/c", None);
        let json = format!(r#"{{"artifacts":[{entry}]}}"#);
        let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect("baseline manifest should parse")
            .with_trust_set(GENERATION)
            .expect_err("a baseline manifest must not gain a trust_set");
        assert!(
            matches!(error, ManifestError::BaselineWithTrustSet),
            "got: {error:?}"
        );
    }

    #[test]
    fn the_serde_door_is_no_laxer_about_the_accepted_range() {
        // `TryFrom<RawManifest>` runs the same range check as the footer-aware
        // parse, so a direct `from_slice` cannot admit a version this build does
        // not implement either.
        let json = versioned_json(MAX_MANIFEST_FORMAT_VERSION + 1);
        let error = serde_json::from_str::<PayloadManifest>(&json)
            .expect_err("the serde path must refuse an out-of-range version");
        assert!(
            error.to_string().contains("unsupported manifest format"),
            "got: {error:?}"
        );
    }

    #[test]
    fn a_version_above_the_ceiling_is_rejected_for_its_version_alone() {
        // The body is unreadable to this build — `artifacts` is not even an
        // array — so passing proves the range decision was made from
        // `format_version` alone, before any other key was inspected.
        let found = MAX_MANIFEST_FORMAT_VERSION + 1;
        let json = format!(r#"{{"format_version":{found},"artifacts":"a future shape"}}"#);
        let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect_err("a future format version must be rejected");
        assert!(
            matches!(
                error,
                ManifestError::UnsupportedManifestFormat { found: got, min, max }
                    if got == found
                        && min == MIN_MANIFEST_FORMAT_VERSION
                        && max == MAX_MANIFEST_FORMAT_VERSION
            ),
            "got: {error:?}"
        );
    }

    #[test]
    fn a_version_below_the_floor_is_rejected_with_the_same_variant() {
        let found = MIN_MANIFEST_FORMAT_VERSION - 1;
        let json = versioned_json(found);
        let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect_err("a below-floor format version must be rejected");
        assert!(
            matches!(
                error,
                ManifestError::UnsupportedManifestFormat { found: got, .. } if got == found
            ),
            "got: {error:?}"
        );
    }

    #[test]
    fn a_baseline_manifest_parses_only_through_the_footer_aware_door() {
        let entry = entry_json("bin/c", None);
        let json = format!(r#"{{"artifacts":[{entry}]}}"#);

        let manifest = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect("a baseline manifest at the legacy footer version must parse");
        assert_eq!(manifest.format_version(), None);
        assert_eq!(manifest.trust_set(), None);
        // The one door that can yield a manifest binding no member list.
        assert_eq!(manifest.archive_members(), None);
        assert_eq!(
            manifest
                .artifacts()
                .first()
                .expect("one artifact")
                .commit
                .as_deref(),
            None
        );

        // The serde path is not a second door: it cannot see the footer, so it
        // rejects an absent `format_version` unconditionally.
        let error = serde_json::from_slice::<PayloadManifest>(json.as_bytes())
            .expect_err("the serde path must not admit a baseline manifest");
        assert!(
            error.to_string().contains("format_version"),
            "got: {error:?}"
        );
    }

    #[test]
    fn a_parsed_baseline_manifest_re_serializes_without_a_format_version_key() {
        let entry = entry_json("bin/c", None);
        let json = format!(r#"{{"artifacts":[{entry}]}}"#);
        let manifest = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect("baseline manifest should parse");

        let round_tripped = serde_json::to_string(&manifest).expect("serialization should succeed");
        assert!(
            !round_tripped.contains("format_version"),
            "got: {round_tripped}"
        );
        assert!(!round_tripped.contains("null"), "got: {round_tripped}");
        assert!(!round_tripped.contains("commit"), "got: {round_tripped}");
        assert!(
            !round_tripped.contains("archive_members"),
            "got: {round_tripped}"
        );
    }

    #[test]
    fn a_versioned_manifest_binding_no_member_list_is_rejected_at_both_doors() {
        // The refusal lives in `from_parts`, so the footer-aware parse and
        // plain deserialization — which cannot see the footer — are equally
        // strict with one implementation. A missing key and an explicit `null`
        // are the same absence.
        let entry = entry_json("bin/c", Some(GIT_COMMIT));
        let absent =
            format!(r#"{{"format_version":{MANIFEST_FORMAT_VERSION},"artifacts":[{entry}]}}"#);
        let explicit_null = format!(
            r#"{{"format_version":{MANIFEST_FORMAT_VERSION},"archive_members":null,"artifacts":[{entry}]}}"#
        );
        for json in [absent, explicit_null] {
            let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect_err("a versioned manifest must bind a member list");
            assert!(
                matches!(error, ManifestError::MissingArchiveMembers),
                "json {json}: got {error:?}"
            );

            let error = serde_json::from_slice::<PayloadManifest>(json.as_bytes())
                .expect_err("the serde door must be no laxer");
            assert!(
                error.to_string().contains("archive_members"),
                "json {json}: got {error:?}"
            );
        }
    }

    #[test]
    fn an_unversioned_manifest_carrying_an_archive_members_key_is_rejected() {
        // The sixth term of the baseline conjunction, read presence-only like
        // `trust_set`: the field is `skip_serializing_if = "Option::is_none"`,
        // so no pre-bump producer could have emitted the key in any form, and a
        // `null` value must not buy it back into the allowance. Without the
        // term such a manifest would reach the path where the member-list check
        // is skipped, carrying a list nothing compares against.
        let entry = entry_json("bin/c", None);
        for value in [r#"[{"name":"bin/c","length":12}]"#, "null"] {
            let json = format!(r#"{{"archive_members":{value},"artifacts":[{entry}]}}"#);
            let document: serde_json::Value =
                serde_json::from_str(&json).expect("document should decode");
            assert!(!is_pre_versioned_baseline(
                LEGACY_UNVERSIONED_FOOTER_VERSION,
                &document
            ));

            let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect_err("an unversioned manifest with a member list must be rejected");
            assert!(
                matches!(error, ManifestError::BaselineWithArchiveMembers),
                "value {value}: got {error:?}"
            );
        }
    }

    #[test]
    fn the_member_list_round_trips_and_the_builder_forwards_it_unchanged() {
        let members = vec![
            ArchiveMember {
                name: "bin/roxyd".to_string(),
                length: 12_345_678,
            },
            ArchiveMember {
                name: "images/aimer.tar".to_string(),
                length: 987_654_321,
            },
        ];
        let manifest = PayloadManifest::new(
            None,
            members.clone(),
            vec![artifact(
                "bin/roxyd",
                ArtifactKind::NativeBinary,
                &[Disposition::Install],
            )],
        )
        .expect("manifest should be valid");
        assert_eq!(manifest.archive_members(), Some(members.as_slice()));

        // `with_trust_set` takes no member-list parameter: it forwards the list
        // its receiver already holds, so a caller cannot replace the list of an
        // already-validated manifest.
        let with_generation = manifest
            .with_trust_set(GENERATION)
            .expect("a non-empty generation is accepted");
        assert_eq!(with_generation.archive_members(), Some(members.as_slice()));

        let json = serde_json::to_string(&with_generation).expect("serialization should succeed");
        let restored: PayloadManifest =
            serde_json::from_str(&json).expect("deserialization should succeed");
        assert_eq!(restored.archive_members(), Some(members.as_slice()));
        assert_eq!(restored, with_generation);
    }

    #[test]
    fn the_baseline_conjunction_needs_the_frozen_footer_version() {
        let entry = entry_json("bin/c", None);
        let json = format!(r#"{{"artifacts":[{entry}]}}"#);
        let document: serde_json::Value =
            serde_json::from_str(&json).expect("document should decode");

        assert!(is_pre_versioned_baseline(
            LEGACY_UNVERSIONED_FOOTER_VERSION,
            &document
        ));
        // `parse_footer` cannot produce a version-2 container, so the predicate
        // is called directly: the missing field alone must not admit a manifest.
        assert!(!is_pre_versioned_baseline(2, &document));
    }

    #[test]
    fn an_unversioned_manifest_carrying_a_commit_is_rejected() {
        let entry = entry_json("bin/c", Some(GIT_COMMIT));
        let json = format!(r#"{{"artifacts":[{entry}]}}"#);
        let document: serde_json::Value =
            serde_json::from_str(&json).expect("document should decode");
        assert!(!is_pre_versioned_baseline(
            LEGACY_UNVERSIONED_FOOTER_VERSION,
            &document
        ));

        let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect_err("a half-legacy manifest must be rejected");
        assert!(
            matches!(error, ManifestError::BaselineWithCommit(ref path) if path == "bin/c"),
            "got: {error:?}"
        );
    }

    #[test]
    fn an_unversioned_manifest_carrying_a_trust_set_is_rejected() {
        let entry = entry_json("bin/c", None);
        let json = format!(r#"{{"trust_set":"YWJj","artifacts":[{entry}]}}"#);
        let document: serde_json::Value =
            serde_json::from_str(&json).expect("document should decode");
        assert!(!is_pre_versioned_baseline(
            LEGACY_UNVERSIONED_FOOTER_VERSION,
            &document
        ));

        let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect_err("an unversioned manifest with a trust_set must be rejected");
        assert!(
            matches!(error, ManifestError::BaselineWithTrustSet),
            "got: {error:?}"
        );
    }

    #[test]
    fn an_absent_trust_set_is_not_a_baseline_signal() {
        // Absence alone says nothing: a current-format manifest without a
        // generation is normal and must parse.
        let json = versioned_json(MANIFEST_FORMAT_VERSION);
        let manifest = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect("a versioned manifest without a trust_set must parse");
        assert_eq!(manifest.format_version(), Some(MANIFEST_FORMAT_VERSION));
        assert_eq!(manifest.trust_set(), None);
    }

    #[test]
    fn an_undecodable_manifest_block_reports_as_a_decode_failure() {
        let error = PayloadManifest::parse(b"{ not json", LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect_err("an undecodable block must be rejected");
        assert!(matches!(error, ManifestError::Decode(_)), "got: {error:?}");
    }

    #[test]
    fn a_format_version_that_is_not_a_u32_is_rejected_as_malformed() {
        // Each of these is refused from the version alone, before the body is
        // decoded — the same guarantee `UnsupportedManifestFormat` gives, under
        // a separate variant because no `found: u32` can carry the value.
        for value in ["\"1\"", "1.5", "-1", "4294967296", "true"] {
            let entry = entry_json("bin/c", Some(GIT_COMMIT));
            let json = format!(r#"{{"format_version":{value},"artifacts":[{entry}]}}"#);
            let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect_err("a non-u32 format_version must be rejected");
            assert!(
                matches!(error, ManifestError::MalformedFormatVersion),
                "value {value}: got {error:?}"
            );
        }
    }

    #[test]
    fn a_spec_round_trips_through_the_manifest() {
        let mut declaring = artifact(
            "bin/native",
            ArtifactKind::NativeBinary,
            &[Disposition::Install],
        );
        declaring.spec = Some(module_spec());
        let manifest =
            manifest_of(None, vec![declaring.clone()]).expect("a valid spec must be accepted");

        let json = serde_json::to_string(&manifest).expect("serialization should succeed");
        let restored = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect("a manifest carrying a spec must parse");
        assert_eq!(restored, manifest);

        let read = restored.artifacts().first().expect("one artifact");
        assert_eq!(read, &declaring);
        let spec = read
            .spec
            .as_ref()
            .expect("the spec survives the round trip");
        assert_eq!(spec, &module_spec());
        let unit = spec.unit.as_ref().expect("the unit survives too");
        let expected = module_spec().unit.expect("fixture carries a unit");
        assert_eq!(unit.description, expected.description);
        assert_eq!(unit.after, expected.after);
        assert_eq!(unit.wants, expected.wants);
        assert_eq!(unit.wanted_by, expected.wanted_by);
        assert_eq!(unit.exec_start, expected.exec_start);
        assert_eq!(unit.exec_reload, expected.exec_reload);
        assert_eq!(unit.working_directory, expected.working_directory);
        // Order is significant and preserved: one `Environment=` directive is
        // rendered per entry in declared order.
        assert_eq!(unit.environment, expected.environment);
        assert_eq!(unit.restart, expected.restart);
        assert_eq!(unit.restart_sec, expected.restart_sec);
        assert_eq!(unit.limit_nofile, expected.limit_nofile);
        assert_eq!(unit.run_as, expected.run_as);
        assert_eq!(unit.protect_home, expected.protect_home);
        assert_eq!(unit.private_tmp, expected.private_tmp);
        assert_eq!(unit.no_new_privileges, expected.no_new_privileges);
        assert_eq!(spec.registration, module_spec().registration);
        assert_eq!(spec.placement, PlacementClass::ModuleHosts);
    }

    /// Names which spec rule a read-path rejection must report.
    type RuleCheck = fn(&ModuleSpecError) -> bool;

    #[test]
    fn the_read_path_runs_the_spec_validator_rather_than_trusting_the_producer() {
        // Each of these decodes cleanly and is refused by the validator, so a
        // consumer that never links a producer still refuses it. The case is
        // named by the source variant, not by "some error occurred".
        let cases: [(&str, RuleCheck); 4] = [
            (
                r#""exec_start":[{"var":"artifact-path"},{"var":"main-pid"}]"#,
                |error| matches!(error, ModuleSpecError::MainPidOutsideExecReload),
            ),
            (r#""exec_start":[]"#, |error| {
                matches!(error, ModuleSpecError::EmptyExecStart)
            }),
            (r#""exec_start":[{"literal":"/bin/sh"}]"#, |error| {
                matches!(error, ModuleSpecError::ExecStartNotArtifactPath)
            }),
            (
                r#""exec_start":[{"var":"artifact-path"}],"exec_reload":[]"#,
                |error| matches!(error, ModuleSpecError::EmptyExecReload),
            ),
        ];
        for (exec, is_expected) in cases {
            let entry =
                entry_json_with_spec("bin/c", Some(GIT_COMMIT), &spec_json(&unit_json(exec)));
            let json = format!(
                r#"{{"format_version":{MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{entry}]}}"#
            );
            let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect_err("a malformed spec must be refused on read");
            let ManifestError::InvalidSpec {
                ref archive_path,
                ref source,
            } = error
            else {
                panic!("exec {exec}: expected a spec rejection, got {error:?}");
            };
            assert_eq!(archive_path, "bin/c");
            assert!(is_expected(source), "exec {exec}: got {source:?}");
        }
    }

    #[test]
    fn the_read_path_refuses_a_unit_declaring_an_unloadable_limit() {
        // Both limit rules reach a consumer the way every other unit rule
        // does, through the read path, so a consumer that never links a
        // producer refuses the manifest rather than rendering a directive that
        // starves the service of every descriptor or one systemd's rlimit
        // parser refuses outright.
        let cases: [(&str, RuleCheck); 2] = [
            ("0", |source| {
                matches!(source, ModuleSpecError::ZeroLimitNofile)
            }),
            ("18446744073709551615", |source| {
                matches!(source, ModuleSpecError::InfiniteLimitNofile)
            }),
        ];
        for (limit, is_expected) in cases {
            let unit = unit_json(VALID_EXEC_START).replace(
                r#""restart_sec":5,"#,
                &format!(r#""restart_sec":5,"limit_nofile":{limit},"#),
            );
            let entry = entry_json_with_spec("bin/c", Some(GIT_COMMIT), &spec_json(&unit));
            let json = format!(
                r#"{{"format_version":{MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{entry}]}}"#
            );
            let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect_err("an unloadable limit must be refused on read");
            let ManifestError::InvalidSpec {
                ref archive_path,
                ref source,
            } = error
            else {
                panic!("limit {limit}: expected a spec rejection, got {error:?}");
            };
            assert_eq!(archive_path, "bin/c");
            assert!(is_expected(source), "limit {limit}: got {source:?}");
        }
    }

    #[test]
    fn the_read_path_enforces_the_kind_conditional_unit_rule() {
        // (`artifact` gives the container image the declaration it needs.)
        // A `native-binary` artifact declaring a spec with no unit.
        let no_unit = r#"{"registration":{"package_id":"c","service_name":"c","reload":{"sighup":{"process_path":"/opt/c"}}},"placement":"core-hosts"}"#;
        let entry = entry_json_with_spec("bin/c", Some(GIT_COMMIT), no_unit);
        let json = format!(
            r#"{{"format_version":{MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{entry}]}}"#
        );
        let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect_err("a native-binary spec must carry a unit");
        assert!(
            matches!(
                error,
                ManifestError::InvalidSpec {
                    source: ModuleSpecError::MissingUnit(_),
                    ..
                }
            ),
            "got: {error:?}"
        );

        // An artifact declaring no spec at all stays valid for every kind, and
        // that is exactly what every artifact shipping today does.
        for kind in [
            ArtifactKind::NativeBinary,
            ArtifactKind::ComposeBundle,
            ArtifactKind::StaticAssets,
            ArtifactKind::ContainerImage,
        ] {
            manifest_of(None, vec![artifact("bin/c", kind, &[Disposition::Install])])
                .expect("an artifact declaring no spec is valid for every kind");
        }
    }

    #[test]
    fn the_read_path_rejects_a_mismatched_package_id() {
        // The entry's component is `c`; the spec claims another package.
        let spec = spec_json(&unit_json(VALID_EXEC_START))
            .replace(r#""package_id":"c""#, r#""package_id":"somewhere-else""#);
        let entry = entry_json_with_spec("bin/c", Some(GIT_COMMIT), &spec);
        let json = format!(
            r#"{{"format_version":{MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{entry}]}}"#
        );
        let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect_err("a mismatched package_id must be rejected");
        assert!(
            matches!(
                error,
                ManifestError::InvalidSpec {
                    source: ModuleSpecError::PackageIdMismatch { .. },
                    ..
                }
            ),
            "got: {error:?}"
        );
    }

    #[test]
    fn a_valid_spec_parses_off_the_wire_form() {
        let entry = entry_json_with_spec(
            "bin/c",
            Some(GIT_COMMIT),
            &spec_json(&unit_json(VALID_EXEC_START)),
        );
        let json = format!(
            r#"{{"format_version":{MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{entry}]}}"#
        );
        let manifest = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect("a valid spec must parse");
        let spec = manifest
            .artifacts()
            .first()
            .expect("one artifact")
            .spec
            .as_ref()
            .expect("the spec is carried");
        assert_eq!(spec.placement, PlacementClass::CoreHosts);
        assert_eq!(spec.registration.cert_group_gid, None);
    }

    #[test]
    fn an_unknown_render_var_name_fails_to_deserialize_on_the_manifest_read_path() {
        // The typed argv element is what makes an unknown variable
        // unrepresentable: it never reaches the validator, let alone a
        // rendered `ExecStart=`.
        let unit = unit_json(r#""exec_start":[{"var":"no-such-variable"}]"#);
        let entry = entry_json_with_spec("bin/c", Some(GIT_COMMIT), &spec_json(&unit));
        let json = format!(
            r#"{{"format_version":{MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{entry}]}}"#
        );
        let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect_err("an unknown variable must not decode");
        assert!(matches!(error, ManifestError::Decode(_)), "got: {error:?}");
    }

    #[test]
    fn an_unknown_artifact_field_is_still_ignored() {
        // The spec structs deny unknown fields; `PayloadArtifact` keeps the
        // behaviour it has today, because the envelope's skew is caught by the
        // `format_version` range instead.
        let entry = entry_json("bin/c", Some(GIT_COMMIT))
            .replace(r#""component":"c""#, r#""component":"c","surprise":true"#);
        let json = format!(
            r#"{{"format_version":{MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{entry}]}}"#
        );
        let manifest = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect("an unknown artifact field must be ignored");
        assert_eq!(manifest.artifacts().len(), 1);
    }

    #[test]
    fn a_current_format_manifest_serializes_to_the_shape_this_schema_fixes() {
        // Byte-for-byte, so the on-disk shape is pinned rather than only the
        // round trip: no `spec` key on an artifact that declares none, and
        // `archive_members` as an array of `{"name","length"}` objects.
        let manifest = manifest_of(
            None,
            vec![artifact(
                "bin/native",
                ArtifactKind::NativeBinary,
                &[Disposition::Install],
            )],
        )
        .expect("manifest should be valid");
        let json = serde_json::to_string(&manifest).expect("serialization should succeed");
        let sha256 = "00".repeat(32);
        assert_eq!(
            json,
            format!(
                r#"{{"format_version":{MANIFEST_FORMAT_VERSION},"archive_members":[{{"name":"bin/native","length":{FIXTURE_MEMBER_LEN}}}],"artifacts":[{{"component":"example","version":"1.2.3","commit":"{GIT_COMMIT}","target_arch":"x86_64","kind":"native-binary","dispositions":["install"],"archive_path":"bin/native","sha256":"{sha256}"}}]}}"#
            )
        );
    }

    #[test]
    fn every_version_in_the_window_is_accepted_including_the_floor() {
        // The two refusals either side of the window have their own tests; what
        // this one pins is that the window is not a point. Written by
        // interpolating the constants, so the next bump stays a repoint of them
        // rather than a search for a literal.
        for version in MIN_MANIFEST_FORMAT_VERSION..=MAX_MANIFEST_FORMAT_VERSION {
            let manifest = PayloadManifest::parse(
                versioned_json(version).as_bytes(),
                LEGACY_UNVERSIONED_FOOTER_VERSION,
            )
            .expect("a version inside the window must be accepted");
            assert_eq!(manifest.format_version(), Some(version));
        }
    }

    /// A manager endpoint in the form [`RenderVar::ManagerEndpoint`]
    /// documents: a certificate identity, a numeric address, and a port.
    const MANAGER_ENDPOINT: &str = "review@192.0.2.10:38390";

    /// The context the two read-path render tests resolve the `c` fixture
    /// against, differing only in whether the caller has a manager endpoint to
    /// supply.
    fn read_path_context(manager_endpoint: Option<&str>) -> RenderContext<'_> {
        RenderContext {
            artifact_path: "/opt/c/bin/c",
            config_path: "/etc/c/c.toml",
            data_dir: "/var/lib/c",
            instance_id: "1",
            hostname: "host-a",
            domain: "c.internal",
            cert_path: "/var/lib/c/cert.pem",
            key_path: "/var/lib/c/key.pem",
            ca_bundle_path: "/var/lib/c/ca-bundle.pem",
            manager_endpoint,
            service_account: None,
            privilege_profile: None,
            namespace: "c",
            service_name: "c",
            instance: None,
            component: "c",
            kind: ArtifactKind::NativeBinary,
        }
    }

    #[test]
    fn a_manifest_at_the_floor_still_carries_a_spec_that_validates_and_renders() {
        // The floor stayed put because the schema growth above it is additive,
        // and that claim is only worth as much as this: a manifest written at
        // the floor still decodes, still passes the validator on the read
        // path, and still renders the unit it declares.
        let entry = entry_json_with_spec(
            "bin/c",
            Some(GIT_COMMIT),
            &spec_json(&unit_json(VALID_EXEC_START)),
        );
        let json = format!(
            r#"{{"format_version":{MIN_MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{entry}]}}"#
        );
        let manifest = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect("a manifest at the floor must parse");
        let spec = manifest
            .artifacts()
            .first()
            .expect("one artifact")
            .spec
            .as_ref()
            .expect("the spec is carried");
        assert_eq!(spec.placement, PlacementClass::CoreHosts);

        // A manifest at the floor names the variable nowhere, so a caller with
        // nothing to supply still renders it.
        let rendered = render_unit(spec, &read_path_context(None))
            .expect("a spec at the floor must render")
            .expect("the spec declares a unit");
        assert_eq!(
            rendered.text,
            "[Unit]\nDescription=C\n\n[Service]\nExecStart=/opt/c/bin/c\nRestart=always\n\
             RestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n"
        );
    }

    #[test]
    fn a_manifest_at_the_floor_version_still_decodes_validates_and_renders_without_a_limit() {
        // The floor stayed put across the `limit_nofile` bump precisely so an
        // already-published payload keeps working. That promise is about the
        // whole read path, so this exercises it to the rendered bytes rather
        // than stopping at the decode.
        let entry = entry_json_with_spec(
            "bin/c",
            Some(GIT_COMMIT),
            &spec_json(&unit_json(VALID_EXEC_START)),
        );
        let json = format!(
            r#"{{"format_version":{MIN_MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{entry}]}}"#
        );
        let manifest = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect("a manifest at the floor version must still parse");
        assert_eq!(manifest.format_version(), Some(MIN_MANIFEST_FORMAT_VERSION));

        let spec = manifest
            .artifacts()
            .first()
            .expect("one artifact")
            .spec
            .as_ref()
            .expect("the artifact declares a spec");
        let unit = spec.unit.as_ref().expect("the spec declares a unit");
        assert_eq!(unit.limit_nofile, None);

        let rendered = render_unit(spec, &read_path_context(None))
            .expect("a floor-version spec must render")
            .expect("the spec declares a unit");
        assert!(!rendered.text.contains("Limit"), "got: {}", rendered.text);
    }

    #[test]
    fn a_manifest_at_the_current_version_renders_a_declared_descriptor_limit() {
        // The positive mirror of the floor test above, and the read path this
        // bump was cut for: a producer's wire form carries the key, the
        // validator on the read path accepts it, and the renderer puts the
        // directive in the unit. Driven from the wire form rather than a
        // hand-built template, so nothing here is reachable only in-process.
        const LIMIT: u64 = 8000;
        let unit = unit_json(VALID_EXEC_START).replace(
            r#""restart_sec":5,"#,
            &format!(r#""restart_sec":5,"limit_nofile":{LIMIT},"#),
        );
        let entry = entry_json_with_spec("bin/c", Some(GIT_COMMIT), &spec_json(&unit));
        let json = format!(
            r#"{{"format_version":{MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{entry}]}}"#
        );
        let manifest = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect("a manifest declaring a limit must parse");
        let spec = manifest
            .artifacts()
            .first()
            .expect("one artifact")
            .spec
            .as_ref()
            .expect("the spec is carried");
        assert_eq!(
            spec.unit
                .as_ref()
                .expect("the spec declares a unit")
                .limit_nofile,
            Some(LIMIT)
        );

        let rendered = render_unit(spec, &read_path_context(None))
            .expect("a spec declaring a limit must render")
            .expect("the spec declares a unit");
        assert_eq!(
            rendered.text,
            format!(
                "[Unit]\nDescription=C\n\n[Service]\nExecStart=/opt/c/bin/c\n\
                 Restart=always\nRestartSec=5\nLimitNOFILE={LIMIT}\n\n\
                 [Install]\nWantedBy=multi-user.target\n"
            )
        );
    }

    /// Parses a current-version manifest whose one `c` unit is `unit`, and
    /// renders it with the product account supplied and `privilege_profile`
    /// selected.
    fn render_current_version_unit(
        unit: &str,
        privilege_profile: Option<PrivilegeProfileName>,
    ) -> String {
        let entry = entry_json_with_spec("bin/c", Some(GIT_COMMIT), &spec_json(unit));
        let json = format!(
            r#"{{"format_version":{MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{entry}]}}"#
        );
        let manifest = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect("a current-version manifest must parse");
        let spec = manifest
            .artifacts()
            .first()
            .expect("one artifact")
            .spec
            .as_ref()
            .expect("the spec is carried");
        let context = RenderContext {
            service_account: Some(ServiceAccount::Security),
            privilege_profile,
            ..read_path_context(None)
        };
        render_unit(spec, &context)
            .expect("the spec must render")
            .expect("the spec declares a unit")
            .text
    }

    #[test]
    fn a_manifest_at_the_current_version_renders_a_unit_declaring_run_as_root() {
        // The wire-driven mirror of the descriptor-limit test above: the key
        // crosses the manifest, the read path accepts it, and the renderer
        // drops the `User=` line the caller's account would otherwise produce.
        let declared = unit_json(VALID_EXEC_START)
            .replace(r#""restart_sec":5,"#, r#""restart_sec":5,"run_as":"root","#);
        assert_eq!(
            render_current_version_unit(&declared, None),
            "[Unit]\nDescription=C\n\n[Service]\nExecStart=/opt/c/bin/c\nRestart=always\n\
             RestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n"
        );

        // The same unit without the key runs as the supplied account.
        assert_eq!(
            render_current_version_unit(&unit_json(VALID_EXEC_START), None),
            "[Unit]\nDescription=C\n\n[Service]\nUser=clumit-security\nExecStart=/opt/c/bin/c\n\
             Restart=always\nRestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n"
        );
    }

    #[test]
    fn a_manifest_refuses_a_run_as_outside_its_vocabulary() {
        for refused in [r#""Root""#, r#""clumit-security""#, "0"] {
            let unit = unit_json(VALID_EXEC_START).replace(
                r#""restart_sec":5,"#,
                &format!(r#""restart_sec":5,"run_as":{refused},"#),
            );
            let entry = entry_json_with_spec("bin/c", Some(GIT_COMMIT), &spec_json(&unit));
            let json = format!(
                r#"{{"format_version":{MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{entry}]}}"#
            );
            assert!(
                PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION).is_err(),
                "`run_as` {refused} must not parse"
            );
        }
    }

    #[test]
    fn run_as_is_not_gated_by_format_version() {
        // As with `limit_nofile`, the key is optional and its absence is the
        // older behaviour, so every version in the window decodes it.
        let unit = unit_json(VALID_EXEC_START)
            .replace(r#""restart_sec":5,"#, r#""restart_sec":5,"run_as":"root","#);
        let entry = entry_json_with_spec("bin/c", Some(GIT_COMMIT), &spec_json(&unit));
        for version in MIN_MANIFEST_FORMAT_VERSION..=MAX_MANIFEST_FORMAT_VERSION {
            let json =
                format!(r#"{{"format_version":{version},{MEMBERS_JSON}"artifacts":[{entry}]}}"#);
            let manifest =
                PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                    .unwrap_or_else(|error| panic!("version {version} must parse: {error}"));
            let run_as = manifest
                .artifacts()
                .first()
                .expect("one artifact")
                .spec
                .as_ref()
                .and_then(|spec| spec.unit.as_ref())
                .expect("the spec declares a unit")
                .run_as;
            assert_eq!(run_as, Some(RunAs::Root), "version {version}");
        }
    }

    /// The `c` fixture's unit declaring `groups` as its
    /// `supplementary_groups` value, verbatim.
    fn unit_json_with_groups(groups: &str) -> String {
        unit_json(VALID_EXEC_START).replace(
            r#""restart_sec":5,"#,
            &format!(r#""restart_sec":5,"supplementary_groups":{groups},"#),
        )
    }

    /// A manifest stamped `version` whose one `c` artifact declares `unit`.
    fn manifest_json_with_unit(version: u32, unit: &str) -> String {
        let entry = entry_json_with_spec("bin/c", Some(GIT_COMMIT), &spec_json(unit));
        format!(r#"{{"format_version":{version},{MEMBERS_JSON}"artifacts":[{entry}]}}"#)
    }

    #[test]
    fn a_manifest_at_the_current_version_renders_a_unit_declaring_supplementary_groups() {
        // The wire-driven mirror of the `run_as` test above: the key crosses
        // the manifest, the read path accepts it, and the renderer puts the
        // line right after the caller's `User=`.
        assert_eq!(
            render_current_version_unit(&unit_json_with_groups(r#"["adm"]"#), None),
            "[Unit]\nDescription=C\n\n[Service]\nUser=clumit-security\n\
             SupplementaryGroups=adm\nExecStart=/opt/c/bin/c\nRestart=always\n\
             RestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n"
        );
    }

    #[test]
    fn a_manifest_at_the_supplementary_groups_version_parses_a_declared_group() {
        let json = manifest_json_with_unit(
            SUPPLEMENTARY_GROUPS_FORMAT_VERSION,
            &unit_json_with_groups(r#"["adm"]"#),
        );
        let manifest = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect("a manifest at the groups version must parse");
        let groups = &manifest
            .artifacts()
            .first()
            .expect("one artifact")
            .spec
            .as_ref()
            .and_then(|spec| spec.unit.as_ref())
            .expect("the spec declares a unit")
            .supplementary_groups;
        assert_eq!(groups, &[SupplementaryGroup::Adm]);
    }

    #[test]
    fn supplementary_groups_are_refused_in_a_manifest_stamped_below_their_version() {
        let declaring = unit_json_with_groups(r#"["adm"]"#);
        for version in MIN_MANIFEST_FORMAT_VERSION..SUPPLEMENTARY_GROUPS_FORMAT_VERSION {
            let json = manifest_json_with_unit(version, &declaring);
            let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect_err("groups below their version must be refused");
            assert!(
                matches!(
                    error,
                    ManifestError::SupplementaryGroupsBeforeFormat {
                        ref archive_path,
                        format_version,
                    } if archive_path == "bin/c" && format_version == version
                ),
                "version {version}: got {error:?}"
            );

            // The typed door refuses it identically: the gate lives in the one
            // validation point every constructor routes through.
            let error = serde_json::from_str::<PayloadManifest>(&json)
                .expect_err("the derived decode must refuse it too");
            assert!(
                error.to_string().contains("supplementary groups"),
                "version {version}: got {error}"
            );

            // An empty list is absence, which every version can express.
            let json = manifest_json_with_unit(version, &unit_json_with_groups("[]"));
            PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .unwrap_or_else(|error| panic!("version {version} must parse: {error}"));

            // The gate runs after the spec validator, so a spec that is
            // invalid on its own terms reports that rule rather than its
            // version.
            let beside_root =
                declaring.replace(r#""restart_sec":5,"#, r#""restart_sec":5,"run_as":"root","#);
            let json = manifest_json_with_unit(version, &beside_root);
            let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect_err("groups beside run_as must be refused");
            assert!(
                matches!(
                    error,
                    ManifestError::InvalidSpec {
                        source: ModuleSpecError::SupplementaryGroupsWithRunAs,
                        ..
                    }
                ),
                "version {version}: got {error:?}"
            );
        }
    }

    #[test]
    fn the_read_path_refuses_a_duplicated_group_and_groups_beside_run_as() {
        let cases: [(String, RuleCheck); 2] = [
            (unit_json_with_groups(r#"["adm","adm"]"#), |error| {
                matches!(
                    error,
                    ModuleSpecError::DuplicateSupplementaryGroup(SupplementaryGroup::Adm)
                )
            }),
            (
                unit_json_with_groups(r#"["adm"]"#)
                    .replace(r#""restart_sec":5,"#, r#""restart_sec":5,"run_as":"root","#),
                |error| matches!(error, ModuleSpecError::SupplementaryGroupsWithRunAs),
            ),
        ];
        for (unit, is_expected) in cases {
            let json = manifest_json_with_unit(MANIFEST_FORMAT_VERSION, &unit);
            let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect_err("a malformed group list must be refused on read");
            let ManifestError::InvalidSpec {
                ref archive_path,
                ref source,
            } = error
            else {
                panic!("unit {unit}: expected a spec rejection, got {error:?}");
            };
            assert_eq!(archive_path, "bin/c");
            assert!(is_expected(source), "unit {unit}: got {source:?}");
        }
    }

    #[test]
    fn a_manifest_refuses_a_supplementary_group_outside_its_vocabulary() {
        for refused in [r#""Adm""#, r#""wheel""#, "0"] {
            let json = manifest_json_with_unit(
                MANIFEST_FORMAT_VERSION,
                &unit_json_with_groups(&format!("[{refused}]")),
            );
            assert!(
                PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION).is_err(),
                "supplementary group {refused} must not parse"
            );
        }
    }

    #[test]
    fn the_producer_writes_a_declared_group_and_reads_it_back() {
        let mut spec = module_spec();
        let unit = spec.unit.as_mut().expect("fixture carries a unit");
        unit.run_as = None;
        unit.supplementary_groups = vec![SupplementaryGroup::Adm];
        let mut declaring = artifact(
            "bin/native",
            ArtifactKind::NativeBinary,
            &[Disposition::Install],
        );
        declaring.spec = Some(spec);
        let manifest =
            manifest_of(None, vec![declaring]).expect("the producer accepts a declared group");
        let json = serde_json::to_string(&manifest).expect("serialization should succeed");
        assert!(
            json.contains(r#""supplementary_groups":["adm"]"#),
            "got: {json}"
        );
        let restored = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect("the producer's manifest must parse");
        assert_eq!(restored, manifest);
    }

    /// The four profiles of the issue's test plan, in declared order, as the
    /// wire form of a `privilege_profiles` member.
    const PROFILES_JSON: &str = r#""privilege_profiles":[{"name":"root","run_as":"root"},{"name":"replay"},{"name":"af-packet","ambient_capabilities":["net-raw","net-admin"],"limit_memlock":"infinity"},{"name":"dpdk","limit_memlock":"infinity","supplementary_groups":["clumit-security-vfio"]}]"#;

    /// The `c` fixture's unit with `profiles` — a `"privilege_profiles":...`
    /// member — added after `no_new_privileges`, where the field serializes.
    fn unit_json_with_profiles(profiles: &str) -> String {
        unit_json(VALID_EXEC_START).replace(
            r#""no_new_privileges":false}"#,
            &format!(r#""no_new_privileges":false,{profiles}}}"#),
        )
    }

    /// [`PROFILES_JSON`] as records.
    fn four_profiles() -> Vec<PrivilegeProfile> {
        vec![
            PrivilegeProfile {
                name: PrivilegeProfileName::Root,
                run_as: Some(RunAs::Root),
                ambient_capabilities: Vec::new(),
                limit_memlock: None,
                supplementary_groups: Vec::new(),
            },
            PrivilegeProfile {
                name: PrivilegeProfileName::Replay,
                run_as: None,
                ambient_capabilities: Vec::new(),
                limit_memlock: None,
                supplementary_groups: Vec::new(),
            },
            PrivilegeProfile {
                name: PrivilegeProfileName::AfPacket,
                run_as: None,
                ambient_capabilities: vec![Capability::NetRaw, Capability::NetAdmin],
                limit_memlock: Some(MemlockLimit::Infinity),
                supplementary_groups: Vec::new(),
            },
            PrivilegeProfile {
                name: PrivilegeProfileName::Dpdk,
                run_as: None,
                ambient_capabilities: Vec::new(),
                limit_memlock: Some(MemlockLimit::Infinity),
                supplementary_groups: vec![SupplementaryGroup::SecurityVfio],
            },
        ]
    }

    #[test]
    fn a_manifest_at_the_current_version_renders_each_privilege_profile() {
        // Wire-driven like the groups test above: the key crosses the
        // manifest, the read path accepts it, and each selection renders its
        // own `[Service]` lines.
        let declared = unit_json_with_profiles(PROFILES_JSON);
        let cases = [
            (
                PrivilegeProfileName::Root,
                "ExecStart=/opt/c/bin/c\nRestart=always\nRestartSec=5\n",
            ),
            (
                PrivilegeProfileName::Replay,
                "User=clumit-security\nCapabilityBoundingSet=\nExecStart=/opt/c/bin/c\n\
                 Restart=always\nRestartSec=5\n",
            ),
            (
                PrivilegeProfileName::AfPacket,
                "User=clumit-security\nAmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN\n\
                 CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN\nExecStart=/opt/c/bin/c\n\
                 Restart=always\nRestartSec=5\nLimitMEMLOCK=infinity\n",
            ),
            (
                PrivilegeProfileName::Dpdk,
                "User=clumit-security\nSupplementaryGroups=clumit-security-vfio\n\
                 CapabilityBoundingSet=\nExecStart=/opt/c/bin/c\nRestart=always\n\
                 RestartSec=5\nLimitMEMLOCK=infinity\n",
            ),
        ];
        for (profile, service) in cases {
            assert_eq!(
                render_current_version_unit(&declared, Some(profile)),
                format!(
                    "[Unit]\nDescription=C\n\n[Service]\n{service}\n\
                     [Install]\nWantedBy=multi-user.target\n"
                ),
                "profile {profile:?}"
            );
        }
    }

    #[test]
    fn privilege_profiles_are_refused_in_a_manifest_stamped_below_their_version() {
        let declaring = unit_json_with_profiles(PROFILES_JSON);
        for version in MIN_MANIFEST_FORMAT_VERSION..PRIVILEGE_PROFILES_FORMAT_VERSION {
            let json = manifest_json_with_unit(version, &declaring);
            let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect_err("profiles below their version must be refused");
            assert!(
                matches!(
                    error,
                    ManifestError::PrivilegeProfilesBeforeFormat {
                        ref archive_path,
                        format_version,
                    } if archive_path == "bin/c" && format_version == version
                ),
                "version {version}: got {error:?}"
            );

            // The typed door refuses it identically.
            let error = serde_json::from_str::<PayloadManifest>(&json)
                .expect_err("the derived decode must refuse it too");
            assert!(
                error.to_string().contains("privilege profiles"),
                "version {version}: got {error}"
            );
        }

        // An empty list is absence, which every version can express.
        for version in MIN_MANIFEST_FORMAT_VERSION..=MAX_MANIFEST_FORMAT_VERSION {
            let json = manifest_json_with_unit(
                version,
                &unit_json_with_profiles(r#""privilege_profiles":[]"#),
            );
            PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .unwrap_or_else(|error| panic!("version {version} must parse: {error}"));
            serde_json::from_str::<PayloadManifest>(&json)
                .unwrap_or_else(|error| panic!("version {version} must decode: {error}"));
        }
    }

    #[test]
    fn the_read_path_refuses_an_invalid_profile_set() {
        let cases: [(String, RuleCheck); 3] = [
            (
                unit_json_with_profiles(
                    r#""privilege_profiles":[{"name":"replay"},{"name":"replay"}]"#,
                ),
                |error| {
                    matches!(
                        error,
                        ModuleSpecError::DuplicatePrivilegeProfile(PrivilegeProfileName::Replay)
                    )
                },
            ),
            (
                unit_json_with_profiles(r#""privilege_profiles":[{"name":"root"}]"#),
                |error| {
                    matches!(
                        error,
                        ModuleSpecError::RunAsMismatchesProfileName(PrivilegeProfileName::Root)
                    )
                },
            ),
            (
                unit_json_with_groups(r#"["clumit-security-vfio"]"#),
                |error| matches!(error, ModuleSpecError::SecurityVfioOutsideProfile),
            ),
        ];
        for (unit, is_expected) in cases {
            let json = manifest_json_with_unit(MANIFEST_FORMAT_VERSION, &unit);
            let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect_err("an invalid profile set must be refused on read");
            let ManifestError::InvalidSpec {
                ref archive_path,
                ref source,
            } = error
            else {
                panic!("unit {unit}: expected a spec rejection, got {error:?}");
            };
            assert_eq!(archive_path, "bin/c");
            assert!(is_expected(source), "unit {unit}: got {source:?}");
        }

        // The VFIO group outside a profile is refused at every version, with
        // or without profiles beside it, and as that rule rather than as a
        // version gate.
        let vfio = unit_json_with_groups(r#"["clumit-security-vfio"]"#);
        let vfio_beside_profiles = vfio.replace(
            r#""no_new_privileges":false}"#,
            &format!(r#""no_new_privileges":false,{PROFILES_JSON}}}"#),
        );
        for version in MIN_MANIFEST_FORMAT_VERSION..=MAX_MANIFEST_FORMAT_VERSION {
            for unit in [&vfio, &vfio_beside_profiles] {
                let json = manifest_json_with_unit(version, unit);
                let error =
                    PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                        .expect_err("the group outside a profile must be refused");
                assert!(
                    matches!(
                        error,
                        ManifestError::InvalidSpec {
                            source: ModuleSpecError::SecurityVfioOutsideProfile,
                            ..
                        }
                    ),
                    "version {version} unit {unit}: got {error:?}"
                );
            }
        }
    }

    #[test]
    fn the_producer_writes_declared_profiles_and_reads_them_back() {
        let mut spec = module_spec();
        let unit = spec.unit.as_mut().expect("fixture carries a unit");
        unit.run_as = None;
        unit.privilege_profiles = four_profiles();
        let mut declaring = artifact(
            "bin/native",
            ArtifactKind::NativeBinary,
            &[Disposition::Install],
        );
        declaring.spec = Some(spec);
        let manifest =
            manifest_of(None, vec![declaring]).expect("the producer accepts declared profiles");
        assert_eq!(manifest.format_version(), Some(MANIFEST_FORMAT_VERSION));
        let json = serde_json::to_string(&manifest).expect("serialization should succeed");
        assert!(
            json.contains(&format!(r#""no_new_privileges":true,{PROFILES_JSON}}}"#)),
            "got: {json}"
        );
        let restored = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect("the producer's manifest must parse");
        assert_eq!(restored, manifest);
        // And the bytes survive a second trip unchanged.
        assert_eq!(
            serde_json::to_string(&restored).expect("serialization should succeed"),
            json
        );
    }

    #[test]
    fn a_manifest_at_the_current_version_renders_a_spec_naming_the_manager_endpoint() {
        // The mirror of the test above, and the read path the bump was cut
        // for: a producer's manifest declares the variable, the validator on
        // the read path accepts it, and the renderer substitutes the caller's
        // value as one final argument. The wire form is what a producer
        // writes, so nothing here is reached only through a hand-built spec.
        let exec_start = r#""exec_start":[{"var":"artifact-path"},{"var":"manager-endpoint"}]"#;
        let entry = entry_json_with_spec(
            "bin/c",
            Some(GIT_COMMIT),
            &spec_json(&unit_json(exec_start)),
        );
        let json = format!(
            r#"{{"format_version":{MANIFEST_FORMAT_VERSION},{MEMBERS_JSON}"artifacts":[{entry}]}}"#
        );
        let manifest = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect("a manifest naming the variable must parse");
        let spec = manifest
            .artifacts()
            .first()
            .expect("one artifact")
            .spec
            .as_ref()
            .expect("the spec is carried");
        assert_eq!(
            spec.unit
                .as_ref()
                .expect("the spec declares a unit")
                .exec_start,
            vec![
                Arg::Var(RenderVar::ArtifactPath),
                Arg::Var(RenderVar::ManagerEndpoint)
            ]
        );

        let rendered = render_unit(spec, &read_path_context(Some(MANAGER_ENDPOINT)))
            .expect("a spec naming a supplied variable must render")
            .expect("the spec declares a unit");
        assert_eq!(
            rendered.text,
            format!(
                "[Unit]\nDescription=C\n\n[Service]\nExecStart=/opt/c/bin/c {MANAGER_ENDPOINT}\n\
                 Restart=always\nRestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n"
            )
        );

        // And the same manifest against a caller with no such peer is refused
        // rather than rendered with anything in its place.
        let error = render_unit(spec, &read_path_context(None))
            .expect_err("an unresolved variable must be refused");
        assert!(
            matches!(
                error,
                RenderError::UnresolvedVariable {
                    var: RenderVar::ManagerEndpoint
                }
            ),
            "got: {error:?}"
        );
    }

    #[test]
    fn an_unversioned_manifest_carrying_a_spec_is_rejected() {
        // Without this term the version gate would not hold: a hand-edited
        // manifest with no `format_version` but a `spec` would parse as a
        // legacy payload and hand a root daemon an instruction set that
        // bypassed the gate entirely.
        let entry = entry_json_with_spec("bin/c", None, &spec_json(&unit_json(VALID_EXEC_START)));
        let json = format!(r#"{{"artifacts":[{entry}]}}"#);
        let document: serde_json::Value =
            serde_json::from_str(&json).expect("document should decode");
        assert!(!is_pre_versioned_baseline(
            LEGACY_UNVERSIONED_FOOTER_VERSION,
            &document
        ));

        let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect_err("an unversioned manifest carrying a spec must be rejected");
        assert!(
            matches!(error, ManifestError::BaselineWithSpec(ref path) if path == "bin/c"),
            "got: {error:?}"
        );

        // The same manifest with the spec removed is the genuine legacy shape
        // and still opens exactly as it does today.
        let baseline = format!(r#"{{"artifacts":[{}]}}"#, entry_json("bin/c", None));
        let manifest =
            PayloadManifest::parse(baseline.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect("a genuine legacy payload still parses");
        assert_eq!(manifest.format_version(), None);
        assert_eq!(
            manifest.artifacts().first().expect("one artifact").spec,
            None
        );
    }

    #[test]
    fn an_unversioned_manifest_carrying_an_explicit_null_bump_key_is_rejected() {
        // Every fingerprint term reads presence, never the value. A
        // pre-versioned producer emitted none of these keys in any form —
        // each is `skip_serializing_if = "Option::is_none"` — so the key alone
        // proves the document was hand-edited, and a `null` value must not buy
        // it back into the baseline allowance.
        let with_null_commit = entry_json("bin/c", None)
            .replace(r#""component":"c""#, r#""component":"c","commit":null"#);
        let json = format!(r#"{{"artifacts":[{with_null_commit}]}}"#);
        let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect_err("an unversioned artifact with a null commit key must be rejected");
        assert!(
            matches!(error, ManifestError::BaselineWithCommit(ref path) if path == "bin/c"),
            "got: {error:?}"
        );

        let with_null_spec = entry_json("bin/c", None)
            .replace(r#""component":"c""#, r#""component":"c","spec":null"#);
        let json = format!(r#"{{"artifacts":[{with_null_spec}]}}"#);
        let document: serde_json::Value =
            serde_json::from_str(&json).expect("document should decode");
        assert!(!is_pre_versioned_baseline(
            LEGACY_UNVERSIONED_FOOTER_VERSION,
            &document
        ));
        let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect_err("an unversioned artifact with a null spec key must be rejected");
        assert!(
            matches!(error, ManifestError::BaselineWithSpec(ref path) if path == "bin/c"),
            "got: {error:?}"
        );

        let entry = entry_json("bin/c", None);
        let json = format!(r#"{{"trust_set":null,"artifacts":[{entry}]}}"#);
        let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect_err("an unversioned manifest with a null trust_set key must be rejected");
        assert!(
            matches!(error, ManifestError::BaselineWithTrustSet),
            "got: {error:?}"
        );
    }

    #[test]
    fn an_explicit_null_format_version_reads_as_absent() {
        // A missing key and an explicit `null` must mean the same thing, so the
        // two stages cannot disagree about which manifests are unversioned.
        let entry = entry_json("bin/c", None);
        let json = format!(r#"{{"format_version":null,"artifacts":[{entry}]}}"#);
        let manifest = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect("an explicit null format_version is the baseline shape");
        assert_eq!(manifest.format_version(), None);
    }

    /// The `image` values a key-presence refusal must not care about.
    const ANY_IMAGE_VALUES: [&str; 4] = ["null", "{}", r#""scalar""#, "7"];

    #[test]
    fn the_writer_emits_a_declaration_on_an_image_and_no_key_elsewhere() {
        let manifest = manifest_of(
            None,
            vec![
                artifact(
                    "bin/native",
                    ArtifactKind::NativeBinary,
                    &[Disposition::Install],
                ),
                artifact(
                    "images/web.tar",
                    ArtifactKind::ContainerImage,
                    &[Disposition::Install],
                ),
            ],
        )
        .expect("a declared image is valid");
        assert_eq!(manifest.format_version(), Some(MANIFEST_FORMAT_VERSION));
        let document: serde_json::Value =
            serde_json::to_value(&manifest).expect("serialization should succeed");
        let artifacts = document["artifacts"].as_array().expect("an array");
        assert!(artifacts[0].get("image").is_none(), "got: {document}");
        assert_eq!(
            artifacts[1]["image"],
            serde_json::to_value(declaration()).expect("serializes")
        );

        // Both doors read it back unchanged.
        let json = serde_json::to_string(&manifest).expect("serialization should succeed");
        let parsed = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect("the parse accepts what the writer wrote");
        let decoded: PayloadManifest = serde_json::from_str(&json).expect("so does serde");
        assert_eq!(parsed, manifest);
        assert_eq!(decoded, manifest);
    }

    #[test]
    fn a_current_image_artifact_without_a_declaration_is_refused_at_every_door() {
        let image = with_kind(
            &entry_json("images/web.tar", Some(GIT_COMMIT)),
            "container-image",
        );
        for entry in [image.clone(), with_key(&image, "image", "null")] {
            let error = refused_by_both_doors(&manifest_json_at(MANIFEST_FORMAT_VERSION, &[entry]));
            assert!(
                matches!(error, ManifestError::MissingImageDeclaration(ref path) if path == "images/web.tar"),
                "got: {error:?}"
            );
        }

        let error = manifest_of(
            None,
            vec![bare_artifact(
                "images/web.tar",
                ArtifactKind::ContainerImage,
                &[Disposition::Install],
            )],
        )
        .expect_err("the producer must declare its image");
        assert!(
            matches!(error, ManifestError::MissingImageDeclaration(_)),
            "got: {error:?}"
        );
    }

    #[test]
    fn a_current_non_image_artifact_refuses_the_image_key_whatever_its_value() {
        for kind in ["native-binary", "compose-bundle", "static-assets"] {
            let entry = with_kind(&entry_json("bin/c", Some(GIT_COMMIT)), kind);
            let mut values = ANY_IMAGE_VALUES.map(str::to_string).to_vec();
            values.push(declaration_json());
            for value in values {
                let json = manifest_json_at(
                    MANIFEST_FORMAT_VERSION,
                    &[with_key(&entry, "image", &value)],
                );
                let error = refused_by_both_doors(&json);
                assert!(
                    matches!(
                        error,
                        ManifestError::ImageOnNonImageArtifact { ref archive_path, .. }
                            if archive_path == "bin/c"
                    ),
                    "{kind} {value}: got {error:?}"
                );
            }
            // The absent-key form is the one a current manifest writes.
            PayloadManifest::parse(
                manifest_json_at(MANIFEST_FORMAT_VERSION, &[entry]).as_bytes(),
                LEGACY_UNVERSIONED_FOOTER_VERSION,
            )
            .expect("no key is the valid form");
        }

        let mut native = artifact("bin/c", ArtifactKind::NativeBinary, &[Disposition::Install]);
        native.image = Some(declaration());
        let error = manifest_of(None, vec![native]).expect_err("the producer path refuses it too");
        assert!(
            matches!(
                error,
                ManifestError::ImageOnNonImageArtifact {
                    kind: ArtifactKind::NativeBinary,
                    ..
                }
            ),
            "got: {error:?}"
        );
    }

    #[test]
    fn a_legacy_manifest_refuses_the_image_key_whatever_its_value() {
        for version in MIN_MANIFEST_FORMAT_VERSION..IMAGE_DECLARATION_FORMAT_VERSION {
            for kind in ["container-image", "native-binary"] {
                let entry = with_kind(&entry_json("bin/c", Some(GIT_COMMIT)), kind);
                let mut values = ANY_IMAGE_VALUES.map(str::to_string).to_vec();
                values.push(declaration_json());
                for value in values {
                    let json = manifest_json_at(version, &[with_key(&entry, "image", &value)]);
                    let error = refused_by_both_doors(&json);
                    assert!(
                        matches!(
                            error,
                            ManifestError::ImageBeforeDeclarationFormat { ref archive_path, format_version }
                                if archive_path == "bin/c" && format_version == version
                        ),
                        "v{version} {kind} {value}: got {error:?}"
                    );
                }
                // Without the key a legacy image stays exactly as readable as
                // before, and nothing is synthesized onto it.
                let manifest = PayloadManifest::parse(
                    manifest_json_at(version, &[entry]).as_bytes(),
                    LEGACY_UNVERSIONED_FOOTER_VERSION,
                )
                .expect("a legacy artifact without the key still parses");
                assert_eq!(manifest.artifacts()[0].image, None);
            }
        }
    }

    #[test]
    fn an_unrelated_unknown_artifact_key_keeps_its_old_compatibility() {
        for version in MIN_MANIFEST_FORMAT_VERSION..=MAX_MANIFEST_FORMAT_VERSION {
            let mut entry = with_key(&entry_json("bin/c", Some(GIT_COMMIT)), "surprise", "null");
            if version >= IMAGE_DECLARATION_FORMAT_VERSION {
                entry = with_key(
                    &with_kind(&entry, "container-image"),
                    "image",
                    &declaration_json(),
                );
            }
            let json = manifest_json_at(version, &[entry]);
            PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect("an unknown key is still ignored");
            serde_json::from_str::<PayloadManifest>(&json).expect("at both doors");
        }
    }

    #[test]
    fn an_unversioned_baseline_refuses_the_image_key_at_the_artifact_loop() {
        let entry = entry_json("bin/c", None);
        // Absent: still the baseline shape.
        let manifest = PayloadManifest::parse(
            format!(r#"{{"artifacts":[{entry}]}}"#).as_bytes(),
            LEGACY_UNVERSIONED_FOOTER_VERSION,
        )
        .expect("a baseline without the key still parses");
        assert_eq!(manifest.artifacts()[0].image, None);

        let mut values = ANY_IMAGE_VALUES.map(str::to_string).to_vec();
        values.push(declaration_json());
        for value in &values {
            let json = format!(r#"{{"artifacts":[{}]}}"#, with_key(&entry, "image", value));
            // The stage-1 predicate is unchanged: the key is not one of its
            // terms, so the document passes the gate and the refusal comes
            // from the per-artifact image check.
            let document: serde_json::Value =
                serde_json::from_str(&json).expect("document should decode");
            assert!(is_pre_versioned_baseline(
                LEGACY_UNVERSIONED_FOOTER_VERSION,
                &document
            ));
            let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect_err("a baseline must not carry an image key");
            assert!(
                matches!(error, ManifestError::BaselineWithImage(ref path) if path == "bin/c"),
                "{value}: got {error:?}"
            );
            // The serde door still refuses the missing version before any of
            // this, and admits no baseline at all.
            let error = serde_json::from_str::<PayloadManifest>(&json)
                .expect_err("serde admits no baseline");
            assert!(error.to_string().contains("format_version"), "got: {error}");
        }

        // An earlier baseline-gate failure keeps its verdict.
        let with_commit = with_key(&entry_json("bin/c", Some(GIT_COMMIT)), "image", "null");
        let error = PayloadManifest::parse(
            format!(r#"{{"artifacts":[{with_commit}]}}"#).as_bytes(),
            LEGACY_UNVERSIONED_FOOTER_VERSION,
        )
        .expect_err("a commit fails the gate first");
        assert!(
            matches!(error, ManifestError::BaselineWithCommit(_)),
            "got: {error:?}"
        );

        // And the artifact loop's order holds: an earlier artifact's fault
        // wins, a later one loses.
        let empty = entry_json("bin/empty", None).replace(r#"["install"]"#, "[]");
        let imaged = with_key(&entry_json("bin/c", None), "image", "null");
        for (entries, expect_image) in [([&empty, &imaged], false), ([&imaged, &empty], true)] {
            let json = format!(r#"{{"artifacts":[{},{}]}}"#, entries[0], entries[1]);
            let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect_err("two faults");
            if expect_image {
                assert!(
                    matches!(error, ManifestError::BaselineWithImage(_)),
                    "got: {error:?}"
                );
            } else {
                assert!(
                    matches!(error, ManifestError::EmptyDispositions(_)),
                    "got: {error:?}"
                );
            }
        }
    }

    #[test]
    fn a_malformed_current_declaration_is_refused_consistently_and_never_legacy() {
        let image = with_kind(
            &entry_json("images/web.tar", Some(GIT_COMMIT)),
            "container-image",
        );
        let mut decoded: serde_json::Value =
            serde_json::from_str(&declaration_json()).expect("decodes");

        // Shape failures keep their serde cause.
        let mut shapes = Vec::new();
        let mut unknown = decoded.clone();
        unknown["source_policy"] = serde_json::json!("reuse");
        shapes.push(unknown);
        let mut enum_value = decoded.clone();
        enum_value["reference_lifecycle"] = serde_json::json!("owned");
        shapes.push(enum_value);
        let mut missing = decoded.clone();
        missing["platform"]
            .as_object_mut()
            .expect("object")
            .remove("variant");
        shapes.push(missing);
        shapes.push(serde_json::json!("scalar"));
        for shape in shapes {
            let json = manifest_json_at(
                MANIFEST_FORMAT_VERSION,
                &[with_key(&image, "image", &shape.to_string())],
            );
            let error = refused_by_both_doors(&json);
            assert!(
                matches!(error, ManifestError::ImageDecode { ref archive_path, .. } if archive_path == "images/web.tar"),
                "{shape}: got {error:?}"
            );
        }

        // Syntax failures name their rule.
        decoded["owner"]["namespace"] = serde_json::json!("Example/Product");
        let json = manifest_json_at(
            MANIFEST_FORMAT_VERSION,
            &[with_key(&image, "image", &decoded.to_string())],
        );
        let error = refused_by_both_doors(&json);
        assert!(
            matches!(
                error,
                ManifestError::InvalidImageDeclaration {
                    source: ImageDeclarationError::InvalidSegment {
                        field: SegmentField::Namespace,
                        ..
                    },
                    ..
                }
            ),
            "got: {error:?}"
        );
        let mut invalid = artifact(
            "images/web.tar",
            ArtifactKind::ContainerImage,
            &[Disposition::Install],
        );
        if let Some(image) = invalid.image.as_mut() {
            image.owner.namespace = "Example/Product".to_string();
        }
        let error = manifest_of(None, vec![invalid]).expect_err("the producer path agrees");
        assert!(
            matches!(error, ManifestError::InvalidImageDeclaration { .. }),
            "got: {error:?}"
        );

        // A future schema is refused for its schema, whatever fields it has.
        let future = r#"{"schema":2,"something":"else"}"#;
        let json = manifest_json_at(
            MANIFEST_FORMAT_VERSION,
            &[with_key(&image, "image", future)],
        );
        let error = refused_by_both_doors(&json);
        assert!(
            matches!(
                error,
                ManifestError::InvalidImageDeclaration {
                    source: ImageDeclarationError::UnsupportedSchema { found: 2 },
                    ..
                }
            ),
            "got: {error:?}"
        );
    }

    #[test]
    fn an_earlier_artifact_fault_wins_over_a_later_image_fault_and_vice_versa() {
        let malformed = with_key(
            &with_kind(
                &entry_json("images/bad.tar", Some(GIT_COMMIT)),
                "container-image",
            ),
            "image",
            r#"{"schema":1}"#,
        );
        let unsafe_path = entry_json("../escape", Some(GIT_COMMIT));
        let at = |entries: &[String]| manifest_json_at(MANIFEST_FORMAT_VERSION, entries);

        let error = refused_by_both_doors(&at(&[unsafe_path.clone(), malformed.clone()]));
        assert!(
            matches!(error, ManifestError::UnsafeArchivePath(_)),
            "got: {error:?}"
        );
        let error = refused_by_both_doors(&at(&[malformed.clone(), unsafe_path]));
        assert!(
            matches!(error, ManifestError::ImageDecode { .. }),
            "got: {error:?}"
        );

        // Duplicates: the second occurrence of `p` is reported where it sits.
        let first = entry_json("bin/p", Some(GIT_COMMIT));
        let second = with_kind(&entry_json("bin/p", Some(GIT_COMMIT)), "static-assets");
        let error = refused_by_both_doors(&at(&[first.clone(), second.clone(), malformed.clone()]));
        assert!(
            matches!(error, ManifestError::DuplicateArchivePath(ref p) if p == "bin/p"),
            "got: {error:?}"
        );
        let error = refused_by_both_doors(&at(&[first.clone(), malformed.clone(), second]));
        assert!(
            matches!(error, ManifestError::ImageDecode { .. }),
            "got: {error:?}"
        );
        // A second occurrence that also carries a malformed image: its path
        // check runs first.
        let second_malformed = malformed.replace("images/bad.tar", "bin/p");
        let error = refused_by_both_doors(&at(&[first, second_malformed]));
        assert!(
            matches!(error, ManifestError::DuplicateArchivePath(_)),
            "got: {error:?}"
        );
    }

    #[test]
    fn a_legacy_image_key_loses_to_an_earlier_fault_and_to_its_own_artifacts_checks() {
        for version in MIN_MANIFEST_FORMAT_VERSION..IMAGE_DECLARATION_FORMAT_VERSION {
            let at = |entries: &[String]| manifest_json_at(version, entries);
            let keyed = with_key(&entry_json("bin/k", Some(GIT_COMMIT)), "image", "null");
            let empty = entry_json("bin/e", Some(GIT_COMMIT)).replace(r#"["install"]"#, "[]");

            let error = refused_by_both_doors(&at(&[empty.clone(), keyed.clone()]));
            assert!(
                matches!(error, ManifestError::EmptyDispositions(_)),
                "v{version}: {error:?}"
            );
            let error = refused_by_both_doors(&at(&[keyed, empty]));
            assert!(
                matches!(error, ManifestError::ImageBeforeDeclarationFormat { .. }),
                "v{version}: {error:?}"
            );

            // On the same artifact, every existing check comes first.
            let bad_commit = with_key(&entry_json("bin/k", Some("abc1234")), "image", "{}");
            let error = refused_by_both_doors(&at(&[bad_commit]));
            assert!(
                matches!(error, ManifestError::InvalidCommit { .. }),
                "v{version}: {error:?}"
            );
            let bad_spec = with_key(
                &entry_json_with_spec(
                    "bin/k",
                    Some(GIT_COMMIT),
                    &spec_json(&unit_json(r#""exec_start":[]"#)),
                ),
                "image",
                "null",
            );
            let error = refused_by_both_doors(&at(&[bad_spec]));
            assert!(
                matches!(error, ManifestError::InvalidSpec { .. }),
                "v{version}: {error:?}"
            );
        }
    }

    #[test]
    fn a_future_format_is_refused_for_its_version_whatever_its_images_look_like() {
        let found = 11;
        let json = format!(
            r#"{{"format_version":{found},"artifacts":[{{"image":"a future shape","kind":42}}]}}"#
        );
        let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
            .expect_err("a future format version must be rejected");
        assert!(
            matches!(error, ManifestError::UnsupportedManifestFormat { found: got, .. } if got == found),
            "got: {error:?}"
        );
    }

    /// Digest tests. Every test here has `spec_digest` in its module path, so
    /// CI's `cargo test --features serde_json/preserve_order spec_digest` run
    /// selects all of them.
    mod spec_digest {
        use std::fmt::Write as _;

        use super::super::CONTENT_FREE_RELOAD_FORMAT_VERSION;
        use super::super::{SPEC_DIGEST_SHORT_LEN, SpecDigest, SpecDigestParseError};
        use super::{
            ArtifactKind, Disposition, LEGACY_UNVERSIONED_FOOTER_VERSION, MANIFEST_FORMAT_VERSION,
            ModuleSpec, PayloadArtifact, PayloadManifest, artifact, entry_json, manifest_of,
            module_spec,
        };
        use crate::module_spec::{
            Arg, Capability, MemlockLimit, PrivilegeProfile, PrivilegeProfileName,
            RegistrationTemplate, ReloadSpec, RenderVar, RunAs, SupplementaryGroup,
        };

        /// The canonical bytes of [`fixture`]'s document: every object's keys
        /// sorted at every depth, arrays in declared order, no whitespace.
        const GOLDEN_BYTES: &str = r#"{"label":"deploy-core.spec-digest.v1","specs":[{"archive_path":"bin/example","component":"example","spec":{"placement":"module-hosts","registration":{"cert_group_gid":1000,"package_id":"example","reload":{"docker-sighup":{"container":"example"}},"service_name":"example"},"unit":{"after":["network-online"],"description":"Example module","environment":[["RUST_LOG",{"literal":"info"}],["HOST",{"var":"hostname"}]],"exec_reload":[{"literal":"/bin/kill"},{"literal":"-HUP"},{"var":"main-pid"}],"exec_start":[{"var":"artifact-path"},{"literal":"-c"},{"var":"config-path"}],"limit_nofile":8000,"no_new_privileges":true,"private_tmp":true,"protect_home":true,"restart":"always","restart_sec":5,"run_as":"root","wanted_by":["multi-user"],"wants":["network-online"],"working_directory":{"var":"data-dir"}}}},{"archive_path":"bin/probe","component":"probe","spec":{"placement":"module-hosts","registration":{"package_id":"probe","reload":{"sighup":{"process_path":"/opt/probe/bin/probe"}},"service_name":"probe"},"unit":{"after":["network-online"],"description":"Probe module","environment":[["RUST_LOG",{"literal":"info"}],["HOST",{"var":"hostname"}]],"exec_reload":[{"literal":"/bin/kill"},{"literal":"-HUP"},{"var":"main-pid"}],"exec_start":[{"var":"artifact-path"},{"literal":"-c"},{"var":"config-path"}],"limit_nofile":8000,"no_new_privileges":true,"private_tmp":true,"privilege_profiles":[{"name":"root","run_as":"root"},{"ambient_capabilities":["net-raw","net-admin"],"limit_memlock":"infinity","name":"dpdk","supplementary_groups":["adm"]}],"protect_home":true,"restart":"always","restart_sec":5,"wanted_by":["multi-user"],"wants":["network-online"],"working_directory":{"var":"data-dir"}}}}]}"#;

        /// The SHA-256 of [`GOLDEN_BYTES`].
        const GOLDEN_DIGEST: &str =
            "0f32e3da662c793ac0410efbd438b93cf9bfb20e883023af2dc77fab02ed8443";

        /// The canonical bytes of a manifest that declares no spec.
        const EMPTY_BYTES: &str = r#"{"label":"deploy-core.spec-digest.v1","specs":[]}"#;

        /// The SHA-256 of [`EMPTY_BYTES`].
        const EMPTY_DIGEST: &str =
            "5ba9df7eb05a5361b3955ea967385cbb70b38cf0357b289e1bbbf8d17a5bee50";

        /// What a failure of the golden test means.
        const STABILITY_RULE: &str = "the spec digest of a manifest that uses no new spec field \
            moved: that is a breaking change for every consumer, which needs the \
            `deploy-core.spec-digest.v2` label and a breaking release, not a routine edit";

        /// [`module_spec`] for a `probe` component: no `run_as`, a `root` and
        /// a `dpdk` privilege profile, and a `sighup` reload.
        fn probe_spec() -> ModuleSpec {
            let mut spec = module_spec();
            let unit = spec.unit.as_mut().expect("module_spec carries a unit");
            unit.description = "Probe module".to_string();
            unit.run_as = None;
            unit.privilege_profiles = vec![
                PrivilegeProfile {
                    name: PrivilegeProfileName::Root,
                    run_as: Some(RunAs::Root),
                    ambient_capabilities: Vec::new(),
                    limit_memlock: None,
                    supplementary_groups: Vec::new(),
                },
                PrivilegeProfile {
                    name: PrivilegeProfileName::Dpdk,
                    run_as: None,
                    ambient_capabilities: vec![Capability::NetRaw, Capability::NetAdmin],
                    limit_memlock: Some(MemlockLimit::Infinity),
                    supplementary_groups: vec![SupplementaryGroup::Adm],
                },
            ];
            spec.registration = RegistrationTemplate {
                package_id: "probe".to_string(),
                service_name: "probe".to_string(),
                reload: ReloadSpec::Sighup {
                    process_path: "/opt/probe/bin/probe".to_string(),
                },
                cert_group_gid: None,
            };
            spec
        }

        /// A `native-binary` artifact at `archive_path` of `component`
        /// declaring `spec`.
        fn spec_artifact(archive_path: &str, component: &str, spec: ModuleSpec) -> PayloadArtifact {
            PayloadArtifact {
                component: component.to_string(),
                spec: Some(spec),
                ..artifact(
                    archive_path,
                    ArtifactKind::NativeBinary,
                    &[Disposition::Install],
                )
            }
        }

        /// The artifacts of the golden fixture, deliberately not in
        /// `archive_path` order: a spec-declaring `probe`, an artifact
        /// without a spec, and a spec-declaring `example`.
        fn fixture_artifacts() -> Vec<PayloadArtifact> {
            vec![
                spec_artifact("bin/probe", "probe", probe_spec()),
                artifact(
                    "assets/web.tar",
                    ArtifactKind::StaticAssets,
                    &[Disposition::Install],
                ),
                spec_artifact("bin/example", "example", module_spec()),
            ]
        }

        /// A valid manifest of `artifacts`.
        fn manifest(artifacts: Vec<PayloadArtifact>) -> PayloadManifest {
            manifest_of(None, artifacts).expect("the fixture manifest must be valid")
        }

        /// The golden fixture manifest.
        fn fixture() -> PayloadManifest {
            manifest(fixture_artifacts())
        }

        /// The lowercase hex SHA-256 of `bytes`, computed apart from
        /// [`SpecDigest::to_hex`].
        fn sha256_hex(bytes: &[u8]) -> String {
            use sha2::{Digest, Sha256};
            let mut out = String::new();
            for byte in Sha256::digest(bytes) {
                write!(out, "{byte:02x}").expect("writing to a String cannot fail");
            }
            out
        }

        #[test]
        fn the_golden_manifest_has_a_fixed_document_and_digest() {
            let manifest = fixture();
            let bytes =
                String::from_utf8(manifest.spec_digest_bytes()).expect("JSON is valid UTF-8");
            assert_eq!(bytes, GOLDEN_BYTES, "{STABILITY_RULE}");
            assert_eq!(
                manifest.spec_digest().to_hex(),
                GOLDEN_DIGEST,
                "{STABILITY_RULE}"
            );
            assert_eq!(sha256_hex(GOLDEN_BYTES.as_bytes()), GOLDEN_DIGEST);
        }

        #[test]
        fn a_manifest_without_specs_has_the_empty_document_digest() {
            let without = manifest(vec![artifact(
                "bin/native",
                ArtifactKind::NativeBinary,
                &[Disposition::Install],
            )]);
            let empty = manifest(Vec::new());
            let baseline = PayloadManifest::parse(
                format!(r#"{{"artifacts":[{}]}}"#, entry_json("bin/c", None)).as_bytes(),
                LEGACY_UNVERSIONED_FOOTER_VERSION,
            )
            .expect("baseline manifest should parse");
            assert_eq!(sha256_hex(EMPTY_BYTES.as_bytes()), EMPTY_DIGEST);
            for manifest in [without, empty, baseline] {
                assert_eq!(manifest.spec_digest_bytes(), EMPTY_BYTES.as_bytes());
                assert_eq!(
                    manifest.spec_digest().to_hex(),
                    EMPTY_DIGEST,
                    "{STABILITY_RULE}"
                );
            }
        }

        #[test]
        fn the_content_free_reloads_enter_the_spec_digest_as_their_bare_spellings() {
            // The same fixture read at format 10 with `restart` or `none` in
            // place of the `docker-sighup` reload: the document changes in
            // exactly that value, and every other byte stays golden.
            let wire = serde_json::to_string(&fixture()).expect("serializes");
            let docker = r#"{"docker-sighup":{"container":"example"}}"#;
            for reload in [r#""restart""#, r#""none""#] {
                let json = wire
                    .replacen(
                        &format!(r#""format_version":{MANIFEST_FORMAT_VERSION},"#),
                        &format!(r#""format_version":{CONTENT_FREE_RELOAD_FORMAT_VERSION},"#),
                        1,
                    )
                    .replacen(docker, reload, 1);
                let manifest =
                    PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                        .expect("the format-10 fixture parses");
                let bytes =
                    String::from_utf8(manifest.spec_digest_bytes()).expect("JSON is valid UTF-8");
                assert_eq!(bytes, GOLDEN_BYTES.replacen(docker, reload, 1));
                assert_ne!(manifest.spec_digest().to_hex(), GOLDEN_DIGEST);
            }
        }

        #[test]
        fn permuting_the_artifacts_keeps_the_spec_digest() {
            let expected = fixture().spec_digest();
            let artifacts = fixture_artifacts();
            let orders = [
                [0, 1, 2],
                [0, 2, 1],
                [1, 0, 2],
                [1, 2, 0],
                [2, 0, 1],
                [2, 1, 0],
            ];
            for order in orders {
                let permuted = order
                    .iter()
                    .map(|&index| artifacts.get(index).expect("index in range").clone())
                    .collect();
                assert_eq!(
                    manifest(permuted).spec_digest(),
                    expected,
                    "order {order:?}"
                );
            }
        }

        #[test]
        fn changing_a_spec_changes_the_spec_digest() {
            let original = fixture().spec_digest();

            let mut changed = fixture_artifacts();
            let spec = changed
                .get_mut(0)
                .and_then(|artifact| artifact.spec.as_mut())
                .expect("the first fixture artifact declares a spec");
            spec.registration.cert_group_gid = Some(1001);
            assert_ne!(manifest(changed).spec_digest(), original);

            let mut swapped = fixture_artifacts();
            let unit = swapped
                .get_mut(2)
                .and_then(|artifact| artifact.spec.as_mut())
                .and_then(|spec| spec.unit.as_mut())
                .expect("the third fixture artifact declares a unit");
            assert_eq!(unit.environment.len(), 2);
            unit.environment.reverse();
            assert_ne!(manifest(swapped).spec_digest(), original);
        }

        #[test]
        fn changing_what_the_spec_digest_does_not_cover_keeps_it() {
            let original = fixture().spec_digest();

            let mut added = fixture_artifacts();
            added.push(artifact(
                "compose/stack.tar",
                ArtifactKind::ComposeBundle,
                &[Disposition::Stage],
            ));
            assert_eq!(manifest(added).spec_digest(), original, "added");

            let mut removed = fixture_artifacts();
            removed.remove(1);
            assert_eq!(manifest(removed).spec_digest(), original, "removed");

            let mut renamed = fixture_artifacts();
            let without_spec = renamed.get_mut(1).expect("three fixture artifacts");
            without_spec.archive_path = "assets/other.tar".to_string();
            without_spec.component = "other".to_string();
            without_spec.sha256 = "11".repeat(32);
            assert_eq!(manifest(renamed).spec_digest(), original, "changed");

            let mut rebuilt = fixture_artifacts();
            for artifact in rebuilt
                .iter_mut()
                .filter(|artifact| artifact.spec.is_some())
            {
                artifact.sha256 = "22".repeat(32);
                artifact.version = "9.9.9".to_string();
                artifact.commit = Some("fedcba9876543210fedcba9876543210fedcba98".to_string());
            }
            assert_eq!(manifest(rebuilt).spec_digest(), original, "rebuilt");
        }

        #[test]
        fn a_built_and_a_parsed_manifest_have_the_same_spec_digest() {
            let built = fixture();
            let json = serde_json::to_vec(&built).expect("serialization should succeed");
            let parsed = PayloadManifest::parse(&json, LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect("the producer's manifest must parse");
            assert_eq!(parsed.spec_digest(), built.spec_digest());
        }

        #[test]
        fn a_spec_whose_wire_keys_are_reordered_has_the_same_spec_digest() {
            let built = fixture();
            let json = serde_json::to_string(&built).expect("serialization should succeed");
            let in_order = r#""package_id":"probe","service_name":"probe""#;
            assert_eq!(json.matches(in_order).count(), 1, "got: {json}");
            let reordered =
                json.replace(in_order, r#""service_name":"probe","package_id":"probe""#);
            let parsed =
                PayloadManifest::parse(reordered.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                    .expect("a reordered manifest must parse");
            assert_eq!(parsed.spec_digest(), built.spec_digest());
        }

        #[test]
        fn the_fixture_carries_what_the_golden_spec_digest_guards() {
            // The golden test guards only what its fixture carries, so pin that
            // the fixture carries both `Arg` forms in `environment`, both
            // reload variants and a privilege profile list.
            let manifest = fixture();
            let specs: Vec<&ModuleSpec> = manifest
                .artifacts()
                .iter()
                .filter_map(|artifact| artifact.spec.as_ref())
                .collect();
            assert_eq!(specs.len(), 2);
            assert!(
                specs
                    .iter()
                    .any(|spec| matches!(spec.registration.reload, ReloadSpec::Sighup { .. }))
            );
            assert!(
                specs.iter().any(|spec| matches!(
                    spec.registration.reload,
                    ReloadSpec::DockerSighup { .. }
                ))
            );
            let units = || specs.iter().filter_map(|spec| spec.unit.as_ref());
            assert!(units().any(|unit| unit.privilege_profiles.len() == 2));
            assert!(units().any(|unit| {
                unit.environment
                    .iter()
                    .any(|(_, arg)| matches!(arg, Arg::Literal(_)))
                    && unit
                        .environment
                        .iter()
                        .any(|(_, arg)| matches!(arg, Arg::Var(RenderVar::Hostname)))
            }));
        }

        #[test]
        fn spec_digest_hex_round_trips_and_its_short_form_is_a_prefix() {
            let digest = fixture().spec_digest();
            let hex = digest.to_hex();
            assert_eq!(hex.len(), 64);
            assert_eq!(digest.to_string(), hex);
            assert_eq!(SpecDigest::from_hex(&hex), Ok(digest));
            assert_eq!(digest.short_hex().len(), SPEC_DIGEST_SHORT_LEN);
            assert_eq!(SPEC_DIGEST_SHORT_LEN, 12);
            assert!(hex.starts_with(&digest.short_hex()));
            assert_eq!(digest.short_hex(), hex.get(..12).expect("64 characters"));
            assert_eq!(
                crate::payload::to_hex(digest.as_bytes()),
                hex,
                "as_bytes and to_hex agree"
            );
        }

        #[test]
        fn spec_digest_from_hex_refuses_anything_but_64_lowercase_hex_characters() {
            let hex = fixture().spec_digest().to_hex();
            assert_eq!(
                SpecDigest::from_hex(hex.get(..63).expect("64 characters")),
                Err(SpecDigestParseError::Length(63))
            );
            assert_eq!(
                SpecDigest::from_hex(&format!("{hex}0")),
                Err(SpecDigestParseError::Length(65))
            );
            assert_eq!(
                SpecDigest::from_hex(""),
                Err(SpecDigestParseError::Length(0))
            );
            assert_eq!(
                SpecDigest::from_hex(&"A".repeat(64)),
                Err(SpecDigestParseError::InvalidCharacter {
                    position: 0,
                    character: 'A',
                })
            );
            let non_hex = format!("{}g", "0".repeat(63));
            assert_eq!(
                SpecDigest::from_hex(&non_hex),
                Err(SpecDigestParseError::InvalidCharacter {
                    position: 63,
                    character: 'g',
                })
            );
            let multibyte = format!("{}é", "0".repeat(63));
            assert_eq!(
                SpecDigest::from_hex(&multibyte),
                Err(SpecDigestParseError::InvalidCharacter {
                    position: 63,
                    character: 'é',
                })
            );
        }
    }

    mod launchd_tests {
        use super::*;
        use crate::module_spec::{KeepAlive, LaunchdTemplate, RunAs};
        use crate::render::{RenderError, render_launchd};

        fn launchd_spec() -> ModuleSpec {
            let mut spec = module_spec();
            spec.unit = None;
            spec.launchd = Some(LaunchdTemplate {
                program_arguments: vec![Arg::Var(RenderVar::ArtifactPath)],
                working_directory: Some(Arg::Var(RenderVar::DataDir)),
                environment: vec![("NAME".into(), Arg::Literal("value".into()))],
                keep_alive: KeepAlive::Always,
                throttle_interval: 10,
                exit_timeout: 30,
                run_as: None,
            });
            spec
        }

        fn build_at(
            version: Option<u32>,
            artifact: PayloadArtifact,
        ) -> Result<PayloadManifest, ManifestError> {
            let artifacts = vec![artifact];
            PayloadManifest::from_parts(
                version,
                None,
                false,
                version.map(|_| members_for(&artifacts)),
                super::super::typed_parts(artifacts),
                None,
            )
        }

        fn json_at(version: Option<u32>, artifact: &PayloadArtifact) -> String {
            let mut value = serde_json::json!({"artifacts": [artifact]});
            if let Some(version) = version {
                value["format_version"] = version.into();
                value["archive_members"] =
                    serde_json::to_value(members_for(std::slice::from_ref(artifact))).unwrap();
            }
            value.to_string()
        }

        #[test]
        fn launchd_is_gated_on_every_read_and_construction_path() {
            assert_eq!(super::super::LAUNCHD_FORMAT_VERSION, 10);
            for os in [TargetOs::Linux, TargetOs::Macos] {
                for version in [None, Some(9), Some(10)] {
                    let mut artifact = artifact(
                        "bin/native",
                        ArtifactKind::NativeBinary,
                        &[Disposition::Install],
                    );
                    artifact.target_os = os;
                    artifact.spec = Some(launchd_spec());
                    if version.is_none() {
                        artifact.commit = None;
                    }
                    let json = json_at(version, &artifact);
                    let built = build_at(version, artifact);
                    let parsed =
                        PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION);
                    let decoded = serde_json::from_str::<PayloadManifest>(&json);
                    if version == Some(10) && os == TargetOs::Macos {
                        assert_eq!(built.unwrap(), parsed.unwrap());
                        decoded.unwrap();
                    } else {
                        assert!(built.is_err(), "{json}");
                        assert!(parsed.is_err(), "{json}");
                        assert!(decoded.is_err(), "{json}");
                    }
                }
            }
            // Isolate the template gate from the target-OS gate using Linux.
            let mut artifact = artifact(
                "bin/native",
                ArtifactKind::NativeBinary,
                &[Disposition::Install],
            );
            artifact.spec = Some(launchd_spec());
            assert!(matches!(
                build_at(Some(9), artifact.clone()),
                Err(ManifestError::LaunchdBeforeFormat {
                    format_version: 9,
                    ..
                })
            ));
            assert!(matches!(
                refused_by_both_doors(&json_at(Some(9), &artifact)),
                ManifestError::LaunchdBeforeFormat {
                    format_version: 9,
                    ..
                }
            ));
            assert!(matches!(
                manifest_of(None, vec![artifact]),
                Err(ManifestError::InvalidSpec {
                    source: ModuleSpecError::UnexpectedLaunchd,
                    ..
                })
            ));
        }

        #[test]
        fn macos_rejects_every_non_native_kind_even_without_a_spec() {
            for kind in [
                ArtifactKind::ComposeBundle,
                ArtifactKind::StaticAssets,
                ArtifactKind::ContainerImage,
            ] {
                for spec in [None, Some(launchd_spec())] {
                    let mut artifact = artifact("bin/a", kind, &[Disposition::Install]);
                    artifact.target_os = TargetOs::Macos;
                    artifact.spec = spec;
                    let json = json_at(Some(10), &artifact);
                    for result in [
                        build_at(Some(10), artifact),
                        PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION),
                    ] {
                        assert!(
                            matches!(result, Err(ManifestError::InvalidSpec { source: ModuleSpecError::UnsupportedKindOnMacos(got), .. }) if got == kind)
                        );
                    }
                    assert!(serde_json::from_str::<PayloadManifest>(&json).is_err());
                }
            }
        }

        #[test]
        fn linux_pairing_and_unitless_artifacts_keep_their_rules() {
            for kind in [
                ArtifactKind::NativeBinary,
                ArtifactKind::ComposeBundle,
                ArtifactKind::StaticAssets,
                ArtifactKind::ContainerImage,
            ] {
                for with_spec in [false, true] {
                    let mut artifact = artifact("bin/a", kind, &[Disposition::Install]);
                    if with_spec {
                        let mut spec = module_spec();
                        if matches!(
                            kind,
                            ArtifactKind::StaticAssets | ArtifactKind::ContainerImage
                        ) {
                            spec.unit = None;
                        }
                        artifact.spec = Some(spec);
                    }
                    let json = json_at(Some(10), &artifact);
                    build_at(Some(10), artifact).unwrap();
                    PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                        .unwrap();
                    serde_json::from_str::<PayloadManifest>(&json).unwrap();
                }
            }
        }

        #[test]
        fn macos_refuses_a_unit_with_or_without_launchd() {
            for launchd in [None, launchd_spec().launchd] {
                let mut spec = module_spec();
                spec.launchd = launchd;
                assert!(matches!(
                    crate::module_spec::validate_for_os(
                        &spec,
                        "example",
                        ArtifactKind::NativeBinary,
                        TargetOs::Macos
                    ),
                    Err(ModuleSpecError::UnexpectedUnit(ArtifactKind::NativeBinary))
                ));
                let ctx = crate::render::RenderContext {
                    artifact_path: "/a",
                    config_path: "/c",
                    data_dir: "/d",
                    instance_id: "001",
                    hostname: "host",
                    domain: "example.test",
                    cert_path: "/cert",
                    key_path: "/key",
                    ca_bundle_path: "/ca",
                    manager_endpoint: None,
                    service_account: None,
                    privilege_profile: None,
                    namespace: "example",
                    service_name: "example",
                    instance: None,
                    component: "example",
                    kind: ArtifactKind::NativeBinary,
                };
                assert!(matches!(
                    render_launchd(&spec, &ctx),
                    Err(RenderError::InvalidSpec(ModuleSpecError::UnexpectedUnit(_)))
                ));
                let mut artifact = artifact(
                    "bin/native",
                    ArtifactKind::NativeBinary,
                    &[Disposition::Install],
                );
                artifact.target_os = TargetOs::Macos;
                artifact.spec = Some(spec);
                let json = json_at(Some(10), &artifact);
                assert!(matches!(
                    build_at(Some(10), artifact),
                    Err(ManifestError::InvalidSpec {
                        source: ModuleSpecError::UnexpectedUnit(_),
                        ..
                    })
                ));
                assert!(matches!(
                    refused_by_both_doors(&json),
                    ManifestError::InvalidSpec {
                        source: ModuleSpecError::UnexpectedUnit(_),
                        ..
                    }
                ));
            }
        }

        #[test]
        fn macos_requires_launchd_only_when_a_native_binary_declares_a_spec() {
            let mut artifact = artifact(
                "bin/native",
                ArtifactKind::NativeBinary,
                &[Disposition::Install],
            );
            artifact.target_os = TargetOs::Macos;
            let json = json_at(Some(10), &artifact);
            build_at(Some(10), artifact.clone()).unwrap();
            PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION).unwrap();
            serde_json::from_str::<PayloadManifest>(&json).unwrap();
            let mut spec = launchd_spec();
            spec.launchd = None;
            artifact.spec = Some(spec);
            let json = json_at(Some(10), &artifact);
            assert!(matches!(
                build_at(Some(10), artifact),
                Err(ManifestError::InvalidSpec {
                    source: ModuleSpecError::MissingLaunchd,
                    ..
                })
            ));
            assert!(matches!(
                refused_by_both_doors(&json),
                ManifestError::InvalidSpec {
                    source: ModuleSpecError::MissingLaunchd,
                    ..
                }
            ));
        }

        #[test]
        fn spec_digest_covers_each_launchd_field() {
            let original = launchd_spec();
            let digest = |spec| {
                let mut artifact = artifact(
                    "bin/native",
                    ArtifactKind::NativeBinary,
                    &[Disposition::Install],
                );
                artifact.target_os = TargetOs::Macos;
                artifact.spec = Some(spec);
                build_at(Some(10), artifact).unwrap().spec_digest()
            };
            let expected = digest(original.clone());
            let edits: [fn(&mut LaunchdTemplate); 6] = [
                |t| t.program_arguments.push(Arg::Literal("--flag".into())),
                |t| t.working_directory = None,
                |t| t.environment.clear(),
                |t| t.throttle_interval += 1,
                |t| t.exit_timeout += 1,
                |t| t.run_as = Some(RunAs::Root),
            ];
            for edit in edits {
                let mut spec = original.clone();
                edit(spec.launchd.as_mut().unwrap());
                assert_ne!(digest(spec), expected);
            }
        }
    }

    /// Format 10: the target operating system on each artifact and the
    /// content-free `restart` and `none` reloads, each refused below it on
    /// every read door and on construction.
    mod format_ten {
        use super::super::{
            CONTENT_FREE_RELOAD_FORMAT_VERSION, TARGET_OS_FORMAT_VERSION, TargetPlatform,
        };
        use super::{
            ArtifactKind, Disposition, GENERATION, GIT_COMMIT, LEGACY_UNVERSIONED_FOOTER_VERSION,
            MANIFEST_FORMAT_VERSION, MAX_MANIFEST_FORMAT_VERSION, MEMBERS_JSON,
            MIN_MANIFEST_FORMAT_VERSION, ManifestError, ModuleSpecError, PayloadArtifact,
            PayloadManifest, ReloadSpec, TargetArch, TargetOs, UNMARKED_FIXED_JSON,
            VALID_EXEC_START, artifact, entry_json, entry_json_with_spec, fixed_manifest,
            manifest_of, module_spec, refused_by_both_doors, unit_json,
        };

        /// The `target_os` member an entry gains, with its trailing comma.
        const MACOS_KEY: &str = r#""target_os":"macos","#;

        /// [`entry_json`]'s `bin/c` entry, with `target_os` set to `os` when
        /// given, placed after `target_arch` where the writer puts it.
        fn entry(commit: Option<&str>, os: Option<&str>) -> String {
            let entry = entry_json("bin/c", commit);
            match os {
                Some(os) => entry.replacen(
                    r#""target_arch":"x86_64","#,
                    &format!(r#""target_arch":"x86_64","target_os":"{os}","#),
                    1,
                ),
                None => entry,
            }
        }

        /// A manifest at `version` with the one `bin/c` entry `entry`.
        fn manifest_json(version: u32, entry: &str) -> String {
            format!(r#"{{"format_version":{version},{MEMBERS_JSON}"artifacts":[{entry}]}}"#)
        }

        /// The `c` spec with a valid unit and `reload` as its wire reload.
        fn spec_with_reload(reload: &str) -> String {
            let unit = unit_json(VALID_EXEC_START);
            format!(
                r#"{{"unit":{unit},"registration":{{"package_id":"c","service_name":"c","reload":{reload}}},"placement":"core-hosts"}}"#
            )
        }

        /// A manifest at `version` whose one `bin/c` entry, built for `os`
        /// (absent when `None`), declares a spec with `reload`.
        fn reload_manifest_json(version: u32, os: Option<&str>, reload: &str) -> String {
            let mut spec = spec_with_reload(reload);
            if os == Some("macos") {
                let mut value: serde_json::Value = serde_json::from_str(&spec).unwrap();
                value.as_object_mut().unwrap().remove("unit");
                value["launchd"] = serde_json::json!({
                    "program_arguments": [{"var": "artifact-path"}],
                    "environment": [], "keep_alive": "always",
                    "throttle_interval": 10, "exit_timeout": 30
                });
                spec = value.to_string();
            }
            let entry = entry_json_with_spec("bin/c", Some(GIT_COMMIT), &spec);
            let entry = match os {
                Some(os) => entry.replacen(
                    r#""target_arch":"x86_64","#,
                    &format!(r#""target_arch":"x86_64","target_os":"{os}","#),
                    1,
                ),
                None => entry,
            };
            manifest_json(version, &entry)
        }

        /// Parses `json` through both doors, asserting they agree.
        fn accepted_by_both_doors(json: &str) -> PayloadManifest {
            let parsed = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .unwrap_or_else(|error| panic!("the parse must accept {json}: {error}"));
            let decoded = serde_json::from_str::<PayloadManifest>(json)
                .unwrap_or_else(|error| panic!("the serde door must accept {json}: {error}"));
            assert_eq!(parsed, decoded);
            parsed
        }

        /// The only artifact of `manifest`.
        fn only(manifest: &PayloadManifest) -> &PayloadArtifact {
            let [artifact] = manifest.artifacts() else {
                panic!("expected one artifact, got {:?}", manifest.artifacts());
            };
            artifact
        }

        /// A `native-binary` artifact at `archive_path` built for `os` and
        /// `arch`.
        fn built_for(archive_path: &str, os: TargetOs, arch: TargetArch) -> PayloadArtifact {
            PayloadArtifact {
                target_os: os,
                target_arch: arch,
                ..artifact(
                    archive_path,
                    ArtifactKind::NativeBinary,
                    &[Disposition::Install],
                )
            }
        }

        #[test]
        fn the_format_pair_and_both_gates_meet_at_ten() {
            // The readers-first rollout is complete: writers can emit both gates.
            const _: () = assert!(TARGET_OS_FORMAT_VERSION <= MAX_MANIFEST_FORMAT_VERSION);
            const _: () = assert!(MANIFEST_FORMAT_VERSION == TARGET_OS_FORMAT_VERSION);
            const _: () = assert!(MANIFEST_FORMAT_VERSION == CONTENT_FREE_RELOAD_FORMAT_VERSION);
            assert_eq!(MAX_MANIFEST_FORMAT_VERSION, 10);
            assert_eq!(MANIFEST_FORMAT_VERSION, 10);
            assert_eq!(MIN_MANIFEST_FORMAT_VERSION, 3);
            assert_eq!(TARGET_OS_FORMAT_VERSION, 10);
            assert_eq!(CONTENT_FREE_RELOAD_FORMAT_VERSION, 10);
        }

        #[test]
        fn an_artifact_without_a_target_os_key_reads_as_linux_at_every_version() {
            for version in MIN_MANIFEST_FORMAT_VERSION..=MAX_MANIFEST_FORMAT_VERSION {
                let manifest =
                    accepted_by_both_doors(&manifest_json(version, &entry(Some(GIT_COMMIT), None)));
                assert_eq!(
                    only(&manifest).target_os,
                    TargetOs::Linux,
                    "version {version}"
                );

                // Naming Linux outright reads the same and is not a format
                // gate: it is what the absent key already means.
                let manifest = accepted_by_both_doors(&manifest_json(
                    version,
                    &entry(Some(GIT_COMMIT), Some("linux")),
                ));
                assert_eq!(
                    only(&manifest).target_os,
                    TargetOs::Linux,
                    "version {version}"
                );
            }
            let baseline = PayloadManifest::parse(
                format!(r#"{{"artifacts":[{}]}}"#, entry(None, None)).as_bytes(),
                LEGACY_UNVERSIONED_FOOTER_VERSION,
            )
            .expect("the baseline parses");
            assert_eq!(only(&baseline).target_os, TargetOs::Linux);
        }

        #[test]
        fn a_target_os_outside_the_vocabulary_is_refused() {
            for refused in [r#""Macos""#, r#""windows""#, r#""""#, "null", "1"] {
                let json = manifest_json(
                    TARGET_OS_FORMAT_VERSION,
                    &entry(Some(GIT_COMMIT), None).replacen(
                        r#""target_arch":"x86_64","#,
                        &format!(r#""target_arch":"x86_64","target_os":{refused},"#),
                        1,
                    ),
                );
                assert!(
                    PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                        .is_err(),
                    "target_os {refused} must not parse"
                );
                assert!(
                    serde_json::from_str::<PayloadManifest>(&json).is_err(),
                    "target_os {refused} must not decode"
                );
            }
        }

        #[test]
        fn macos_is_refused_in_a_manifest_stamped_below_format_ten() {
            let macos = entry(Some(GIT_COMMIT), Some("macos"));
            for version in MIN_MANIFEST_FORMAT_VERSION..TARGET_OS_FORMAT_VERSION {
                let error = refused_by_both_doors(&manifest_json(version, &macos));
                assert!(
                    matches!(
                        error,
                        ManifestError::TargetOsBeforeFormat {
                            ref archive_path,
                            target_os: TargetOs::Macos,
                            format_version,
                        } if archive_path == "bin/c" && format_version == version
                    ),
                    "version {version}: got {error:?}"
                );
            }

            let manifest = accepted_by_both_doors(&manifest_json(TARGET_OS_FORMAT_VERSION, &macos));
            assert_eq!(only(&manifest).target_os, TargetOs::Macos);
            assert_eq!(manifest.format_version(), Some(TARGET_OS_FORMAT_VERSION));
        }

        #[test]
        fn macos_is_refused_in_an_unversioned_baseline() {
            let json = format!(r#"{{"artifacts":[{}]}}"#, entry(None, Some("macos")));
            let error = PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect_err("macos on the baseline must be refused");
            assert!(
                matches!(
                    error,
                    ManifestError::BaselineWithTargetOs {
                        ref archive_path,
                        target_os: TargetOs::Macos,
                    } if archive_path == "bin/c"
                ),
                "got {error:?}"
            );

            // Linux named outright is still the baseline shape.
            let json = format!(r#"{{"artifacts":[{}]}}"#, entry(None, Some("linux")));
            PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                .expect("an explicit linux baseline parses");
        }

        #[test]
        fn the_producer_accepts_macos_launchd_and_none_and_round_trips() {
            use crate::module_spec::{Arg, KeepAlive, LaunchdTemplate, RenderVar};

            let mut macos = built_for("bin/native", TargetOs::Macos, TargetArch::Aarch64);
            let mut spec = module_spec();
            spec.unit = None;
            spec.launchd = Some(LaunchdTemplate {
                program_arguments: vec![Arg::Var(RenderVar::ArtifactPath)],
                working_directory: None,
                environment: Vec::new(),
                keep_alive: KeepAlive::Always,
                throttle_interval: 10,
                exit_timeout: 30,
                run_as: None,
            });
            spec.registration.reload = ReloadSpec::None;
            macos.spec = Some(spec);
            let manifest = manifest_of(None, vec![macos.clone()])
                .expect("format 10 can carry macos, launchd and none");
            assert_eq!(manifest.format_version(), Some(10));
            let json = serde_json::to_string(&manifest).expect("serializes");
            let restored = accepted_by_both_doors(&json);
            assert_eq!(restored, manifest);
            assert_eq!(only(&restored), &macos);
        }

        #[test]
        fn a_format_ten_macos_manifest_survives_the_builder() {
            // The builder revalidates at the manifest's own format, so a
            // format-10 manifest keeps its macos artifact through it.
            let json = manifest_json(
                TARGET_OS_FORMAT_VERSION,
                &entry(Some(GIT_COMMIT), Some("macos")),
            );
            let manifest = accepted_by_both_doors(&json)
                .with_trust_set(GENERATION)
                .expect("a format-10 manifest accepts a trust set");
            assert_eq!(only(&manifest).target_os, TargetOs::Macos);
        }

        #[test]
        fn a_format_ten_linux_manifest_keeps_restart_and_none_through_the_builder() {
            for (reload, expected) in [
                (r#""restart""#, ReloadSpec::Restart),
                (r#""none""#, ReloadSpec::None),
            ] {
                let json =
                    reload_manifest_json(CONTENT_FREE_RELOAD_FORMAT_VERSION, Some("linux"), reload);
                let manifest = accepted_by_both_doors(&json)
                    .with_trust_set(GENERATION)
                    .expect("a format-10 Linux manifest accepts a trust set with either reload");
                assert_eq!(manifest.format_version(), Some(10));
                assert_eq!(manifest.trust_set(), Some(GENERATION));
                let artifact = only(&manifest);
                assert_eq!(artifact.target_os, TargetOs::Linux);
                assert_eq!(
                    artifact
                        .spec
                        .as_ref()
                        .expect("the spec is carried")
                        .registration
                        .reload,
                    expected,
                );
            }
        }

        #[test]
        fn a_linux_artifact_is_written_without_the_key_and_the_golden_bytes_hold() {
            assert_eq!(
                serde_json::to_string(&fixed_manifest(false)).expect("serializes"),
                UNMARKED_FIXED_JSON
            );
            assert!(!UNMARKED_FIXED_JSON.contains("target_os"));

            let linux = built_for("bin/native", TargetOs::Linux, TargetArch::X86_64);
            let json = serde_json::to_string(&linux).expect("serializes");
            assert!(!json.contains("target_os"), "got {json}");
            let back: PayloadArtifact = serde_json::from_str(&json).expect("decodes");
            assert_eq!(back, linux);
        }

        #[test]
        fn a_macos_artifact_is_written_with_the_key_and_round_trips() {
            let macos = built_for("bin/native", TargetOs::Macos, TargetArch::Aarch64);
            let json = serde_json::to_string(&macos).expect("serializes");
            assert!(
                json.contains(r#""target_arch":"aarch64","target_os":"macos","#),
                "got {json}"
            );
            let back: PayloadArtifact = serde_json::from_str(&json).expect("decodes");
            assert_eq!(back, macos);

            // And through a whole format-10 manifest, byte for byte.
            let wire = manifest_json(
                TARGET_OS_FORMAT_VERSION,
                &entry(Some(GIT_COMMIT), None).replacen(
                    r#""target_arch":"x86_64","#,
                    &format!(r#""target_arch":"x86_64",{MACOS_KEY}"#),
                    1,
                ),
            );
            let manifest = accepted_by_both_doors(&wire);
            let written = serde_json::to_string(&manifest).expect("serializes");
            assert_eq!(written, wire);
            assert_eq!(accepted_by_both_doors(&written), manifest);
        }

        #[test]
        fn restart_and_none_are_refused_in_a_manifest_stamped_below_format_ten() {
            for (reload, name) in [(r#""restart""#, "restart"), (r#""none""#, "none")] {
                for version in MIN_MANIFEST_FORMAT_VERSION..CONTENT_FREE_RELOAD_FORMAT_VERSION {
                    let error = refused_by_both_doors(&reload_manifest_json(version, None, reload));
                    assert!(
                        matches!(
                            error,
                            ManifestError::ReloadBeforeFormat {
                                ref archive_path,
                                reload: got,
                                format_version,
                            } if archive_path == "bin/c" && got == name && format_version == version
                        ),
                        "{name} at version {version}: got {error:?}"
                    );
                }
                let manifest = accepted_by_both_doors(&reload_manifest_json(
                    CONTENT_FREE_RELOAD_FORMAT_VERSION,
                    None,
                    reload,
                ));
                let declared = &only(&manifest)
                    .spec
                    .as_ref()
                    .expect("the spec is carried")
                    .registration
                    .reload;
                let expected = if name == "restart" {
                    ReloadSpec::Restart
                } else {
                    ReloadSpec::None
                };
                assert_eq!(declared, &expected);
            }

            // The content-bearing reloads stay readable at every version.
            for version in MIN_MANIFEST_FORMAT_VERSION..=MAX_MANIFEST_FORMAT_VERSION {
                accepted_by_both_doors(&reload_manifest_json(
                    version,
                    None,
                    r#"{"sighup":{"process_path":"/opt/c"}}"#,
                ));
                accepted_by_both_doors(&reload_manifest_json(
                    version,
                    None,
                    r#"{"docker-sighup":{"container":"c"}}"#,
                ));
            }
        }

        #[test]
        fn the_producer_accepts_linux_restart_and_none_and_round_trips() {
            for reload in [ReloadSpec::Restart, ReloadSpec::None] {
                let mut spec = module_spec();
                spec.registration.reload = reload;
                let mut declaring = artifact(
                    "bin/native",
                    ArtifactKind::NativeBinary,
                    &[Disposition::Install],
                );
                declaring.spec = Some(spec);
                let manifest = manifest_of(None, vec![declaring.clone()])
                    .expect("format 10 can carry either reload");
                assert_eq!(manifest.format_version(), Some(10));
                let json = serde_json::to_string(&manifest).expect("serializes");
                let restored = accepted_by_both_doors(&json);
                assert_eq!(restored, manifest);
                assert_eq!(only(&restored), &declaring);
            }
        }

        #[test]
        fn restart_is_refused_on_a_macos_artifact_and_accepted_on_a_linux_one() {
            let error = refused_by_both_doors(&reload_manifest_json(
                CONTENT_FREE_RELOAD_FORMAT_VERSION,
                Some("macos"),
                r#""restart""#,
            ));
            assert!(
                matches!(
                    error,
                    ManifestError::InvalidSpec {
                        ref archive_path,
                        source: ModuleSpecError::RestartOnMacos,
                    } if archive_path == "bin/c"
                ),
                "got {error:?}"
            );
            for os in [None, Some("linux")] {
                accepted_by_both_doors(&reload_manifest_json(
                    CONTENT_FREE_RELOAD_FORMAT_VERSION,
                    os,
                    r#""restart""#,
                ));
            }
        }

        #[test]
        fn none_is_accepted_on_both_operating_systems() {
            for os in [None, Some("linux"), Some("macos")] {
                accepted_by_both_doors(&reload_manifest_json(
                    CONTENT_FREE_RELOAD_FORMAT_VERSION,
                    os,
                    r#""none""#,
                ));
            }
        }

        #[test]
        fn a_macos_artifact_keeps_the_content_bearing_reloads() {
            accepted_by_both_doors(&reload_manifest_json(
                TARGET_OS_FORMAT_VERSION,
                Some("macos"),
                r#"{"sighup":{"process_path":"/opt/c"}}"#,
            ));
        }

        #[test]
        fn a_content_bearing_form_of_restart_or_none_is_refused() {
            for reload in [
                r#"{"restart":{}}"#,
                r#"{"restart":"now"}"#,
                r#"{"restart":{"process_path":"/opt/c"}}"#,
                r#"{"none":{}}"#,
                r#"{"none":[]}"#,
                r#"{"none":{"container":"c"}}"#,
                r#""Restart""#,
            ] {
                let json = reload_manifest_json(CONTENT_FREE_RELOAD_FORMAT_VERSION, None, reload);
                assert!(
                    PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                        .is_err(),
                    "reload {reload} must not parse"
                );
                assert!(
                    serde_json::from_str::<PayloadManifest>(&json).is_err(),
                    "reload {reload} must not decode"
                );
            }
        }

        #[test]
        fn no_manifest_can_name_the_siro_account() {
            for run_as in [r#""siro""#, r#""clumit-siro""#, r#""Siro""#] {
                let unit = unit_json(VALID_EXEC_START).replace(
                    r#""restart_sec":5,"#,
                    &format!(r#""restart_sec":5,"run_as":{run_as},"#),
                );
                for version in MIN_MANIFEST_FORMAT_VERSION..=MAX_MANIFEST_FORMAT_VERSION {
                    let json = super::manifest_json_with_unit(version, &unit);
                    assert!(
                        PayloadManifest::parse(json.as_bytes(), LEGACY_UNVERSIONED_FOOTER_VERSION)
                            .is_err(),
                        "run_as {run_as} at version {version} must not parse"
                    );
                    assert!(
                        serde_json::from_str::<PayloadManifest>(&json).is_err(),
                        "run_as {run_as} at version {version} must not decode"
                    );
                }
            }
        }

        #[test]
        fn selection_returns_exactly_the_artifacts_matching_both_halves() {
            let json = format!(
                r#"{{"format_version":{TARGET_OS_FORMAT_VERSION},"archive_members":[],"artifacts":[{}]}}"#,
                [
                    ("bin/linux-x86", "linux", "x86_64"),
                    ("bin/linux-arm", "linux", "aarch64"),
                    ("bin/mac-arm", "macos", "aarch64"),
                    ("bin/mac-x86", "macos", "x86_64"),
                ]
                .map(|(path, os, arch)| {
                    entry_json(path, Some(GIT_COMMIT)).replace(
                        r#""target_arch":"x86_64","#,
                        &format!(r#""target_arch":"{arch}","target_os":"{os}","#),
                    )
                })
                .join(",")
            );
            let manifest = accepted_by_both_doors(&json);
            let selected = |os, arch| -> Vec<&str> {
                manifest
                    .artifacts_for(TargetPlatform { os, arch })
                    .map(|artifact| artifact.archive_path.as_str())
                    .collect()
            };
            assert_eq!(
                selected(TargetOs::Macos, TargetArch::Aarch64),
                ["bin/mac-arm"]
            );
            assert_eq!(
                selected(TargetOs::Linux, TargetArch::X86_64),
                ["bin/linux-x86"]
            );
            assert_eq!(
                selected(TargetOs::Linux, TargetArch::Aarch64),
                ["bin/linux-arm"]
            );
            assert_eq!(
                selected(TargetOs::Macos, TargetArch::X86_64),
                ["bin/mac-x86"]
            );

            let mac_arm = built_for("a", TargetOs::Macos, TargetArch::Aarch64);
            let mac_arm_target = TargetPlatform {
                os: TargetOs::Macos,
                arch: TargetArch::Aarch64,
            };
            assert!(mac_arm_target.matches(&mac_arm));
            assert!(!TargetPlatform::linux(TargetArch::Aarch64).matches(&mac_arm));
            assert_eq!(mac_arm.target_platform().to_string(), "macos/aarch64");
        }
    }
}
