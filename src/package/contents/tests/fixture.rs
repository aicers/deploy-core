//! Signed package fixtures for the full-content verification tests.
//!
//! Every package is signed by a key minted afresh for the test. Image members
//! come from the synthetic builder; the archive block is written here rather
//! than through the payload writer, so a test can break it in ways the writer
//! refuses to.

use std::collections::BTreeSet;
use std::io::Write as _;

use aws_lc_rs::signature::Ed25519KeyPair;
use serde_json::Value;
use tar::{EntryType, Header};

use crate::image::test_support::{LayerCompression, SyntheticImageArchiveBuilder, SyntheticLayer};
use crate::image::{
    IMAGE_DECLARATION_SCHEMA, ImageArchitecture, ImageDeclaration, ImageOs, ImageOwner,
    ImagePlatform, ImageProvenance, ProductBuildProvenance, ReferenceLifecycle,
};
use crate::manifest::{
    ArchiveMember, ArtifactKind, Disposition, PayloadArtifact, PayloadManifest, TargetArch,
    TargetOs,
};
use crate::module_spec::{
    Arg, KeepAlive, LaunchdTemplate, ModuleSpec, PlacementClass, RegistrationTemplate, ReloadSpec,
    RenderVar,
};
use crate::payload::{FORMAT_VERSION, MAGIC, Signed, sha256_hex};
use crate::trust_fixture::{
    keypair, ml_dsa_companion_of, ml_dsa_public_key_of, public_key_of, signed_by,
};
use crate::verify::{TrustAnchor, TrustSet, VerifyRequest, key_id};

pub(crate) const COMPONENT: &str = "example-app";
pub(crate) const VERSION: &str = "1.0.0";
pub(crate) const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
pub(crate) const NAMESPACE: &str = "example-product";

/// A key pair of each algorithm and the trust set anchoring both.
pub(crate) struct Signer {
    pair: Ed25519KeyPair,
}

impl Signer {
    pub(crate) fn new() -> Signer {
        Signer { pair: keypair() }
    }

    pub(crate) fn trust(&self) -> TrustSet {
        self.trust_with(Vec::new(), 0)
    }

    pub(crate) fn trust_with(
        &self,
        withdrawn: Vec<(String, String, String)>,
        epoch: u64,
    ) -> TrustSet {
        TrustSet::new(self.anchors(false), withdrawn, 0, epoch).expect("a two-anchor trust set")
    }

    /// Assembles a signed `.pkg` from a raw manifest block and archive block.
    pub(crate) fn container(&self, manifest: &[u8], archive: &[u8]) -> Vec<u8> {
        self.container_hinted(manifest, archive, &self.key_id())
    }

    /// Assembles a `.pkg` whose Ed25519 signature verifies under no key.
    pub(crate) fn badly_signed(&self, manifest: &[u8], archive: &[u8]) -> Vec<u8> {
        let mut signed = signed_by(&self.pair, manifest);
        if let Some(byte) = signed.ed25519.signature.first_mut() {
            *byte ^= 0xff;
        }
        container(manifest, archive, &signed)
    }

    /// Assembles a signed `.pkg` whose Ed25519 `key_id` block holds `hint`
    /// verbatim.
    pub(crate) fn container_hinted(&self, manifest: &[u8], archive: &[u8], hint: &str) -> Vec<u8> {
        let mut signed = signed_by(&self.pair, manifest);
        signed.ed25519.key_id = hint.to_string();
        container(manifest, archive, &signed)
    }

    /// This signer's two anchors, Ed25519 first, each revoked or not.
    pub(crate) fn anchors(&self, revoked: bool) -> Vec<TrustAnchor> {
        vec![
            TrustAnchor::new(public_key_of(&self.pair), revoked),
            TrustAnchor::new_ml_dsa_87(
                &ml_dsa_public_key_of(&ml_dsa_companion_of(&self.pair)),
                revoked,
            ),
        ]
    }

    /// The `key_id` of this signer's Ed25519 anchor.
    pub(crate) fn key_id(&self) -> String {
        key_id(&public_key_of(&self.pair))
    }

    /// The `key_id` of this signer's ML-DSA-87 anchor.
    pub(crate) fn ml_dsa_87_key_id(&self) -> String {
        key_id(&ml_dsa_public_key_of(&ml_dsa_companion_of(&self.pair)))
    }
}

/// Assembles a `.pkg` carrying no envelope block: the footer records the
/// absent pair for all four.
pub(crate) fn unsigned(manifest: &[u8], archive: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(manifest);
    out.extend_from_slice(archive);
    out.extend_from_slice(&footer([
        0,
        len_u64(manifest),
        len_u64(manifest),
        len_u64(archive),
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ]));
    out
}

fn len_u64(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).expect("a fixture fits in u64")
}

/// The footer of a current-version container.
pub(crate) fn footer(fields: [u64; 12]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&MAGIC);
    out.push(FORMAT_VERSION);
    for field in fields {
        out.extend_from_slice(&field.to_le_bytes());
    }
    out
}

/// Assembles `M ‖ A ‖ the four envelope blocks of `signed` ‖ footer`, every
/// block written verbatim.
fn container(manifest: &[u8], archive: &[u8], signed: &Signed) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(manifest);
    out.extend_from_slice(archive);
    let mut fields = [0u64; 12];
    fields[..4].copy_from_slice(&[0, len_u64(manifest), len_u64(manifest), len_u64(archive)]);
    let blocks = [
        signed.ed25519.signature.as_slice(),
        signed.ed25519.key_id.as_bytes(),
        signed.ml_dsa_87.signature.as_slice(),
        signed.ml_dsa_87.key_id.as_bytes(),
    ];
    for (index, block) in blocks.into_iter().enumerate() {
        fields[4 + 2 * index] = len_u64(&out);
        fields[5 + 2 * index] = len_u64(block);
        out.extend_from_slice(block);
    }
    out.extend_from_slice(&footer(fields));
    out
}

/// One artifact of a fixture package.
#[derive(Clone, Debug)]
pub(crate) struct Art {
    pub(crate) path: String,
    pub(crate) kind: ArtifactKind,
    pub(crate) arch: TargetArch,
    pub(crate) os: TargetOs,
    pub(crate) bytes: Vec<u8>,
    pub(crate) image: Option<ImageDeclaration>,
    /// A spec only [`format_ten_manifest_bytes`] writes: the current-format
    /// manifest [`manifest`] builds leaves it out.
    pub(crate) spec: Option<ModuleSpec>,
    pub(crate) component: String,
    pub(crate) version: String,
    pub(crate) commit: String,
}

impl Art {
    fn new(path: &str, kind: ArtifactKind, bytes: Vec<u8>) -> Art {
        Art {
            path: path.to_string(),
            kind,
            arch: TargetArch::X86_64,
            os: TargetOs::Linux,
            bytes,
            image: None,
            spec: None,
            component: COMPONENT.to_string(),
            version: VERSION.to_string(),
            commit: COMMIT.to_string(),
        }
    }

    pub(crate) fn native(path: &str, bytes: &[u8]) -> Art {
        Art::new(path, ArtifactKind::NativeBinary, bytes.to_vec())
    }

    pub(crate) fn compose(path: &str, bytes: &[u8]) -> Art {
        Art::new(path, ArtifactKind::ComposeBundle, bytes.to_vec())
    }

    /// A synthetic image of `arch` for `dependency`, tagged
    /// `registry.example/<dependency>:1.0`, with one layer holding `content`.
    pub(crate) fn image(path: &str, arch: TargetArch, dependency: &str, content: &[u8]) -> Art {
        let platform = ImagePlatform {
            os: ImageOs::Linux,
            architecture: ImageArchitecture::for_target(arch),
            variant: None,
        };
        let refs = vec![format!("registry.example/{dependency}:1.0")];
        let archive = SyntheticImageArchiveBuilder::new(platform.clone())
            .expect("a valid platform")
            .layer(
                SyntheticLayer::new().file("data.bin", content.to_vec()),
                LayerCompression::Uncompressed,
            )
            .expect("a valid layer")
            .finish(&refs)
            .expect("valid references");
        let declaration = ImageDeclaration {
            schema: IMAGE_DECLARATION_SCHEMA,
            owner: ImageOwner {
                namespace: NAMESPACE.to_string(),
                component: COMPONENT.to_string(),
            },
            dependency: dependency.to_string(),
            public_refs: refs,
            platform,
            config_digest: archive.config_digest().to_string(),
            reference_lifecycle: ReferenceLifecycle::SharedExternal,
            provenance: ImageProvenance::ProductBuild(ProductBuildProvenance {
                repository: "https://example.com/app.git".to_string(),
                commit: COMMIT.to_string(),
            }),
        };
        let mut art = Art::new(path, ArtifactKind::ContainerImage, archive.into_bytes());
        art.arch = arch;
        art.image = Some(declaration);
        art
    }

    pub(crate) fn on(mut self, arch: TargetArch) -> Art {
        self.arch = arch;
        self
    }

    pub(crate) fn on_os(mut self, os: TargetOs) -> Art {
        self.os = os;
        self
    }

    /// This artifact declaring `spec`, which only
    /// [`format_ten_manifest_bytes`] writes.
    pub(crate) fn with_spec(mut self, spec: ModuleSpec) -> Art {
        self.spec = Some(spec);
        self
    }

    /// This artifact renamed to component `component`.
    pub(crate) fn of(mut self, component: &str) -> Art {
        self.component = component.to_string();
        self
    }

    pub(crate) fn artifact(&self) -> PayloadArtifact {
        PayloadArtifact {
            component: self.component.clone(),
            version: self.version.clone(),
            commit: Some(self.commit.clone()),
            target_arch: self.arch,
            target_os: self.os,
            kind: self.kind,
            dispositions: BTreeSet::from([Disposition::Install]),
            archive_path: self.path.clone(),
            sha256: sha256_hex(&self.bytes),
            spec: None,
            image: self.image.clone(),
        }
    }
}

/// The current-format manifest binding `arts`, in order.
pub(crate) fn manifest(arts: &[Art]) -> PayloadManifest {
    let members = arts
        .iter()
        .map(|art| ArchiveMember {
            name: art.path.clone(),
            length: len_u64(&art.bytes),
        })
        .collect();
    PayloadManifest::new(None, members, arts.iter().map(Art::artifact).collect())
        .expect("a valid manifest")
}

pub(crate) fn manifest_bytes(arts: &[Art]) -> Vec<u8> {
    serde_json::to_vec(&manifest(arts)).expect("a manifest serializes")
}

/// A spec a macOS native binary of `component` may declare: a launchd
/// template, no systemd unit, a registration whose reload is `none`, and no
/// certificate group.
pub(crate) fn launchd_spec(component: &str) -> ModuleSpec {
    ModuleSpec {
        unit: None,
        launchd: Some(LaunchdTemplate {
            program_arguments: vec![Arg::Var(RenderVar::ArtifactPath)],
            working_directory: Some(Arg::Var(RenderVar::DataDir)),
            environment: vec![("NAME".into(), Arg::Literal("value".into()))],
            keep_alive: KeepAlive::Always,
            throttle_interval: 10,
            exit_timeout: 30,
            run_as: None,
        }),
        registration: RegistrationTemplate {
            package_id: component.to_string(),
            service_name: component.to_string(),
            reload: ReloadSpec::None,
            cert_group_gid: None,
        },
        placement: PlacementClass::ModuleHosts,
    }
}

/// `arts`' manifest as JSON at `format_version` 10, each artifact naming the
/// operating system its [`Art`] is built for and carrying its spec: the
/// producer still stamps 9, which can name neither macOS nor a launchd
/// template, so the document is rewritten rather than built.
pub(crate) fn format_ten_manifest_bytes(arts: &[Art]) -> Vec<u8> {
    let linux: Vec<Art> = arts
        .iter()
        .cloned()
        .map(|art| art.on_os(TargetOs::Linux))
        .collect();
    let mut value: Value = serde_json::to_value(manifest(&linux)).expect("a manifest serializes");
    value["format_version"] = Value::from(crate::manifest::TARGET_OS_FORMAT_VERSION);
    let artifacts = value["artifacts"]
        .as_array_mut()
        .expect("a manifest carries an artifact list");
    for (artifact, art) in artifacts.iter_mut().zip(arts) {
        if art.os != TargetOs::Linux {
            artifact["target_os"] = Value::from(art.os.as_str());
        }
        if let Some(spec) = &art.spec {
            artifact["spec"] = serde_json::to_value(spec).expect("a spec serializes");
        }
    }
    serde_json::to_vec(&value).expect("json serializes")
}

/// A signed package whose manifest is [`format_ten_manifest_bytes`].
pub(crate) fn format_ten_package(signer: &Signer, arts: &[Art]) -> Vec<u8> {
    signer.container(&format_ten_manifest_bytes(arts), &archive(arts))
}

/// `arts`' manifest as JSON at `format_version` 5, with every `image` key
/// dropped: the shape an admitted legacy manifest carrying images has.
pub(crate) fn legacy_manifest_bytes(arts: &[Art]) -> Vec<u8> {
    let mut value: Value = serde_json::to_value(manifest(arts)).expect("a manifest serializes");
    value["format_version"] = Value::from(5);
    strip_images(&mut value);
    serde_json::to_vec(&value).expect("json serializes")
}

/// `arts`' manifest as JSON with every `image` key dropped, still at the
/// current format.
pub(crate) fn undeclared_manifest_bytes(arts: &[Art]) -> Vec<u8> {
    let mut value: Value = serde_json::to_value(manifest(arts)).expect("a manifest serializes");
    strip_images(&mut value);
    serde_json::to_vec(&value).expect("json serializes")
}

fn strip_images(value: &mut Value) {
    if let Some(artifacts) = value["artifacts"].as_array_mut() {
        for artifact in artifacts {
            if let Some(object) = artifact.as_object_mut() {
                object.remove("image");
            }
        }
    }
}

/// One entry of a hand-built outer tar.
pub(crate) enum Entry<'a> {
    /// A regular file named by its own header.
    File(&'a str, &'a [u8]),
    /// A regular file whose header name is `header` and whose name a PAX
    /// `path` record overrides with `path`.
    PaxPath {
        header: &'a str,
        path: &'a str,
        data: &'a [u8],
    },
    /// A regular file whose size a PAX `size` record overrides.
    PaxSize(&'a str, &'a [u8]),
    /// A regular file whose size a PAX `size` record overrides, that record
    /// followed in the same extension by a `comment` record of `comment`
    /// bytes.
    PaxSizeCommented {
        path: &'a str,
        data: &'a [u8],
        comment: usize,
    },
    /// A regular file preceded by a PAX extension holding nothing but a
    /// `comment` record of `comment` bytes, which overrides nothing.
    PaxCommented {
        path: &'a str,
        data: &'a [u8],
        comment: usize,
    },
    /// A regular file `path` whose raw header states `size` and which carries
    /// `data`, preceded by a PAX extension holding exactly `records`.
    PaxRecords {
        path: &'a str,
        size: u64,
        data: &'a [u8],
        records: &'a [u8],
    },
    /// A regular file named by a GNU long-name entry.
    GnuLongName {
        header: &'a str,
        path: &'a str,
        data: &'a [u8],
    },
    /// A symbolic link at `header` whose target a GNU long-link entry names.
    GnuLongLink { header: &'a str, target: &'a str },
    /// A symbolic link.
    Symlink(&'a str),
    /// A regular file whose header name field holds `name` verbatim.
    RawName(&'a [u8], &'a [u8]),
}

fn header(name: &[u8], size: u64, kind: EntryType) -> Header {
    let mut header = Header::new_gnu();
    {
        let bytes = header.as_mut_bytes();
        bytes[..name.len()].copy_from_slice(name);
    }
    header.set_size(size);
    header.set_mode(0o644);
    header.set_mtime(0);
    header.set_entry_type(kind);
    header.set_cksum();
    header
}

pub(crate) fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let body = format!(" {key}={value}\n");
    let mut len = body.len();
    loop {
        let candidate = len.to_string().len() + body.len();
        if candidate == len {
            break;
        }
        len = candidate;
    }
    format!("{len}{body}").into_bytes()
}

fn padded(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(data);
    let pad = (512 - data.len() % 512) % 512;
    out.extend(std::iter::repeat_n(0u8, pad));
}

/// Appends a PAX extension holding `records`, then a regular file `name`
/// whose raw header states `size` and which carries `data`.
fn extended(out: &mut Vec<u8>, records: &[u8], name: &str, size: u64, data: &[u8]) {
    out.extend_from_slice(header(b"pax", len_u64(records), EntryType::XHeader).as_bytes());
    padded(out, records);
    out.extend_from_slice(header(name.as_bytes(), size, EntryType::Regular).as_bytes());
    padded(out, data);
}

/// An uncompressed tar of `entries` with its end-of-archive marker.
pub(crate) fn tar(entries: &[Entry<'_>]) -> Vec<u8> {
    let mut out = tar_unfinished(entries);
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
}

/// An uncompressed tar of `entries` with no end-of-archive marker.
pub(crate) fn tar_unfinished(entries: &[Entry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        match entry {
            Entry::File(name, data) => {
                out.extend_from_slice(
                    header(name.as_bytes(), len_u64(data), EntryType::Regular).as_bytes(),
                );
                padded(&mut out, data);
            }
            Entry::RawName(name, data) => {
                out.extend_from_slice(header(name, len_u64(data), EntryType::Regular).as_bytes());
                padded(&mut out, data);
            }
            Entry::PaxPath {
                header: name,
                path,
                data,
            } => extended(
                &mut out,
                &pax_record("path", path),
                name,
                len_u64(data),
                data,
            ),
            Entry::PaxSize(name, data) => {
                let record = pax_record("size", &data.len().to_string());
                extended(&mut out, &record, name, len_u64(data) + 1, data);
            }
            Entry::PaxSizeCommented {
                path,
                data,
                comment,
            } => {
                let mut record = pax_record("size", &data.len().to_string());
                record.extend(pax_record("comment", &"c".repeat(*comment)));
                extended(&mut out, &record, path, len_u64(data) + 1, data);
            }
            Entry::PaxCommented {
                path,
                data,
                comment,
            } => {
                let record = pax_record("comment", &"c".repeat(*comment));
                extended(&mut out, &record, path, len_u64(data), data);
            }
            Entry::PaxRecords {
                path,
                size,
                data,
                records,
            } => extended(&mut out, records, path, *size, data),
            Entry::GnuLongLink {
                header: name,
                target,
            } => {
                let mut long = target.as_bytes().to_vec();
                long.push(0);
                out.extend_from_slice(
                    header(b"././@LongLink", len_u64(&long), EntryType::GNULongLink).as_bytes(),
                );
                padded(&mut out, &long);
                out.extend_from_slice(header(name.as_bytes(), 0, EntryType::Symlink).as_bytes());
            }
            Entry::GnuLongName {
                header: name,
                path,
                data,
            } => {
                let mut long = path.as_bytes().to_vec();
                long.push(0);
                out.extend_from_slice(
                    header(b"././@LongLink", len_u64(&long), EntryType::GNULongName).as_bytes(),
                );
                padded(&mut out, &long);
                out.extend_from_slice(
                    header(name.as_bytes(), len_u64(data), EntryType::Regular).as_bytes(),
                );
                padded(&mut out, data);
            }
            Entry::Symlink(name) => {
                out.extend_from_slice(header(name.as_bytes(), 0, EntryType::Symlink).as_bytes());
            }
        }
    }
    out
}

/// zstd-compresses `bytes` at `level`.
pub(crate) fn zstd(bytes: &[u8]) -> Vec<u8> {
    zstd::encode_all(bytes, 3).expect("zstd compresses")
}

/// zstd-compresses `bytes` in a frame declaring a window of `2^log` bytes.
pub(crate) fn zstd_window(bytes: &[u8], log: u32) -> Vec<u8> {
    let mut encoder = zstd::Encoder::new(Vec::new(), 3).expect("an encoder");
    encoder.window_log(log).expect("a window log");
    encoder.write_all(bytes).expect("compresses");
    encoder.finish().expect("finishes")
}

/// The honest compressed archive of `arts`, in order.
pub(crate) fn archive(arts: &[Art]) -> Vec<u8> {
    let entries: Vec<Entry<'_>> = arts
        .iter()
        .map(|art| Entry::File(&art.path, &art.bytes))
        .collect();
    zstd(&tar(&entries))
}

/// A signed package of `arts`, honestly archived.
pub(crate) fn package(signer: &Signer, arts: &[Art]) -> Vec<u8> {
    signer.container(&manifest_bytes(arts), &archive(arts))
}

/// The namespaced request every fixture's build answers.
pub(crate) fn request() -> VerifyRequest {
    VerifyRequest::for_namespaced_package(COMPONENT, VERSION, COMMIT, NAMESPACE)
        .expect("a valid request")
}

/// An image-free fixture's plain request.
pub(crate) fn plain_request() -> VerifyRequest {
    VerifyRequest::for_package(COMPONENT, VERSION, COMMIT).expect("a valid request")
}

/// Two images and two ordinary artifacts, for `x86_64`.
pub(crate) fn mixed() -> Vec<Art> {
    vec![
        Art::image("images/db.tar", TargetArch::X86_64, "database", b"db layer"),
        Art::compose("compose.yaml", b"services: {}\n"),
        Art::image("images/web.tar", TargetArch::X86_64, "web", b"web layer"),
        Art::native("bin/tool", b"\x7fELF tool"),
    ]
}
