//! Validating root helper for roxyd's trust material (RFC 0003 §8.3, bootler #99).
//!
//! roxyd runs as **root** (it verifies `euid == 0` and aborts otherwise), yet its
//! bootroot agent — like every other service's agent after the §7 non-root
//! transition — runs as the unprivileged `clumit-roxyd` account and writes roxyd's
//! cert, key, and CA bundle into `agent/roxyd/`. Left there, that material would be
//! a trust anchor and node identity a compromise of one non-root account could
//! swap under a root daemon: the deviation RFC 0003 §8.3 records.
//!
//! This module closes it. `agent/roxyd/` becomes a **staging** area the agent keeps
//! writing to; a root helper — an internal `bootler-security` oneshot triggered by a
//! systemd `.path` watch on that directory — validates the staged material against a
//! root-owned trust anchor, copies the bytes it validated into a fresh root-owned
//! generation directory under `roxyd-tls/`, and atomically repoints the `active`
//! symlink roxyd reads through. roxyd needs no code change: its unit's `ExecStart`
//! already names the paths it reads and it reloads on `SIGHUP`, so pointing those
//! paths at `roxyd-tls/active/` and reloading after each swap is entirely
//! installer-side.
//!
//! # Two trust roles, validated as such
//!
//! roxyd is a `review-protocol` **client**. It hands its cert and key to the
//! connection builder as its **own identity**, and hands the CA bundle to
//! `.root_certs()` as the anchor for verifying the **Manager** (roxyd
//! `control.rs`). The two roles need not share an issuer, so "the leaf chains to the
//! CA bundle" is **not** a correct check and this module never makes it. Instead the
//! leaf is required to chain to a separate, root-owned **client-identity anchor** —
//! an install-time file holding every root of the current trust set
//! (`client-anchor.pem`) — while the CA bundle is validated only for its own
//! purpose (parses, non-empty).
//!
//! # The bytes validated are the bytes installed
//!
//! Validation runs against the **copy** already inside the root-owned generation
//! directory, never the staged file the agent can still rewrite. A staged file that
//! passes a check and is then swapped before it is copied is a TOCTOU the agent
//! wins; copying first and validating the copy closes it (RFC 0003 §8.3, AC).
//!
//! # What is here and what is in the engine
//!
//! The staged-to-validate-to-activate sequence itself is **not** here: it is a
//! crate-internal engine that drives it for any root-owned trust tree over any
//! material set. What this module holds is roxyd's half — the X.509 validator above,
//! and [`activate_with_paths`], the adapter that hands the engine roxyd's staged
//! triple, roxyd's unit to reload, and [`validate_material`] as the verdict.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair,
    EcdsaSigningAlgorithm, KeyPair, ML_DSA_87_SIGNING, PqdsaKeyPair, RsaKeyPair,
};
use base64::Engine as _;
use rustls_pki_types::{CertificateDer, SignatureVerificationAlgorithm, UnixTime};
use webpki::{EndEntityCert, KeyUsage};
use x509_parser::asn1_rs::Sequence;
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::time::ASN1Time;

use self::key_profile::ProfiledKey;
use crate::generation::{GenerationError, GenerationFile, GenerationTree, activate_generation};
// The generation engine owns these primitives now; this module's own tests still
// reach them through `super::`, which is why the imports are here rather than in the
// test module.
#[cfg(test)]
use crate::generation::{make_dir_0700, parse_generation, write_file_0600};

mod key_profile;

/// The eight signature algorithms the chain check accepts: ECDSA over P-256
/// and P-384, each with SHA-256 and SHA-384; RSA PKCS#1 v1.5 with a 2048- to
/// 8192-bit modulus and SHA-256, SHA-384 or SHA-512; and ML-DSA-87.
/// P-521, Ed25519, RSA-PSS, the 3072-bit-minimum RSA variants, ML-DSA-44
/// and ML-DSA-65 remain excluded.
static SUPPORTED_SIG_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    webpki::aws_lc_rs::ECDSA_P256_SHA256,
    webpki::aws_lc_rs::ECDSA_P256_SHA384,
    webpki::aws_lc_rs::ECDSA_P384_SHA256,
    webpki::aws_lc_rs::ECDSA_P384_SHA384,
    webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA256,
    webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA384,
    webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA512,
    webpki::aws_lc_rs::ML_DSA_87,
];

/// The PEM label of an X.509 certificate.
const LABEL_CERTIFICATE: &str = "CERTIFICATE";
/// The PEM label of a PKCS#8 private key (what rcgen's `serialize_pem` emits).
const LABEL_PRIVATE_KEY: &str = "PRIVATE KEY";

/// A failure to validate or activate roxyd's trust material.
///
/// Every variant that can arise before the `active` swap is fail-closed: the caller
/// leaves `active/` as it found it, so roxyd keeps serving the last material a root
/// helper vouched for (RFC 0003 §8.3). That is every validation variant, and [`Io`]
/// raised while reading or staging. The two faults the activation sequence can raise
/// *after* the swap — [`Reload`], and [`Io`] from pruning superseded generations —
/// report a material set that is already live; see [`activate_with_paths`].
///
/// [`Io`]: TrustError::Io
/// [`Reload`]: TrustError::Reload
#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    /// A file could not be read or written, or a directory operation failed.
    ///
    /// The message names no tree: the filesystem half of an activation is the shared
    /// crate-internal generation engine's, which reports for every root-owned trust
    /// tree and not only for roxyd's.
    #[error("trust i/o error at {path}: {source}")]
    Io {
        /// The path the operation targeted.
        path: String,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// A PEM file did not parse as a sequence of PEM blocks with nothing else in it
    /// (trailing or interleaved garbage, a truncated block, or bad base64).
    #[error("{path} is not well-formed PEM: {reason}")]
    Pem {
        /// The offending file's role (`certificate`, `private key`, `CA bundle`,
        /// `anchor`).
        path: String,
        /// What was wrong.
        reason: String,
    },

    /// A certificate or key blob failed to parse as DER.
    #[error("failed to parse {what}: {reason}")]
    Parse {
        /// What was being parsed.
        what: String,
        /// The parser's message.
        reason: String,
    },

    /// The leaf certificate is outside its validity window at the current time.
    #[error(
        "roxyd certificate is not valid at this time (not before {not_before}, not after {not_after})"
    )]
    Validity {
        /// The certificate's `notBefore`.
        not_before: String,
        /// The certificate's `notAfter`.
        not_after: String,
    },

    /// The leaf certificate carries an extended-key-usage extension that does not
    /// permit TLS client authentication — it cannot be roxyd's client identity.
    #[error("roxyd certificate does not permit TLS client authentication (clientAuth EKU absent)")]
    ClientAuthMissing,

    /// The private key does not correspond to the certificate's public key.
    #[error("roxyd certificate and private key do not correspond")]
    KeyMismatch,

    /// The private key is in a format this helper cannot check (not a PKCS#8
    /// ECDSA, RSA, or ML-DSA-87 key).
    #[error("roxyd private key is not a supported PKCS#8 ECDSA, RSA, or ML-DSA-87 key")]
    UnsupportedKey,

    /// The leaf certificate does not chain to the root-owned client-identity anchor.
    #[error("roxyd certificate does not chain to the client-identity anchor: {0}")]
    ChainInvalid(String),

    /// The CA bundle is empty — roxyd would have no anchor for verifying the Manager.
    #[error("roxyd CA bundle contains no certificates")]
    EmptyCaBundle,

    /// A certificate in the client-identity trust set is not a usable self-signed CA.
    #[error("client-identity anchor is not a self-signed CA certificate: {0}")]
    BadAnchor(String),

    /// `systemctl reload` of the running roxyd unit failed after a swap.
    #[error("failed to reload roxyd after activation: {0}")]
    Reload(String),

    /// The manifest ships no roxyd, so there is nothing to activate.
    #[error("this product ships no roxyd")]
    NoRoxyd,
}

impl TrustError {
    fn io(path: &Path, source: std::io::Error) -> Self {
        TrustError::Io {
            path: path.to_string_lossy().into_owned(),
            source,
        }
    }
}

/// Bridges the generation engine's faults onto roxyd's taxonomy — the only link
/// between the two error types, and the reason [`TrustError`] needs no variant for
/// the engine and callers keep matching on [`TrustError`] alone.
///
/// Every mapping lands where today's code already lands for the same input:
///
/// - I/O and reload failures are the engine's rendering of the same failures
///   [`TrustError::Io`] and [`TrustError::Reload`] carry today.
/// - A duplicate material name is [`TrustError::Io`] with
///   [`std::io::ErrorKind::AlreadyExists`], because `create_new` is what refuses two
///   staged paths sharing a basename today — the engine only refuses it earlier,
///   before anything is staged.
/// - A name that is not a single path component is [`TrustError::Io`] too: today
///   `dir.join("")` targets the directory itself and `dir.join("a/b")` a missing
///   parent, and both already fail at `create_new`.
/// - An empty material set is [`TrustError::Io`] with
///   [`std::io::ErrorKind::InvalidInput`] — std's kind for a filesystem parameter
///   that is wrong. It is unreachable through [`activate_with_paths`], which always
///   passes exactly three files, and needs a mapping only because this impl must be
///   total.
impl From<GenerationError> for TrustError {
    fn from(err: GenerationError) -> Self {
        match err {
            GenerationError::Io { path, source } => TrustError::Io { path, source },
            GenerationError::Reload { reason, .. } => TrustError::Reload(reason),
            GenerationError::EmptyMaterial => TrustError::Io {
                path: MATERIAL_SET_TARGET.to_string(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "the material set is empty",
                ),
            },
            GenerationError::DuplicateName(name) => TrustError::Io {
                path: name.to_string_lossy().into_owned(),
                source: std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "two material files carry the same name",
                ),
            },
            GenerationError::InvalidName(name) => TrustError::Io {
                path: name.to_string_lossy().into_owned(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "a material file name is not a single path component",
                ),
            },
        }
    }
}

/// What [`TrustError::Io`]'s `path` names for a fault of the material set as a whole,
/// which targets no one path.
const MATERIAL_SET_TARGET: &str = "<material set>";

/// One decoded PEM block: its label and its DER contents.
struct PemBlock {
    label: String,
    der: Vec<u8>,
}

/// Parses `input` as a sequence of PEM blocks with **nothing but ASCII whitespace**
/// around and between them, rejecting any trailing or interleaved garbage.
///
/// This is stricter than a lenient PEM scanner on purpose: "no trailing garbage" is
/// one of the §8.3 validation conditions, and a validator that silently skips bytes
/// it does not understand cannot enforce it. Base64 excludes `-`, so the `-----END`
/// marker search inside a block is unambiguous.
fn parse_pem_strict(input: &[u8], role: &str) -> Result<Vec<PemBlock>, TrustError> {
    const BEGIN: &[u8] = b"-----BEGIN ";
    const DASHES: &[u8] = b"-----";
    let bad = |reason: &str| TrustError::Pem {
        path: role.to_string(),
        reason: reason.to_string(),
    };

    let mut blocks = Vec::new();
    let mut rest = input;
    loop {
        // Only ASCII whitespace may separate/surround blocks.
        let start = rest
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .unwrap_or(rest.len());
        rest = &rest[start..];
        if rest.is_empty() {
            break;
        }
        let after_begin = rest
            .strip_prefix(BEGIN)
            .ok_or_else(|| bad("expected a `-----BEGIN` marker"))?;
        let label_end = find(after_begin, DASHES).ok_or_else(|| bad("unterminated BEGIN line"))?;
        let label_bytes = &after_begin[..label_end];
        if label_bytes.is_empty()
            || !label_bytes
                .iter()
                .all(|b| b.is_ascii_uppercase() || *b == b' ')
        {
            return Err(bad("invalid PEM label"));
        }
        let label = String::from_utf8_lossy(label_bytes).into_owned();
        let body_start = &after_begin[label_end + DASHES.len()..];
        let end_marker = [b"-----END ", label_bytes, DASHES].concat();
        let body_end = find(body_start, &end_marker)
            .ok_or_else(|| bad("missing matching `-----END` marker"))?;
        let body = &body_start[..body_end];
        let after = &body_start[body_end + end_marker.len()..];

        let mut cleaned = Vec::with_capacity(body.len());
        cleaned.extend(body.iter().copied().filter(|b| !b.is_ascii_whitespace()));
        let der = base64::engine::general_purpose::STANDARD
            .decode(&cleaned)
            .map_err(|e| bad(&format!("invalid base64 in a `{label}` block: {e}")))?;
        blocks.push(PemBlock { label, der });
        rest = after;
    }
    if blocks.is_empty() {
        return Err(bad("no PEM blocks found"));
    }
    Ok(blocks)
}

/// Returns the index of the first occurrence of `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Requires every block in `blocks` to carry `label`, returning their DER bodies.
fn require_all(blocks: &[PemBlock], label: &str, role: &str) -> Result<Vec<Vec<u8>>, TrustError> {
    if let Some(block) = blocks.iter().find(|b| b.label != label) {
        return Err(TrustError::Pem {
            path: role.to_string(),
            reason: format!("unexpected `{}` block (want only `{label}`)", block.label),
        });
    }
    Ok(blocks.iter().map(|b| b.der.clone()).collect())
}

/// Validates roxyd's staged trust material against the root-owned client-identity
/// anchor, at time `now_unix` (seconds since the Unix epoch), enforcing every §8.3
/// condition:
///
/// - every file is well-formed PEM with no trailing or interleaved garbage;
/// - the certificate and private key correspond;
/// - the certificate is within its validity window;
/// - the certificate permits TLS **client** authentication (clientAuth EKU);
/// - the leaf chains to a root in the client-identity **anchor** (every root of
///   the current trust set), *not* to the CA bundle;
/// - every anchor after the first, and the first if its SPKI algorithm OID is
///   ML-DSA-87 (with any parameters), is self-signed (raw issuer equals subject,
///   without signature verification) and carries `cA = true`; other first
///   anchors retain their existing acceptance rules;
/// - the CA bundle parses and is non-empty.
///
/// # Errors
///
/// Returns the first [`TrustError`] a condition trips on.
pub fn validate_material(
    cert_pem: &[u8],
    key_pem: &[u8],
    ca_bundle_pem: &[u8],
    anchor_pem: &[u8],
    now_unix: u64,
) -> Result<(), TrustError> {
    // 1. Strict PEM. The cert file is a leaf optionally followed by its chain; the
    //    key is exactly one PKCS#8 block; the CA bundle and anchor are certificates.
    let cert_blocks = parse_pem_strict(cert_pem, "certificate")?;
    let cert_ders = require_all(&cert_blocks, LABEL_CERTIFICATE, "certificate")?;
    let leaf_der = cert_ders.first().cloned().ok_or_else(|| TrustError::Pem {
        path: "certificate".to_string(),
        reason: "no certificate block".to_string(),
    })?;

    let key_blocks = parse_pem_strict(key_pem, "private key")?;
    if key_blocks.len() != 1 || key_blocks[0].label != LABEL_PRIVATE_KEY {
        return Err(TrustError::Pem {
            path: "private key".to_string(),
            reason: format!("expected exactly one `{LABEL_PRIVATE_KEY}` block"),
        });
    }
    let key_der = &key_blocks[0].der;

    let ca_blocks = parse_pem_strict(ca_bundle_pem, "CA bundle")?;
    let ca_ders = require_all(&ca_blocks, LABEL_CERTIFICATE, "CA bundle")?;
    if ca_ders.is_empty() {
        return Err(TrustError::EmptyCaBundle);
    }

    let anchor_blocks = parse_pem_strict(anchor_pem, "anchor")?;
    let anchor_ders = require_all(&anchor_blocks, LABEL_CERTIFICATE, "anchor")?;
    if anchor_ders.is_empty() {
        return Err(TrustError::BadAnchor(
            "anchor contains no certificate".to_string(),
        ));
    }

    // 2. Parse the leaf and check the cheap, message-friendly conditions first.
    let (_, leaf) = X509Certificate::from_der(&leaf_der).map_err(|e| TrustError::Parse {
        what: "roxyd certificate".to_string(),
        reason: e.to_string(),
    })?;
    let now =
        ASN1Time::from_timestamp(i64::try_from(now_unix).unwrap_or(i64::MAX)).map_err(|e| {
            TrustError::Parse {
                what: "current time".to_string(),
                reason: e.to_string(),
            }
        })?;
    if !leaf.validity().is_valid_at(now) {
        return Err(TrustError::Validity {
            not_before: leaf.validity().not_before.to_string(),
            not_after: leaf.validity().not_after.to_string(),
        });
    }
    require_client_auth(&leaf)?;

    // 3. Certificate ↔ key correspondence: derive the key's public key and compare it
    //    to the certificate's SubjectPublicKeyInfo.
    if !key_matches_cert(key_der, &leaf)? {
        return Err(TrustError::KeyMismatch);
    }

    // 4. Chain the leaf to the root-owned anchor. Intermediates come from the cert
    //    file's chain and the staged CA bundle: providing agent-writable intermediates
    //    is safe because the trust anchor is our current root trust set, so a forged
    //    intermediate can only fail to build a path, never substitute the root.
    let mut intermediates: Vec<Vec<u8>> = cert_ders[1..].to_vec();
    intermediates.extend(ca_ders.iter().cloned());
    verify_chain(&leaf_der, &intermediates, &anchor_ders, now_unix)?;
    Ok(())
}

/// Requires the leaf to permit TLS client authentication. An absent EKU extension is
/// accepted (it permits any usage), matching webpki's own rule; a present EKU must
/// include `clientAuth`.
fn require_client_auth(leaf: &X509Certificate<'_>) -> Result<(), TrustError> {
    for ext in leaf.extensions() {
        if let ParsedExtension::ExtendedKeyUsage(eku) = ext.parsed_extension() {
            if eku.client_auth || eku.any {
                return Ok(());
            }
            return Err(TrustError::ClientAuthMissing);
        }
    }
    Ok(())
}

/// Returns whether the PKCS#8 private key `key_der` corresponds to the public key in
/// `cert`. ECDSA P-256/P-384, RSA and ML-DSA-87 are supported; the derived
/// public key (uncompressed EC point, DER `RSAPublicKey`, or raw ML-DSA key) is
/// compared to the certificate's `SubjectPublicKeyInfo` subject public key,
/// which carries the same encoding.
///
/// Which keys are read is fixed by [`key_profile`]: a key outside it is
/// [`TrustError::UnsupportedKey`] even where the provider's parser would take it, and
/// an RSA key inside it is compared by its own public key where the provider refuses
/// it. An EC key's embedded public key must also be the provider's own uncompressed
/// encoding of the point derived from the private scalar.
fn key_matches_cert(key_der: &[u8], cert: &X509Certificate<'_>) -> Result<bool, TrustError> {
    let cert_spki = cert.public_key().subject_public_key.data.as_ref();
    match key_profile::classify(key_der) {
        Some(ProfiledKey::EcP256 { public_key }) => {
            if ec_key_derives(&ECDSA_P256_SHA256_ASN1_SIGNING, key_der, public_key) {
                return Ok(public_key == cert_spki);
            }
        }
        Some(ProfiledKey::EcP384 { public_key }) => {
            if ec_key_derives(&ECDSA_P384_SHA384_ASN1_SIGNING, key_der, public_key) {
                return Ok(public_key == cert_spki);
            }
        }
        Some(ProfiledKey::Rsa(key)) => {
            return Ok(match RsaKeyPair::from_pkcs8(key_der) {
                Ok(kp) => kp.public_key().as_ref() == cert_spki,
                // The profile has already checked the key as the previous backend
                // did; AWS-LC refuses some keys that pass, so compare its own.
                Err(_) => key.public_key_is(cert_spki),
            });
        }
        Some(ProfiledKey::MlDsa87) => {
            let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, key_der)
                .map_err(|_| TrustError::UnsupportedKey)?;
            return Ok(key.public_key().as_ref() == cert_spki);
        }
        None => {}
    }
    Err(TrustError::UnsupportedKey)
}

/// Reports whether the provider parses `key_der` as an `alg` key whose public point,
/// derived from its private scalar, is exactly `embedded`.
fn ec_key_derives(alg: &'static EcdsaSigningAlgorithm, key_der: &[u8], embedded: &[u8]) -> bool {
    EcdsaKeyPair::from_pkcs8(alg, key_der).is_ok_and(|kp| kp.public_key().as_ref() == embedded)
}

/// Cryptographically verifies that `leaf_der` chains to any of `anchor_ders`
/// for TLS client authentication, using `intermediates` for path building, at `now_unix`.
fn verify_chain(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    anchor_ders: &[Vec<u8>],
    now_unix: u64,
) -> Result<(), TrustError> {
    let anchor_certs: Vec<_> = anchor_ders
        .iter()
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();
    let anchors = anchor_certs
        .iter()
        .enumerate()
        .map(|(index, cert)| {
            let bad = |reason: &str| {
                TrustError::ChainInvalid(format!(
                    "anchor certificate {} of {}: {reason}",
                    index + 1,
                    anchor_certs.len()
                ))
            };
            let anchor = webpki::anchor_from_trusted_cert(cert).map_err(|e| {
                TrustError::ChainInvalid(format!(
                    "anchor certificate {} of {} unusable: {e}",
                    index + 1,
                    anchor_certs.len()
                ))
            })?;
            if index > 0 || anchor_has_mldsa87_key(anchor.subject_public_key_info.as_ref()) {
                let (_, parsed) = X509Certificate::from_der(cert.as_ref())
                    .map_err(|_| bad("not a certificate"))?;
                if parsed.subject().as_raw() != parsed.issuer().as_raw() {
                    return Err(bad("not self-signed"));
                }
                if !parsed.extensions().iter().any(|ext| {
                    matches!(ext.parsed_extension(), ParsedExtension::BasicConstraints(bc) if bc.ca)
                }) {
                    return Err(bad("not a CA certificate"));
                }
            }
            Ok(anchor)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let leaf_cert = CertificateDer::from(leaf_der);
    let ee = EndEntityCert::try_from(&leaf_cert)
        .map_err(|e| TrustError::ChainInvalid(format!("leaf unusable: {e}")))?;
    let inter: Vec<CertificateDer<'_>> = intermediates
        .iter()
        .map(|d| CertificateDer::from(d.as_slice()))
        .collect();
    let now = UnixTime::since_unix_epoch(Duration::from_secs(now_unix));
    ee.verify_for_usage(
        SUPPORTED_SIG_ALGS,
        &anchors,
        &inter,
        now,
        KeyUsage::client_auth(),
        None,
        None,
    )
    .map_err(|e| TrustError::ChainInvalid(e.to_string()))?;
    Ok(())
}

/// Reads only the `AlgorithmIdentifier` in webpki's SPKI contents, without asking
/// x509-parser to parse the certificate or the algorithm's parameters.
fn anchor_has_mldsa87_key(spki: &[u8]) -> bool {
    Sequence::from_der(spki).is_ok_and(|(_, algorithm)| {
        // key_profile::tests::mldsa87_algorithm_matches_webpki_identifier ties
        // this identifier to the OID-only ML_DSA_87_ALGORITHM.
        // Matching its complete OID TLV ignores any following parameters.
        algorithm
            .content
            .starts_with(webpki::aws_lc_rs::ML_DSA_87.public_key_alg_id().as_ref())
    })
}

/// Validates every root of the current trust set before the anchor file is written.
/// Each certificate must be well-formed PEM, self-signed (issuer == subject),
/// carry `cA = true`, and be usable by webpki as a trust anchor. This is a
/// shape check; it does not verify signatures or chains.
///
/// # Errors
///
/// Returns [`TrustError::BadAnchor`] for the first unusable certificate, naming
/// its position, or a PEM error for malformed PEM.
pub fn validate_anchor(anchor_pem: &[u8]) -> Result<(), TrustError> {
    let blocks = parse_pem_strict(anchor_pem, "anchor")?;
    let ders = require_all(&blocks, LABEL_CERTIFICATE, "anchor")?;
    if ders.is_empty() {
        return Err(TrustError::BadAnchor("no certificate".to_string()));
    }
    for (index, der) in ders.iter().enumerate() {
        let bad = |reason| {
            TrustError::BadAnchor(format!(
                "certificate {} of {}: {reason}",
                index + 1,
                ders.len()
            ))
        };
        let (_, cert) =
            X509Certificate::from_der(der).map_err(|e| bad(format!("not a certificate: {e}")))?;
        if cert.subject().as_raw() != cert.issuer().as_raw() {
            return Err(bad("not self-signed".to_string()));
        }
        let is_ca = cert.extensions().iter().any(
            |ext| matches!(ext.parsed_extension(), ParsedExtension::BasicConstraints(bc) if bc.ca),
        );
        if !is_ca {
            return Err(bad("not a CA certificate".to_string()));
        }
        let anchor_cert = CertificateDer::from(der.as_slice());
        webpki::anchor_from_trusted_cert(&anchor_cert)
            .map_err(|e| bad(format!("unusable as a trust anchor: {e}")))?;
    }
    Ok(())
}

/// The filesystem locations one activation reads and writes, resolved from the
/// manifest (or constructed directly by a test). All paths are absolute in
/// production; the module treats `tls_dir` as the root it owns.
#[derive(Debug, Clone)]
pub struct RoxydTrustPaths {
    /// The staged certificate the bootroot agent writes (`agent/roxyd/roxyd-cert.pem`).
    pub staging_cert: PathBuf,
    /// The staged private key (`agent/roxyd/roxyd-key.pem`).
    pub staging_key: PathBuf,
    /// The staged CA bundle (`agent/roxyd/ca-bundle.pem`).
    pub staging_ca: PathBuf,
    /// Every root of the current client-identity trust set (`roxyd-tls/client-anchor.pem`).
    pub anchor: PathBuf,
    /// The root-owned trust tree root (`roxyd-tls/`), holding `active` and `gen-<n>/`.
    pub tls_dir: PathBuf,
    /// The roxyd unit to `systemctl reload` after a swap (`<ns>-roxyd.service`).
    pub reload_unit: String,
}

impl RoxydTrustPaths {
    /// The `active` symlink roxyd reads its material through.
    #[must_use]
    pub fn active_link(&self) -> PathBuf {
        crate::generation::active_link(&self.tls_dir)
    }

    /// The generation directory `roxyd-tls/gen-<n>/`.
    #[must_use]
    pub fn generation_dir(&self, generation: u64) -> PathBuf {
        crate::generation::generation_dir(&self.tls_dir, generation)
    }
}

/// The result of an activation attempt.
#[derive(Debug, PartialEq, Eq)]
pub struct Activation {
    /// The generation now active (the existing one when nothing changed).
    pub generation: u64,
    /// Whether a new generation was installed, or the staged bytes already matched
    /// `active` (an idempotent no-op).
    pub changed: bool,
}

/// Activates a product's roxyd trust material from a caller-resolved
/// [`RoxydTrustPaths`]: the path-driven activation entry point, which the installer's
/// manifest-driven entry point (`crate::roxyd::activate_roxyd_trust`, called by
/// the `roxyd-activate` oneshot, RFC 0003 §8.3) drives, and which a test can drive
/// directly against a temporary tree.
///
/// The sequence is the tree-neutral one the crate's shared generation engine
/// runs, over roxyd's material: read the staged material and the anchor; if the
/// staged bytes already match `active`, return an idempotent no-op; otherwise copy
/// the staged bytes into a fresh root-only `gen-<n>.tmp`, **validate that copy**
/// against the anchor, finalise it to `gen-<n>`, atomically repoint `active` at it,
/// reload roxyd if it is running, and prune superseded generations.
///
/// The generation's files carry the staged basenames, in the staged order, so a
/// generation is a like-named copy of `agent/roxyd/` — including a basename that is
/// not valid UTF-8, which is installed verbatim rather than converted.
///
/// # Errors
///
/// Returns [`TrustError`] on any I/O, validation, or reload failure. An error before
/// the `active` swap — every I/O fault up to that point, and every validation
/// failure — is fail-closed: roxyd keeps resolving the material it resolved before
/// the call. An error after it is not: [`TrustError::Reload`], and an I/O fault while
/// pruning superseded generations, both return `Err` with the new generation already
/// active and roxyd's material already replaced. Treat those as "installed, but the
/// unit may not have been told" rather than as a failed activation.
pub fn activate_with_paths(paths: &RoxydTrustPaths) -> Result<Activation, TrustError> {
    // roxyd's material set: the staged triple, read in the order this module has
    // always read it, under the basenames the bootroot agent wrote it as.
    let material = [
        GenerationFile::new(
            file_name(&paths.staging_cert),
            read_file(&paths.staging_cert)?,
        ),
        GenerationFile::new(
            file_name(&paths.staging_key),
            read_file(&paths.staging_key)?,
        ),
        GenerationFile::new(file_name(&paths.staging_ca), read_file(&paths.staging_ca)?),
    ];
    let anchor = read_file(&paths.anchor)?;

    let tree = GenerationTree {
        root: &paths.tls_dir,
        reload_unit: Some(&paths.reload_unit),
    };
    activate_generation(&tree, &material, |_dir, copied| {
        let [cert, key, ca_bundle] = copied else {
            // The engine reads back exactly the files it was handed, and what it was
            // handed is the triple above, so this arm is unreachable. Fail closed
            // rather than index into the slice blindly.
            return Err(TrustError::Io {
                path: paths.tls_dir.to_string_lossy().into_owned(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "the staged copy is not a cert/key/CA triple",
                ),
            });
        };
        validate_material(
            &cert.bytes,
            &key.bytes,
            &ca_bundle.bytes,
            &anchor,
            now_unix(),
        )
    })
}

/// Returns the current time in seconds since the Unix epoch, saturating at 0 for a
/// clock set before the epoch.
fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn read_file(path: &Path) -> Result<Vec<u8>, TrustError> {
    std::fs::read(path).map_err(|e| TrustError::io(path, e))
}

fn file_name(path: &Path) -> std::ffi::OsString {
    path.file_name()
        .map_or_default(std::ffi::OsStr::to_os_string)
}

#[cfg(test)]
mod tests {
    mod provider;
    mod rotation;

    use std::path::{Path, PathBuf};

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    use tempfile::TempDir;
    use time::OffsetDateTime;

    use super::{
        Activation, RoxydTrustPaths, TrustError, activate_with_paths, make_dir_0700,
        parse_generation, parse_pem_strict, validate_anchor, validate_material, write_file_0600,
    };

    /// A fixed "now" all validity-sensitive tests share (2023-06-15T00:00:00Z), so a
    /// generated cert's default 1-year-ish window straddles it deterministically.
    const NOW: u64 = 1_686_787_200;

    /// [`NOW`] as the signed timestamp `OffsetDateTime` takes. `u64` to `i64`
    /// is not a lossless conversion in general, so it is checked; here it
    /// cannot fail, because `NOW` is a literal far below `i64::MAX`.
    fn now_offset() -> OffsetDateTime {
        let seconds = i64::try_from(NOW).expect("NOW is a literal below i64::MAX");
        OffsetDateTime::from_unix_timestamp(seconds).expect("NOW is a valid timestamp")
    }

    /// A CA usable as a signing issuer, holding its own PEM. The `Issuer` owns its
    /// key so it can sign many leaves without re-consuming a `KeyPair`.
    struct Ca {
        issuer: Issuer<'static, KeyPair>,
        pem: String,
    }

    fn self_signed_ca(cn: &str) -> Ca {
        let key = KeyPair::generate().expect("ca key");
        let mut params = CertificateParams::new(Vec::new()).expect("ca params");
        params.distinguished_name.push(DnType::CommonName, cn);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).expect("self-signed ca");
        let pem = cert.pem();
        Ca {
            issuer: Issuer::new(params, key),
            pem,
        }
    }

    /// An intermediate CA signed by `parent`, holding its own PEM and issuer.
    fn intermediate_ca(parent: &Ca, cn: &str) -> Ca {
        let key = KeyPair::generate().expect("int key");
        let mut params = CertificateParams::new(Vec::new()).expect("int params");
        params.distinguished_name.push(DnType::CommonName, cn);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let cert = params
            .signed_by(&key, &parent.issuer)
            .expect("signed intermediate");
        let pem = cert.pem();
        Ca {
            issuer: Issuer::new(params, key),
            pem,
        }
    }

    /// A leaf certificate signed by `issuer_ca`, with the given EKUs and validity.
    fn leaf(
        issuer_ca: &Ca,
        client_auth: bool,
        not_before: OffsetDateTime,
        not_after: OffsetDateTime,
    ) -> (String, String) {
        leaf_with_eku(
            issuer_ca,
            if client_auth {
                vec![ExtendedKeyUsagePurpose::ClientAuth]
            } else {
                Vec::new()
            },
            not_before,
            not_after,
        )
    }

    fn leaf_with_eku(
        issuer_ca: &Ca,
        ekus: Vec<ExtendedKeyUsagePurpose>,
        not_before: OffsetDateTime,
        not_after: OffsetDateTime,
    ) -> (String, String) {
        let key = KeyPair::generate().expect("leaf key");
        let mut params = CertificateParams::new(vec!["roxyd.example".to_string()]).expect("params");
        params.distinguished_name.push(DnType::CommonName, "roxyd");
        params.is_ca = IsCa::NoCa;
        params.not_before = not_before;
        params.not_after = not_after;
        params.extended_key_usages = ekus;
        let cert = params
            .signed_by(&key, &issuer_ca.issuer)
            .expect("signed leaf");
        (cert.pem(), key.serialize_pem())
    }

    fn window() -> (OffsetDateTime, OffsetDateTime) {
        let now = now_offset();
        (
            now - time::Duration::days(1),
            now + time::Duration::days(30),
        )
    }

    #[test]
    fn parse_pem_strict_accepts_clean_blocks_and_rejects_garbage() {
        let ca = self_signed_ca("root");
        let blocks = parse_pem_strict(ca.pem.as_bytes(), "anchor").expect("clean pem");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].label, "CERTIFICATE");

        // Trailing garbage after the block is rejected.
        let mut trailing = ca.pem.clone().into_bytes();
        trailing.extend_from_slice(b"\nnot pem at all\n");
        assert!(matches!(
            parse_pem_strict(&trailing, "anchor"),
            Err(TrustError::Pem { .. })
        ));

        // Garbage between two blocks is rejected.
        let interleaved = format!("{}\nGARBAGE\n{}", ca.pem, ca.pem);
        assert!(matches!(
            parse_pem_strict(interleaved.as_bytes(), "anchor"),
            Err(TrustError::Pem { .. })
        ));

        // Empty input is rejected.
        assert!(matches!(
            parse_pem_strict(b"   \n  ", "anchor"),
            Err(TrustError::Pem { .. })
        ));
    }

    #[test]
    fn validate_material_accepts_a_faithful_leaf_chaining_to_the_anchor() {
        let root = self_signed_ca("root");
        let (not_before, not_after) = window();
        let (cert, key) = leaf(&root, true, not_before, not_after);
        // Direct leaf→root: the bundle and anchor are both the root.
        validate_material(
            cert.as_bytes(),
            key.as_bytes(),
            root.pem.as_bytes(),
            root.pem.as_bytes(),
            NOW,
        )
        .expect("faithful material validates");
    }

    #[test]
    fn validate_material_accepts_a_leaf_through_an_intermediate() {
        // root → intermediate → leaf, anchored at the root, bundle = root+intermediate
        // (root-first, as bootroot writes it).
        let root = self_signed_ca("root");
        let intermediate = intermediate_ca(&root, "intermediate");
        let (not_before, not_after) = window();
        let (cert, key) = leaf(&intermediate, true, not_before, not_after);
        let bundle = format!("{}{}", root.pem, intermediate.pem);
        validate_material(
            cert.as_bytes(),
            key.as_bytes(),
            bundle.as_bytes(),
            root.pem.as_bytes(),
            NOW,
        )
        .expect("leaf via intermediate validates");
    }

    #[test]
    fn validate_material_rejects_a_mismatched_key() {
        let root = self_signed_ca("root");
        let (not_before, not_after) = window();
        let (cert, _key) = leaf(&root, true, not_before, not_after);
        // A key from an unrelated leaf does not correspond to `cert`.
        let (_other_cert, other_key) = leaf(&root, true, not_before, not_after);
        assert!(matches!(
            validate_material(
                cert.as_bytes(),
                other_key.as_bytes(),
                root.pem.as_bytes(),
                root.pem.as_bytes(),
                NOW
            ),
            Err(TrustError::KeyMismatch)
        ));
    }

    #[test]
    fn validate_material_rejects_an_expired_leaf() {
        let root = self_signed_ca("root");
        let now = now_offset();
        let (cert, key) = leaf(
            &root,
            true,
            now - time::Duration::days(30),
            now - time::Duration::days(1),
        );
        assert!(matches!(
            validate_material(
                cert.as_bytes(),
                key.as_bytes(),
                root.pem.as_bytes(),
                root.pem.as_bytes(),
                NOW
            ),
            Err(TrustError::Validity { .. })
        ));
    }

    #[test]
    fn validate_material_rejects_a_leaf_without_client_auth() {
        let root = self_signed_ca("root");
        let (not_before, not_after) = window();
        let (cert, key) = leaf(&root, false, not_before, not_after);
        // A serverAuth-only EKU is present but does not permit client auth → rejected.
        let (server_pem, server_key) = leaf_with_eku(
            &root,
            vec![ExtendedKeyUsagePurpose::ServerAuth],
            not_before,
            not_after,
        );
        assert!(matches!(
            validate_material(
                server_pem.as_bytes(),
                server_key.as_bytes(),
                root.pem.as_bytes(),
                root.pem.as_bytes(),
                NOW
            ),
            Err(TrustError::ClientAuthMissing)
        ));
        // The no-EKU leaf, by contrast, is accepted (webpki's own rule).
        validate_material(
            cert.as_bytes(),
            key.as_bytes(),
            root.pem.as_bytes(),
            root.pem.as_bytes(),
            NOW,
        )
        .expect("absent EKU is permitted");
    }

    #[test]
    fn validate_material_rejects_a_leaf_not_chaining_to_the_anchor() {
        let real_root = self_signed_ca("root");
        let foreign_root = self_signed_ca("foreign");
        let (not_before, not_after) = window();
        // Leaf issued by the foreign root does not chain to the real anchor.
        let (cert, key) = leaf(&foreign_root, true, not_before, not_after);
        assert!(matches!(
            validate_material(
                cert.as_bytes(),
                key.as_bytes(),
                foreign_root.pem.as_bytes(),
                real_root.pem.as_bytes(),
                NOW
            ),
            Err(TrustError::ChainInvalid(_))
        ));
    }

    #[test]
    fn validate_anchor_accepts_a_self_signed_ca_and_rejects_a_leaf() {
        let root = self_signed_ca("root");
        validate_anchor(root.pem.as_bytes()).expect("self-signed CA is a valid anchor");

        let (not_before, not_after) = window();
        let (leaf_pem, _key) = leaf(&root, true, not_before, not_after);
        assert!(matches!(
            validate_anchor(leaf_pem.as_bytes()),
            Err(TrustError::BadAnchor(_))
        ));
    }

    #[test]
    fn parse_generation_reads_only_gen_dirs() {
        assert_eq!(parse_generation(Path::new("gen-7")), Some(7));
        assert_eq!(parse_generation(Path::new("/x/roxyd-tls/gen-12")), Some(12));
        assert_eq!(parse_generation(Path::new("active")), None);
        assert_eq!(parse_generation(Path::new("gen-3.tmp")), None);
        assert_eq!(parse_generation(Path::new("client-anchor.pem")), None);
    }

    // --- activation integration over a temporary tree ---

    struct Fixture {
        _tmp: TempDir,
        paths: RoxydTrustPaths,
        staging_dir: PathBuf,
        root: Ca,
    }

    fn fixture() -> Fixture {
        let tmp = TempDir::new().expect("tempdir");
        let base = tmp.path();
        let staging_dir = base.join("agent/roxyd");
        let tls_dir = base.join("roxyd-tls");
        std::fs::create_dir_all(&staging_dir).unwrap();
        std::fs::create_dir_all(&tls_dir).unwrap();
        let paths = RoxydTrustPaths {
            staging_cert: staging_dir.join("roxyd-cert.pem"),
            staging_key: staging_dir.join("roxyd-key.pem"),
            staging_ca: staging_dir.join("ca-bundle.pem"),
            anchor: tls_dir.join("client-anchor.pem"),
            tls_dir,
            // A unit that does not exist, so `is-active` fails and the reload is skipped.
            reload_unit: "bootler-test-nonexistent-roxyd.service".to_string(),
        };
        let root = self_signed_ca("root");
        std::fs::write(&paths.anchor, root.pem.as_bytes()).unwrap();
        Fixture {
            _tmp: tmp,
            paths,
            staging_dir,
            root,
        }
    }

    fn stage_valid(fx: &Fixture) {
        let (not_before, not_after) = window_now();
        let (cert, key) = leaf(&fx.root, true, not_before, not_after);
        std::fs::write(&fx.paths.staging_cert, cert.as_bytes()).unwrap();
        std::fs::write(&fx.paths.staging_key, key.as_bytes()).unwrap();
        std::fs::write(&fx.paths.staging_ca, fx.root.pem.as_bytes()).unwrap();
    }

    // Activation validates against the real wall clock, so stage a window around now.
    fn window_now() -> (OffsetDateTime, OffsetDateTime) {
        let now = OffsetDateTime::now_utc();
        (
            now - time::Duration::days(1),
            now + time::Duration::days(30),
        )
    }

    fn active_target(fx: &Fixture) -> String {
        std::fs::read_link(fx.paths.active_link())
            .expect("active symlink")
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn activation_seeds_active_then_is_idempotent() {
        let fx = fixture();
        stage_valid(&fx);

        let first = activate_with_paths(&fx.paths).expect("seed");
        assert_eq!(
            first,
            Activation {
                generation: 1,
                changed: true
            }
        );
        assert_eq!(active_target(&fx), "gen-1");
        // roxyd reads active/roxyd-cert.pem through the symlink.
        assert!(fx.paths.active_link().join("roxyd-cert.pem").exists());

        // Re-running with identical staging is a no-op: no new generation.
        let second = activate_with_paths(&fx.paths).expect("idempotent");
        assert_eq!(
            second,
            Activation {
                generation: 1,
                changed: false
            }
        );
        assert_eq!(active_target(&fx), "gen-1");
        assert!(!fx.paths.generation_dir(2).exists());
    }

    #[test]
    fn activation_rotates_and_prunes_the_superseded_generation() {
        let fx = fixture();
        stage_valid(&fx);
        activate_with_paths(&fx.paths).expect("seed gen-1");

        // A trust change (new staged material) installs gen-2 and prunes gen-1.
        stage_valid(&fx);
        let rotated = activate_with_paths(&fx.paths).expect("rotate");
        assert_eq!(
            rotated,
            Activation {
                generation: 2,
                changed: true
            }
        );
        assert_eq!(active_target(&fx), "gen-2");
        assert!(!fx.paths.generation_dir(1).exists(), "gen-1 pruned");
    }

    /// The mode has to arrive with the file, not after it. A regression to
    /// create-then-chmod cannot be observed from a single thread -- the window
    /// closes before any assertion could run -- so what is pinned here is the
    /// `create_new` behaviour that came with the fix, plus the resulting mode.
    #[test]
    fn trust_material_is_written_private_and_never_overwritten() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TempDir::new().expect("tempdir");
        let nested = dir.path().join("gen");
        make_dir_0700(&nested).expect("mkdir");
        assert_eq!(
            std::fs::metadata(&nested)
                .expect("stat")
                .permissions()
                .mode()
                & 0o777,
            0o700,
        );
        assert!(
            make_dir_0700(&nested).is_err(),
            "an existing directory is an error, not a silent reuse",
        );

        let key = nested.join("key.pem");
        write_file_0600(&key, b"secret").expect("write");
        assert_eq!(
            std::fs::metadata(&key).expect("stat").permissions().mode() & 0o777,
            0o600,
        );
        assert_eq!(std::fs::read(&key).expect("read"), b"secret");
        assert!(
            write_file_0600(&key, b"other").is_err(),
            "an existing path is an error, not a silent overwrite",
        );
        assert_eq!(
            std::fs::read(&key).expect("read"),
            b"secret",
            "the rejected write left the original alone",
        );
    }

    #[test]
    fn activation_fails_closed_on_invalid_staging() {
        let fx = fixture();
        stage_valid(&fx);
        activate_with_paths(&fx.paths).expect("seed gen-1");

        // Stage material signed by a foreign root: it must not chain to the anchor.
        let foreign = self_signed_ca("foreign");
        let (not_before, not_after) = window_now();
        let (cert, key) = leaf(&foreign, true, not_before, not_after);
        std::fs::write(&fx.paths.staging_cert, cert.as_bytes()).unwrap();
        std::fs::write(&fx.paths.staging_key, key.as_bytes()).unwrap();
        std::fs::write(&fx.paths.staging_ca, foreign.pem.as_bytes()).unwrap();

        let err = activate_with_paths(&fx.paths).expect_err("must reject");
        assert!(matches!(err, TrustError::ChainInvalid(_)));
        // active still points at the last good generation, and no tmp was left behind.
        assert_eq!(active_target(&fx), "gen-1");
        assert!(!fx.paths.tls_dir.join("gen-2.tmp").exists());
        assert!(fx.staging_dir.exists());
    }

    // --- what the adapter must keep observably unchanged ---

    /// Two staged paths sharing a basename name the same file inside a generation.
    /// Before the generalization the second `create_new` refused it; the engine now
    /// refuses the material set before staging anything, and the caller sees the same
    /// variant on the same input.
    #[test]
    fn staged_paths_sharing_a_basename_still_fail_as_already_exists() {
        let fx = fixture();
        stage_valid(&fx);
        activate_with_paths(&fx.paths).expect("seed gen-1");

        // A second staging directory whose key file carries the cert's basename.
        let alt = fx
            .staging_dir
            .parent()
            .expect("staging parent")
            .join("roxyd-alt");
        std::fs::create_dir_all(&alt).unwrap();
        let clashing = alt.join("roxyd-cert.pem");
        std::fs::copy(&fx.paths.staging_key, &clashing).unwrap();
        let mut paths = fx.paths.clone();
        paths.staging_key = clashing;

        let err = activate_with_paths(&paths).expect_err("a duplicate basename is refused");
        match err {
            TrustError::Io { ref source, .. } => {
                assert_eq!(source.kind(), std::io::ErrorKind::AlreadyExists, "{err}");
            }
            other => panic!("want TrustError::Io, got {other:?}"),
        }
        assert_eq!(active_target(&fx), "gen-1");
        assert!(!fx.paths.generation_dir(2).exists());
        assert!(!fx.paths.tls_dir.join("gen-2.tmp").exists());
    }

    /// `RoxydTrustPaths` is public and its staged paths are `PathBuf`s, so a
    /// basename need not be valid UTF-8. Those bytes are what roxyd's unit reads
    /// through `active/`, so they are installed verbatim — no lossy conversion, and
    /// no refusal the adapter did not make before.
    #[test]
    fn non_utf8_staged_basenames_are_installed_verbatim() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;

        let fx = fixture();
        let names: Vec<OsString> = [
            &b"roxyd-cert-\xff.pem"[..],
            &b"roxyd-key-\xff.pem"[..],
            &b"ca-bundle-\xff.pem"[..],
        ]
        .iter()
        .map(|bytes| OsString::from_vec(bytes.to_vec()))
        .collect();
        assert!(
            names.iter().all(|name| name.to_str().is_none()),
            "the fixture names must not be valid UTF-8",
        );

        let mut paths = fx.paths.clone();
        paths.staging_cert = fx.staging_dir.join(&names[0]);
        paths.staging_key = fx.staging_dir.join(&names[1]);
        paths.staging_ca = fx.staging_dir.join(&names[2]);

        // APFS and HFS+ enforce UTF-8 filenames, so on a macOS working copy the
        // property under test cannot even be set up: the staged file cannot exist. On
        // the Linux filesystems this ships on — and that CI runs — name bytes are
        // stored verbatim and the assertions below run.
        if let Err(e) = std::fs::write(&paths.staging_cert, b"probe") {
            eprintln!("skipped: this filesystem refuses a non-UTF-8 file name: {e}");
            return;
        }
        std::fs::remove_file(&paths.staging_cert).unwrap();

        let (not_before, not_after) = window_now();
        let (cert, key) = leaf(&fx.root, true, not_before, not_after);
        std::fs::write(&paths.staging_cert, cert.as_bytes()).unwrap();
        std::fs::write(&paths.staging_key, key.as_bytes()).unwrap();
        std::fs::write(&paths.staging_ca, fx.root.pem.as_bytes()).unwrap();

        let first = activate_with_paths(&paths).expect("seed");
        assert_eq!(
            first,
            Activation {
                generation: 1,
                changed: true
            }
        );
        let installed: Vec<OsString> = std::fs::read_dir(paths.generation_dir(1))
            .expect("read_dir")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        for name in &names {
            assert!(
                installed.contains(name),
                "{name:?} landed byte-for-byte in the generation",
            );
        }
        assert_eq!(
            std::fs::read(paths.generation_dir(1).join(&names[0])).expect("read"),
            cert.as_bytes(),
        );

        // The idempotence pre-check finds the same bytes under the same names again.
        let second = activate_with_paths(&paths).expect("idempotent");
        assert_eq!(
            second,
            Activation {
                generation: 1,
                changed: false
            }
        );
        assert!(!paths.generation_dir(2).exists());
    }

    /// The engine's faults reach a caller as variants `TrustError` already had, so
    /// downstream matching is unaffected by the generalization — and the rendering
    /// they arrive with names no tree.
    #[test]
    fn every_engine_fault_maps_onto_an_existing_trust_error_variant() {
        use std::ffi::OsString;

        use crate::generation::GenerationError;

        let faults = [
            GenerationError::Io {
                path: "/etc/clumit-security/roxyd-tls".to_string(),
                source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            },
            GenerationError::EmptyMaterial,
            GenerationError::DuplicateName(OsString::from("roxyd-cert.pem")),
            GenerationError::InvalidName(OsString::from("..")),
            GenerationError::Reload {
                unit: "clumit-security-roxyd.service".to_string(),
                reason: "exited with 1".to_string(),
            },
        ];
        for fault in faults {
            let rendered = fault.to_string();
            let mapped = TrustError::from(fault);
            match mapped {
                // Both variants predate the generalization, and neither has changed
                // the situation it is produced in.
                TrustError::Io { .. } | TrustError::Reload(_) => {}
                other => panic!("{rendered} mapped onto a new variant: {other:?}"),
            }
            assert!(
                !mapped.to_string().contains("roxyd trust"),
                "the i/o rendering no longer claims to be roxyd's alone: {mapped}",
            );
        }
    }
}
