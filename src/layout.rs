//! Product-neutral on-host directory layout.
//!
//! Every install tree is rooted at a single **namespace** (`clumit-security`,
//! `clumit-insight`, …) under the fixed `/opt`, `/etc`, `/var/lib` and
//! `/var/log` prefixes on Linux, and `/opt`, `/private/etc`,
//! `/private/var/lib` and `/private/var/log` on macOS. [`Layout`] derives every
//! managed path from that namespace and the target operating system alone —
//! the software, config, variable-data and log directories, the module store,
//! and the bootroot-state, roxyd-trust and release-trust subtrees. It carries
//! **no**
//! product concept (no component catalog, no ports), so an external consumer
//! such as the on-host agent can resolve the same paths without the installer's
//! `ProductManifest`.
//!
//! The installer's `ProductManifest` embeds a `Layout` and delegates its path
//! accessors to it, so existing callers are unchanged while the generic paths
//! are reusable on their own.

use std::path::{Path, PathBuf};

use crate::manifest::TargetOs;

/// Mode of the `/opt` and `/etc` namespace roots (RFC 0003 §7.1): root-owned,
/// group the product account, `0751` so `clumit-roxyd` — deliberately not a member
/// of the product group — can *traverse* to `agent/roxyd/` and execute
/// `bootroot-agent` from `<opt>/bin` without gaining list or read on the tree.
///
/// A structural namespace-root fact (no component concept), so it lives with the
/// other namespace layout here; the installer's `product` module re-exports it for
/// existing callers.
pub const NAMESPACE_ROOT_TRAVERSE_MODE: u32 = 0o751;
/// Mode of the `/var/lib` namespace root (RFC 0003 §7.1): `0750`, since nothing
/// outside the namespace needs to traverse it.
pub const NAMESPACE_ROOT_DATA_MODE: u32 = 0o750;
/// Mode of the `/var/lib` namespace root for a namespace whose services run
/// under an account outside the product group, such as Siro's `clumit-siro`
/// (taco RFC 0041): `0751`, so systemd can enter that account's working
/// directory below the root. It grants traverse to everyone else, never list.
///
/// Nothing in this crate applies it: the caller that knows which services a
/// namespace runs chooses between it and [`NAMESPACE_ROOT_DATA_MODE`].
pub const NAMESPACE_ROOT_DATA_TRAVERSE_MODE: u32 = 0o751;

/// The software-directory prefix, the same on every operating system.
const OPT_PREFIX: &str = "/opt";
/// The Linux configuration-directory prefix.
const LINUX_ETC_PREFIX: &str = "/etc";
/// The Linux variable-data prefix.
const LINUX_VAR_LIB_PREFIX: &str = "/var/lib";
/// The Linux log prefix.
const LINUX_VAR_LOG_PREFIX: &str = "/var/log";
/// The macOS configuration-directory prefix, written literally rather than
/// through the `/etc` symlink.
const MACOS_ETC_PREFIX: &str = "/private/etc";
/// The macOS variable-data prefix, written literally rather than through the
/// `/var` symlink.
const MACOS_VAR_LIB_PREFIX: &str = "/private/var/lib";
/// The macOS log prefix, written literally rather than through the `/var`
/// symlink.
const MACOS_VAR_LOG_PREFIX: &str = "/private/var/log";

/// The variable-data subdirectory holding the REview-accessible module store.
pub(crate) const MODULE_STORE_SUBDIR: &str = "module-store";
/// The variable-data subdirectory bootroot's state tree resolves under.
const BOOTROOT_STATE_SUBDIR: &str = "bootroot";
/// The bootroot-state subdirectory bootroot's secrets tree resolves under.
const BOOTROOT_SECRETS_SUBDIR: &str = "secrets";
/// The bootroot-secrets subdirectory `step ca init` writes CA material under.
const BOOTROOT_CA_CERTS_SUBDIR: &str = "certs";
/// bootroot's internal CA root certificate basename.
const BOOTROOT_CA_ROOT_FILE: &str = "root_ca.crt";
/// The config subdirectory holding roxyd's root-owned validated trust root.
const ROXYD_TLS_SUBDIR: &str = "roxyd-tls";
/// The config subdirectory holding the root-owned release-signing trust root — a
/// **sibling** of `roxyd-tls/`, never inside it, since the two carry different trust
/// (release provenance rather than PKI) and share no generation index or `active`
/// link.
const RELEASE_TRUST_SUBDIR: &str = "release-trust";
/// The fixed `active` symlink at the root of a trust tree, which its readers resolve
/// their material through. Tree-neutral: every root-owned trust tree the generation
/// engine drives uses this one name, so no two trees can drift apart on it.
pub(crate) const ACTIVE_LINK: &str = "active";
/// The `gen-<n>/` generation-directory prefix inside a trust tree. Tree-neutral for
/// the same reason as [`ACTIVE_LINK`]: it is a name the engine parses, and only this
/// crate parses it.
pub(crate) const GENERATION_PREFIX: &str = "gen-";
/// Basename of the file holding every root of roxyd's current client-identity trust set.
const ROXYD_CLIENT_ANCHOR_FILE: &str = "client-anchor.pem";
/// roxyd's client certificate basename inside a trust directory.
const ROXYD_CERT_BASENAME: &str = "roxyd-cert.pem";
/// roxyd's client private-key basename inside a trust directory.
const ROXYD_KEY_BASENAME: &str = "roxyd-key.pem";
/// The internal CA bundle basename a bootroot agent writes beside a cert.
pub const CA_BUNDLE_FILE: &str = "ca-bundle.pem";
/// The basename of the host-side marker whose presence demands an out-of-band
/// fingerprint pin before a host may be re-bootstrapped past the retention floor.
///
/// The installer that creates the marker and the runtime that gates on it live in
/// different repositories, and two sides that each join their own path do not fail
/// loudly when they drift — they leave the gate off on a host that asked for it. So
/// this constant is the **single declaration** of the name, and every side resolves
/// the file by joining it rather than by spelling it: a caller holding a namespace
/// through [`Layout::require_pin_marker`], and
/// [`crate::release_trust::rebootstrap_generation`], which is handed the
/// already-resolved tree root, through that module's own root-based helper. Two
/// resolutions of one name, never two names.
pub const REQUIRE_TRUST_PIN_MARKER: &str = "require-trust-pin";

/// The basename of the operator-delivered generation a host with no prior
/// release-trust generation is bootstrapped from.
///
/// Written at the root of the release-trust tree by the operator-mediated join
/// channel — the same out-of-band delivery that carries the mTLS CA anchor — and
/// read by [`crate::release_trust::bootstrap_from_join_material`], for which **the
/// location is the enforcement**: that entry point accepts no caller-supplied
/// generation bytes at all.
///
/// Declared and resolved exactly as [`REQUIRE_TRUST_PIN_MARKER`] is: this constant
/// is the single declaration, [`Layout::join_generation_path`] resolves it for a
/// caller holding a namespace, and the release-trust module's own root-based helper
/// resolves it for the reader holding a tree root.
pub const JOIN_GENERATION_FILE: &str = "join-generation.pkg";

/// The on-host directory layout for one namespaced install tree.
///
/// Cheap to construct and copy; every accessor returns an owned [`PathBuf`]
/// derived from the namespace and the target operating system, so it borrows
/// nothing beyond the namespace string itself.
///
/// On macOS the configuration, variable-data and log directories sit under
/// `/private`, named literally rather than through the `/etc` and `/var`
/// symlinks, and every path derived from them follows. The software directory
/// is `/opt/<namespace>` on both.
#[derive(Debug, Clone, Copy)]
pub struct Layout<'a> {
    namespace: &'a str,
    target_os: TargetOs,
}

impl<'a> Layout<'a> {
    /// Builds the Linux layout rooted at `namespace` (e.g. `clumit-security`).
    ///
    /// Exactly [`Layout::for_target_os`] with [`TargetOs::Linux`].
    #[must_use]
    pub fn new(namespace: &'a str) -> Self {
        Self::for_target_os(namespace, TargetOs::Linux)
    }

    /// Builds the layout rooted at `namespace` on a host running `target_os`.
    #[must_use]
    pub fn for_target_os(namespace: &'a str, target_os: TargetOs) -> Self {
        Self {
            namespace,
            target_os,
        }
    }

    /// Returns the namespace this layout is rooted at.
    #[must_use]
    pub fn namespace(&self) -> &str {
        self.namespace
    }

    /// Returns the operating system this layout resolves paths for.
    #[must_use]
    pub fn target_os(&self) -> TargetOs {
        self.target_os
    }

    /// Returns the default software directory (`/opt/clumit-<product>`), the
    /// same on every operating system.
    #[must_use]
    pub fn opt_dir(&self) -> PathBuf {
        PathBuf::from(OPT_PREFIX).join(self.namespace)
    }

    /// Returns the default configuration directory (`/etc/clumit-<product>`,
    /// or `/private/etc/clumit-<product>` on macOS), home of the root-owned
    /// `secrets.json` (RFC 0001 §4/§7).
    #[must_use]
    pub fn etc_dir(&self) -> PathBuf {
        let prefix = match self.target_os {
            TargetOs::Linux => LINUX_ETC_PREFIX,
            TargetOs::Macos => MACOS_ETC_PREFIX,
        };
        PathBuf::from(prefix).join(self.namespace)
    }

    /// Returns the default variable-data directory
    /// (`/var/lib/clumit-<product>`, or `/private/var/lib/clumit-<product>` on
    /// macOS).
    #[must_use]
    pub fn var_dir(&self) -> PathBuf {
        let prefix = match self.target_os {
            TargetOs::Linux => LINUX_VAR_LIB_PREFIX,
            TargetOs::Macos => MACOS_VAR_LIB_PREFIX,
        };
        PathBuf::from(prefix).join(self.namespace)
    }

    /// Returns the default log directory (`/var/log/clumit-<product>`, or
    /// `/private/var/log/clumit-<product>` on macOS).
    #[must_use]
    pub fn log_dir(&self) -> PathBuf {
        let prefix = match self.target_os {
            TargetOs::Linux => LINUX_VAR_LOG_PREFIX,
            TargetOs::Macos => MACOS_VAR_LOG_PREFIX,
        };
        PathBuf::from(prefix).join(self.namespace)
    }

    /// Returns the REview-accessible module-store directory
    /// (`/var/lib/clumit-<product>/module-store/`) baseline packages are written
    /// into (RFC 0001 §3 / §6 Phase 4).
    #[must_use]
    pub fn module_store_dir(&self) -> PathBuf {
        self.var_dir().join(MODULE_STORE_SUBDIR)
    }

    /// Returns bootroot's state directory under the variable-data tree.
    #[must_use]
    pub fn bootroot_state_dir(&self) -> PathBuf {
        self.var_dir().join(BOOTROOT_STATE_SUBDIR)
    }

    /// Returns the absolute directory bootroot's secrets tree resolves to under
    /// the pinned working directory, where `init`/`service add` write bootroot's
    /// secrets and where Phase 3 fetches the remote-bootstrap bundle from.
    #[must_use]
    pub fn bootroot_secrets_dir(&self) -> PathBuf {
        self.bootroot_state_dir().join(BOOTROOT_SECRETS_SUBDIR)
    }

    /// Returns the path to bootroot's internal CA **root** certificate on the
    /// bootroot host (`<bootroot-secrets>/certs/root_ca.crt`) — the self-signed
    /// root `step ca init` writes (RFC 0003 §8.3).
    #[must_use]
    pub fn bootroot_ca_root_path(&self) -> PathBuf {
        self.bootroot_secrets_dir()
            .join(BOOTROOT_CA_CERTS_SUBDIR)
            .join(BOOTROOT_CA_ROOT_FILE)
    }

    /// Returns roxyd's root-owned validated trust root, `<etc>/roxyd-tls/`
    /// (root:root 0700). The accessor is unconditional so callers derive the
    /// path uniformly even for a product that ships no roxyd (RFC 0003 §8.3).
    #[must_use]
    pub fn roxyd_tls_dir(&self) -> PathBuf {
        self.etc_dir().join(ROXYD_TLS_SUBDIR)
    }

    /// Returns the fixed `active` symlink inside [`roxyd_tls_dir`] that roxyd's
    /// `ExecStart` reads its cert/key/CA through; the activation helper repoints
    /// it atomically at the current [`roxyd_generation_dir`].
    ///
    /// [`roxyd_tls_dir`]: Layout::roxyd_tls_dir
    /// [`roxyd_generation_dir`]: Layout::roxyd_generation_dir
    #[must_use]
    pub fn roxyd_active_dir(&self) -> PathBuf {
        self.roxyd_tls_dir().join(ACTIVE_LINK)
    }

    /// Returns the generation directory `roxyd-tls/gen-<generation>/` a validated
    /// snapshot is installed into before [`roxyd_active_dir`] is repointed at it.
    ///
    /// [`roxyd_active_dir`]: Layout::roxyd_active_dir
    #[must_use]
    pub fn roxyd_generation_dir(&self, generation: u64) -> PathBuf {
        self.roxyd_tls_dir()
            .join(format!("{GENERATION_PREFIX}{generation}"))
    }

    /// Returns the root-owned release-signing trust root, `<etc>/release-trust/`
    /// (root:root 0700) — a **sibling** of [`roxyd_tls_dir`], never inside it. It
    /// carries release-provenance trust rather than PKI, and shares no directory, no
    /// generation index and no `active` link with the mTLS tree, so the two can
    /// never be conflated.
    ///
    /// [`roxyd_tls_dir`]: Layout::roxyd_tls_dir
    #[must_use]
    pub fn release_trust_dir(&self) -> PathBuf {
        self.etc_dir().join(RELEASE_TRUST_SUBDIR)
    }

    /// Returns the fixed `active` symlink inside [`release_trust_dir`], which a
    /// reader resolves the current release-signing trust set through; the activation
    /// helper repoints it atomically at the current
    /// [`release_trust_generation_dir`].
    ///
    /// [`release_trust_dir`]: Layout::release_trust_dir
    /// [`release_trust_generation_dir`]: Layout::release_trust_generation_dir
    #[must_use]
    pub fn release_trust_active_dir(&self) -> PathBuf {
        self.release_trust_dir().join(ACTIVE_LINK)
    }

    /// Returns the generation directory `release-trust/gen-<generation>/` a validated
    /// release-signing trust set is installed into before
    /// [`release_trust_active_dir`] is repointed at it. Its generation index is the
    /// release-trust tree's own and is unrelated to the mTLS tree's.
    ///
    /// [`release_trust_active_dir`]: Layout::release_trust_active_dir
    #[must_use]
    pub fn release_trust_generation_dir(&self, generation: u64) -> PathBuf {
        self.release_trust_dir()
            .join(format!("{GENERATION_PREFIX}{generation}"))
    }

    /// Returns the host-side re-bootstrap pin marker — [`REQUIRE_TRUST_PIN_MARKER`]
    /// inside [`release_trust_dir`] — for a caller that holds a namespace, such as
    /// the installer that creates it.
    ///
    /// The name is declared once, in that constant, and this is one of its two
    /// resolutions. The other is the release-trust module's root-based helper,
    /// which is what the runtime gate reads the marker through: that path is handed
    /// the already-resolved tree root and cannot reconstruct a namespace to call
    /// this accessor with. Both join the same constant onto the same directory, so
    /// they cannot drift.
    ///
    /// It sits at the **root** of the release-trust tree, beside `active` and the
    /// generation directories and never inside a generation: the generation engine
    /// enumerates only `active` and `gen-<n>` there, so an activation leaves the
    /// marker byte-identical and a prune never removes it. The root-owned tree
    /// directory is also exactly what makes the marker unclearable by the control
    /// plane the gate defends against.
    ///
    /// [`release_trust_dir`]: Layout::release_trust_dir
    #[must_use]
    pub fn require_pin_marker(&self) -> PathBuf {
        self.release_trust_dir().join(REQUIRE_TRUST_PIN_MARKER)
    }

    /// Returns the operator-delivered join generation — [`JOIN_GENERATION_FILE`]
    /// inside [`release_trust_dir`] — for a caller that holds a namespace, such as
    /// the provisioning side that writes the file.
    ///
    /// The name is declared once, in that constant, and this is one of its two
    /// resolutions; the release-trust module's root-based helper is the other, for
    /// [`crate::release_trust::bootstrap_from_join_material`], which is handed the
    /// tree root alone.
    ///
    /// It sits at the **root** of the release-trust tree for the same reason the pin
    /// marker does: the generation engine enumerates only `active` and `gen-<n>`
    /// there, so a file at this path is never staged, activated or pruned, and the
    /// root-owned directory is what makes the location itself the enforcement.
    ///
    /// [`release_trust_dir`]: Layout::release_trust_dir
    #[must_use]
    pub fn join_generation_path(&self) -> PathBuf {
        self.release_trust_dir().join(JOIN_GENERATION_FILE)
    }

    /// Returns the file holding every root of roxyd's current client-identity trust set,
    /// `roxyd-tls/client-anchor.pem` (root:root 0644). The activation helper requires
    /// roxyd's staged leaf to chain to one of these roots (RFC 0003 §8.3).
    #[must_use]
    pub fn roxyd_client_anchor_path(&self) -> PathBuf {
        self.roxyd_tls_dir().join(ROXYD_CLIENT_ANCHOR_FILE)
    }

    /// Returns the cert/key/CA-bundle triple inside a given roxyd trust directory
    /// (an `active` symlink or a `gen-<n>/`). The basenames match what the
    /// bootroot agent writes into `agent/roxyd/`, so a generation is a like-named
    /// copy of the staged material.
    #[must_use]
    pub fn roxyd_material_in(&self, dir: &Path) -> RoxydMaterialPaths {
        RoxydMaterialPaths {
            cert: dir.join(ROXYD_CERT_BASENAME),
            key: dir.join(ROXYD_KEY_BASENAME),
            ca_bundle: dir.join(CA_BUNDLE_FILE),
        }
    }
}

/// Returns the Roxyd unit name (`<namespace>-roxyd.service`), the single source of
/// truth shared by the install path, the uninstall teardown, and the trust-material
/// activation reload. A namespace-derived name, so it lives with the other
/// namespace layout in this product-neutral module.
#[must_use]
pub fn roxyd_unit_name(namespace: &str) -> String {
    format!("{namespace}-roxyd.service")
}

/// The cert/key/CA-bundle file triple inside one roxyd trust directory, returned
/// by [`Layout::roxyd_material_in`].
#[derive(Debug, Clone)]
pub struct RoxydMaterialPaths {
    /// roxyd's client certificate PEM.
    pub cert: PathBuf,
    /// roxyd's client private key PEM.
    pub key: PathBuf,
    /// The internal CA bundle roxyd hands to `.root_certs()` to verify the Manager.
    pub ca_bundle: PathBuf,
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{
        JOIN_GENERATION_FILE, Layout, NAMESPACE_ROOT_DATA_MODE, NAMESPACE_ROOT_DATA_TRAVERSE_MODE,
        NAMESPACE_ROOT_TRAVERSE_MODE, RELEASE_TRUST_SUBDIR, REQUIRE_TRUST_PIN_MARKER,
    };
    use crate::manifest::TargetOs;

    /// Every accessor of `layout` that takes no argument but a generation,
    /// by name, evaluated at generation 7 where one is needed.
    fn accessors(layout: &Layout<'_>) -> Vec<(&'static str, PathBuf)> {
        vec![
            ("opt_dir", layout.opt_dir()),
            ("etc_dir", layout.etc_dir()),
            ("var_dir", layout.var_dir()),
            ("log_dir", layout.log_dir()),
            ("module_store_dir", layout.module_store_dir()),
            ("bootroot_state_dir", layout.bootroot_state_dir()),
            ("bootroot_secrets_dir", layout.bootroot_secrets_dir()),
            ("bootroot_ca_root_path", layout.bootroot_ca_root_path()),
            ("roxyd_tls_dir", layout.roxyd_tls_dir()),
            ("roxyd_active_dir", layout.roxyd_active_dir()),
            ("roxyd_generation_dir", layout.roxyd_generation_dir(7)),
            ("release_trust_dir", layout.release_trust_dir()),
            (
                "release_trust_active_dir",
                layout.release_trust_active_dir(),
            ),
            (
                "release_trust_generation_dir",
                layout.release_trust_generation_dir(7),
            ),
            ("require_pin_marker", layout.require_pin_marker()),
            ("join_generation_path", layout.join_generation_path()),
            (
                "roxyd_client_anchor_path",
                layout.roxyd_client_anchor_path(),
            ),
        ]
    }

    #[test]
    fn the_linux_layout_keeps_every_existing_path() {
        let expected = [
            ("opt_dir", "/opt/clumit-security"),
            ("etc_dir", "/etc/clumit-security"),
            ("var_dir", "/var/lib/clumit-security"),
            ("log_dir", "/var/log/clumit-security"),
            ("module_store_dir", "/var/lib/clumit-security/module-store"),
            ("bootroot_state_dir", "/var/lib/clumit-security/bootroot"),
            (
                "bootroot_secrets_dir",
                "/var/lib/clumit-security/bootroot/secrets",
            ),
            (
                "bootroot_ca_root_path",
                "/var/lib/clumit-security/bootroot/secrets/certs/root_ca.crt",
            ),
            ("roxyd_tls_dir", "/etc/clumit-security/roxyd-tls"),
            ("roxyd_active_dir", "/etc/clumit-security/roxyd-tls/active"),
            (
                "roxyd_generation_dir",
                "/etc/clumit-security/roxyd-tls/gen-7",
            ),
            ("release_trust_dir", "/etc/clumit-security/release-trust"),
            (
                "release_trust_active_dir",
                "/etc/clumit-security/release-trust/active",
            ),
            (
                "release_trust_generation_dir",
                "/etc/clumit-security/release-trust/gen-7",
            ),
            (
                "require_pin_marker",
                "/etc/clumit-security/release-trust/require-trust-pin",
            ),
            (
                "join_generation_path",
                "/etc/clumit-security/release-trust/join-generation.pkg",
            ),
            (
                "roxyd_client_anchor_path",
                "/etc/clumit-security/roxyd-tls/client-anchor.pem",
            ),
        ];
        let new = Layout::new("clumit-security");
        let linux = Layout::for_target_os("clumit-security", TargetOs::Linux);
        assert_eq!(new.target_os(), TargetOs::Linux);
        for layout in [new, linux] {
            let actual = accessors(&layout);
            assert_eq!(actual.len(), expected.len());
            for ((name, path), (expected_name, expected_path)) in actual.iter().zip(expected) {
                assert_eq!(*name, expected_name);
                assert_eq!(path, Path::new(expected_path), "{name}");
            }
            let material = layout.roxyd_material_in(&layout.roxyd_active_dir());
            assert_eq!(
                material.cert,
                Path::new("/etc/clumit-security/roxyd-tls/active/roxyd-cert.pem")
            );
        }
    }

    #[test]
    fn the_macos_layout_moves_etc_var_and_log_under_private() {
        let layout = Layout::for_target_os("clumit-security", TargetOs::Macos);
        assert_eq!(layout.target_os(), TargetOs::Macos);
        assert_eq!(layout.opt_dir(), Path::new("/opt/clumit-security"));
        assert_eq!(layout.etc_dir(), Path::new("/private/etc/clumit-security"));
        assert_eq!(
            layout.var_dir(),
            Path::new("/private/var/lib/clumit-security")
        );
        assert_eq!(
            layout.log_dir(),
            Path::new("/private/var/log/clumit-security")
        );

        // Every derived accessor follows its root: the Linux path with the
        // `/etc` or `/var` prefix moved under `/private`, and nothing else.
        let linux = accessors(&Layout::new("clumit-security"));
        for ((name, path), (_, linux_path)) in accessors(&layout).into_iter().zip(linux) {
            let expected = if linux_path.starts_with("/opt") {
                linux_path
            } else {
                Path::new("/private").join(
                    linux_path
                        .strip_prefix("/")
                        .expect("every layout path is absolute"),
                )
            };
            assert_eq!(path, expected, "{name}");
        }
    }

    #[test]
    fn the_namespace_root_modes_are_fixed() {
        assert_eq!(NAMESPACE_ROOT_DATA_MODE, 0o750);
        assert_eq!(NAMESPACE_ROOT_DATA_TRAVERSE_MODE, 0o751);
        assert_eq!(NAMESPACE_ROOT_TRAVERSE_MODE, 0o751);
    }

    #[test]
    fn the_release_trust_tree_is_a_sibling_of_the_mtls_tree() {
        let layout = Layout::new("clumit-security");
        let release = layout.release_trust_dir();
        assert_eq!(release, layout.etc_dir().join(RELEASE_TRUST_SUBDIR));
        assert_eq!(release, layout.etc_dir().join("release-trust"));

        let mtls = layout.roxyd_tls_dir();
        for path in [
            release.clone(),
            layout.release_trust_active_dir(),
            layout.release_trust_generation_dir(7),
            layout.require_pin_marker(),
            layout.join_generation_path(),
        ] {
            assert!(
                path.starts_with(&release),
                "{} must resolve under the release-trust tree",
                path.display(),
            );
            assert!(
                !path.starts_with(&mtls),
                "{} must not resolve inside the mTLS tree",
                path.display(),
            );
        }

        // Each tree carries its own `active` and its own generation index, under its
        // own root.
        assert_ne!(layout.release_trust_active_dir(), layout.roxyd_active_dir());
        assert_ne!(
            layout.release_trust_generation_dir(1),
            layout.roxyd_generation_dir(1),
        );
        assert_eq!(
            layout.release_trust_generation_dir(3),
            release.join("gen-3"),
        );
    }

    #[test]
    fn the_pin_marker_resolves_through_the_shared_constant() {
        let layout = Layout::new("clumit-security");
        assert_eq!(
            layout.require_pin_marker(),
            layout.release_trust_dir().join(REQUIRE_TRUST_PIN_MARKER),
        );
    }

    #[test]
    fn the_join_generation_resolves_through_the_shared_constant() {
        let layout = Layout::new("clumit-security");
        assert_eq!(
            layout.join_generation_path(),
            layout.release_trust_dir().join(JOIN_GENERATION_FILE),
        );
    }
}
