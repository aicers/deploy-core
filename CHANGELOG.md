# Changelog

This file documents recent notable changes to this project. The format of this
file is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.14.0](https://github.com/aicers/deploy-core/compare/0.13.2...0.14.0) - 2027-01-01

### Added

- [**breaking**] expose channel termination status and stderr tails ([#270](https://github.com/aicers/deploy-core/pull/270))

### Other

- update shared instruction blocks to 0.7.4 ([#267](https://github.com/aicers/deploy-core/pull/267))
- verify ML-DSA-87 anchor OIDs and stabilize validity corruption ([#264](https://github.com/aicers/deploy-core/pull/264))

## [0.13.2](https://github.com/aicers/deploy-core/compare/0.13.1...0.13.2) - 2026-12-18

### Fixed

- enforce anchor shape checks during roxyd activation ([#261](https://github.com/aicers/deploy-core/pull/261))

## [0.13.1](https://github.com/aicers/deploy-core/compare/0.13.0...0.13.1) - 2026-12-18

### Added

- accept ML-DSA-87 identities and multiple roots in roxyd trust activation ([#258](https://github.com/aicers/deploy-core/pull/258))

## [0.13.0](https://github.com/aicers/deploy-core/compare/0.12.0...0.13.0) - 2026-12-16

### Added

- [**breaking**] write macOS packages for a target platform ([#255](https://github.com/aicers/deploy-core/pull/255))

## [0.12.0](https://github.com/aicers/deploy-core/compare/0.11.1...0.12.0) - 2026-12-14

### Added

- [**breaking**] stamp format 10 in all new manifests ([#253](https://github.com/aicers/deploy-core/pull/253))

### Other

- cover format-10 builder revalidation for restart and none reloads ([#251](https://github.com/aicers/deploy-core/pull/251))

## [0.11.1](https://github.com/aicers/deploy-core/compare/0.11.0...0.11.1) - 2026-12-10

### Added

- verify uploaded packages for the operating system their manifest names ([#249](https://github.com/aicers/deploy-core/pull/249))

## [0.11.0](https://github.com/aicers/deploy-core/compare/0.10.1...0.11.0) - 2026-12-10

### Added

- [**breaking**] add launchd templates to module specs and render fixed-byte plists ([#246](https://github.com/aicers/deploy-core/pull/246))

## [0.10.1](https://github.com/aicers/deploy-core/compare/0.10.0...0.10.1) - 2026-12-09

### Added

- add the managed_config module for Siro and flared configuration ([#244](https://github.com/aicers/deploy-core/pull/244))

## [0.10.0](https://github.com/aicers/deploy-core/compare/0.9.0...0.10.0) - 2026-12-09

### Added

- [**breaking**] read manifest format 10 with target OS, restart and none reloads, the Siro account, the macOS layout and restart watch units ([#242](https://github.com/aicers/deploy-core/pull/242))

### Other

- update shared instruction blocks to 0.7.0 ([#235](https://github.com/aicers/deploy-core/pull/235))
- update shared instruction blocks to 0.6.6 ([#233](https://github.com/aicers/deploy-core/pull/233))

## [0.9.0](https://github.com/aicers/deploy-core/compare/0.8.0...0.9.0) - 2026-11-24

### Added

- *(executor)* [**breaking**] add the clumit-security-transit and clumit-security-keycloak-tls container accounts ([#232](https://github.com/aicers/deploy-core/pull/232))

### Other

- update shared instruction blocks to 0.6.4 ([#229](https://github.com/aicers/deploy-core/pull/229))
- update shared instruction blocks to 0.6.3 ([#228](https://github.com/aicers/deploy-core/pull/228))
- automate releases with release-plz ([#224](https://github.com/aicers/deploy-core/pull/224))
- Apply comprehensive Rust lint fixes
- Standardize the CI workflow
- Update shared instruction blocks to 0.5.0

## [0.8.0] - 2026-11-06

### Changed

- `LocalExecutor` and `SshExecutor` require a `mv` that supports `-T` on the
  target, such as GNU coreutils, uutils, or BusyBox 1.34 or later. Without one,
  `put_file` and `hard_link_over` fail.

### Fixed

- `Executor::put_file` writes a file directly in a mount point when the mount
  point is owned by the writer, no one else can write it, and no account other
  than root and the writer can write the directory it is mounted on, staging in
  the mount point itself. It used to fail with `ExecutorError::Transfer` for
  want of a staging directory.
- On `LocalExecutor` and `SshExecutor`, `put_file` and `hard_link_over` no
  longer move the staged file into a directory that appears at the destination
  during the call, or into a directory that a symbolic link planted there
  points to.

## [0.7.0] - 2026-11-04

### Added

- `manifest::SpecDigest` and `PayloadManifest::spec_digest` give a SHA-256
  digest of the module specs a manifest declares, so a store or publisher can
  tell apart two builds of one component, version and commit whose specs
  differ. The digest covers each artifact's declared spec together with its
  archive path and component, and nothing else in the manifest. It does not
  depend on the order of the artifacts or on whether `serde_json`'s
  `preserve_order` feature is on in the build, and it does not move between
  releases for a manifest that does not use a new spec field. `SpecDigest`
  writes 64 lowercase hex characters, `SpecDigest::short_hex` the first
  `manifest::SPEC_DIGEST_SHORT_LEN` (12) of them for use in names, and
  `SpecDigest::from_hex` reads the full form back. The manifest format is
  unchanged.

### Changed

- deploy-core now requires serde_json 1.0.129 or later, the first release with
  the `Value::sort_all_objects` the spec digest uses. A build of 0.6.0 accepted
  any serde_json 1.x.

## [0.6.0] - 2026-11-04

### Added

- `executor::ContainerAccount` names the ten host accounts that containers run
  as (`clumit-security-pki`, `clumit-security-pkidb`, `clumit-security-web`,
  `clumit-security-webdb`, `clumit-insight-pki`, `clumit-insight-pkidb`,
  `clumit-insight-web`, `clumit-insight-webdb`, `clumit-insight-transit`,
  `clumit-insight-keycloak-tls`), and `as_str` gives the name.
  `executor::Principal::Container` lets a `FileMeta` name one as an artifact's
  owner or group. An existing directory whose `FileMeta` owner is a container
  account is verified and never corrected by `Executor::make_dir`, as one
  owned by a service account is, and a mismatch is
  `ExecutorError::DirectoryMismatch`. A container account is not a
  `ServiceAccount`, and no `Identity` or `Descent` can name one.

### Changed

- `executor::Principal` has the new variant `Container`. `Principal` is not
  `#[non_exhaustive]`, so a `match` over it without a wildcard arm must handle
  it.

## [0.5.0] - 2026-11-03

### Added

- `PayloadManifest::with_release_build` and `PayloadManifest::is_release_build`
  record and read, inside the signed manifest, that a build was made from the
  commit its version tag points at, and
  `package::prepare_package_with_release_build` prepares a package with that
  record. The record is written only when set, so an unmarked manifest keeps
  its bytes, the manifest format version is unchanged, and readers built
  before this release ignore it.

## [0.4.1] - 2026-11-01

### Security

- deploy-core now requires zstd 0.14.3 or later, which links zstd-safe 8.2.0 or
  later. A build of 0.4.0 resolved zstd 0.13.3 and zstd-safe 7.3.0, which are
  affected by RUSTSEC-2026-0391, RUSTSEC-2026-0398 and RUSTSEC-2026-0403.

## [0.4.0] - 2026-10-31

### Added

- `verify::SignatureAlgorithm`, `Ed25519` or `MlDsa87`, names a package
  signature algorithm, and `verify::ML_DSA_87_PUBLIC_KEY_LEN` is the 2,592 bytes
  of a raw ML-DSA-87 public key.
- `verify::ML_DSA_87_SIGNATURE_LEN` (4,627), `payload::DetachedSignature`,
  `package::VerifiedUpload::ml_dsa_87_key_id`, and `ml_dsa_87_signature` and
  `ml_dsa_87_key_id` on `payload::UnparsedContainer` and `payload::Payload`.
- `payload::append_version_2_trailer`, under `test-support`, writes a format-2
  container for tests that show it refused.
- `module_spec::UnitTemplate::privilege_profiles` lets a package's unit declare
  the privilege sets it may run with, as `module_spec::PrivilegeProfile`
  records named from the closed `PrivilegeProfileName` (`root`, `replay`,
  `af-packet`, `dpdk`; `as_str` and `FromStr` give the wire string, and an
  unknown one is `UnknownPrivilegeProfileName`). A profile declares `run_as`,
  `ambient_capabilities` from the closed `Capability` (`net-raw`,
  `net-admin`), `limit_memlock` from the closed `MemlockLimit` (`infinity`),
  and `supplementary_groups`. The caller selects one per instance through
  `render::RenderContext::privilege_profile`, and
  `UnitTemplate::privilege_profile_names` lists the declared names in order.
  A selected profile that does not run as root renders `User=`, its
  `SupplementaryGroups=`, then `AmbientCapabilities=` (only when it keeps a
  capability) and `CapabilityBoundingSet=` with its capabilities (bare when it
  keeps none) before `ExecStart=`, and `LimitMEMLOCK=infinity` right after
  `LimitNOFILE=` (or `RestartSec=`); the `root` profile renders what
  `run_as: root` renders. The validator refuses profiles beside the template's
  own `run_as` or `supplementary_groups`, two profiles with one name, a profile
  whose `run_as` disagrees with its name being `root`, a `root` profile
  declaring any further privilege, and a capability or group repeated in one
  profile. Rendering refuses a template with profiles and no selection, a
  selection the template does not declare, a selection for a template without
  profiles, and a profile that does not run as root with no service account.
  A manifest stamped below format version 9 cannot carry profiles.
- `module_spec::SupplementaryGroup::SecurityVfio`, spelled and rendered
  `clumit-security-vfio`, is accepted only inside a privilege profile; the
  template's own `supplementary_groups` refuses it.
- A producer now stamps manifest format version 9, and this build reads 3
  through 9. A build that reads only up to 8 refuses a format-9 manifest.

### Changed

- `Executor::run`, `Executor::run_with_input`, `Executor::open_channel` and
  everything built on them now refuse an invocation that goes through `sudo`
  when its command or any argument contains `__BOOTLER_SUDO_OK__`, before
  anything is spawned. This covers `Identity::Root` and `Identity::Service` on
  `LocalExecutor` and `SshExecutor`, and `Identity::Service` on
  `InDaemonExecutor`. The refusal is `ExecutorError::Spawn` with an
  `InvalidInput` source naming the word's position; `run_with_input` and
  `open_channel` wrap it in their `Executor` variant.
- The command line an elevated run hands `sudo` no longer contains
  `__BOOTLER_SUDO_OK__`: the scripts print it from two halves. A test double
  that recognises an elevated run by finding that word in its command line no
  longer finds it.
- `SshExecutor` passes
  `-o KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512` to every `ssh`
  it runs, so a session either negotiates a hybrid post-quantum key exchange or
  fails; it never falls back to a classical one, and an `ssh_config` cannot
  loosen the list. It also passes `-o ControlPath=none`, so a session never runs
  over a connection-sharing master that an `ssh_config` names, whose key
  exchange another `ssh` negotiated, and never leaves one behind. A host whose
  `sshd` offers neither method now fails with the new
  `ExecutorError::KexRefusedByHost`, and a local `ssh` that does not know both
  names (OpenSSH before 9.9) with the new
  `ExecutorError::KexUnsupportedLocally`, each naming the host and the allowed
  methods; both were `ExecutorError::Connection` before. `ExecutorError` is not
  `#[non_exhaustive]`, so a `match` over it without a wildcard arm must handle
  the two new variants.
- The trust-set generation document is version 2. Every anchor carries an
  `algorithm`, `ed25519` or `ml-dsa-87`, and its `public_key` is that
  algorithm's raw public key in lowercase hex: 64 characters for Ed25519, 5,184
  for ML-DSA-87. A document must carry at least one non-revoked anchor of each
  algorithm and is refused with the new
  `TrustSetDocumentError::MissingLiveAnchor` otherwise. A version 1 document is
  refused and nothing converts it: every `release_trust` admission door refuses
  to admit one, and every function that reads an installed version 1 generation
  refuses it with `TrustSetDocumentError::UnsupportedVersion`.
  `trust_set::TrustSetAnchor` gains the `algorithm` field, and
  `TrustSetDocumentError::MalformedPublicKey` names the algorithm.
- `verify::TrustAnchor` carries its algorithm. `TrustAnchor::new` still builds
  an Ed25519 anchor, the new `TrustAnchor::new_ml_dsa_87` builds an ML-DSA-87
  one, `TrustAnchor::algorithm` says which, and `TrustAnchor::public_key`
  returns `&[u8]` instead of `&[u8; 32]`. `verify::key_id` takes any raw public
  key as `&[u8]`. A package's `key_id` hint, and every anchor tried for its
  Ed25519 signature, are taken only from the trust set's Ed25519 anchors, so a
  hint naming an ML-DSA-87 anchor is `VerifyError::UnknownKeyId`.
- Packages and payloads are container format 3: `payload::FORMAT_VERSION` is 3
  and `payload::FOOTER_SIZE` is 105. The footer adds an ML-DSA-87 signature pair
  and an ML-DSA-87 `key_id` pair after the Ed25519 ones, and every writer writes
  format 3. Format 1 and 2 containers are refused by every reader and by
  `rewrap_trailer` with `PayloadError::UnsupportedContainerFormat`; nothing
  converts them.
- A package is verified only when both of its signatures verify: Ed25519, and
  pure ML-DSA-87 (FIPS 204, empty context), each over the raw manifest block and
  under a non-revoked trust anchor of its own algorithm, with each `key_id` hint
  looked up among that algorithm's anchors. A package with one signature, or one
  invalid signature, is refused, and so is a trust generation.
  `VerifyError::BadSignature`, `UnknownKeyId` and `RevokedKey` carry the
  `algorithm` of the signature they refuse; `BadSignature` is no longer a unit
  variant.
- `payload::Signed` carries both signatures, as `ed25519` and `ml_dsa_87`, each
  a `DetachedSignature` with its `signature` and `key_id`; the signing callbacks
  of `append_trailer_signed` and `package::prepare_sign_finalize`, and
  `package::finalize_package`, take it. `PayloadError::InvalidSignatureLength`
  and `InvalidKeyId` name the algorithm.
- The `Package` resource limit's default is 64 GiB + 16 MiB + 4,924 bytes, for
  the larger envelope.
- `module_spec::UnitTemplate` has the new field `privilege_profiles` and
  `render::RenderContext` the new field `privilege_profile`, so a struct
  literal must set them: an empty `privilege_profiles` keeps today's template,
  and a `privilege_profile` of `None` keeps today's rendering for a template
  without profiles. `SupplementaryGroup`, `ModuleSpecError`, `RenderError` and
  `ManifestError` have new variants, so an exhaustive `match` over them must
  handle those.

### Fixed

- A classic `sudo` that denies a command under sudoers and repeats the command
  line in its denial is now reported as `ExecutorError::SudoRefused` by
  `Executor::run`, `Executor::put_file` and the other elevated helpers, and by
  `Executor::run_with_input` and `Executor::open_channel` inside their
  `Executor` variant. Before, `run` returned the denial as the command's own
  output with exit code `1`, `put_file` reported it as
  `ExecutorError::Transfer`, `run_with_input` reported
  `RunWithInputError::TimedOut`, and `open_channel` returned a channel to a
  command that never started.

## [0.3.1] - 2026-10-29

### Fixed

- `executor::sudo_needs_password` now also recognises the wording of sudo-rs,
  the `sudo` of Ubuntu 26.04: `sudo: interactive authentication is required`
  and `sudo: A terminal is required to authenticate`. A
  `SudoAuth::NonInteractive` executor whose sudo-rs wants a password now fails
  with `ExecutorError::Elevation`, as it does with classic sudo, instead of
  `ExecutorError::SudoRefused`.
- The standard error that `Executor::run` returns for a command run through
  `sudo` now starts with the command's own first byte. What `sudo` or `ssh`
  wrote before the command started is dropped, as `Executor::run_with_input`
  and `Executor::open_channel` already did; that includes the empty line
  sudo-rs writes after it reads a password.

## [0.3.0] - 2026-10-22

### Added

- `module_spec::UnitTemplate::supplementary_groups` lets a package's unit
  declare supplementary groups from the closed `module_spec::SupplementaryGroup`
  (one variant, `Adm`, manifest spelling `"adm"`), rendered as
  `SupplementaryGroups=adm` right after `User=`. A duplicated group, groups
  together with `run_as`, groups in a manifest stamped below format version 8,
  and rendering groups with no service account are refused.
- A producer now stamps manifest format version 8, and this build reads 3
  through 8. A build that reads only up to 7 refuses a format-8 manifest.

### Changed

- `config_template::requires_template` no longer returns `true` for
  `reconverge`, so no component requires a configuration template.

### Removed

- The `reconverge` `default` configuration template is retired:
  `config_template::find("reconverge", "default")` returns `None`, the catalog
  is empty, and the id will not be reused.

## [0.2.1] - 2026-10-17

### Security

- Under `SudoAuth::Password`, `Executor::run`, `Executor::run_with_input` and
  `Executor::put_file` on `LocalExecutor` and `SshExecutor` no longer pass the
  password line on to the command when `sudo` does not read it (a `NOPASSWD`
  rule, or credentials `sudo` still has cached). Before, the command read the
  password as its first line of input, and `put_file` wrote it in plain text at
  the start of the file it landed, with that file's owner and mode.

## [0.2.0] - 2026-10-17

### Added

- `module_spec::UnitTemplate::run_as` lets a package declare that its service
  runs as root (`module_spec::RunAs::Root`, manifest spelling `"root"`); such a
  unit renders no `User=` line whatever account the caller supplies. A package
  still cannot name an account.
- A producer now stamps manifest format version 7, and this build reads 3
  through 7. A build that reads only up to 6 refuses a format-7 manifest.

## [0.1.1] - 2026-10-05

### Added

- A `default` configuration template for `reconverge`: one detector every 5 minutes
  on the Data Store's HTTP events with the HttpUriThreat label database, using
  the Central Manager model named `unsupervised-default`.
- A catalog of named configuration templates for components whose first-install
  configuration file comes from a template, with English and Korean names and
  descriptions, the set of components that require one, lookups by component and
  by template id, and a renderer that substitutes the host's values — the
  enrollment certificate, key and CA bundle paths and the manager's address and
  server name — into a template and returns the configuration file's TOML text.

### Changed

- An `AppRole`'s `Debug` output no longer shows its role id or secret id; both
  print as `<redacted>`.

## [0.1.0] - 2026-10-02

### Added

- Product-neutral deployment primitives shared by an installer and an on-host
  root agent: local and SSH execution, elevated command channels, bounded
  command input/output and deadlines, namespace-derived host paths, artifact
  and configuration diffs, durable staged writes, hard-link backups, and
  install/update apply operations.
- Declarative module install specifications and validation, generic systemd
  unit rendering, placement checks, manager endpoint substitution, file
  descriptor limits, and bootroot service registration commands.
- A shared container format for executable installer payloads and standalone
  `.pkg` packages, with bounded envelope reads, streaming raw blocks, manifest
  parsing, archive-member binding, and caller-owned detached Ed25519 signing.
- Namespace-scoped package signature verification using injected trust anchors
  and withdrawn-build records, with typed errors for callers to match.
- Manifest format 6 container image declarations describing ownership,
  references, Linux platform, config digest, lifecycle, and provenance, plus
  canonical runtime aliases. Legacy manifest formats 3–5 remain readable.
- Full-content package verification that retains immutable package and artifact
  bytes, checks supported docker-save image archives against their signed
  declarations, and reports canonical image manifest digests. Verification
  enforces resource ceilings that callers may lower, and refuses legacy images
  without declarations. Upload verification returns authenticated metadata
  under a staging budget callers can reserve in advance.
- Unsigned package preparation, persistence and reopening across signing jobs,
  detached finalization against a saved preparation binding, and combined
  preparation/signing/finalization. Finalized packages support durable
  publication without replacing existing files.
- Strict trust-set generation documents and on-host release-trust storage,
  including active and generation-scoped readers, install-time admission,
  ordered runtime generation replay with an epoch floor, re-bootstrap, and
  join-material bootstrap with optional out-of-band fingerprint pins.
- roxyd certificate/key validation and trust-material activation using AWS-LC,
  rollback supervisor systemd units, and the shared versioned on-disk
  self-update contract.
- The optional `test-support` feature for dependent crates' dev-dependencies:
  account and payload fixtures, a scriptable recording executor, synthetic
  image archive builders and validators, and signed package fixture support.

[0.8.0]: https://github.com/aicers/deploy-core/compare/0.7.0...0.8.0
[0.7.0]: https://github.com/aicers/deploy-core/compare/0.6.0...0.7.0
[0.6.0]: https://github.com/aicers/deploy-core/compare/0.5.0...0.6.0
[0.5.0]: https://github.com/aicers/deploy-core/compare/0.4.1...0.5.0
[0.4.1]: https://github.com/aicers/deploy-core/compare/0.4.0...0.4.1
[0.4.0]: https://github.com/aicers/deploy-core/compare/0.3.1...0.4.0
[0.3.1]: https://github.com/aicers/deploy-core/compare/0.3.0...0.3.1
[0.3.0]: https://github.com/aicers/deploy-core/compare/0.2.1...0.3.0
[0.2.1]: https://github.com/aicers/deploy-core/compare/0.2.0...0.2.1
[0.2.0]: https://github.com/aicers/deploy-core/compare/0.1.1...0.2.0
[0.1.1]: https://github.com/aicers/deploy-core/compare/0.1.0...0.1.1
[0.1.0]: https://github.com/aicers/deploy-core/releases/tag/0.1.0
