//! Product-neutral deploy primitives shared by the installer and the on-host agent.
//!
//! `deploy-core` is the slim, component-agnostic core of the deploy stack: the
//! transport and execution vocabulary, the on-host directory layout, the payload
//! and manifest formats — one container whether it rides on a base executable or
//! stands alone as a `.pkg` module package — the typed declaration a container
//! image artifact makes about its owner, references, platform and provenance,
//! the declarative per-module install
//! spec a package carries in its manifest with the systemd serialization rule its
//! strings are held to and a closed launchd template, the generic renderer that
//! turns such a spec into a systemd unit or a fixed-byte launchd plist, the one
//! package verifier both the control plane and the root daemon reach a verdict
//! through, the finite resource policy the full-content package APIs
//! will enforce, the trust-set generation document that verifier's material
//! is delivered as together with the reader that refuses a malformed one, the
//! on-host release-trust tree that document is installed into and the constructor
//! that turns its active generation back into the verifier's injected trust set,
//! the install/update diff engine, the apply primitives, the canonical
//! self-update rollback supervisor unit text both installers embed rather than
//! each carrying a copy, the frozen on-disk self-update contract those units
//! coordinate through — the record names, paths and versioned JSON shapes the
//! installer and the on-host agent both write — the bootroot command wrapper,
//! service registration, the on-host trust-material activation, the
//! full-content verification that turns a signed package into immutable
//! evidence, the unsigned preparation that builds a package's manifest and
//! archive blocks for a separate signing step and persists and reopens them
//! across a job boundary, and the read-only retained bytes and no-clobber
//! publication receipts that package content is read and published through. It
//! carries **no** product concept — no component catalog, no per-component
//! renderers — except for [`config_template`], the deliberate configuration
//! template catalog exception decided in bootler RFC 0004 §4, the
//! [`managed_config`] rules, which name the Siro and `flared` packages and the
//! `OpenBao` secret names so that `REview` and roxyd apply one set of rules (taco
//! RFC 0041 §4.5 and §3 decision 17), and the closed
//! privilege-profile vocabulary of [`module_spec`], which must be closed in the
//! crate that validates and renders a unit, and the closed account sets of
//! [`executor`], [`ServiceAccount`](executor::ServiceAccount) and
//! [`ContainerAccount`](executor::ContainerAccount), which must be closed in the
//! crate that runs commands as an account and writes files owned by one, so
//! that no runtime string can become an identity or an owner. Everything else
//! remains product-neutral, so both the installer and the per-machine root
//! daemon depend on it and share a single implementation rather than shelling
//! out to a CLI.
//!
//! The product-specific install/update orchestration, the component catalog, and
//! the per-component rendering stay in the installer crate, which depends on this
//! one.

pub mod apply;
pub mod bootroot_cmd;
pub mod config_template;
// Bounded tar, gzip and JSON primitives and their shared fault vocabulary.
// Crate-private: the image-archive validator and the package verification and
// writer pipeline are built on them and map their faults onto public errors of
// their own. Until those consumers land, only the tests exercise them.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod content;
// The one directory flush every staged write in this crate publishes through.
// Crate-private: it is an implementation detail of those writes, not vocabulary
// a dependent has any reason to name.
pub(crate) mod durability;
pub mod engine;
pub mod exec;
pub mod executor;
// The tree-neutral trust-generation engine. Crate-private: every caller — the roxyd
// mTLS adapter and the release-trust tree's — is in this crate, and each exports its
// own entry point, so nothing outside needs to name the engine or its types.
pub(crate) mod generation;
pub mod image;
pub mod layout;
pub mod managed_config;
pub mod manifest;
pub mod module_spec;
pub mod package;
pub mod payload;
pub mod registration;
pub mod release_trust;
pub mod render;
pub mod roxyd_selfupdate;
// The frozen on-disk self-update contract. A sibling of `roxyd_selfupdate` and
// deliberately not part of it: the unit text has one consumer and no
// parameters, while this shape has two writers — the installer and the on-host
// agent — and a `FORMAT` they both have to agree on. Neither module depends on
// the other.
pub mod roxyd_selfupdate_contract;
// Private byte retention and no-clobber publication. Crate-private: its public
// read-only, receipt and error types are exported from `package`.
//
// `dead_code` is allowed because the verification, preparation and finalization
// work that consumes this storage core lands after it; until then only its own
// tests call most of it.
#[allow(dead_code)]
pub(crate) mod retain;
pub mod roxyd_trust;
pub mod systemd;
pub mod transport;
// The signed single-member trust-container fixture, shared by every test module
// that mints one. Test-only, so minting a generation stays impossible in a
// release build.
#[cfg(test)]
pub(crate) mod trust_fixture;
pub mod trust_set;
pub mod verify;
