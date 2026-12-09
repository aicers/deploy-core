//! Managed configuration: the rules `REview` and roxyd both apply to an external
//! service's operator-drafted configuration.
//!
//! A managed config is one TOML text produced from the operator's draft plus a
//! short list of secret files. `REview` checks the text with [`validate`] before
//! sending it, without knowing anything about the host; roxyd checks it again,
//! resolves its placeholders for the host with [`render`] and writes the
//! result. Both link this module, so the two checks cannot drift apart.
//!
//! # Text
//!
//! The text is UTF-8 (a `&str` by type), at most [`MAX_TEXT_LEN`] bytes, and
//! parses as a TOML document.
//!
//! # Placeholders
//!
//! The substitution rules are [`crate::config_template`]'s, over a different
//! placeholder set. Every value is walked recursively, including nested and
//! inline tables, arrays of strings and arrays of tables. Only a string exactly
//! equal to one placeholder is substituted; there is no partial substitution.
//! A key containing `${` is refused at any depth, as is any other string
//! containing `${`, which covers unnamed and unknown placeholders. Substituted
//! values are not re-scanned, so a value that itself spells a placeholder stays
//! literal. Strings without `${` and all non-string values pass through.
//!
//! | Placeholder | Value |
//! | --- | --- |
//! | `${cert_path}` | The instance's certificate path, supplied by the caller |
//! | `${key_path}` | The instance's key path, supplied by the caller |
//! | `${ca_bundle_path}` | The instance's CA bundle path, supplied by the caller |
//! | `${data_dir}` | `<var_dir>/modules/<component>/<id>` |
//! | `${context_dir}` | `<var_dir>/modules/<component>/<id>/context` |
//! | `${secret_path:openbao-role-id}` | `<etc_dir>/modules/<component>/<id>/secrets/openbao-role-id` |
//! | `${secret_path:openbao-secret-id}` | `<etc_dir>/modules/<component>/<id>/secrets/openbao-secret-id` |
//! | `${log_path}` | `<log_dir>/<label>.log`, macOS only |
//!
//! `<etc_dir>`, `<var_dir>` and `<log_dir>` come from the host's
//! [`Layout`], `<id>` is the instance id string, and `<label>` is the unit
//! name stem [`crate::render::render_unit`] derives from the same namespace,
//! service name and instance. [`ManagedConfigValues`] computes all of them;
//! a caller cannot supply those paths as free strings.
//!
//! # Secrets
//!
//! A request carries at most [`MAX_REQUEST_SECRETS`] secrets, each named by a
//! [`ManagedSecretName`], no name twice, and each at most [`MAX_SECRET_LEN`]
//! bytes. Secret contents never appear in an error or in `Debug` output from
//! this module; secrets are named by name only.
//!
//! # Product names
//!
//! This module names the `siro` and `flared` packages (in [`listen_port`]) and
//! the `OpenBao` secret names. That is a deliberate exception to this crate's
//! product-neutral rule, taken from taco RFC 0041 §4.5 and §3 decision 17,
//! which put these rules here so `REview` and roxyd apply one set of them.
//!
//! Nothing here reads the environment, touches the host or writes a file.

use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;

use crate::layout::Layout;
use crate::manifest::TargetOs;
use crate::payload::sha256_hex;
use crate::render::{InvalidNameComponent, NameField, unit_stem};

/// The largest managed config text, in bytes.
pub const MAX_TEXT_LEN: usize = 65_536;
/// The most secrets one request carries.
pub const MAX_REQUEST_SECRETS: usize = 4;
/// The largest content of one secret, in bytes.
pub const MAX_SECRET_LEN: usize = 8_192;

/// The subdirectory of the configuration and variable-data directories that
/// holds per-module trees, as roxyd lays them out.
const MODULES_SUBDIR: &str = "modules";
/// The module configuration subdirectory holding secret files.
const SECRETS_SUBDIR: &str = "secrets";
/// The module data subdirectory `${context_dir}` names.
const CONTEXT_SUBDIR: &str = "context";
/// The suffix of the log file `${log_path}` names.
const LOG_SUFFIX: &str = ".log";
/// What opens a placeholder.
const PLACEHOLDER_OPEN: &str = "${";
/// What opens a secret-path placeholder, before the secret name.
const SECRET_PATH_OPEN: &str = "${secret_path:";
/// What closes a placeholder.
const PLACEHOLDER_CLOSE: char = '}';

/// Siro's package id.
const SIRO_PACKAGE: &str = "siro";
/// `flared`'s package id.
const FLARED_PACKAGE: &str = "flared";
/// Siro's listen key, dotted and as a key path.
const SIRO_LISTEN_KEY: (&str, &[&str]) = ("server.listen", &["server", "listen"]);
/// `flared`'s listen key, dotted and as a key path.
const FLARED_LISTEN_KEY: (&str, &[&str]) = ("listen", &["listen"]);

/// A secret a managed config may name, from a closed set.
///
/// Its spelling is also its file name under the instance's `secrets/`
/// directory. Adding a name is a change to this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ManagedSecretName {
    /// The `OpenBao` `AppRole` role id (`openbao-role-id`).
    OpenbaoRoleId,
    /// The `OpenBao` `AppRole` secret id (`openbao-secret-id`).
    OpenbaoSecretId,
}

impl ManagedSecretName {
    /// Every managed secret name.
    pub const ALL: [Self; 2] = [Self::OpenbaoRoleId, Self::OpenbaoSecretId];

    /// Returns the name's spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenbaoRoleId => "openbao-role-id",
            Self::OpenbaoSecretId => "openbao-secret-id",
        }
    }

    /// Returns the secret's file name under the instance's `secrets/`
    /// directory, which is its spelling.
    #[must_use]
    pub fn file_name(self) -> &'static str {
        self.as_str()
    }

    /// Returns whether a change to this secret requires restarting the
    /// service.
    ///
    /// `openbao-role-id` requires a restart and `openbao-secret-id` does not
    /// (taco RFC 0041).
    #[must_use]
    pub fn requires_restart(self) -> bool {
        match self {
            Self::OpenbaoRoleId => true,
            Self::OpenbaoSecretId => false,
        }
    }
}

impl fmt::Display for ManagedSecretName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for ManagedSecretName {
    type Err = ManagedConfigError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.as_str() == name)
            .ok_or_else(|| ManagedConfigError::UnknownSecretName {
                name: name.to_owned(),
            })
    }
}

/// One secret as a request carries it: a name not yet checked against
/// [`ManagedSecretName`], and its content.
///
/// `Debug` prints the name and the content's length, never the content.
#[derive(Clone, Copy)]
pub struct RequestSecret<'a> {
    /// The secret's name as sent.
    pub name: &'a str,
    /// The secret's content.
    pub content: &'a [u8],
}

impl fmt::Debug for RequestSecret<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RequestSecret")
            .field("name", &self.name)
            .field(
                "content",
                &format_args!("<redacted {} bytes>", self.content.len()),
            )
            .finish()
    }
}

/// Which input a rejected path segment came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentField {
    /// [`ManagedConfigInputs::component`].
    Component,
    /// [`ManagedConfigInputs::instance_id`].
    InstanceId,
}

impl SegmentField {
    /// Returns the input's name as it appears in an error message.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Component => "component",
            Self::InstanceId => "instance_id",
        }
    }
}

impl fmt::Display for SegmentField {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Why a package's listen address was refused by [`listen_port`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenAddressFault {
    /// The key is absent, or a table on its path is absent or not a table.
    Missing,
    /// The key's value is not a string.
    NotAString,
    /// The string is not a socket address such as `[::]:38380`.
    Unparsable {
        /// The rejected string.
        value: String,
    },
    /// The address names port 0.
    PortZero,
}

impl fmt::Display for ListenAddressFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => formatter.write_str("the key is missing"),
            Self::NotAString => formatter.write_str("the value is not a string"),
            Self::Unparsable { value } => write!(formatter, "{value:?} is not a socket address"),
            Self::PortZero => formatter.write_str("the port is 0"),
        }
    }
}

/// Errors raised while checking, rendering or reading a managed config.
#[derive(Debug, thiserror::Error)]
pub enum ManagedConfigError {
    /// The text is longer than [`MAX_TEXT_LEN`] bytes.
    #[error("the managed config is {len} bytes, more than the {MAX_TEXT_LEN}-byte limit")]
    TextTooLarge {
        /// The text's length in bytes.
        len: usize,
    },
    /// The text is not a TOML document.
    #[error("the managed config is not a TOML document: {0}")]
    InvalidToml(#[source] toml::de::Error),
    /// A key contains placeholder syntax, which is only accepted in values.
    #[error("the managed config key contains a placeholder: {key:?}")]
    PlaceholderInKey {
        /// The rejected key.
        key: String,
    },
    /// A string contains placeholder syntax without being exactly one known
    /// placeholder: a partial, unnamed or unknown placeholder.
    #[error("the managed config contains an unknown or partial placeholder: {value:?}")]
    UnknownPlaceholder {
        /// The rejected string, before substitution.
        value: String,
    },
    /// A secret name, in a `${secret_path:…}` placeholder or in a request, is
    /// not a [`ManagedSecretName`].
    #[error("unknown managed secret name: {name:?}")]
    UnknownSecretName {
        /// The rejected name.
        name: String,
    },
    /// The request carries more than [`MAX_REQUEST_SECRETS`] secrets.
    #[error("the request carries {count} secrets, more than the limit of {MAX_REQUEST_SECRETS}")]
    TooManySecrets {
        /// How many secrets the request carries.
        count: usize,
    },
    /// The request carries one secret name twice.
    #[error("the request carries the secret `{name}` more than once")]
    DuplicateSecretName {
        /// The repeated name.
        name: ManagedSecretName,
    },
    /// A secret's content is longer than [`MAX_SECRET_LEN`] bytes.
    #[error("the secret `{name}` is {len} bytes, more than the {MAX_SECRET_LEN}-byte limit")]
    SecretTooLarge {
        /// The secret's name.
        name: ManagedSecretName,
        /// The content's length in bytes.
        len: usize,
    },
    /// The text names a secret that is neither in the request nor already on
    /// the host.
    #[error("the managed config names the secret `{name}`, which is not available")]
    MissingSecret {
        /// The missing secret's name.
        name: ManagedSecretName,
    },
    /// The text names `${log_path}`, which exists only on macOS, and is being
    /// rendered for Linux.
    #[error("the managed config names `${{log_path}}`, which Linux does not provide")]
    LogPathOnLinux,
    /// A package's listen address is missing or invalid.
    #[error("the `{package}` listen address `{key}` is invalid: {fault}")]
    InvalidListenAddress {
        /// The package id.
        package: &'static str,
        /// The dotted key the address is read from.
        key: &'static str,
        /// What is wrong with it.
        fault: ListenAddressFault,
    },
    /// A component of the log label is not a DNS label.
    #[error("log label component `{field}` is not a DNS label: {value:?}")]
    InvalidLabelComponent {
        /// Which input carried the offending value.
        field: NameField,
        /// The rejected value.
        value: String,
    },
    /// The component or the instance id is not a single path segment.
    #[error("`{field}` is not a single path segment: {value:?}")]
    InvalidPathSegment {
        /// Which input carried the offending value.
        field: SegmentField,
        /// The rejected value.
        value: String,
    },
    /// The substituted table could not be serialized.
    #[error("serializing the rendered managed config failed: {0}")]
    Serialize(#[source] toml::ser::Error),
}

impl From<InvalidNameComponent> for ManagedConfigError {
    fn from(error: InvalidNameComponent) -> Self {
        Self::InvalidLabelComponent {
            field: error.field,
            value: error.value,
        }
    }
}

/// What [`ManagedConfigValues::new`] derives the substituted values from.
#[derive(Debug, Clone, Copy)]
pub struct ManagedConfigInputs<'a> {
    /// The host's layout: its target operating system and namespace. The
    /// namespace is also the log label's first component, so it must be a DNS
    /// label.
    pub layout: Layout<'a>,
    /// The component (package id), a single path segment.
    pub component: &'a str,
    /// The instance id string, as in
    /// [`RenderContext::instance_id`](crate::render::RenderContext::instance_id)
    /// (for example `001`), a single path segment.
    pub instance_id: &'a str,
    /// The service name, the log label's second component. A DNS label.
    pub service_name: &'a str,
    /// The unit-name discriminator, as in
    /// [`RenderContext::instance`](crate::render::RenderContext::instance):
    /// `None` for a singleton, otherwise a DNS label.
    pub instance: Option<&'a str>,
    /// The instance's certificate path, substituted verbatim.
    pub cert_path: &'a str,
    /// The instance's key path, substituted verbatim.
    pub key_path: &'a str,
    /// The instance's CA bundle path, substituted verbatim.
    pub ca_bundle_path: &'a str,
}

/// Everything [`render`] substitutes, derived and checked once.
///
/// It holds secret names, never secret contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedConfigValues<'a> {
    target_os: TargetOs,
    cert_path: &'a str,
    key_path: &'a str,
    ca_bundle_path: &'a str,
    label: String,
    data_dir: String,
    context_dir: String,
    secrets_dir: String,
    log_path: Option<String>,
    available_secrets: BTreeSet<ManagedSecretName>,
}

impl<'a> ManagedConfigValues<'a> {
    /// Derives the values for one instance from `inputs`, with
    /// `available_secrets` the secret names available for this apply: those in
    /// the request plus those already in the instance's `secrets/` directory.
    ///
    /// # Errors
    ///
    /// Returns [`ManagedConfigError::InvalidPathSegment`] when the component or
    /// the instance id is empty, `.` or `..`, or contains `/`, `\`, NUL or any
    /// other control character, and
    /// [`ManagedConfigError::InvalidLabelComponent`] when the namespace, the
    /// service name or the instance is not a DNS label.
    pub fn new(
        inputs: ManagedConfigInputs<'a>,
        available_secrets: impl IntoIterator<Item = ManagedSecretName>,
    ) -> Result<Self, ManagedConfigError> {
        check_segment(SegmentField::Component, inputs.component)?;
        check_segment(SegmentField::InstanceId, inputs.instance_id)?;
        let layout = inputs.layout;
        let label = unit_stem(layout.namespace(), inputs.service_name, inputs.instance)?;
        let module_path = format!(
            "{MODULES_SUBDIR}/{}/{}",
            inputs.component, inputs.instance_id
        );
        // Every `Layout` path is joined from `&str` pieces, so `display` is
        // lossless here.
        let data_dir = format!("{}/{module_path}", layout.var_dir().display());
        let context_dir = format!("{data_dir}/{CONTEXT_SUBDIR}");
        let secrets_dir = format!(
            "{}/{module_path}/{SECRETS_SUBDIR}",
            layout.etc_dir().display()
        );
        let target_os = layout.target_os();
        let log_path = match target_os {
            TargetOs::Linux => None,
            TargetOs::Macos => Some(format!(
                "{}/{label}{LOG_SUFFIX}",
                layout.log_dir().display()
            )),
        };
        Ok(Self {
            target_os,
            cert_path: inputs.cert_path,
            key_path: inputs.key_path,
            ca_bundle_path: inputs.ca_bundle_path,
            label,
            data_dir,
            context_dir,
            secrets_dir,
            log_path,
            available_secrets: available_secrets.into_iter().collect(),
        })
    }

    /// Returns the operating system the values were derived for.
    #[must_use]
    pub fn target_os(&self) -> TargetOs {
        self.target_os
    }

    /// Returns the label, `<namespace>-<service_name>` or
    /// `<namespace>-<service_name>-<instance>`.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Returns `${data_dir}`, `<var_dir>/modules/<component>/<id>`.
    #[must_use]
    pub fn data_dir(&self) -> &str {
        &self.data_dir
    }

    /// Returns `${context_dir}`, `<var_dir>/modules/<component>/<id>/context`.
    #[must_use]
    pub fn context_dir(&self) -> &str {
        &self.context_dir
    }

    /// Returns the instance's secrets directory,
    /// `<etc_dir>/modules/<component>/<id>/secrets`.
    #[must_use]
    pub fn secrets_dir(&self) -> &str {
        &self.secrets_dir
    }

    /// Returns `${secret_path:<name>}`, the secret's file under
    /// [`Self::secrets_dir`], whether or not it is available.
    #[must_use]
    pub fn secret_path(&self, name: ManagedSecretName) -> String {
        format!("{}/{}", self.secrets_dir, name.file_name())
    }

    /// Returns `${log_path}`, `<log_dir>/<label>.log`, on macOS, and `None` on
    /// Linux.
    #[must_use]
    pub fn log_path(&self) -> Option<&str> {
        self.log_path.as_deref()
    }

    /// Returns the secret names available for this apply.
    #[must_use]
    pub fn available_secrets(&self) -> &BTreeSet<ManagedSecretName> {
        &self.available_secrets
    }

    /// Returns the value `placeholder` is replaced with.
    fn resolve(&self, placeholder: Placeholder) -> Result<String, ManagedConfigError> {
        match placeholder {
            Placeholder::CertPath => Ok(self.cert_path.to_owned()),
            Placeholder::KeyPath => Ok(self.key_path.to_owned()),
            Placeholder::CaBundlePath => Ok(self.ca_bundle_path.to_owned()),
            Placeholder::DataDir => Ok(self.data_dir.clone()),
            Placeholder::ContextDir => Ok(self.context_dir.clone()),
            Placeholder::SecretPath(name) => {
                if self.available_secrets.contains(&name) {
                    Ok(self.secret_path(name))
                } else {
                    Err(ManagedConfigError::MissingSecret { name })
                }
            }
            Placeholder::LogPath => self
                .log_path
                .clone()
                .ok_or(ManagedConfigError::LogPathOnLinux),
        }
    }
}

/// One recognized placeholder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placeholder {
    CertPath,
    KeyPath,
    CaBundlePath,
    DataDir,
    ContextDir,
    SecretPath(ManagedSecretName),
    LogPath,
}

impl Placeholder {
    /// The placeholders that carry no argument, with their spellings.
    const FIXED: [(Self, &'static str); 6] = [
        (Self::CertPath, "${cert_path}"),
        (Self::KeyPath, "${key_path}"),
        (Self::CaBundlePath, "${ca_bundle_path}"),
        (Self::DataDir, "${data_dir}"),
        (Self::ContextDir, "${context_dir}"),
        (Self::LogPath, "${log_path}"),
    ];

    /// Classifies a string value: `None` when it contains no placeholder
    /// syntax, the placeholder when it is exactly one, and an error otherwise.
    fn classify(text: &str) -> Result<Option<Self>, ManagedConfigError> {
        if !text.contains(PLACEHOLDER_OPEN) {
            return Ok(None);
        }
        if let Some((placeholder, _)) = Self::FIXED
            .into_iter()
            .find(|(_, spelling)| text == *spelling)
        {
            return Ok(Some(placeholder));
        }
        if let Some(name) = text
            .strip_prefix(SECRET_PATH_OPEN)
            .and_then(|rest| rest.strip_suffix(PLACEHOLDER_CLOSE))
            .filter(|name| !name.contains(PLACEHOLDER_OPEN) && !name.contains(PLACEHOLDER_CLOSE))
        {
            return name.parse().map(|name| Some(Self::SecretPath(name)));
        }
        Err(ManagedConfigError::UnknownPlaceholder {
            value: text.to_owned(),
        })
    }
}

/// Checks the request's secrets and returns their names in request order.
///
/// Callable on its own for a secrets-only apply that carries no text.
///
/// # Errors
///
/// Returns [`ManagedConfigError::TooManySecrets`] when there are more than
/// [`MAX_REQUEST_SECRETS`], [`ManagedConfigError::UnknownSecretName`] when a
/// name is not a [`ManagedSecretName`],
/// [`ManagedConfigError::DuplicateSecretName`] when a name appears twice, and
/// [`ManagedConfigError::SecretTooLarge`] when a content exceeds
/// [`MAX_SECRET_LEN`] bytes.
pub fn check_request_secrets(
    secrets: &[RequestSecret<'_>],
) -> Result<Vec<ManagedSecretName>, ManagedConfigError> {
    if secrets.len() > MAX_REQUEST_SECRETS {
        return Err(ManagedConfigError::TooManySecrets {
            count: secrets.len(),
        });
    }
    let mut names = Vec::with_capacity(secrets.len());
    for secret in secrets {
        let name = secret.name.parse::<ManagedSecretName>()?;
        if names.contains(&name) {
            return Err(ManagedConfigError::DuplicateSecretName { name });
        }
        if secret.content.len() > MAX_SECRET_LEN {
            return Err(ManagedConfigError::SecretTooLarge {
                name,
                len: secret.content.len(),
            });
        }
        names.push(name);
    }
    Ok(names)
}

/// Checks a managed config text and the request's secrets, and returns the
/// text's [`digest`].
///
/// This is every check that needs no host: the text limits, TOML parsing, the
/// placeholder rules, that every placeholder is known (including the secret
/// name inside `${secret_path:…}`), and [`check_request_secrets`]. It does not
/// check whether a referenced secret is available, and it accepts
/// `${log_path}` whatever the host's operating system.
///
/// # Errors
///
/// Returns [`ManagedConfigError::TextTooLarge`],
/// [`ManagedConfigError::InvalidToml`],
/// [`ManagedConfigError::PlaceholderInKey`],
/// [`ManagedConfigError::UnknownPlaceholder`] or
/// [`ManagedConfigError::UnknownSecretName`] for the text, and any error of
/// [`check_request_secrets`] for the secrets.
pub fn validate(
    text: &str,
    request_secrets: &[RequestSecret<'_>],
) -> Result<String, ManagedConfigError> {
    parse_checked(text)?;
    check_request_secrets(request_secrets)?;
    Ok(digest(text))
}

/// Checks a managed config text as [`validate`] does, then substitutes its
/// placeholders with `values` and returns the substituted table serialized
/// with `toml::to_string`.
///
/// The text is checked whole before anything is substituted. Comments and
/// source formatting are discarded, and identical inputs give identical bytes.
///
/// # Errors
///
/// Returns any text error [`validate`] returns, then
/// [`ManagedConfigError::MissingSecret`] when a `${secret_path:<name>}` names
/// a secret not in [`ManagedConfigValues::available_secrets`],
/// [`ManagedConfigError::LogPathOnLinux`] when the text names `${log_path}`
/// and `values` are for Linux, and [`ManagedConfigError::Serialize`] when the
/// substituted table cannot be serialized.
pub fn render(text: &str, values: &ManagedConfigValues<'_>) -> Result<String, ManagedConfigError> {
    let mut table = parse_checked(text)?;
    walk_table(&mut table, &mut |value, placeholder| {
        *value = values.resolve(placeholder)?;
        Ok(())
    })?;
    toml::to_string(&table).map_err(ManagedConfigError::Serialize)
}

/// Returns the SHA-256 of the text's bytes as sent — before rendering, and
/// with no secret in it — as 64 lowercase hex characters.
#[must_use]
pub fn digest(text: &str) -> String {
    sha256_hex(text.as_bytes())
}

/// Returns the port a rendered config listens on, for a package whose listen
/// key this module knows.
///
/// For `siro` that is the string key `server.listen`, and for `flared` the
/// top-level string key `listen`, each a socket address such as
/// `[::]:38380`. Any other package id returns `Ok(None)` without reading
/// `rendered`.
///
/// # Errors
///
/// For `siro` and `flared`, returns [`ManagedConfigError::InvalidToml`] when
/// `rendered` is not TOML, and [`ManagedConfigError::InvalidListenAddress`]
/// when the key is missing, its value is not a string or not a socket
/// address, or its port is 0.
pub fn listen_port(package_id: &str, rendered: &str) -> Result<Option<u16>, ManagedConfigError> {
    let (package, (key, path)) = match package_id {
        SIRO_PACKAGE => (SIRO_PACKAGE, SIRO_LISTEN_KEY),
        FLARED_PACKAGE => (FLARED_PACKAGE, FLARED_LISTEN_KEY),
        _ => return Ok(None),
    };
    let fail = |fault| ManagedConfigError::InvalidListenAddress {
        package,
        key,
        fault,
    };
    let table = rendered
        .parse::<toml::Table>()
        .map_err(ManagedConfigError::InvalidToml)?;
    let Some((last, parents)) = path.split_last() else {
        return Err(fail(ListenAddressFault::Missing));
    };
    let mut current = &table;
    for parent in parents {
        current = current
            .get(*parent)
            .and_then(toml::Value::as_table)
            .ok_or_else(|| fail(ListenAddressFault::Missing))?;
    }
    let value = current
        .get(*last)
        .ok_or_else(|| fail(ListenAddressFault::Missing))?;
    let address = value
        .as_str()
        .ok_or_else(|| fail(ListenAddressFault::NotAString))?;
    let port = address
        .parse::<SocketAddr>()
        .map_err(|_| {
            fail(ListenAddressFault::Unparsable {
                value: address.to_owned(),
            })
        })?
        .port();
    if port == 0 {
        return Err(fail(ListenAddressFault::PortZero));
    }
    Ok(Some(port))
}

/// Applies the text limits, parses the text and checks every key and string
/// against the placeholder rules, returning the parsed table.
fn parse_checked(text: &str) -> Result<toml::Table, ManagedConfigError> {
    if text.len() > MAX_TEXT_LEN {
        return Err(ManagedConfigError::TextTooLarge { len: text.len() });
    }
    let mut table = text
        .parse::<toml::Table>()
        .map_err(ManagedConfigError::InvalidToml)?;
    walk_table(&mut table, &mut |_, _| Ok(()))?;
    Ok(table)
}

/// Walks every key and value of `table`, refusing a key containing `${` and
/// calling `visit` once for each string that is exactly one placeholder.
///
/// What `visit` writes is not re-scanned.
fn walk_table<F>(table: &mut toml::Table, visit: &mut F) -> Result<(), ManagedConfigError>
where
    F: FnMut(&mut String, Placeholder) -> Result<(), ManagedConfigError>,
{
    for (key, value) in table {
        if key.contains(PLACEHOLDER_OPEN) {
            return Err(ManagedConfigError::PlaceholderInKey { key: key.clone() });
        }
        walk_value(value, visit)?;
    }
    Ok(())
}

/// Walks one value for [`walk_table`].
fn walk_value<F>(value: &mut toml::Value, visit: &mut F) -> Result<(), ManagedConfigError>
where
    F: FnMut(&mut String, Placeholder) -> Result<(), ManagedConfigError>,
{
    match value {
        toml::Value::String(text) => {
            if let Some(placeholder) = Placeholder::classify(text)? {
                visit(text, placeholder)?;
            }
        }
        toml::Value::Table(table) => walk_table(table, visit)?,
        toml::Value::Array(array) => {
            for element in array {
                walk_value(element, visit)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Holds the component or the instance id to a single path segment: non-empty,
/// not `.` or `..`, and free of `/`, `\` and every control character, NUL
/// included.
fn check_segment(field: SegmentField, value: &str) -> Result<(), ManagedConfigError> {
    let valid = !value.is_empty()
        && value != "."
        && value != ".."
        && !value
            .chars()
            .any(|character| matches!(character, '/' | '\\') || character.is_control());
    if valid {
        Ok(())
    } else {
        Err(ManagedConfigError::InvalidPathSegment {
            field,
            value: value.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A predicate an expected error is matched with.
    type ErrorCheck = fn(&ManagedConfigError) -> bool;

    const NAMESPACE: &str = "clumit-security";
    const COMPONENT: &str = "siro";
    const INSTANCE_ID: &str = "001";
    const SERVICE_NAME: &str = "siro";
    const CERT: &str = "/certs/cert.pem";
    const KEY: &str = "/certs/key.pem";
    const CA: &str = "/certs/ca.pem";
    const ROLE_ID: &str = "${secret_path:openbao-role-id}";
    const SECRET_ID: &str = "${secret_path:openbao-secret-id}";
    const PLAIN_TEXT: &str = "value = 'plain'";

    fn inputs(target_os: TargetOs, instance: Option<&'static str>) -> ManagedConfigInputs<'static> {
        ManagedConfigInputs {
            layout: Layout::for_target_os(NAMESPACE, target_os),
            component: COMPONENT,
            instance_id: INSTANCE_ID,
            service_name: SERVICE_NAME,
            instance,
            cert_path: CERT,
            key_path: KEY,
            ca_bundle_path: CA,
        }
    }

    fn values(target_os: TargetOs) -> ManagedConfigValues<'static> {
        ManagedConfigValues::new(inputs(target_os, None), ManagedSecretName::ALL).unwrap()
    }

    /// Every shape a placeholder must be substituted in, as a body template
    /// with `{p}` standing for the placeholder.
    const SHAPES: &[&str] = &[
        "value = '{p}'",
        "[outer.inner]\nvalue = '{p}'",
        "inline = { nested = { value = '{p}' } }",
        "values = ['keep', '{p}']",
        "[[tables]]\nvalue = 'keep'\n[[tables]]\nvalue = '{p}'",
    ];

    fn assert_renders_everywhere(placeholder: &str, expected: &str, values: &ManagedConfigValues) {
        for shape in SHAPES {
            let body = shape.replace("{p}", placeholder);
            let want = shape
                .replace("{p}", expected)
                .parse::<toml::Table>()
                .unwrap();
            let output = render(&body, values).unwrap();
            assert_eq!(output, toml::to_string(&want).unwrap(), "body: {body}");
            validate(&body, &[]).unwrap();
        }
    }

    #[test]
    fn substitutes_every_placeholder_in_every_shape_on_macos() {
        let values = values(TargetOs::Macos);
        for (placeholder, expected) in [
            ("${cert_path}", CERT),
            ("${key_path}", KEY),
            ("${ca_bundle_path}", CA),
            (
                "${data_dir}",
                "/private/var/lib/clumit-security/modules/siro/001",
            ),
            (
                "${context_dir}",
                "/private/var/lib/clumit-security/modules/siro/001/context",
            ),
            (
                ROLE_ID,
                "/private/etc/clumit-security/modules/siro/001/secrets/openbao-role-id",
            ),
            (
                SECRET_ID,
                "/private/etc/clumit-security/modules/siro/001/secrets/openbao-secret-id",
            ),
            (
                "${log_path}",
                "/private/var/log/clumit-security/clumit-security-siro.log",
            ),
        ] {
            assert_renders_everywhere(placeholder, expected, &values);
        }
    }

    #[test]
    fn substitutes_every_placeholder_in_every_shape_on_linux() {
        let values = values(TargetOs::Linux);
        for (placeholder, expected) in [
            ("${cert_path}", CERT),
            ("${key_path}", KEY),
            ("${ca_bundle_path}", CA),
            ("${data_dir}", "/var/lib/clumit-security/modules/siro/001"),
            (
                "${context_dir}",
                "/var/lib/clumit-security/modules/siro/001/context",
            ),
            (
                ROLE_ID,
                "/etc/clumit-security/modules/siro/001/secrets/openbao-role-id",
            ),
            (
                SECRET_ID,
                "/etc/clumit-security/modules/siro/001/secrets/openbao-secret-id",
            ),
        ] {
            assert_renders_everywhere(placeholder, expected, &values);
        }
    }

    #[test]
    fn renders_a_whole_document_and_passes_other_values_through() {
        const BODY: &str = r#"
# Comments are not emitted.
cert = "${cert_path}"
text = "unchanged"
dollar = "$data_dir"
braces = "{data_dir}"
integer = 42
float = 1.25
boolean = true
datetime = 2026-10-05T01:02:03Z

[server]
listen = "[::]:38380"
data = "${data_dir}"

[[openbao]]
role = "${secret_path:openbao-role-id}"
secret = "${secret_path:openbao-secret-id}"
"#;
        const EXPECTED: &str = r#"
cert = "/certs/cert.pem"
text = "unchanged"
dollar = "$data_dir"
braces = "{data_dir}"
integer = 42
float = 1.25
boolean = true
datetime = 2026-10-05T01:02:03Z

[server]
listen = "[::]:38380"
data = "/var/lib/clumit-security/modules/siro/001"

[[openbao]]
role = "/etc/clumit-security/modules/siro/001/secrets/openbao-role-id"
secret = "/etc/clumit-security/modules/siro/001/secrets/openbao-secret-id"
"#;
        let expected = EXPECTED.parse::<toml::Table>().unwrap();
        assert_eq!(
            render(BODY, &values(TargetOs::Linux)).unwrap(),
            toml::to_string(&expected).unwrap()
        );
    }

    #[test]
    fn log_path_uses_the_singleton_and_instanced_labels_on_macos() {
        let singleton = values(TargetOs::Macos);
        assert_eq!(singleton.label(), "clumit-security-siro");
        assert_renders_everywhere(
            "${log_path}",
            "/private/var/log/clumit-security/clumit-security-siro.log",
            &singleton,
        );
        let instanced =
            ManagedConfigValues::new(inputs(TargetOs::Macos, Some("2")), ManagedSecretName::ALL)
                .unwrap();
        assert_eq!(instanced.label(), "clumit-security-siro-2");
        assert_renders_everywhere(
            "${log_path}",
            "/private/var/log/clumit-security/clumit-security-siro-2.log",
            &instanced,
        );
    }

    #[test]
    fn log_path_is_refused_on_linux_and_accepted_by_validate() {
        let linux = values(TargetOs::Linux);
        assert_eq!(linux.log_path(), None);
        for shape in SHAPES {
            let body = shape.replace("{p}", "${log_path}");
            assert!(matches!(
                render(&body, &linux),
                Err(ManagedConfigError::LogPathOnLinux)
            ));
            validate(&body, &[]).unwrap();
        }
    }

    #[test]
    fn label_matches_the_unit_name() {
        use crate::manifest::ArtifactKind;
        use crate::render::{RenderContext, render_restart_watch};

        for instance in [None, Some("2")] {
            let context = RenderContext {
                artifact_path: "/a",
                config_path: "/c",
                data_dir: "/d",
                instance_id: INSTANCE_ID,
                hostname: "h",
                domain: "d",
                cert_path: CERT,
                key_path: KEY,
                ca_bundle_path: CA,
                manager_endpoint: None,
                service_account: None,
                privilege_profile: None,
                namespace: NAMESPACE,
                service_name: SERVICE_NAME,
                instance,
                component: COMPONENT,
                kind: ArtifactKind::NativeBinary,
            };
            let values = ManagedConfigValues::new(inputs(TargetOs::Macos, instance), []).unwrap();
            assert_eq!(
                render_restart_watch(&context).unwrap().path.file_name,
                format!("{}-cert-restart.path", values.label())
            );
        }
    }

    #[test]
    fn refuses_label_components_that_are_not_dns_labels() {
        const TOO_LONG: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        for bad in [
            "",
            "Upper",
            "under_score",
            "-lead",
            "trail-",
            "a.b",
            "a/b",
            TOO_LONG,
        ] {
            let mut namespace = inputs(TargetOs::Macos, None);
            namespace.layout = Layout::for_target_os(bad, TargetOs::Macos);
            let service = ManagedConfigInputs {
                service_name: bad,
                ..inputs(TargetOs::Linux, None)
            };
            let instance = inputs(TargetOs::Linux, Some(bad));
            for (candidate, field) in [
                (namespace, NameField::Namespace),
                (service, NameField::ServiceName),
                (instance, NameField::Instance),
            ] {
                assert!(
                    matches!(
                        ManagedConfigValues::new(candidate, []),
                        Err(ManagedConfigError::InvalidLabelComponent { field: found, value })
                            if found == field && value == bad
                    ),
                    "{field}: {bad:?}"
                );
            }
        }
    }

    #[test]
    fn refuses_component_and_instance_id_that_are_not_one_segment() {
        for bad in [
            "", ".", "..", "a/b", "/a", "a\\b", "a\0b", "a\nb", "a\tb", "a\u{7f}b", "a\u{85}b",
        ] {
            for (candidate, field) in [
                (
                    ManagedConfigInputs {
                        component: bad,
                        ..inputs(TargetOs::Linux, None)
                    },
                    SegmentField::Component,
                ),
                (
                    ManagedConfigInputs {
                        instance_id: bad,
                        ..inputs(TargetOs::Macos, None)
                    },
                    SegmentField::InstanceId,
                ),
            ] {
                assert!(
                    matches!(
                        ManagedConfigValues::new(candidate, []),
                        Err(ManagedConfigError::InvalidPathSegment { field: found, value })
                            if found == field && value == bad
                    ),
                    "{field}: {bad:?}"
                );
            }
        }
        for good in ["...", "a.b", "001", "siro-2", "한글"] {
            ManagedConfigValues::new(
                ManagedConfigInputs {
                    component: good,
                    instance_id: good,
                    ..inputs(TargetOs::Linux, None)
                },
                [],
            )
            .unwrap();
        }
    }

    #[test]
    fn refuses_bad_placeholders_in_validate_and_render() {
        let cases: &[(&str, ErrorCheck)] = &[
            (
                "value = 'x${data_dir}'",
                |error| matches!(error, ManagedConfigError::UnknownPlaceholder { value } if value == "x${data_dir}"),
            ),
            ("value = '${data_dir}/x'", |error| {
                matches!(error, ManagedConfigError::UnknownPlaceholder { .. })
            }),
            (
                "'${data_dir}' = 1",
                |error| matches!(error, ManagedConfigError::PlaceholderInKey { key } if key == "${data_dir}"),
            ),
            (
                "[nested.'a${b']\nvalue = 1",
                |error| matches!(error, ManagedConfigError::PlaceholderInKey { key } if key == "a${b"),
            ),
            ("inline = { 'k${' = 1 }", |error| {
                matches!(error, ManagedConfigError::PlaceholderInKey { .. })
            }),
            ("value = '${unknown}'", |error| {
                matches!(error, ManagedConfigError::UnknownPlaceholder { .. })
            }),
            ("value = '${DATA_DIR}'", |error| {
                matches!(error, ManagedConfigError::UnknownPlaceholder { .. })
            }),
            ("value = '${manager_address}'", |error| {
                matches!(error, ManagedConfigError::UnknownPlaceholder { .. })
            }),
            ("value = '${}'", |error| {
                matches!(error, ManagedConfigError::UnknownPlaceholder { .. })
            }),
            ("value = '${'", |error| {
                matches!(error, ManagedConfigError::UnknownPlaceholder { .. })
            }),
            (
                "value = '${secret_path:unknown}'",
                |error| matches!(error, ManagedConfigError::UnknownSecretName { name } if name == "unknown"),
            ),
            (
                "value = '${secret_path:}'",
                |error| matches!(error, ManagedConfigError::UnknownSecretName { name } if name.is_empty()),
            ),
            ("value = '${secret_path:OPENBAO-ROLE-ID}'", |error| {
                matches!(error, ManagedConfigError::UnknownSecretName { .. })
            }),
            ("value = 'x${secret_path:openbao-role-id}'", |error| {
                matches!(error, ManagedConfigError::UnknownPlaceholder { .. })
            }),
            ("value = '${secret_path:${data_dir}}'", |error| {
                matches!(error, ManagedConfigError::UnknownPlaceholder { .. })
            }),
            ("values = ['ok', '${unknown}']", |error| {
                matches!(error, ManagedConfigError::UnknownPlaceholder { .. })
            }),
            ("[[tables]]\nvalue = '${unknown}'", |error| {
                matches!(error, ManagedConfigError::UnknownPlaceholder { .. })
            }),
        ];
        for (body, expected) in cases {
            let error = validate(body, &[]).unwrap_err();
            assert!(expected(&error), "validate {body}: {error:?}");
            for os in [TargetOs::Linux, TargetOs::Macos] {
                let error = render(body, &values(os)).unwrap_err();
                assert!(expected(&error), "render {body}: {error:?}");
            }
        }
    }

    #[test]
    fn render_checks_the_whole_text_before_substituting() {
        // The missing secret comes first in iteration order, yet the unknown
        // placeholder later in the text is what is reported.
        const BODY: &str = "a = '${secret_path:openbao-role-id}'\nz = '${unknown}'";
        let values = ManagedConfigValues::new(inputs(TargetOs::Linux, None), []).unwrap();
        assert!(matches!(
            render(BODY, &values),
            Err(ManagedConfigError::UnknownPlaceholder { .. })
        ));
    }

    fn padded(len: usize) -> String {
        let fill = len - "a = ''".len();
        format!("a = '{}'", "x".repeat(fill))
    }

    #[test]
    fn text_size_boundary() {
        let largest = padded(MAX_TEXT_LEN);
        assert_eq!(largest.len(), 65_536);
        validate(&largest, &[]).unwrap();
        render(&largest, &values(TargetOs::Linux)).unwrap();
        let too_large = padded(MAX_TEXT_LEN + 1);
        assert_eq!(too_large.len(), 65_537);
        assert!(matches!(
            validate(&too_large, &[]),
            Err(ManagedConfigError::TextTooLarge { len: 65_537 })
        ));
        assert!(matches!(
            render(&too_large, &values(TargetOs::Linux)),
            Err(ManagedConfigError::TextTooLarge { len: 65_537 })
        ));
    }

    #[test]
    fn refuses_text_that_is_not_toml() {
        for body in ["value = [", "not TOML", "a = 1\na = 2"] {
            assert!(matches!(
                validate(body, &[]),
                Err(ManagedConfigError::InvalidToml(_))
            ));
            assert!(matches!(
                render(body, &values(TargetOs::Macos)),
                Err(ManagedConfigError::InvalidToml(_))
            ));
        }
        validate("", &[]).unwrap();
    }

    const SECRET_CONTENT: u8 = b'S';

    fn assert_secrets_refused(secrets: &[RequestSecret<'_>], expected: ErrorCheck) {
        let error = check_request_secrets(secrets).unwrap_err();
        assert!(expected(&error), "{error:?}");
        let error = validate(PLAIN_TEXT, secrets).unwrap_err();
        assert!(expected(&error), "{error:?}");
        let content = String::from(char::from(SECRET_CONTENT)).repeat(8);
        assert!(!error.to_string().contains(&content));
        assert!(!format!("{error:?}").contains(&content));
    }

    #[test]
    fn request_secret_checks() {
        let full = vec![SECRET_CONTENT; MAX_SECRET_LEN];
        let over = vec![SECRET_CONTENT; MAX_SECRET_LEN + 1];
        let role = |content| RequestSecret {
            name: "openbao-role-id",
            content,
        };
        let secret = |content| RequestSecret {
            name: "openbao-secret-id",
            content,
        };

        assert_secrets_refused(
            &[RequestSecret {
                name: "unknown",
                content: b"x",
            }],
            |error| matches!(error, ManagedConfigError::UnknownSecretName { name } if name == "unknown"),
        );
        assert_secrets_refused(&[role(b"x"); 5], |error| {
            matches!(error, ManagedConfigError::TooManySecrets { count: 5 })
        });
        // Four is within the count limit, so the duplicate is what is refused.
        assert_secrets_refused(
            &[role(b"x"), secret(b"x"), role(b"x"), secret(b"x")],
            |error| {
                matches!(
                    error,
                    ManagedConfigError::DuplicateSecretName {
                        name: ManagedSecretName::OpenbaoRoleId
                    }
                )
            },
        );
        assert_secrets_refused(&[secret(b"x"), secret(b"y")], |error| {
            matches!(
                error,
                ManagedConfigError::DuplicateSecretName {
                    name: ManagedSecretName::OpenbaoSecretId
                }
            )
        });
        assert_secrets_refused(&[role(&full), secret(&over)], |error| {
            matches!(
                error,
                ManagedConfigError::SecretTooLarge {
                    name: ManagedSecretName::OpenbaoSecretId,
                    len: 8_193
                }
            )
        });

        let accepted = [role(&full), secret(&full)];
        assert_eq!(
            check_request_secrets(&accepted).unwrap(),
            [
                ManagedSecretName::OpenbaoRoleId,
                ManagedSecretName::OpenbaoSecretId
            ]
        );
        assert_eq!(validate(PLAIN_TEXT, &accepted).unwrap(), digest(PLAIN_TEXT));
        assert_eq!(check_request_secrets(&[]).unwrap(), []);
    }

    #[test]
    fn request_secret_debug_redacts_the_content() {
        let secret = RequestSecret {
            name: "openbao-secret-id",
            content: b"top-secret-content",
        };
        let debug = format!("{secret:?}");
        assert!(debug.contains("openbao-secret-id"));
        assert!(!debug.contains("top-secret-content"));
    }

    #[test]
    fn missing_secret_depends_on_the_available_set() {
        let body = format!("role = '{ROLE_ID}'");
        validate(&body, &[]).unwrap();
        for os in [TargetOs::Linux, TargetOs::Macos] {
            for available in [&[][..], &[ManagedSecretName::OpenbaoSecretId][..]] {
                let values =
                    ManagedConfigValues::new(inputs(os, None), available.iter().copied()).unwrap();
                assert!(matches!(
                    render(&body, &values),
                    Err(ManagedConfigError::MissingSecret {
                        name: ManagedSecretName::OpenbaoRoleId
                    })
                ));
            }
            let values =
                ManagedConfigValues::new(inputs(os, None), [ManagedSecretName::OpenbaoRoleId])
                    .unwrap();
            let rendered = render(&body, &values).unwrap();
            assert_eq!(
                rendered.parse::<toml::Table>().unwrap()["role"].as_str(),
                Some(
                    values
                        .secret_path(ManagedSecretName::OpenbaoRoleId)
                        .as_str()
                )
            );
        }
    }

    #[test]
    fn secret_names_parse_print_and_report_restart() {
        for (name, spelling, restart) in [
            (ManagedSecretName::OpenbaoRoleId, "openbao-role-id", true),
            (
                ManagedSecretName::OpenbaoSecretId,
                "openbao-secret-id",
                false,
            ),
        ] {
            assert_eq!(spelling.parse::<ManagedSecretName>().unwrap(), name);
            assert_eq!(name.as_str(), spelling);
            assert_eq!(name.to_string(), spelling);
            assert_eq!(name.file_name(), spelling);
            assert_eq!(name.requires_restart(), restart);
        }
        for other in [
            "",
            "openbao",
            "OPENBAO-ROLE-ID",
            "openbao_role_id",
            " openbao-role-id",
        ] {
            assert!(matches!(
                other.parse::<ManagedSecretName>(),
                Err(ManagedConfigError::UnknownSecretName { name }) if name == other
            ));
        }
    }

    #[test]
    fn substituted_values_are_not_rescanned() {
        let values = ManagedConfigValues::new(
            ManagedConfigInputs {
                cert_path: "${data_dir}",
                key_path: ROLE_ID,
                ..inputs(TargetOs::Linux, None)
            },
            [],
        )
        .unwrap();
        let rendered = render("cert = '${cert_path}'\nkey = '${key_path}'", &values)
            .unwrap()
            .parse::<toml::Table>()
            .unwrap();
        assert_eq!(rendered["cert"].as_str(), Some("${data_dir}"));
        assert_eq!(rendered["key"].as_str(), Some(ROLE_ID));
    }

    #[test]
    fn rendering_is_deterministic() {
        const BODY: &str = "z = '${data_dir}'\na = '${cert_path}'\n[nested]\nlog = '${log_path}'";
        let values = values(TargetOs::Macos);
        assert_eq!(
            render(BODY, &values).unwrap(),
            render(BODY, &values).unwrap()
        );
    }

    #[test]
    fn digest_is_the_lowercase_hex_sha256_of_the_text() {
        assert_eq!(
            digest(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let text = "[server]\nlisten = '[::]:38380'\nrole = '${secret_path:openbao-role-id}'";
        let value = digest(text);
        assert_eq!(value.len(), 64);
        assert!(
            value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        assert_eq!(digest(text), value);
        assert_eq!(validate(text, &[]).unwrap(), value);
        let role = [RequestSecret {
            name: "openbao-role-id",
            content: b"one",
        }];
        let other_role = [RequestSecret {
            name: "openbao-role-id",
            content: b"two",
        }];
        assert_eq!(validate(text, &role).unwrap(), value);
        assert_eq!(validate(text, &other_role).unwrap(), value);

        let mut changed = text.as_bytes().to_vec();
        changed[text.len() - 2] = b'e';
        let changed = String::from_utf8(changed).unwrap();
        assert_ne!(changed, text);
        assert_ne!(digest(&changed), value);
    }

    #[test]
    fn listen_port_reads_each_package_key() {
        for (package, body, port) in [
            ("siro", "[server]\nlisten = '0.0.0.0:38380'", 38_380),
            ("siro", "[server]\nlisten = '[::]:38381'", 38_381),
            ("siro", "server = { listen = '[::1]:443' }", 443),
            ("flared", "listen = '127.0.0.1:5053'", 5_053),
            ("flared", "listen = '[::]:5054'", 5_054),
        ] {
            assert_eq!(listen_port(package, body).unwrap(), Some(port), "{body}");
        }
        for package in ["other", "", "Siro", "FLARED"] {
            assert_eq!(listen_port(package, "listen = '[::]:1'").unwrap(), None);
            assert_eq!(listen_port(package, "not TOML").unwrap(), None);
        }
    }

    #[test]
    fn listen_port_refuses_each_bad_address() {
        let missing = |error: &ManagedConfigError| {
            matches!(
                error,
                ManagedConfigError::InvalidListenAddress {
                    fault: ListenAddressFault::Missing,
                    ..
                }
            )
        };
        let not_a_string = |error: &ManagedConfigError| {
            matches!(
                error,
                ManagedConfigError::InvalidListenAddress {
                    fault: ListenAddressFault::NotAString,
                    ..
                }
            )
        };
        let unparsable = |error: &ManagedConfigError| {
            matches!(
                error,
                ManagedConfigError::InvalidListenAddress {
                    fault: ListenAddressFault::Unparsable { .. },
                    ..
                }
            )
        };
        let port_zero = |error: &ManagedConfigError| {
            matches!(
                error,
                ManagedConfigError::InvalidListenAddress {
                    fault: ListenAddressFault::PortZero,
                    ..
                }
            )
        };
        let cases: &[(&str, &str, ErrorCheck)] = &[
            ("siro", "", missing),
            ("siro", "listen = '[::]:38380'", missing),
            ("siro", "server = '[::]:38380'", missing),
            ("siro", "[server]\nother = 1", missing),
            ("siro", "[server]\nlisten = 38380", not_a_string),
            ("siro", "[server]\nlisten = 'localhost:38380'", unparsable),
            ("siro", "[server]\nlisten = '38380'", unparsable),
            ("siro", "[server]\nlisten = '[::]'", unparsable),
            ("siro", "[server]\nlisten = '[::]:0'", port_zero),
            ("flared", "", missing),
            ("flared", "[server]\nlisten = '[::]:5053'", missing),
            ("flared", "listen = ['[::]:5053']", not_a_string),
            ("flared", "listen = '::1:5053'", unparsable),
            ("flared", "listen = '127.0.0.1:70000'", unparsable),
            ("flared", "listen = '0.0.0.0:0'", port_zero),
        ];
        for (package, body, expected) in cases {
            let error = listen_port(package, body).unwrap_err();
            assert!(expected(&error), "{package} {body}: {error:?}");
        }
        assert!(matches!(
            listen_port("siro", "not TOML"),
            Err(ManagedConfigError::InvalidToml(_))
        ));
        let error = listen_port("siro", "[server]\nlisten = 1").unwrap_err();
        assert_eq!(
            error.to_string(),
            "the `siro` listen address `server.listen` is invalid: the value is not a string"
        );
    }
}
