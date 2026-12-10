//! The generic renderer that turns a declared [`ModuleSpec`] into systemd unit
//! text or a launchd plist, and the placement check that says whether the
//! artifact belongs on this host at all.
//!
//! Everything here is parameterized by spec data plus a [`RenderContext`], and
//! nothing in it names a product: there is no component catalogue, no product
//! manifest and no package-id registry in any signature, because a consumer
//! installs modules on hosts where no catalogue exists. Catalogue-dependent
//! checks — that a package id is registered, that a service keyword matches its
//! recipe — belong to release tooling on a machine that has the recipe, not to
//! the install path.
//!
//! The renderer **renders**; it does not decide when to render. Choosing
//! between a declared spec and a caller's own per-component renderer, resolving
//! each context value from an install's layout, writing the file and reloading
//! the service manager are all caller concerns.
//!
//! Two properties are worth stating because they are deliberate rather than
//! incidental:
//!
//! - The whole [`ModuleSpec`] is re-checked by
//!   [`crate::module_spec::validate_for_os`] on every call, because this is the
//!   last step before a root-executed service template reaches disk. The
//!   registration template is therefore *validated* here and *read* nowhere
//!   here: no field of it influences a
//!   rendered byte, the unit file name, or the placement decision.
//! - For [`render_unit`], a spec that declares no unit is a valid input. The
//!   kind-conditional unit rule has exactly one owner — the validator — so a
//!   caller never has to inspect [`ArtifactKind`] before calling.

use crate::executor::ServiceAccount;
use crate::layout::Layout;
use crate::manifest::{ArtifactKind, TargetOs};
use crate::module_spec::{
    Arg, Capability, MemlockLimit, ModuleSpec, ModuleSpecError, PlacementClass,
    PrivilegeProfileName, RenderVar, RunAs, SupplementaryGroup, SystemdTarget, UnitTemplate,
    is_dns_label, validate, validate_for_os,
};
use crate::systemd::{self, UnitValue, is_representable};

/// Suffix of a service unit's file name.
const SERVICE_SUFFIX: &str = ".service";

/// Suffix of a path unit's file name.
const PATH_SUFFIX: &str = ".path";

/// What a restart watch unit's file name adds to its main unit's stem.
const RESTART_WATCH_INFIX: &str = "-cert-restart";

/// The `systemctl` a restart watch service runs.
const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// Operator-facing reason a [`PlacementClass::CoreHosts`] artifact is refused.
const CORE_HOSTS_REASON: &str = "this host is not assigned the artifact's component";

/// Operator-facing reason a [`PlacementClass::ModuleHosts`] artifact is
/// refused.
const MODULE_HOSTS_REASON: &str = "this host carries no distributed modules";

/// Everything the renderer needs, resolved by the caller.
///
/// The context is **total**: there is one field per host-resolved
/// [`RenderVar`] variant, so resolving a variable is a field access that cannot
/// miss — no map lookup and no empty-string fallback.
/// [`RenderVar::MainPid`] is the one variant with no field, because it is
/// systemd's own expansion rather than a value anybody resolves.
///
/// One of those fields is an `Option`, because its value is genuinely absent
/// for some modules rather than empty: [`Self::manager_endpoint`], which a
/// caller with no such peer supplies as `None`. Absence is not a fallback — a
/// template naming that variable against a `None` field is
/// [`RenderError::UnresolvedVariable`], never a default, an empty string or a
/// placeholder.
#[derive(Debug, Clone, Copy)]
pub struct RenderContext<'a> {
    /// Installed path of the artifact itself ([`RenderVar::ArtifactPath`]).
    pub artifact_path: &'a str,
    /// Path of the module's configuration file ([`RenderVar::ConfigPath`]).
    pub config_path: &'a str,
    /// Path of the module's data directory ([`RenderVar::DataDir`]).
    pub data_dir: &'a str,
    /// The per-instance id ([`RenderVar::InstanceId`]).
    ///
    /// Always supplied, including for a singleton, because config paths and
    /// data directories are instance-scoped for every component. It is an
    /// opaque already-formatted string: the renderer never pads it, parses it,
    /// or derives it from [`Self::instance`].
    pub instance_id: &'a str,
    /// The host label the module is placed on ([`RenderVar::Hostname`]).
    pub hostname: &'a str,
    /// The internal-mTLS domain ([`RenderVar::Domain`]).
    pub domain: &'a str,
    /// Path of the module's issued certificate ([`RenderVar::CertPath`]).
    pub cert_path: &'a str,
    /// Path of the module's issued private key ([`RenderVar::KeyPath`]).
    pub key_path: &'a str,
    /// Path of the CA bundle the module trusts
    /// ([`RenderVar::CaBundlePath`]).
    pub ca_bundle_path: &'a str,
    /// The endpoint of the manager this module is pointed at
    /// ([`RenderVar::ManagerEndpoint`]), or `None` for a module with no such
    /// peer.
    ///
    /// An `Option` for the same reason [`Self::service_account`] is: the value
    /// is genuinely absent for a module that takes no manager argument, and a
    /// caller in that position says so rather than supplying a placeholder
    /// string that would render. A template that never names the variable
    /// needs no value.
    ///
    /// Composing the value — the peer's certificate identity, its numeric
    /// address and its port — is the caller's, whose contract
    /// [`RenderVar::ManagerEndpoint`] states. The renderer substitutes it and
    /// parses nothing.
    pub manager_endpoint: Option<&'a str>,
    /// The account a unit that does not declare [`UnitTemplate::run_as`] runs
    /// as, or `None` for a root-run unit.
    ///
    /// For such a unit, `Some` emits `User=<account>`; `None` emits no `User=`
    /// line at all, which is how a root-run unit is expressed. A unit that
    /// declares `run_as` renders no `User=` line whatever is supplied here.
    /// A unit that declares [`UnitTemplate::supplementary_groups`] needs
    /// `Some`, and refuses to render without one.
    /// This is a [`ServiceAccount`] rather than a string precisely so an
    /// account name read from operator input or off the host cannot become the
    /// identity a service runs as.
    ///
    /// A unit rendered with a selected [`Self::privilege_profile`] follows the
    /// profile's
    /// [`PrivilegeProfile::run_as`](crate::module_spec::PrivilegeProfile::run_as)
    /// instead of the template's, and a selected profile that does not run as
    /// root needs `Some`. A launchd template without `run_as` always needs
    /// `Some`, and emits both `UserName` and `GroupName` from that account.
    pub service_account: Option<ServiceAccount>,
    /// The privilege profile the caller selected for this instance, or `None`
    /// for a template without [`UnitTemplate::privilege_profiles`].
    ///
    /// A template declaring profiles renders only with one of them selected
    /// here; there is no default, so `None` against such a template is
    /// [`RenderError::MissingPrivilegeProfile`]. A selection against a
    /// template declaring none is [`RenderError::UnexpectedPrivilegeProfile`].
    /// A launchd template always refuses a selected profile.
    pub privilege_profile: Option<PrivilegeProfileName>,
    /// Unit-file-name prefix. A DNS label.
    pub namespace: &'a str,
    /// Unit-file-name service keyword. A DNS label.
    ///
    /// Deliberately taken from the context and never from
    /// [`crate::module_spec::RegistrationTemplate::service_name`], even though
    /// the two normally agree: the duplication is what makes "the renderer
    /// does not reach into the registration template" a property rather than a
    /// convention.
    pub service_name: &'a str,
    /// The file-name discriminator only: `Some` for a many-per-host component
    /// and `None` for a singleton, which selects the un-suffixed unit name.
    ///
    /// This is **not** [`Self::instance_id`], which is always supplied and
    /// always resolves. Neither is derived from the other.
    pub instance: Option<&'a str>,
    /// The enclosing artifact's component, for
    /// [`crate::module_spec::validate`] only. Nothing is looked up with it and
    /// it reaches no rendered byte.
    pub component: &'a str,
    /// The enclosing artifact's kind, for [`crate::module_spec::validate`]
    /// only. Nothing is looked up with it and it reaches no rendered byte.
    pub kind: ArtifactKind,
}

/// A rendered systemd unit: its text and the file name it is written under.
///
/// This crate produces both and writes neither.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedUnit {
    /// The unit file's name: `<namespace>-<service_name>.service` or
    /// `<namespace>-<service_name>-<instance>.service` from [`render_unit`],
    /// and that name's stem with `-cert-restart.path` or
    /// `-cert-restart.service` from [`render_restart_watch`].
    pub file_name: String,
    /// The unit file's whole text, trailing newline included.
    pub text: String,
}

/// A rendered launchd plist, with its label and file name; no file is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedPlist {
    /// The shared service-name stem, without a file extension.
    pub label: String,
    /// `<label>.plist`.
    pub file_name: String,
    /// The complete XML text, with exactly one trailing newline.
    pub text: String,
}

/// The pair of root-run units that restart a module's main unit when its
/// certificate, key or CA bundle changes, rendered by
/// [`render_restart_watch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartWatchUnits {
    /// The `.path` unit watching the three files.
    pub path: RenderedUnit,
    /// The oneshot `.service` unit the `.path` unit starts, which restarts
    /// the main unit if it is running.
    pub service: RenderedUnit,
}

/// Which context field a rejected unit-file-name component came from.
///
/// [`crate::managed_config`] reports the same three components of the log
/// label it derives from that name, through
/// [`ManagedConfigInputs`](crate::managed_config::ManagedConfigInputs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameField {
    /// [`RenderContext::namespace`].
    Namespace,
    /// [`RenderContext::service_name`].
    ServiceName,
    /// [`RenderContext::instance`].
    Instance,
}

impl NameField {
    /// Returns the context field's name as it appears in an error message.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Namespace => "namespace",
            Self::ServiceName => "service_name",
            Self::Instance => "instance",
        }
    }
}

impl std::fmt::Display for NameField {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The caller's resolved placement facts for the host being rendered for.
///
/// Two independent booleans rather than one host class, which is what makes
/// co-location structural: a single-host topology sets both, and each
/// [`PlacementClass`] reads its own fact and ignores the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacementFacts {
    /// Whether the caller's placement assigns **this artifact's component** to
    /// this host.
    pub component_assigned: bool,
    /// Whether the caller's placement carries **distributed modules** on this
    /// host.
    pub carries_modules: bool,
}

/// Errors raised while rendering a service template or checking placement.
#[derive(Debug, thiserror::Error)]
pub enum RenderError {
    /// The declared spec did not pass [`crate::module_spec::validate_for_os`]. It is
    /// re-checked here because this is the last step before a root-executed
    /// service definition reaches disk.
    #[error("the declared module spec is invalid: {0}")]
    InvalidSpec(#[from] ModuleSpecError),
    /// A host-resolved variable value cannot appear in a unit file or plist, or, for a
    /// path [`render_restart_watch`] watches, cannot appear unchanged in its
    /// `PathChanged=` line. Package literals were checked when the manifest
    /// was read; a hostname, a domain or a configured path is host input and
    /// reaches the same root-executed line.
    #[error("the resolved `{var:?}` value is not representable in a unit file: {value:?}")]
    UnrepresentableValue {
        /// The variable whose resolved value was rejected.
        var: RenderVar,
        /// The rejected value.
        value: String,
    },
    /// The template names a variable the context supplies no value for. Only
    /// an optional context field can reach this, and the refusal is the whole
    /// answer: the resolved value reaches a root-executed `ExecStart=` and
    /// decides which peer a module trusts, so there is no default, no empty
    /// string and no placeholder to fall back to.
    #[error("the template names `{var:?}`, for which this context supplies no value")]
    UnresolvedVariable {
        /// The variable the context left unresolved.
        var: RenderVar,
    },
    /// A component of the unit file name is not a DNS label. That name becomes
    /// the path of a root-executed unit file, so the shape is enforced before
    /// anything is produced.
    #[error("unit file name component `{field}` is not a DNS label: {value:?}")]
    InvalidNameComponent {
        /// Which context field carried the offending value.
        field: NameField,
        /// The rejected value.
        value: String,
    },
    /// The unit declares [`UnitTemplate::supplementary_groups`] and renders no
    /// `User=` line for them to qualify, because the context supplies no
    /// [`RenderContext::service_account`].
    #[error("the unit declares supplementary groups yet renders no `User=` line")]
    SupplementaryGroupsWithoutUser,
    /// The template declares [`UnitTemplate::privilege_profiles`] and the
    /// context selects none in [`RenderContext::privilege_profile`]. There is
    /// no default profile to fall back to.
    #[error("the unit declares privilege profiles and the context selects none")]
    MissingPrivilegeProfile,
    /// The context selects a privilege profile the template does not declare.
    #[error(
        "the context selects the privilege profile `{profile:?}`, which the unit does not declare"
    )]
    UndeclaredPrivilegeProfile {
        /// The selected profile.
        profile: PrivilegeProfileName,
    },
    /// The context selects a privilege profile for a template that declares
    /// none.
    #[error(
        "the context selects the privilege profile `{profile:?}` for a unit that declares no privilege profiles"
    )]
    UnexpectedPrivilegeProfile {
        /// The selected profile.
        profile: PrivilegeProfileName,
    },
    /// The selected privilege profile does not run as root and the context
    /// supplies no [`RenderContext::service_account`], so the unit would
    /// render no `User=` line and run as root with only a bounding set.
    #[error(
        "the selected privilege profile `{profile:?}` does not run as root yet renders no `User=` line"
    )]
    PrivilegeProfileWithoutUser {
        /// The selected profile.
        profile: PrivilegeProfileName,
    },
    /// A launchd template without `run_as` requires an explicit service account.
    #[error("the launchd template requires a service account when `run_as` is absent")]
    MissingServiceAccount,
    /// A plist string contains a Unicode control character.
    #[error("a plist string contains a control character: {0:?}")]
    UnrepresentablePlistValue(String),
    /// The declared placement class does not hold on this host.
    #[error("a `{class:?}` artifact does not belong on this host: {reason}")]
    PlacementRefused {
        /// The class the package declared.
        class: PlacementClass,
        /// An operator-facing reason naming the fact that was clear.
        reason: &'static str,
    },
}

/// Renders a macOS native binary's launchd template as fixed-byte XML.
///
/// Keys use the canonical launchd order, tabs indent each nesting level, and
/// each line ends with a newline. Environment entries retain declared order.
/// The label uses the same stem as systemd units and managed-config log paths.
/// `RunAtLoad` and `KeepAlive` are always true. No additional keys are emitted.
///
/// # Errors
///
/// Returns [`RenderError::InvalidSpec`] for an invalid macOS spec, including a
/// missing launchd template; [`RenderError::UnexpectedPrivilegeProfile`] for a
/// selected profile; and [`RenderError::MissingServiceAccount`] when `run_as`
/// is absent and no account was supplied. Invalid name components, unresolved
/// variables, and resolved values containing control characters or empty
/// strings return the same errors as [`render_unit`]. Other plist strings
/// containing control characters return [`RenderError::UnrepresentablePlistValue`].
pub fn render_launchd(
    spec: &ModuleSpec,
    context: &RenderContext<'_>,
) -> Result<RenderedPlist, RenderError> {
    validate_for_os(spec, context.component, context.kind, TargetOs::Macos)?;
    let template = spec
        .launchd
        .as_ref()
        .ok_or(ModuleSpecError::MissingLaunchd)?;
    if let Some(profile) = context.privilege_profile {
        return Err(RenderError::UnexpectedPrivilegeProfile { profile });
    }
    let account = match template.run_as {
        Some(RunAs::Root) => None,
        None => Some(
            context
                .service_account
                .ok_or(RenderError::MissingServiceAccount)?,
        ),
    };
    let label = unit_stem(context.namespace, context.service_name, context.instance)?;
    let log_path = Layout::for_target_os(context.namespace, TargetOs::Macos)
        .log_dir()
        .join(format!("{label}.stderr.log"));
    let log_path = log_path.display().to_string();
    let mut text = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n<dict>\n",
    );
    plist_string(&mut text, "Label", &label)?;
    text.push_str("\t<key>ProgramArguments</key>\n\t<array>\n");
    for arg in &template.program_arguments {
        text.push_str("\t\t<string>");
        text.push_str(&xml_escape(&resolve_raw(arg, context)?)?);
        text.push_str("</string>\n");
    }
    text.push_str("\t</array>\n");
    if let Some(directory) = &template.working_directory {
        plist_string(
            &mut text,
            "WorkingDirectory",
            &resolve_raw(directory, context)?,
        )?;
    }
    if !template.environment.is_empty() {
        text.push_str("\t<key>EnvironmentVariables</key>\n\t<dict>\n");
        for (key, value) in &template.environment {
            text.push_str("\t\t<key>");
            text.push_str(&xml_escape(key)?);
            text.push_str("</key>\n\t\t<string>");
            text.push_str(&xml_escape(&resolve_raw(value, context)?)?);
            text.push_str("</string>\n");
        }
        text.push_str("\t</dict>\n");
    }
    if let Some(account) = account {
        plist_string(&mut text, "UserName", account.as_str())?;
        plist_string(&mut text, "GroupName", account.as_str())?;
    }
    text.push_str("\t<key>RunAtLoad</key>\n\t<true/>\n\t<key>KeepAlive</key>\n\t<true/>\n");
    plist_integer(&mut text, "ThrottleInterval", template.throttle_interval);
    plist_integer(&mut text, "ExitTimeOut", template.exit_timeout);
    plist_string(&mut text, "StandardOutPath", &log_path)?;
    plist_string(&mut text, "StandardErrorPath", &log_path)?;
    text.push_str("</dict>\n</plist>\n");
    Ok(RenderedPlist {
        file_name: format!("{label}.plist"),
        label,
        text,
    })
}

/// Appends a string-valued plist entry; keys are fixed by the renderer.
fn plist_string(text: &mut String, key: &str, value: &str) -> Result<(), RenderError> {
    text.push_str("\t<key>");
    text.push_str(key);
    text.push_str("</key>\n\t<string>");
    text.push_str(&xml_escape(value)?);
    text.push_str("</string>\n");
    Ok(())
}

/// Appends an unsigned integer entry without any locale-dependent formatting.
fn plist_integer(text: &mut String, key: &str, value: u32) {
    text.push_str("\t<key>");
    text.push_str(key);
    text.push_str("</key>\n\t<integer>");
    text.push_str(&value.to_string());
    text.push_str("</integer>\n");
}

/// Escapes XML character data without altering its other bytes.
fn xml_escape(value: &str) -> Result<String, RenderError> {
    if value.chars().any(char::is_control) {
        return Err(RenderError::UnrepresentablePlistValue(value.to_string()));
    }
    Ok(value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;"))
}

/// Renders the systemd unit `spec` declares, or reports that it declares none.
///
/// The whole `spec` goes through [`crate::module_spec::validate`] at its full
/// three-argument arity first, using [`RenderContext::component`] and
/// [`RenderContext::kind`] — the function the manifest read path calls, for a
/// Linux artifact, since a systemd unit is rendered for nothing else; never a
/// narrower variant. Only then is anything rendered, so a failing spec
/// produces no partial output.
///
/// Returns `Ok(None)` when the validated spec carries no unit template, which
/// is the normal answer for an [`ArtifactKind::StaticAssets`] or
/// [`ArtifactKind::ContainerImage`] artifact rather than a failure. `None`
/// means "this valid spec asks for no unit", never "this spec was not
/// checked".
///
/// Rendering the same spec and context twice produces byte-identical output.
///
/// # Errors
///
/// Returns [`RenderError::InvalidSpec`] when the declared spec violates any
/// validator rule, [`RenderError::InvalidNameComponent`] when
/// [`RenderContext::namespace`], [`RenderContext::service_name`] or
/// [`RenderContext::instance`] is not a DNS label, and
/// [`RenderError::UnrepresentableValue`] when a resolved variable value cannot
/// appear in a unit file — which, by [`crate::systemd::is_representable`],
/// covers the empty string as well as every control character. A template
/// naming a variable whose optional context field is `None` returns
/// [`RenderError::UnresolvedVariable`] rather than rendering anything in its
/// place, and a unit declaring [`UnitTemplate::supplementary_groups`] in a
/// context whose [`RenderContext::service_account`] is `None` returns
/// [`RenderError::SupplementaryGroupsWithoutUser`] rather than dropping the
/// line.
///
/// The privilege-profile selection is resolved before any text is built. A
/// template declaring [`UnitTemplate::privilege_profiles`] with no
/// [`RenderContext::privilege_profile`] returns
/// [`RenderError::MissingPrivilegeProfile`], a selection the template does not
/// declare returns [`RenderError::UndeclaredPrivilegeProfile`], a selection
/// against a template declaring no profile returns
/// [`RenderError::UnexpectedPrivilegeProfile`], and a selected profile that
/// does not run as root in a context whose
/// [`RenderContext::service_account`] is `None` returns
/// [`RenderError::PrivilegeProfileWithoutUser`]. A spec declaring no unit
/// still returns `Ok(None)` whatever is selected, since there is no template
/// to select from.
pub fn render_unit(
    spec: &ModuleSpec,
    context: &RenderContext<'_>,
) -> Result<Option<RenderedUnit>, RenderError> {
    validate(spec, context.component, context.kind)?;
    let Some(unit) = spec.unit.as_ref() else {
        return Ok(None);
    };
    let privileges = resolve_privileges(unit, context)?;

    let file_name = unit_file_name(context)?;
    let text = render_text(unit, &privileges, context)?;
    Ok(Some(RenderedUnit { file_name, text }))
}

/// Renders the watch units that restart a module's main unit after its
/// certificate, key or CA bundle changes.
///
/// `<unit>` is the main unit's file name exactly as [`render_unit`] builds it
/// from the same `context`, and `<stem>` is that name without `.service`. The
/// pair is `<stem>-cert-restart.path`, which carries one `PathChanged=` line
/// each for [`RenderContext::cert_path`], [`RenderContext::key_path`] and
/// [`RenderContext::ca_bundle_path`], in that order, and
/// `<stem>-cert-restart.service`, a oneshot that runs
/// `/usr/bin/systemctl try-restart <unit>`. Both run as root: neither carries
/// a `User=` line, whatever [`RenderContext::service_account`] holds.
///
/// Only the file-name fields and those three paths are read; every other
/// field of `context` reaches no byte. This function renders whatever context
/// it is given: deciding to call it, which is for a unit whose registration
/// declares [`ReloadSpec::Restart`](crate::module_spec::ReloadSpec::Restart),
/// is the caller's.
///
/// # Errors
///
/// Returns [`RenderError::InvalidNameComponent`] when
/// [`RenderContext::namespace`], [`RenderContext::service_name`] or
/// [`RenderContext::instance`] is not a DNS label, and
/// [`RenderError::UnrepresentableValue`], naming [`RenderVar::CertPath`],
/// [`RenderVar::KeyPath`] or [`RenderVar::CaBundlePath`], when systemd would
/// not read the path back unchanged from its `PathChanged=` line. That is the
/// rule [`render_unit`] holds those values to — no control character and not
/// empty — plus what an unquoted path-taking value cannot carry: the path must
/// be absolute and must not end in a backslash, which would continue the line
/// onto the next directive, or in a space, which systemd strips.
pub fn render_restart_watch(context: &RenderContext<'_>) -> Result<RestartWatchUnits, RenderError> {
    let stem = unit_file_stem(context)?;
    let watched = [
        (RenderVar::CertPath, context.cert_path),
        (RenderVar::KeyPath, context.key_path),
        (RenderVar::CaBundlePath, context.ca_bundle_path),
    ];
    for (var, value) in watched {
        if !systemd::is_path_representable(value) {
            return Err(RenderError::UnrepresentableValue {
                var,
                value: value.to_string(),
            });
        }
    }

    let unit = format!("{stem}{SERVICE_SUFFIX}");
    let watch_service = format!("{stem}{RESTART_WATCH_INFIX}{SERVICE_SUFFIX}");
    let description =
        format!("Description=Restart {unit} after its certificate, key or CA bundle changes");

    let mut path_lines = vec![
        "[Unit]".to_string(),
        description.clone(),
        String::new(),
        "[Path]".to_string(),
    ];
    for (_, value) in watched {
        path_lines.push(format!("PathChanged={}", systemd::render_path(value)));
    }
    path_lines.extend([
        format!("Unit={watch_service}"),
        String::new(),
        "[Install]".to_string(),
        format!("WantedBy={}", SystemdTarget::MultiUser.as_unit_str()),
    ]);

    let service_lines = [
        "[Unit]".to_string(),
        description,
        String::new(),
        "[Service]".to_string(),
        "Type=oneshot".to_string(),
        format!("ExecStart={SYSTEMCTL} try-restart {unit}"),
    ];

    Ok(RestartWatchUnits {
        path: RenderedUnit {
            file_name: format!("{stem}{RESTART_WATCH_INFIX}{PATH_SUFFIX}"),
            text: unit_text(&path_lines),
        },
        service: RenderedUnit {
            file_name: watch_service,
            text: unit_text(&service_lines),
        },
    })
}

/// Joins unit-file lines and ends the text with a newline.
fn unit_text(lines: &[String]) -> String {
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// The privilege lines a unit renders with: the template's own account and
/// groups, or the selected profile's in their place.
struct Privileges<'a> {
    /// The account the unit declares it runs as.
    run_as: Option<RunAs>,
    /// The groups its account additionally joins.
    supplementary_groups: &'a [SupplementaryGroup],
    /// The capabilities a selected non-root profile keeps, or `None` when no
    /// profile is selected or the selected one runs as root, either of which
    /// renders no capability line at all.
    capabilities: Option<&'a [Capability]>,
    /// `LimitMEMLOCK=`, when a selected non-root profile sets it.
    limit_memlock: Option<MemlockLimit>,
}

/// Resolves the caller's privilege-profile selection against `unit`, refusing
/// any selection that does not name exactly one declared profile of a
/// template declaring profiles.
fn resolve_privileges<'a>(
    unit: &'a UnitTemplate,
    context: &RenderContext<'_>,
) -> Result<Privileges<'a>, RenderError> {
    let Some(selected) = context.privilege_profile else {
        if unit.privilege_profiles.is_empty() {
            return Ok(Privileges {
                run_as: unit.run_as,
                supplementary_groups: &unit.supplementary_groups,
                capabilities: None,
                limit_memlock: None,
            });
        }
        return Err(RenderError::MissingPrivilegeProfile);
    };
    if unit.privilege_profiles.is_empty() {
        return Err(RenderError::UnexpectedPrivilegeProfile { profile: selected });
    }
    let profile = unit
        .privilege_profiles
        .iter()
        .find(|profile| profile.name == selected)
        .ok_or(RenderError::UndeclaredPrivilegeProfile { profile: selected })?;
    if profile.run_as.is_some() {
        // Validation leaves a root profile nothing but its identity, and a
        // root-run unit renders exactly what a template declaring `run_as`
        // renders.
        return Ok(Privileges {
            run_as: profile.run_as,
            supplementary_groups: &[],
            capabilities: None,
            limit_memlock: None,
        });
    }
    // Without a `User=` line the unit would run as root with only a bounding
    // set, which is no profile the package declared.
    if context.service_account.is_none() {
        return Err(RenderError::PrivilegeProfileWithoutUser { profile: selected });
    }
    Ok(Privileges {
        run_as: None,
        supplementary_groups: &profile.supplementary_groups,
        capabilities: Some(&profile.ambient_capabilities),
        limit_memlock: profile.limit_memlock,
    })
}

/// Reports whether an artifact declaring `class` may be installed on a host
/// whose resolved placement is `facts`.
///
/// Each class reads its own fact and ignores the other:
/// [`PlacementClass::CoreHosts`] is accepted only when
/// [`PlacementFacts::component_assigned`] is set, and
/// [`PlacementClass::ModuleHosts`] only when
/// [`PlacementFacts::carries_modules`] is. A co-located host sets both, so a
/// `module-hosts` artifact is accepted there because the module-host fact is
/// set — not because the core fact is; and a host carrying core components but
/// no distributed modules refuses a `module-hosts` artifact even though the
/// core fact is set.
///
/// The renderer never resolves placement itself: only the caller knows the
/// install's topology.
///
/// # Errors
///
/// Returns [`RenderError::PlacementRefused`], carrying an operator-facing
/// reason, when the class's own fact is clear. No combination of facts panics.
pub fn check_placement(class: PlacementClass, facts: PlacementFacts) -> Result<(), RenderError> {
    let (satisfied, reason) = match class {
        PlacementClass::CoreHosts => (facts.component_assigned, CORE_HOSTS_REASON),
        PlacementClass::ModuleHosts => (facts.carries_modules, MODULE_HOSTS_REASON),
    };
    if satisfied {
        Ok(())
    } else {
        Err(RenderError::PlacementRefused { class, reason })
    }
}

/// Builds the unit file name from the context alone, after holding each of its
/// three components to the crate's single DNS-label rule.
///
/// The shape structurally excludes a path separator, a `..` segment and any
/// whitespace from reaching the name of a root-executed unit file.
fn unit_file_name(context: &RenderContext<'_>) -> Result<String, RenderError> {
    Ok(format!("{}{SERVICE_SUFFIX}", unit_file_stem(context)?))
}

/// Builds the unit file name without its suffix, `<namespace>-<service_name>`
/// or `<namespace>-<service_name>-<instance>`, holding each component to the
/// DNS-label rule as [`unit_file_name`] states.
fn unit_file_stem(context: &RenderContext<'_>) -> Result<String, RenderError> {
    Ok(unit_stem(
        context.namespace,
        context.service_name,
        context.instance,
    )?)
}

/// A unit-file-name component that is not a DNS label, as [`unit_stem`]
/// reports it.
///
/// Each caller of [`unit_stem`] maps it onto its own public error, so the
/// derivation is shared without either caller's error vocabulary leaking into
/// the other's.
#[derive(Debug)]
pub(crate) struct InvalidNameComponent {
    /// Which input carried the offending value.
    pub(crate) field: NameField,
    /// The rejected value.
    pub(crate) value: String,
}

impl From<InvalidNameComponent> for RenderError {
    fn from(error: InvalidNameComponent) -> Self {
        Self::InvalidNameComponent {
            field: error.field,
            value: error.value,
        }
    }
}

/// Derives `<namespace>-<service_name>` for a singleton (`instance` is `None`)
/// or `<namespace>-<service_name>-<instance>` otherwise, after holding each
/// component to the DNS-label rule.
///
/// This is the one derivation of a service's name stem: [`render_unit`],
/// [`render_launchd`] and [`render_restart_watch`] name their files after it, and
/// [`crate::managed_config`] names a macOS log file after it.
pub(crate) fn unit_stem(
    namespace: &str,
    service_name: &str,
    instance: Option<&str>,
) -> Result<String, InvalidNameComponent> {
    check_label(NameField::Namespace, namespace)?;
    check_label(NameField::ServiceName, service_name)?;
    let Some(instance) = instance else {
        return Ok(format!("{namespace}-{service_name}"));
    };
    check_label(NameField::Instance, instance)?;
    Ok(format!("{namespace}-{service_name}-{instance}"))
}

/// Holds one file-name component to [`is_dns_label`] — the crate's existing
/// predicate, never a second copy of the rule.
fn check_label(field: NameField, value: &str) -> Result<(), InvalidNameComponent> {
    if is_dns_label(value) {
        Ok(())
    } else {
        Err(InvalidNameComponent {
            field,
            value: value.to_string(),
        })
    }
}

/// Renders `unit` in the canonical layout fixed by [`UnitTemplate`]'s rustdoc.
///
/// The order is not chosen here: it is read off that record's documentation,
/// which is the single owner of the layout.
fn render_text(
    unit: &UnitTemplate,
    privileges: &Privileges<'_>,
    context: &RenderContext<'_>,
) -> Result<String, RenderError> {
    let mut lines = vec![
        "[Unit]".to_string(),
        format!(
            "Description={}",
            systemd::render(UnitValue::Description(&unit.description))
        ),
    ];
    for target in &unit.after {
        lines.push(format!("After={}", target.as_unit_str()));
    }
    for target in &unit.wants {
        lines.push(format!("Wants={}", target.as_unit_str()));
    }

    lines.push(String::new());
    lines.push("[Service]".to_string());
    // The account is a closed compile-time constant, exactly like a
    // `SystemdTarget`'s unit-file spelling, so it is emitted as it stands
    // rather than through the escaping rule that package-declared values need.
    // A unit declaring `run_as`, itself or through its selected profile,
    // takes the line away whatever account is supplied.
    let account = context
        .service_account
        .filter(|_| privileges.run_as.is_none());
    if let Some(account) = account {
        lines.push(format!("User={}", account.as_str()));
    }
    // The groups are closed compile-time constants too. They qualify the
    // account on the `User=` line, so a unit that renders none is refused
    // rather than left to run as root with the line silently dropped.
    if !privileges.supplementary_groups.is_empty() {
        if account.is_none() {
            return Err(RenderError::SupplementaryGroupsWithoutUser);
        }
        let groups: Vec<&str> = privileges
            .supplementary_groups
            .iter()
            .map(|group| group.as_unit_str())
            .collect();
        lines.push(format!("SupplementaryGroups={}", groups.join(" ")));
    }
    // Closed compile-time constants as well. The bounding set is written even
    // when empty, because a bare `CapabilityBoundingSet=` is what drops every
    // capability the profile does not keep.
    if let Some(capabilities) = privileges.capabilities {
        let spelled: Vec<&str> = capabilities
            .iter()
            .map(|capability| capability.as_unit_str())
            .collect();
        let spelled = spelled.join(" ");
        if !capabilities.is_empty() {
            lines.push(format!("AmbientCapabilities={spelled}"));
        }
        lines.push(format!("CapabilityBoundingSet={spelled}"));
    }
    lines.push(format!(
        "ExecStart={}",
        render_args(&unit.exec_start, context)?
    ));
    if let Some(exec_reload) = &unit.exec_reload {
        lines.push(format!("ExecReload={}", render_args(exec_reload, context)?));
    }
    if let Some(working_directory) = &unit.working_directory {
        lines.push(format!(
            "WorkingDirectory={}",
            render_arg(working_directory, context)?
        ));
    }
    for (key, value) in &unit.environment {
        // The escaping applies to the whole `KEY=VALUE` body, so the value is
        // resolved to raw text here rather than pre-rendered as an argument.
        let raw = resolve_raw(value, context)?;
        lines.push(format!(
            "Environment={}",
            systemd::render(UnitValue::Environment { key, value: &raw })
        ));
    }
    lines.push(format!("Restart={}", unit.restart.as_unit_str()));
    lines.push(format!("RestartSec={}", unit.restart_sec));
    if let Some(limit_nofile) = unit.limit_nofile {
        lines.push(format!("LimitNOFILE={limit_nofile}"));
    }
    if let Some(limit_memlock) = privileges.limit_memlock {
        lines.push(format!("LimitMEMLOCK={}", limit_memlock.as_unit_str()));
    }
    if unit.protect_home {
        lines.push("ProtectHome=yes".to_string());
    }
    if unit.private_tmp {
        lines.push("PrivateTmp=yes".to_string());
    }
    if unit.no_new_privileges {
        lines.push("NoNewPrivileges=yes".to_string());
    }

    lines.push(String::new());
    lines.push("[Install]".to_string());
    for target in &unit.wanted_by {
        lines.push(format!("WantedBy={}", target.as_unit_str()));
    }

    let mut text = lines.join("\n");
    text.push('\n');
    Ok(text)
}

/// An argument element resolved to what it contributes: host or package text,
/// or systemd's own expansion.
enum Resolved<'a> {
    /// Raw text, already held to [`is_representable`] when it came from the
    /// context.
    Text(&'a str),
    /// [`RenderVar::MainPid`], which systemd expands itself.
    MainPid,
}

/// Renders one argument list, joined with a single space.
fn render_args(args: &[Arg], context: &RenderContext<'_>) -> Result<String, RenderError> {
    let mut rendered = Vec::with_capacity(args.len());
    for arg in args {
        rendered.push(render_arg(arg, context)?);
    }
    Ok(rendered.join(" "))
}

/// Renders one argument element through the shared serialization helper.
fn render_arg(arg: &Arg, context: &RenderContext<'_>) -> Result<String, RenderError> {
    Ok(match resolve(arg, context)? {
        Resolved::Text(text) => systemd::render(UnitValue::Argument(text)),
        Resolved::MainPid => systemd::render(UnitValue::MainPid),
    })
}

/// Resolves one argument element to raw text for environment values and plist
/// strings, which each apply their own serialization.
fn resolve_raw(arg: &Arg, context: &RenderContext<'_>) -> Result<String, RenderError> {
    Ok(match resolve(arg, context)? {
        Resolved::Text(text) => text.to_string(),
        Resolved::MainPid => systemd::render(UnitValue::MainPid),
    })
}

/// Resolves one argument element against the context.
fn resolve<'a>(arg: &'a Arg, context: &RenderContext<'a>) -> Result<Resolved<'a>, RenderError> {
    match arg {
        Arg::Literal(text) => Ok(Resolved::Text(text)),
        Arg::Var(var) => resolve_var(*var, context),
    }
}

/// Resolves one variable against the context, holding what the host resolved
/// to the crate's single representability rule.
///
/// That one call is the whole check: it already refuses the empty string as
/// well as every control character, so nothing is layered on top of it — no
/// variable gets a second, shape-specific rule of its own.
///
/// A variable whose context field is optional is refused outright when the
/// caller supplied nothing, before that check has anything to run on.
fn resolve_var<'a>(
    var: RenderVar,
    context: &RenderContext<'a>,
) -> Result<Resolved<'a>, RenderError> {
    let value = match var {
        RenderVar::ArtifactPath => context.artifact_path,
        RenderVar::ConfigPath => context.config_path,
        RenderVar::DataDir => context.data_dir,
        RenderVar::InstanceId => context.instance_id,
        RenderVar::Hostname => context.hostname,
        RenderVar::Domain => context.domain,
        RenderVar::CertPath => context.cert_path,
        RenderVar::KeyPath => context.key_path,
        RenderVar::CaBundlePath => context.ca_bundle_path,
        RenderVar::ManagerEndpoint => context
            .manager_endpoint
            .ok_or(RenderError::UnresolvedVariable { var })?,
        RenderVar::MainPid => return Ok(Resolved::MainPid),
    };
    if is_representable(value) {
        Ok(Resolved::Text(value))
    } else {
        Err(RenderError::UnrepresentableValue {
            var,
            value: value.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        NameField, PlacementFacts, RenderContext, RenderError, check_placement,
        render_restart_watch, render_unit,
    };
    use crate::executor::ServiceAccount;
    use crate::manifest::ArtifactKind;
    use crate::module_spec::{
        Arg, Capability, MemlockLimit, ModuleSpec, ModuleSpecError, PlacementClass,
        PrivilegeProfile, PrivilegeProfileName, RegistrationTemplate, ReloadSpec, RenderVar,
        RestartPolicy, RunAs, SupplementaryGroup, SystemdTarget, UnitTemplate,
    };

    /// `RestartSec=` value both shipped anchors carry.
    const RESTART_SEC: u32 = 5;

    /// Bound to every [`RenderVar`] an anchor does not use, so a test can
    /// assert the unused bindings reach no output byte.
    const UNUSED: &str = "UNUSED-BINDING";

    /// Every [`RenderVar`] the context resolves, which is the closed set minus
    /// [`RenderVar::MainPid`] — systemd's own expansion and the one variant
    /// with no context field.
    const HOST_RESOLVED_VARS: [RenderVar; 10] = [
        RenderVar::ArtifactPath,
        RenderVar::ConfigPath,
        RenderVar::DataDir,
        RenderVar::InstanceId,
        RenderVar::Hostname,
        RenderVar::Domain,
        RenderVar::CertPath,
        RenderVar::KeyPath,
        RenderVar::CaBundlePath,
        RenderVar::ManagerEndpoint,
    ];

    /// The endpoint the roxyd anchor is pointed at, in the form
    /// [`RenderVar::ManagerEndpoint`] documents: a certificate identity, a
    /// numeric address, and a port.
    const MANAGER_ENDPOINT: &str = "review@192.0.2.10:38390";

    fn review_unit() -> UnitTemplate {
        UnitTemplate {
            description: "Clumit Security review".to_string(),
            after: vec![SystemdTarget::NetworkOnline],
            wants: vec![SystemdTarget::NetworkOnline],
            wanted_by: vec![SystemdTarget::MultiUser],
            exec_start: vec![
                Arg::Var(RenderVar::ArtifactPath),
                Arg::Var(RenderVar::ConfigPath),
            ],
            exec_reload: None,
            working_directory: Some(Arg::Var(RenderVar::DataDir)),
            environment: Vec::new(),
            restart: RestartPolicy::Always,
            restart_sec: RESTART_SEC,
            limit_nofile: None,
            run_as: None,
            supplementary_groups: Vec::new(),
            protect_home: false,
            private_tmp: false,
            no_new_privileges: false,
            privilege_profiles: Vec::new(),
        }
    }

    fn roxyd_unit() -> UnitTemplate {
        UnitTemplate {
            description: "Roxyd host agent".to_string(),
            after: vec![SystemdTarget::NetworkOnline],
            wants: vec![SystemdTarget::NetworkOnline],
            wanted_by: vec![SystemdTarget::MultiUser],
            exec_start: vec![
                Arg::Var(RenderVar::ArtifactPath),
                Arg::Literal("-c".to_string()),
                Arg::Var(RenderVar::ConfigPath),
                Arg::Literal("--cert".to_string()),
                Arg::Var(RenderVar::CertPath),
                Arg::Literal("--key".to_string()),
                Arg::Var(RenderVar::KeyPath),
                Arg::Literal("--ca-certs".to_string()),
                Arg::Var(RenderVar::CaBundlePath),
                Arg::Literal("review.clumit.internal:38390".to_string()),
            ],
            exec_reload: Some(vec![
                Arg::Literal("/bin/kill".to_string()),
                Arg::Literal("-HUP".to_string()),
                Arg::Var(RenderVar::MainPid),
            ]),
            working_directory: None,
            environment: Vec::new(),
            restart: RestartPolicy::Always,
            restart_sec: RESTART_SEC,
            limit_nofile: None,
            run_as: None,
            supplementary_groups: Vec::new(),
            protect_home: true,
            private_tmp: true,
            no_new_privileges: true,
            privilege_profiles: Vec::new(),
        }
    }

    fn registration() -> RegistrationTemplate {
        RegistrationTemplate {
            package_id: "example".to_string(),
            service_name: "review".to_string(),
            reload: ReloadSpec::Sighup {
                process_path: "/opt/clumit-security/bin/review".to_string(),
            },
            cert_group_gid: None,
        }
    }

    fn spec(unit: Option<UnitTemplate>) -> ModuleSpec {
        ModuleSpec {
            launchd: None,
            unit,
            registration: registration(),
            placement: PlacementClass::CoreHosts,
        }
    }

    /// A context binding every variable — the ones an anchor does not use to
    /// [`UNUSED`], so a test can prove a supplied-but-unreferenced binding
    /// reaches no output byte.
    fn review_context() -> RenderContext<'static> {
        RenderContext {
            artifact_path: "/opt/clumit-security/bin/review",
            config_path: "/etc/clumit-security/review.toml",
            data_dir: "/var/lib/clumit-security/review/data",
            instance_id: UNUSED,
            hostname: UNUSED,
            domain: UNUSED,
            cert_path: UNUSED,
            key_path: UNUSED,
            ca_bundle_path: UNUSED,
            manager_endpoint: Some(UNUSED),
            service_account: Some(ServiceAccount::Security),
            privilege_profile: None,
            namespace: "clumit-security",
            service_name: "review",
            instance: None,
            component: "example",
            kind: ArtifactKind::NativeBinary,
        }
    }

    fn roxyd_context() -> RenderContext<'static> {
        RenderContext {
            artifact_path: "/opt/clumit-security/bin/roxyd",
            config_path: "/etc/clumit-security/roxyd.toml",
            data_dir: UNUSED,
            instance_id: UNUSED,
            hostname: UNUSED,
            domain: UNUSED,
            cert_path: "/var/lib/clumit-security/agent/roxyd/roxyd-cert.pem",
            key_path: "/var/lib/clumit-security/agent/roxyd/roxyd-key.pem",
            ca_bundle_path: "/var/lib/clumit-security/agent/roxyd/ca-bundle.pem",
            // Absent, so this anchor is also the case a `None` field has to
            // render: a template naming no manager endpoint is unaffected by
            // a caller having none to supply.
            manager_endpoint: None,
            service_account: None,
            privilege_profile: None,
            namespace: "clumit-security",
            service_name: "roxyd",
            instance: None,
            component: "example",
            kind: ArtifactKind::NativeBinary,
        }
    }

    /// Renders a spec that must render, returning the unit it produced.
    fn rendered(spec: &ModuleSpec, context: &RenderContext<'_>) -> super::RenderedUnit {
        render_unit(spec, context)
            .expect("the fixture must render")
            .expect("the fixture declares a unit")
    }

    #[test]
    fn the_same_spec_and_context_render_byte_identically_twice() {
        let declared = spec(Some(roxyd_unit()));
        let context = roxyd_context();
        let first = rendered(&declared, &context);
        let second = rendered(&declared, &context);
        assert_eq!(first.text, second.text);
        assert_eq!(first.file_name, second.file_name);
    }

    #[test]
    fn the_production_renderer_reproduces_the_review_anchor_byte_for_byte() {
        let expected = "\
[Unit]
Description=Clumit Security review
After=network-online.target
Wants=network-online.target

[Service]
User=clumit-security
ExecStart=/opt/clumit-security/bin/review /etc/clumit-security/review.toml
WorkingDirectory=/var/lib/clumit-security/review/data
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
";
        let unit = rendered(&spec(Some(review_unit())), &review_context());
        assert_eq!(unit.text, expected);
        assert_eq!(unit.file_name, "clumit-security-review.service");
        // The unused bindings are supplied — the context binds every variable —
        // and reach no output byte.
        assert!(!unit.text.contains(UNUSED), "got: {}", unit.text);
    }

    #[test]
    fn the_production_renderer_reproduces_the_roxyd_anchor_byte_for_byte() {
        let expected = "\
[Unit]
Description=Roxyd host agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/opt/clumit-security/bin/roxyd -c /etc/clumit-security/roxyd.toml --cert /var/lib/clumit-security/agent/roxyd/roxyd-cert.pem --key /var/lib/clumit-security/agent/roxyd/roxyd-key.pem --ca-certs /var/lib/clumit-security/agent/roxyd/ca-bundle.pem review.clumit.internal:38390
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=5
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
";
        let unit = rendered(&spec(Some(roxyd_unit())), &roxyd_context());
        // `service_account: None` emits no `User=` line at all, which is how
        // the shipped root-run unit is expressed.
        assert_eq!(unit.text, expected);
        assert!(!unit.text.contains("User="), "got: {}", unit.text);
        assert_eq!(unit.file_name, "clumit-security-roxyd.service");
        assert!(!unit.text.contains(UNUSED), "got: {}", unit.text);
    }

    #[test]
    fn the_production_renderer_reproduces_a_root_declaring_anchor_byte_for_byte() {
        // The review anchor's golden minus its `User=` line, and nothing else:
        // the context still supplies the account the review anchor runs as.
        let expected = "\
[Unit]
Description=Clumit Security review
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/opt/clumit-security/bin/review /etc/clumit-security/review.toml
WorkingDirectory=/var/lib/clumit-security/review/data
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
";
        let mut declared = review_unit();
        declared.run_as = Some(RunAs::Root);
        let context = review_context();
        assert!(context.service_account.is_some());
        let unit = rendered(&spec(Some(declared)), &context);
        assert_eq!(unit.text, expected);
        assert_eq!(unit.file_name, "clumit-security-review.service");
        assert!(!unit.text.contains(UNUSED), "got: {}", unit.text);
    }

    #[test]
    fn run_as_root_renders_no_user_whatever_account_is_supplied() {
        let expected = rendered(&spec(Some(roxyd_unit())), &roxyd_context()).text;
        let mut declared = roxyd_unit();
        declared.run_as = Some(RunAs::Root);
        let declared = spec(Some(declared));

        for account in [
            None,
            Some(ServiceAccount::Security),
            Some(ServiceAccount::Fixture("nobody")),
        ] {
            let context = RenderContext {
                service_account: account,
                ..roxyd_context()
            };
            let unit = rendered(&declared, &context);
            assert_eq!(unit.text, expected, "account {account:?}");
            assert!(
                !unit.text.lines().any(|line| line.starts_with("User=")),
                "account {account:?} got: {}",
                unit.text
            );
            for sandbox in ["ProtectHome=yes", "PrivateTmp=yes", "NoNewPrivileges=yes"] {
                assert!(
                    unit.text.lines().any(|line| line == sandbox),
                    "account {account:?} lost {sandbox}: {}",
                    unit.text
                );
            }
        }
    }

    #[test]
    fn a_unit_not_declaring_run_as_still_runs_as_the_supplied_account() {
        let unit = rendered(&spec(Some(review_unit())), &review_context());
        assert!(
            unit.text.contains("[Service]\nUser=clumit-security\n"),
            "got: {}",
            unit.text
        );
    }

    #[test]
    fn supplementary_groups_render_one_line_right_after_user() {
        // The review anchor's golden plus one line, and nothing else.
        let expected = "\
[Unit]
Description=Clumit Security review
After=network-online.target
Wants=network-online.target

[Service]
User=clumit-security
SupplementaryGroups=adm
ExecStart=/opt/clumit-security/bin/review /etc/clumit-security/review.toml
WorkingDirectory=/var/lib/clumit-security/review/data
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
";
        let mut declared = review_unit();
        declared.supplementary_groups = vec![SupplementaryGroup::Adm];
        let unit = rendered(&spec(Some(declared)), &review_context());
        assert_eq!(unit.text, expected);
        assert_eq!(unit.file_name, "clumit-security-review.service");
        assert!(!unit.text.contains(UNUSED), "got: {}", unit.text);
    }

    #[test]
    fn supplementary_groups_without_a_user_line_are_refused() {
        let mut declared = review_unit();
        declared.supplementary_groups = vec![SupplementaryGroup::Adm];
        let context = RenderContext {
            service_account: None,
            ..review_context()
        };
        let error = render_unit(&spec(Some(declared)), &context)
            .expect_err("groups with no account must not render");
        assert!(
            matches!(error, RenderError::SupplementaryGroupsWithoutUser),
            "got: {error:?}"
        );

        // The other way to render no `User=` line, declaring `run_as`, is a
        // spec the validator refuses before anything renders, whatever account
        // is supplied.
        let mut beside_root = review_unit();
        beside_root.run_as = Some(RunAs::Root);
        beside_root.supplementary_groups = vec![SupplementaryGroup::Adm];
        for account in [None, Some(ServiceAccount::Security)] {
            let context = RenderContext {
                service_account: account,
                ..review_context()
            };
            let error = render_unit(&spec(Some(beside_root.clone())), &context)
                .expect_err("groups beside run_as must not render");
            assert!(
                matches!(
                    error,
                    RenderError::InvalidSpec(ModuleSpecError::SupplementaryGroupsWithRunAs)
                ),
                "account {account:?} got: {error:?}"
            );
        }
    }

    /// The review anchor declaring the four profiles of the issue's test
    /// plan, in declared order.
    fn review_unit_with_profiles() -> UnitTemplate {
        let mut unit = review_unit();
        unit.privilege_profiles = vec![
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
        ];
        unit
    }

    /// The review context selecting `profile`.
    fn review_context_selecting(profile: PrivilegeProfileName) -> RenderContext<'static> {
        RenderContext {
            privilege_profile: Some(profile),
            ..review_context()
        }
    }

    /// The review anchor's golden with `service` as its whole `[Service]`
    /// body, so each profile's golden differs from the anchor's only there.
    fn review_golden_with_service(service: &str) -> String {
        format!(
            "\
[Unit]
Description=Clumit Security review
After=network-online.target
Wants=network-online.target

[Service]
{service}
[Install]
WantedBy=multi-user.target
"
        )
    }

    #[test]
    fn each_privilege_profile_renders_its_own_service_section() {
        const ROOT_LINES: &str = "\
ExecStart=/opt/clumit-security/bin/review /etc/clumit-security/review.toml
WorkingDirectory=/var/lib/clumit-security/review/data
Restart=always
RestartSec=5
";
        let cases = [
            (PrivilegeProfileName::Root, ROOT_LINES.to_string()),
            (
                PrivilegeProfileName::Replay,
                format!("User=clumit-security\nCapabilityBoundingSet=\n{ROOT_LINES}"),
            ),
            (
                PrivilegeProfileName::AfPacket,
                format!(
                    "User=clumit-security\n\
                     AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN\n\
                     CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN\n\
                     {ROOT_LINES}LimitMEMLOCK=infinity\n"
                ),
            ),
            (
                PrivilegeProfileName::Dpdk,
                format!(
                    "User=clumit-security\n\
                     SupplementaryGroups=clumit-security-vfio\n\
                     CapabilityBoundingSet=\n\
                     {ROOT_LINES}LimitMEMLOCK=infinity\n"
                ),
            ),
        ];
        let declared = spec(Some(review_unit_with_profiles()));
        // `[Unit]` and `[Install]` are the review anchor's own.
        let anchor = rendered(&spec(Some(review_unit())), &review_context()).text;
        assert_eq!(
            anchor,
            review_golden_with_service(&format!("User=clumit-security\n{ROOT_LINES}"))
        );
        for (profile, service) in cases {
            let unit = rendered(&declared, &review_context_selecting(profile));
            assert_eq!(
                unit.text,
                review_golden_with_service(&service),
                "profile {profile:?}"
            );
            assert_eq!(unit.file_name, "clumit-security-review.service");
            assert!(!unit.text.contains(UNUSED), "got: {}", unit.text);
        }
    }

    #[test]
    fn the_memlock_limit_follows_limit_nofile_and_precedes_the_sandbox_booleans() {
        let mut unit = review_unit_with_profiles();
        unit.limit_nofile = Some(8000);
        unit.protect_home = true;
        unit.private_tmp = true;
        unit.no_new_privileges = true;
        let text = rendered(
            &spec(Some(unit)),
            &review_context_selecting(PrivilegeProfileName::AfPacket),
        )
        .text;
        assert!(
            text.contains(
                "RestartSec=5\nLimitNOFILE=8000\nLimitMEMLOCK=infinity\nProtectHome=yes\n\
                 PrivateTmp=yes\nNoNewPrivileges=yes\n\n[Install]\n"
            ),
            "got: {text}"
        );
    }

    #[test]
    fn a_root_profile_renders_what_run_as_root_renders() {
        let declared = spec(Some(review_unit_with_profiles()));
        let mut run_as_root = review_unit();
        run_as_root.run_as = Some(RunAs::Root);
        let run_as_root = spec(Some(run_as_root));
        for account in [None, Some(ServiceAccount::Security)] {
            let selecting = RenderContext {
                service_account: account,
                ..review_context_selecting(PrivilegeProfileName::Root)
            };
            let unselected = RenderContext {
                service_account: account,
                ..review_context()
            };
            let text = rendered(&declared, &selecting).text;
            assert_eq!(
                text,
                rendered(&run_as_root, &unselected).text,
                "account {account:?}"
            );
            assert!(!text.contains("User="), "account {account:?} got: {text}");
        }
    }

    #[test]
    fn a_template_with_profiles_and_no_selection_is_refused() {
        let error = render_unit(&spec(Some(review_unit_with_profiles())), &review_context())
            .expect_err("no selection must not render");
        assert!(
            matches!(error, RenderError::MissingPrivilegeProfile),
            "got: {error:?}"
        );
    }

    #[test]
    fn a_selection_the_template_does_not_declare_is_refused() {
        let mut unit = review_unit_with_profiles();
        unit.privilege_profiles
            .retain(|profile| profile.name != PrivilegeProfileName::Dpdk);
        let error = render_unit(
            &spec(Some(unit)),
            &review_context_selecting(PrivilegeProfileName::Dpdk),
        )
        .expect_err("an undeclared selection must not render");
        assert!(
            matches!(
                error,
                RenderError::UndeclaredPrivilegeProfile {
                    profile: PrivilegeProfileName::Dpdk
                }
            ),
            "got: {error:?}"
        );
    }

    #[test]
    fn a_selection_for_a_template_without_profiles_is_refused() {
        let error = render_unit(
            &spec(Some(review_unit())),
            &review_context_selecting(PrivilegeProfileName::Replay),
        )
        .expect_err("a selection without profiles must not render");
        assert!(
            matches!(
                error,
                RenderError::UnexpectedPrivilegeProfile {
                    profile: PrivilegeProfileName::Replay
                }
            ),
            "got: {error:?}"
        );
    }

    #[test]
    fn a_non_root_profile_without_an_account_is_refused() {
        // `dpdk` declares groups too, and still reports the profile rather
        // than the groups: the profile check comes first.
        for profile in [
            PrivilegeProfileName::Replay,
            PrivilegeProfileName::AfPacket,
            PrivilegeProfileName::Dpdk,
        ] {
            let context = RenderContext {
                service_account: None,
                ..review_context_selecting(profile)
            };
            let error = render_unit(&spec(Some(review_unit_with_profiles())), &context)
                .expect_err("a non-root profile without an account must not render");
            assert!(
                matches!(
                    error,
                    RenderError::PrivilegeProfileWithoutUser { profile: refused }
                        if refused == profile
                ),
                "profile {profile:?} got: {error:?}"
            );
        }
    }

    /// The roxyd anchor with the one argument that varies per deployment named
    /// rather than baked in: the same unit, with its manager endpoint moved
    /// off the package and onto the host.
    fn roxyd_endpoint_unit() -> UnitTemplate {
        let mut unit = roxyd_unit();
        let endpoint = unit
            .exec_start
            .last_mut()
            .expect("the anchor declares arguments");
        *endpoint = Arg::Var(RenderVar::ManagerEndpoint);
        unit
    }

    #[test]
    fn the_manager_endpoint_renders_verbatim_as_the_one_final_argument() {
        let expected = "\
[Unit]
Description=Roxyd host agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/opt/clumit-security/bin/roxyd -c /etc/clumit-security/roxyd.toml --cert /var/lib/clumit-security/agent/roxyd/roxyd-cert.pem --key /var/lib/clumit-security/agent/roxyd/roxyd-key.pem --ca-certs /var/lib/clumit-security/agent/roxyd/ca-bundle.pem review@192.0.2.10:38390
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=5
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
";
        let mut context = roxyd_context();
        context.manager_endpoint = Some(MANAGER_ENDPOINT);
        let unit = rendered(&spec(Some(roxyd_endpoint_unit())), &context);
        assert_eq!(unit.text, expected);
        assert_eq!(unit.file_name, "clumit-security-roxyd.service");
        // One argv element: the value the caller composed reaches the line as
        // it stands, neither split on `@` nor quoted nor otherwise reshaped.
        assert!(
            unit.text.contains(&format!(" {MANAGER_ENDPOINT}\n")),
            "got: {}",
            unit.text
        );
    }

    /// The variant in each position an [`Arg`] may occupy, so "permitted
    /// wherever an argument is" is exercised rather than asserted.
    fn units_naming_the_endpoint_in_every_position() -> [UnitTemplate; 4] {
        let mut in_exec_reload = roxyd_unit();
        in_exec_reload.exec_reload = Some(vec![
            Arg::Literal("/bin/reconnect".to_string()),
            Arg::Var(RenderVar::ManagerEndpoint),
        ]);

        let mut in_working_directory = roxyd_unit();
        in_working_directory.working_directory = Some(Arg::Var(RenderVar::ManagerEndpoint));

        let mut in_environment = roxyd_unit();
        in_environment.environment =
            vec![("MANAGER".to_string(), Arg::Var(RenderVar::ManagerEndpoint))];

        [
            roxyd_endpoint_unit(),
            in_exec_reload,
            in_working_directory,
            in_environment,
        ]
    }

    #[test]
    fn the_manager_endpoint_is_permitted_in_every_position_an_argument_may_appear() {
        // Nothing confines it to a field the way `main-pid` is confined to
        // `exec_reload`: there is no systemd rule to read one off.
        let mut context = roxyd_context();
        context.manager_endpoint = Some(MANAGER_ENDPOINT);
        for unit in units_naming_the_endpoint_in_every_position() {
            let text = rendered(&spec(Some(unit)), &context).text;
            assert!(text.contains(MANAGER_ENDPOINT), "got: {text}");
        }
    }

    #[test]
    fn a_template_naming_an_endpoint_the_context_does_not_supply_is_refused() {
        // `roxyd_context` supplies none. The refusal is the whole answer in
        // every position: no default, no empty string, no placeholder.
        for unit in units_naming_the_endpoint_in_every_position() {
            let error = render_unit(&spec(Some(unit)), &roxyd_context())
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
            // And it names the variable it could not resolve.
            assert!(
                error.to_string().contains("ManagerEndpoint"),
                "got: {error}"
            );
        }
    }

    #[test]
    fn an_absent_endpoint_leaves_a_template_that_does_not_name_it_unchanged() {
        // The roxyd anchor renders byte-for-byte from a context supplying no
        // endpoint at all; here the same template renders identically whether
        // the caller supplies one or not, so the field reaches a byte only
        // when a template names the variable.
        let mut without = review_context();
        without.manager_endpoint = None;
        assert_eq!(
            rendered(&spec(Some(review_unit())), &without).text,
            rendered(&spec(Some(review_unit())), &review_context()).text
        );
    }

    #[test]
    fn the_production_renderer_reproduces_a_limit_setting_anchor_byte_for_byte() {
        // The same anchor as the review one, with the single field this record
        // gained set: the whole diff between the two expected strings is one
        // line, in one place.
        let mut unit = review_unit();
        unit.limit_nofile = Some(8000);
        let expected = "\
[Unit]
Description=Clumit Security review
After=network-online.target
Wants=network-online.target

[Service]
User=clumit-security
ExecStart=/opt/clumit-security/bin/review /etc/clumit-security/review.toml
WorkingDirectory=/var/lib/clumit-security/review/data
Restart=always
RestartSec=5
LimitNOFILE=8000

[Install]
WantedBy=multi-user.target
";
        let rendered = rendered(&spec(Some(unit)), &review_context());
        assert_eq!(rendered.text, expected);
        assert_eq!(rendered.file_name, "clumit-security-review.service");
    }

    #[test]
    fn the_limit_sits_between_restart_sec_and_the_first_sandbox_boolean() {
        // The neighbours are what fix the position, so they are asserted as
        // adjacent lines rather than as a substring that would still pass if
        // the directive drifted to the end of the section.
        let mut unit = review_unit();
        unit.limit_nofile = Some(8000);
        unit.protect_home = true;
        unit.private_tmp = true;
        unit.no_new_privileges = true;
        let text = rendered(&spec(Some(unit)), &review_context()).text;
        assert!(
            text.contains("RestartSec=5\nLimitNOFILE=8000\nProtectHome=yes\n"),
            "got: {text}"
        );
    }

    #[test]
    fn a_unit_setting_no_limit_renders_no_limit_directive_at_all() {
        // `Limit`, not `LimitNOFILE`: an absent field must not put *any*
        // resource directive into the unit.
        for unit in [review_unit(), roxyd_unit()] {
            assert_eq!(unit.limit_nofile, None);
        }
        let review = rendered(&spec(Some(review_unit())), &review_context()).text;
        assert!(!review.contains("Limit"), "got: {review}");
        let roxyd = rendered(&spec(Some(roxyd_unit())), &roxyd_context()).text;
        assert!(!roxyd.contains("Limit"), "got: {roxyd}");
    }

    #[test]
    fn the_canonical_directive_order_holds_for_a_record_using_every_optional_field() {
        let mut unit = review_unit();
        unit.exec_reload = Some(vec![
            Arg::Literal("/bin/kill".to_string()),
            Arg::Var(RenderVar::MainPid),
        ]);
        unit.environment = vec![
            ("RUST_LOG".to_string(), Arg::Literal("info".to_string())),
            ("HOST".to_string(), Arg::Var(RenderVar::Hostname)),
        ];
        unit.limit_nofile = Some(8000);
        unit.protect_home = true;
        unit.private_tmp = true;
        unit.no_new_privileges = true;

        let mut context = review_context();
        context.hostname = "host-a";
        let expected = "\
[Unit]
Description=Clumit Security review
After=network-online.target
Wants=network-online.target

[Service]
User=clumit-security
ExecStart=/opt/clumit-security/bin/review /etc/clumit-security/review.toml
ExecReload=/bin/kill $MAINPID
WorkingDirectory=/var/lib/clumit-security/review/data
Environment=\"RUST_LOG=info\"
Environment=\"HOST=host-a\"
Restart=always
RestartSec=5
LimitNOFILE=8000
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
";
        assert_eq!(rendered(&spec(Some(unit)), &context).text, expected);
    }

    #[test]
    fn main_pid_renders_bare_and_is_never_doubled() {
        let unit = rendered(&spec(Some(roxyd_unit())), &roxyd_context());
        assert!(unit.text.contains("ExecReload=/bin/kill -HUP $MAINPID"));
        assert!(!unit.text.contains("$$MAINPID"), "got: {}", unit.text);
    }

    #[test]
    fn a_spec_declaring_no_unit_is_a_valid_input_answered_with_none() {
        for kind in [ArtifactKind::StaticAssets, ArtifactKind::ContainerImage] {
            let mut context = review_context();
            context.kind = kind;
            // A static-asset or container-image module with a registration
            // template and a placement class legitimately runs no service.
            assert!(
                render_unit(&spec(None), &context)
                    .expect("a unit-less spec is not a failure")
                    .is_none(),
                "{kind:?}"
            );

            // `None` is the valid-but-unit-less answer, not a swallowed
            // failure: the same spec with a unit added is still refused by the
            // kind rule.
            let error = render_unit(&spec(Some(review_unit())), &context)
                .expect_err("a unit on a unit-less kind must be rejected");
            assert!(
                matches!(
                    error,
                    RenderError::InvalidSpec(ModuleSpecError::UnexpectedUnit(refused))
                        if refused == kind
                ),
                "{kind:?} got: {error:?}"
            );
        }
    }

    #[test]
    fn a_spec_declaring_no_unit_is_answered_with_none_whatever_profile_is_selected() {
        let context = RenderContext {
            kind: ArtifactKind::StaticAssets,
            ..review_context_selecting(PrivilegeProfileName::Replay)
        };
        assert!(
            render_unit(&spec(None), &context)
                .expect("a unit-less spec is not a failure")
                .is_none()
        );
    }

    #[test]
    fn a_kind_that_requires_a_unit_still_refuses_a_spec_declaring_none() {
        // `Ok(None)` answers a kind whose unit is legitimately absent; it is
        // not a blanket escape from the kind rule. The two kinds that require
        // a unit refuse a spec carrying none, and render the one that carries
        // it — so the whole rule stays with its one owner, the validator.
        for kind in [ArtifactKind::NativeBinary, ArtifactKind::ComposeBundle] {
            let mut context = review_context();
            context.kind = kind;

            let error = render_unit(&spec(None), &context)
                .expect_err("a kind requiring a unit must reject a spec declaring none");
            assert!(
                matches!(
                    error,
                    RenderError::InvalidSpec(ModuleSpecError::MissingUnit(refused))
                        if refused == kind
                ),
                "{kind:?} got: {error:?}"
            );

            assert_eq!(
                rendered(&spec(Some(review_unit())), &context).file_name,
                "clumit-security-review.service",
                "{kind:?}"
            );
        }
    }

    #[test]
    fn the_instance_discriminator_alone_decides_the_file_name_suffix() {
        let declared = spec(Some(review_unit()));
        let singleton = review_context();
        let mut many = review_context();
        many.instance = Some("001");

        assert_eq!(
            rendered(&declared, &singleton).file_name,
            "clumit-security-review.service"
        );
        assert_eq!(
            rendered(&declared, &many).file_name,
            "clumit-security-review-001.service"
        );
        // Otherwise identical inputs: the discriminator reaches the name and
        // nothing else.
        assert_eq!(
            rendered(&declared, &singleton).text,
            rendered(&declared, &many).text
        );
    }

    #[test]
    fn an_instance_id_reaches_the_unit_verbatim_with_no_padding() {
        let mut unit = review_unit();
        unit.exec_start.push(Arg::Var(RenderVar::InstanceId));
        let mut context = review_context();
        context.instance_id = "7";
        context.instance = Some("007");

        let text = rendered(&spec(Some(unit)), &context).text;
        assert!(
            text.contains(
                "ExecStart=/opt/clumit-security/bin/review /etc/clumit-security/review.toml 7\n"
            ),
            "got: {text}"
        );
        // The file-name discriminator is a separate input and is not confused
        // with the instance id.
        assert!(!text.contains("007"), "got: {text}");
    }

    #[test]
    fn an_unrepresentable_resolved_value_is_refused_and_produces_nothing() {
        for bad in ["a\0b", "a\nb", "a\rb", "a\x07b", ""] {
            let mut context = review_context();
            context.config_path = bad;
            let error = render_unit(&spec(Some(review_unit())), &context)
                .expect_err("an unrepresentable resolved value must be rejected");
            assert!(
                matches!(
                    error,
                    RenderError::UnrepresentableValue {
                        var: RenderVar::ConfigPath,
                        ref value,
                    } if value == bad
                ),
                "value {bad:?} got: {error:?}"
            );
        }
    }

    /// A unit referring to every host-resolved [`RenderVar`], in the order the
    /// two tests below read them back.
    fn every_var_unit() -> UnitTemplate {
        let mut unit = review_unit();
        unit.exec_start = HOST_RESOLVED_VARS.iter().copied().map(Arg::Var).collect();
        unit
    }

    /// A context binding each host-resolved variable to its own field name, so
    /// a crossed wire in the resolver shows up as the wrong word.
    fn every_var_context() -> RenderContext<'static> {
        RenderContext {
            artifact_path: "artifact-path",
            config_path: "config-path",
            data_dir: "data-dir",
            instance_id: "instance-id",
            hostname: "hostname",
            domain: "domain",
            cert_path: "cert-path",
            key_path: "key-path",
            ca_bundle_path: "ca-bundle-path",
            manager_endpoint: Some("manager-endpoint"),
            ..review_context()
        }
    }

    /// Binds `var`'s context field to `value`.
    fn bind(context: &mut RenderContext<'static>, var: RenderVar, value: &'static str) {
        match var {
            RenderVar::ArtifactPath => context.artifact_path = value,
            RenderVar::ConfigPath => context.config_path = value,
            RenderVar::DataDir => context.data_dir = value,
            RenderVar::InstanceId => context.instance_id = value,
            RenderVar::Hostname => context.hostname = value,
            RenderVar::Domain => context.domain = value,
            RenderVar::CertPath => context.cert_path = value,
            RenderVar::KeyPath => context.key_path = value,
            RenderVar::CaBundlePath => context.ca_bundle_path = value,
            RenderVar::ManagerEndpoint => context.manager_endpoint = Some(value),
            RenderVar::MainPid => panic!("`main-pid` is not a context field"),
        }
    }

    #[test]
    fn every_host_resolved_variable_reads_its_own_context_field() {
        // Resolution is total — every variant has a field — and each variant
        // reads the field it names rather than a neighbour's.
        let text = rendered(&spec(Some(every_var_unit())), &every_var_context()).text;
        assert!(
            text.contains(
                "ExecStart=artifact-path config-path data-dir instance-id hostname domain \
                 cert-path key-path ca-bundle-path manager-endpoint\n"
            ),
            "got: {text}"
        );
        // `working_directory` resolves through the same field.
        assert!(text.contains("WorkingDirectory=data-dir\n"), "got: {text}");
    }

    #[test]
    fn every_host_resolved_value_goes_through_the_representability_rule() {
        // The check is applied to whatever the host resolved, not to one
        // favoured field: corrupting any of them refuses, naming that one.
        for var in HOST_RESOLVED_VARS {
            for bad in ["", "a\nb"] {
                let mut context = every_var_context();
                bind(&mut context, var, bad);
                let error = render_unit(&spec(Some(every_var_unit())), &context)
                    .expect_err("an unrepresentable resolved value must be rejected");
                assert!(
                    matches!(
                        error,
                        RenderError::UnrepresentableValue {
                            var: rejected,
                            ref value,
                        } if rejected == var && value == bad
                    ),
                    "{var:?} {bad:?} got: {error:?}"
                );
            }
        }
    }

    #[test]
    fn the_representability_rule_holds_in_every_position_a_variable_may_appear() {
        // `Environment=` resolves to raw text rather than a rendered argument,
        // and `WorkingDirectory=` renders a lone element rather than a list, so
        // each reaches the check by its own path. All three are pinned so a
        // later shortcut in one cannot drop it silently.
        let mut unit = review_unit();
        unit.exec_reload = Some(vec![
            Arg::Literal("/bin/kill".to_string()),
            Arg::Var(RenderVar::Hostname),
        ]);
        unit.environment = vec![("HOST".to_string(), Arg::Var(RenderVar::Domain))];

        for (var, bad) in [
            // `exec_start`, through the argument list.
            (RenderVar::ConfigPath, ""),
            // `exec_reload`, likewise.
            (RenderVar::Hostname, "a\nb"),
            // `working_directory`, a lone element.
            (RenderVar::DataDir, ""),
            // `environment`, resolved raw.
            (RenderVar::Domain, "a\nb"),
        ] {
            let mut context = review_context();
            bind(&mut context, var, bad);
            let error = render_unit(&spec(Some(unit.clone())), &context)
                .expect_err("an unrepresentable resolved value must be rejected");
            assert!(
                matches!(
                    error,
                    RenderError::UnrepresentableValue {
                        var: rejected,
                        ref value,
                    } if rejected == var && value == bad
                ),
                "{var:?} {bad:?} got: {error:?}"
            );
        }
    }

    #[test]
    fn a_file_name_component_outside_the_dns_label_rule_is_refused() {
        for bad in [
            "a/b",
            "..",
            "a b",
            "A",
            "a_b",
            "-a",
            "a-",
            "",
            &"a".repeat(64),
        ] {
            // All three components of the name are held to the same rule; the
            // context `service_name` included, which is the one a valid
            // registration template could otherwise be mistaken for covering.
            let mut namespace = review_context();
            namespace.namespace = bad;
            let mut service_name = review_context();
            service_name.service_name = bad;
            let mut instance = review_context();
            instance.instance = Some(bad);

            for (field, context) in [
                (NameField::Namespace, namespace),
                (NameField::ServiceName, service_name),
                (NameField::Instance, instance),
            ] {
                let error = render_unit(&spec(Some(review_unit())), &context)
                    .expect_err("a non-label file-name component must be rejected");
                assert!(
                    matches!(
                        error,
                        RenderError::InvalidNameComponent {
                            field: refused,
                            ref value,
                        } if refused == field && value == bad
                    ),
                    "{field} {bad:?} got: {error:?}"
                );
                // The refusal names which context field carried the value.
                assert!(error.to_string().contains(field.as_str()), "got: {error}");
            }
        }

        // The 63-octet counterpart of the rejected 64-octet one renders.
        let label = "a".repeat(63);
        let mut context = review_context();
        context.namespace = &label;
        assert_eq!(
            rendered(&spec(Some(review_unit())), &context).file_name,
            format!("{label}-review.service")
        );
    }

    #[test]
    fn a_spec_handed_in_directly_is_still_held_to_every_validator_rule() {
        // A registration-template rule, which needs the enclosing component.
        let mut mismatched = review_context();
        mismatched.component = "other";
        let error = render_unit(&spec(Some(review_unit())), &mismatched)
            .expect_err("a mismatched package_id must be rejected");
        assert!(
            matches!(
                error,
                RenderError::InvalidSpec(ModuleSpecError::PackageIdMismatch { .. })
            ),
            "got: {error:?}"
        );

        // A rule that needs the enclosing kind.
        let mut container = review_context();
        container.kind = ArtifactKind::ContainerImage;
        let error = render_unit(&spec(Some(review_unit())), &container)
            .expect_err("a unit on a container-image artifact must be rejected");
        assert!(
            matches!(
                error,
                RenderError::InvalidSpec(ModuleSpecError::UnexpectedUnit(
                    ArtifactKind::ContainerImage
                ))
            ),
            "got: {error:?}"
        );

        // A unit-template rule.
        let mut unit = review_unit();
        unit.description = String::new();
        let error = render_unit(&spec(Some(unit)), &review_context())
            .expect_err("an empty description must be rejected");
        assert!(
            matches!(
                error,
                RenderError::InvalidSpec(ModuleSpecError::EmptyDescription)
            ),
            "got: {error:?}"
        );
    }

    #[test]
    fn the_registration_template_is_validated_and_never_read() {
        let baseline = rendered(&spec(Some(review_unit())), &review_context());

        let mut varied = spec(Some(review_unit()));
        varied.registration.reload = ReloadSpec::DockerSighup {
            container: "giganto".to_string(),
        };
        varied.registration.cert_group_gid = Some(1000);
        let other = rendered(&varied, &review_context());
        assert_eq!(other.text, baseline.text);
        assert_eq!(other.file_name, baseline.file_name);

        // Where the two could disagree, the context wins.
        let mut disagreeing = spec(Some(review_unit()));
        disagreeing.registration.service_name = "not-review".to_string();
        let followed = rendered(&disagreeing, &review_context());
        assert_eq!(followed.file_name, "clumit-security-review.service");
        assert!(
            !followed.text.contains("not-review"),
            "got: {}",
            followed.text
        );
    }

    #[test]
    fn the_shared_escaping_rule_decides_quoting_and_doubling_in_each_position() {
        let mut unit = review_unit();
        unit.description = "50% done".to_string();
        unit.exec_start = vec![
            Arg::Var(RenderVar::ArtifactPath),
            Arg::Literal("--flag".to_string()),
            Arg::Literal("a b".to_string()),
            Arg::Literal("a$b".to_string()),
        ];
        unit.environment = vec![("Q".to_string(), Arg::Literal("a$b".to_string()))];

        let text = rendered(&spec(Some(unit)), &review_context()).text;
        assert!(
            text.contains("ExecStart=/opt/clumit-security/bin/review --flag \"a b\" a$$b\n"),
            "got: {text}"
        );
        // systemd expands nothing in `Environment=`, so the same value keeps
        // its single `$` there.
        assert!(text.contains("Environment=\"Q=a$b\"\n"), "got: {text}");
        // A `Description=` is a whole unquoted line and reaches the same
        // helper, so its `%` is doubled rather than emitted raw.
        assert!(text.contains("Description=50%% done\n"), "got: {text}");
    }

    #[test]
    fn each_placement_class_is_decided_by_its_own_fact_alone() {
        for component_assigned in [false, true] {
            for carries_modules in [false, true] {
                let facts = PlacementFacts {
                    component_assigned,
                    carries_modules,
                };

                let core = check_placement(PlacementClass::CoreHosts, facts);
                assert_eq!(
                    core.is_ok(),
                    component_assigned,
                    "core-hosts on {facts:?}: {core:?}"
                );

                // Including the co-located case, where both facts are set and
                // the module-host fact is still the one that decides.
                let module = check_placement(PlacementClass::ModuleHosts, facts);
                assert_eq!(
                    module.is_ok(),
                    carries_modules,
                    "module-hosts on {facts:?}: {module:?}"
                );

                for (class, outcome) in [
                    (PlacementClass::CoreHosts, core),
                    (PlacementClass::ModuleHosts, module),
                ] {
                    let Err(error) = outcome else {
                        continue;
                    };
                    assert!(
                        matches!(
                            error,
                            RenderError::PlacementRefused { class: refused, reason }
                                if refused == class && !reason.is_empty()
                        ),
                        "got: {error:?}"
                    );
                }
            }
        }

        // A host carrying core components but no distributed modules refuses a
        // module-hosts artifact, which an unconditional accept would not.
        assert!(
            check_placement(
                PlacementClass::ModuleHosts,
                PlacementFacts {
                    component_assigned: true,
                    carries_modules: false,
                },
            )
            .is_err()
        );
    }

    #[test]
    fn every_refusal_carries_an_operator_facing_reason() {
        let refusal = check_placement(
            PlacementClass::ModuleHosts,
            PlacementFacts {
                component_assigned: true,
                carries_modules: false,
            },
        )
        .expect_err("the module-host fact is clear");
        let message = refusal.to_string();
        assert!(message.contains("ModuleHosts"), "got: {message}");
        assert!(message.contains("distributed modules"), "got: {message}");
    }

    #[test]
    fn the_siro_account_renders_its_user_line() {
        let context = RenderContext {
            service_account: Some(ServiceAccount::Siro),
            ..review_context()
        };
        let unit = rendered(&spec(Some(review_unit())), &context);
        assert!(
            unit.text.contains("[Service]\nUser=clumit-siro\n"),
            "got: {}",
            unit.text
        );
        assert_eq!(ServiceAccount::Siro.as_str(), "clumit-siro");
    }

    /// A Siro context: an instance-suffixed main unit and the three
    /// certificate paths the watch units watch.
    fn siro_context() -> RenderContext<'static> {
        RenderContext {
            artifact_path: "/opt/clumit-security/bin/siro",
            config_path: "/etc/clumit-security/siro.toml",
            data_dir: "/var/lib/clumit-security/siro",
            instance_id: "001",
            hostname: UNUSED,
            domain: UNUSED,
            cert_path: "/var/lib/clumit-security/agent/siro-001/cert.pem",
            key_path: "/var/lib/clumit-security/agent/siro-001/key.pem",
            ca_bundle_path: "/var/lib/clumit-security/agent/siro-001/ca-bundle.pem",
            manager_endpoint: None,
            service_account: Some(ServiceAccount::Siro),
            privilege_profile: None,
            namespace: "clumit-security",
            service_name: "siro",
            instance: Some("001"),
            component: "siro",
            kind: ArtifactKind::NativeBinary,
        }
    }

    #[test]
    fn the_restart_watch_units_are_rendered_byte_for_byte() {
        let expected_path = "\
[Unit]
Description=Restart clumit-security-siro-001.service after its certificate, key or CA bundle changes

[Path]
PathChanged=/var/lib/clumit-security/agent/siro-001/cert.pem
PathChanged=/var/lib/clumit-security/agent/siro-001/key.pem
PathChanged=/var/lib/clumit-security/agent/siro-001/ca-bundle.pem
Unit=clumit-security-siro-001-cert-restart.service

[Install]
WantedBy=multi-user.target
";
        let expected_service = "\
[Unit]
Description=Restart clumit-security-siro-001.service after its certificate, key or CA bundle changes

[Service]
Type=oneshot
ExecStart=/usr/bin/systemctl try-restart clumit-security-siro-001.service
";
        let units = render_restart_watch(&siro_context()).expect("the context renders");
        assert_eq!(units.path.text, expected_path);
        assert_eq!(
            units.path.file_name,
            "clumit-security-siro-001-cert-restart.path"
        );
        assert_eq!(units.service.text, expected_service);
        assert_eq!(
            units.service.file_name,
            "clumit-security-siro-001-cert-restart.service"
        );
        // Neither runs as the supplied account, and nothing but the name and
        // the three paths reaches a byte.
        for text in [&units.path.text, &units.service.text] {
            assert!(!text.contains("User="), "got: {text}");
            assert!(!text.contains(UNUSED), "got: {text}");
        }
        // Rendering twice is byte-identical.
        assert_eq!(
            render_restart_watch(&siro_context()).expect("renders"),
            units
        );
    }

    #[test]
    fn the_restart_watch_units_name_the_unit_render_unit_names() {
        for instance in [None, Some("001")] {
            // `component` matches the fixture spec's package id, which
            // `render_unit` validates and the watch units never read.
            let context = RenderContext {
                instance,
                component: "example",
                ..siro_context()
            };
            let main = rendered(&spec(Some(review_unit())), &context).file_name;
            let stem = main.strip_suffix(".service").expect("a service unit");
            let units = render_restart_watch(&context).expect("the context renders");
            assert_eq!(units.path.file_name, format!("{stem}-cert-restart.path"));
            assert_eq!(
                units.service.file_name,
                format!("{stem}-cert-restart.service")
            );
            assert!(
                units.service.text.contains(&format!(
                    "ExecStart=/usr/bin/systemctl try-restart {main}\n"
                )),
                "got: {}",
                units.service.text
            );
            assert!(
                units
                    .path
                    .text
                    .contains(&format!("Unit={stem}-cert-restart.service\n")),
                "got: {}",
                units.path.text
            );
        }
    }

    #[test]
    fn a_watched_path_doubles_percent_and_keeps_everything_else() {
        let context = RenderContext {
            cert_path: "/var/lib/a b/50%/$cert.pem",
            ..siro_context()
        };
        let units = render_restart_watch(&context).expect("the context renders");
        assert!(
            units
                .path
                .text
                .contains("\nPathChanged=/var/lib/a b/50%%/$cert.pem\n"),
            "got: {}",
            units.path.text
        );
    }

    #[test]
    fn the_restart_watch_refuses_an_unrepresentable_path() {
        for (var, bad) in [
            (RenderVar::CertPath, "/a\nb"),
            (RenderVar::KeyPath, ""),
            (RenderVar::CaBundlePath, "/a\0b"),
            // Representable, but systemd would not read these back unchanged
            // from a `PathChanged=` line: a trailing backslash continues the
            // line onto `Unit=`, a trailing space is stripped, and a relative
            // path is ignored.
            (RenderVar::CertPath, "/var/lib/a\\"),
            (RenderVar::KeyPath, "/var/lib/a "),
            (RenderVar::CaBundlePath, "relative/ca-bundle.pem"),
        ] {
            let mut context = siro_context();
            match var {
                RenderVar::CertPath => context.cert_path = bad,
                RenderVar::KeyPath => context.key_path = bad,
                _ => context.ca_bundle_path = bad,
            }
            let error = render_restart_watch(&context).expect_err("must be refused");
            assert!(
                matches!(
                    error,
                    RenderError::UnrepresentableValue {
                        var: refused,
                        ref value,
                    } if refused == var && value == bad
                ),
                "{var:?} {bad:?} got: {error:?}"
            );
        }
    }

    #[test]
    fn the_restart_watch_refuses_an_invalid_name_component() {
        for bad in ["a/b", "..", "A", "", "-a"] {
            let mut namespace = siro_context();
            namespace.namespace = bad;
            let mut service_name = siro_context();
            service_name.service_name = bad;
            let mut instance = siro_context();
            instance.instance = Some(bad);
            for (field, context) in [
                (NameField::Namespace, namespace),
                (NameField::ServiceName, service_name),
                (NameField::Instance, instance),
            ] {
                let error = render_restart_watch(&context).expect_err("must be refused");
                assert!(
                    matches!(
                        error,
                        RenderError::InvalidNameComponent {
                            field: refused,
                            ref value,
                        } if refused == field && value == bad
                    ),
                    "{field} {bad:?} got: {error:?}"
                );
            }
        }
    }
}
