//! Public launchd contract: fixed bytes, parsed values and validation boundaries.

use std::mem::discriminant;

use deploy_core::executor::ServiceAccount;
use deploy_core::layout::Layout;
use deploy_core::managed_config::{ManagedConfigInputs, ManagedConfigValues};
use deploy_core::manifest::{ArtifactKind, TargetOs};
use deploy_core::module_spec::{
    Arg, KeepAlive, LaunchdTemplate, ModuleSpec, ModuleSpecError, PlacementClass,
    PrivilegeProfileName, RegistrationTemplate, ReloadSpec, RenderVar, RunAs, validate,
    validate_for_os,
};
use deploy_core::render::{NameField, RenderContext, RenderError, RenderedPlist, render_launchd};
use plist::Value;

fn template() -> LaunchdTemplate {
    LaunchdTemplate {
        program_arguments: vec![
            Arg::Var(RenderVar::ArtifactPath),
            Arg::Literal("--config".into()),
            Arg::Var(RenderVar::ConfigPath),
        ],
        working_directory: Some(Arg::Var(RenderVar::DataDir)),
        environment: vec![("NAME".into(), Arg::Literal("value".into()))],
        keep_alive: KeepAlive::Always,
        throttle_interval: 10,
        exit_timeout: 30,
        run_as: None,
    }
}

fn spec() -> ModuleSpec {
    ModuleSpec {
        unit: None,
        launchd: Some(template()),
        registration: RegistrationTemplate {
            package_id: "flared".into(),
            service_name: "flared".into(),
            reload: ReloadSpec::None,
            cert_group_gid: None,
        },
        placement: PlacementClass::ModuleHosts,
    }
}

fn context() -> RenderContext<'static> {
    RenderContext {
        artifact_path: "/opt/clumit-security/bin/flared",
        config_path: "/private/etc/clumit-security/modules/flared/001/config.toml",
        data_dir: "/private/var/lib/clumit-security/modules/flared/001",
        instance_id: "001",
        hostname: "host",
        domain: "example.test",
        cert_path: "/cert.pem",
        key_path: "/key.pem",
        ca_bundle_path: "/ca.pem",
        manager_endpoint: None,
        service_account: Some(ServiceAccount::Security),
        privilege_profile: None,
        namespace: "clumit-security",
        service_name: "flared",
        instance: Some("001"),
        component: "flared",
        kind: ArtifactKind::NativeBinary,
    }
}

fn string(value: &str) -> Value {
    Value::String(value.into())
}

fn assert_parsed(rendered: &RenderedPlist, spec: &ModuleSpec, ctx: &RenderContext<'_>) {
    let template = spec.launchd.as_ref().unwrap();
    let mut expected = plist::Dictionary::new();
    expected.insert("Label".into(), string(&rendered.label));
    expected.insert(
        "ProgramArguments".into(),
        Value::Array(vec![
            string(ctx.artifact_path),
            string("--config"),
            string(ctx.config_path),
        ]),
    );
    if template.working_directory.is_some() {
        expected.insert("WorkingDirectory".into(), string(ctx.data_dir));
    }
    if !template.environment.is_empty() {
        let mut environment = plist::Dictionary::new();
        environment.insert("NAME".into(), string("value"));
        expected.insert(
            "EnvironmentVariables".into(),
            Value::Dictionary(environment),
        );
    }
    if template.run_as.is_none() {
        expected.insert("UserName".into(), string("clumit-security"));
        expected.insert("GroupName".into(), string("clumit-security"));
    }
    expected.insert("RunAtLoad".into(), Value::Boolean(true));
    expected.insert("KeepAlive".into(), Value::Boolean(true));
    expected.insert("ThrottleInterval".into(), Value::Integer(10.into()));
    expected.insert("ExitTimeOut".into(), Value::Integer(30.into()));
    let log = format!(
        "/private/var/log/clumit-security/{}.stderr.log",
        rendered.label
    );
    expected.insert("StandardOutPath".into(), string(&log));
    expected.insert("StandardErrorPath".into(), string(&log));
    let parsed = Value::from_reader_xml(rendered.text.as_bytes()).unwrap();
    assert_eq!(parsed, Value::Dictionary(expected));
}

#[test]
fn every_variant_has_fixed_bytes_and_exact_parsed_values() {
    let goldens = [
        include_str!("fixtures/launchd/instanced.plist"),
        include_str!("fixtures/launchd/empty-environment.plist"),
        include_str!("fixtures/launchd/root.plist"),
        include_str!("fixtures/launchd/no-working-directory.plist"),
        include_str!("fixtures/launchd/singleton.plist"),
    ];
    for (variant, golden) in goldens.into_iter().enumerate() {
        let mut spec = spec();
        let template = spec.launchd.as_mut().unwrap();
        let mut context = context();
        match variant {
            0 => {}
            1 => template.environment.clear(),
            2 => template.run_as = Some(RunAs::Root),
            3 => template.working_directory = None,
            4 => context.instance = None,
            _ => unreachable!(),
        }
        let rendered = render_launchd(&spec, &context).unwrap();
        let label = if context.instance.is_some() {
            "clumit-security-flared-001"
        } else {
            "clumit-security-flared"
        };
        assert_eq!(rendered.label, label);
        assert_eq!(rendered.file_name, format!("{label}.plist"));
        assert_eq!(rendered.text, golden, "variant {variant}");
        assert_eq!(render_launchd(&spec, &context).unwrap(), rendered);
        assert_parsed(&rendered, &spec, &context);
    }
}

#[test]
fn labels_agree_with_managed_config_for_singletons_and_instances() {
    for instance in [None, Some("001")] {
        let ctx = RenderContext {
            instance,
            ..context()
        };
        let rendered = render_launchd(&spec(), &ctx).unwrap();
        let layout = Layout::for_target_os(ctx.namespace, TargetOs::Macos);
        let values = ManagedConfigValues::new(
            ManagedConfigInputs {
                layout,
                component: ctx.component,
                instance_id: ctx.instance_id,
                service_name: ctx.service_name,
                instance,
                cert_path: ctx.cert_path,
                key_path: ctx.key_path,
                ca_bundle_path: ctx.ca_bundle_path,
            },
            [],
        )
        .unwrap();
        assert_eq!(
            values.log_path(),
            Some(format!("{}/{}.log", layout.log_dir().display(), rendered.label).as_str())
        );
    }
}

#[test]
fn strings_are_xml_escaped_and_environment_keeps_declared_order() {
    let mut spec = spec();
    let template = spec.launchd.as_mut().unwrap();
    template.environment = vec![
        ("Z".into(), Arg::Literal("&<>\"'".into())),
        ("A".into(), Arg::Var(RenderVar::Hostname)),
    ];
    let ctx = RenderContext {
        artifact_path: "/a&<>/binary",
        hostname: "&<>\"'",
        ..context()
    };
    let rendered = render_launchd(&spec, &ctx).unwrap();
    assert!(
        rendered
            .text
            .contains("<string>/a&amp;&lt;&gt;/binary</string>")
    );
    assert!(rendered.text.contains("<string>&amp;&lt;&gt;\"'</string>"));
    assert!(
        rendered.text.find("<key>Z</key>").unwrap() < rendered.text.find("<key>A</key>").unwrap()
    );
    let parsed = Value::from_reader_xml(rendered.text.as_bytes()).unwrap();
    let env = parsed
        .as_dictionary()
        .unwrap()
        .get("EnvironmentVariables")
        .unwrap()
        .as_dictionary()
        .unwrap();
    assert_eq!(env.get("Z"), Some(&string("&<>\"'")));
    assert_eq!(env.get("A"), Some(&string(ctx.hostname)));
    assert_eq!(
        parsed
            .as_dictionary()
            .unwrap()
            .get("ProgramArguments")
            .unwrap()
            .as_array()
            .unwrap()
            .first(),
        Some(&string(ctx.artifact_path))
    );
}

#[test]
fn all_context_variables_preserve_their_raw_values_in_plist_strings() {
    let ctx = RenderContext {
        artifact_path: "/a b/雪/$binary%\\",
        config_path: "/config/$file%\\",
        data_dir: "/data/$dir%\\",
        instance_id: "$instance%\\",
        hostname: "$host%\\",
        domain: "$domain%\\",
        cert_path: "/cert/$file%\\",
        key_path: "/key/$file%\\",
        ca_bundle_path: "/ca/$file%\\",
        manager_endpoint: Some("$manager%\\"),
        ..context()
    };
    let variables = [
        (RenderVar::ArtifactPath, ctx.artifact_path),
        (RenderVar::ConfigPath, ctx.config_path),
        (RenderVar::DataDir, ctx.data_dir),
        (RenderVar::InstanceId, ctx.instance_id),
        (RenderVar::Hostname, ctx.hostname),
        (RenderVar::Domain, ctx.domain),
        (RenderVar::CertPath, ctx.cert_path),
        (RenderVar::KeyPath, ctx.key_path),
        (RenderVar::CaBundlePath, ctx.ca_bundle_path),
        (RenderVar::ManagerEndpoint, ctx.manager_endpoint.unwrap()),
    ];
    for (var, value) in variables {
        let mut spec = spec();
        let template = spec.launchd.as_mut().unwrap();
        template.program_arguments = vec![
            Arg::Var(RenderVar::ArtifactPath),
            Arg::Var(var),
            Arg::Literal("$MAINPID % \\ 雪".into()),
        ];
        template.working_directory = Some(Arg::Var(var));
        template.environment = vec![("VALUE".into(), Arg::Var(var))];
        let rendered = render_launchd(&spec, &ctx).unwrap();
        let parsed = Value::from_reader_xml(rendered.text.as_bytes()).unwrap();
        let dict = parsed.as_dictionary().unwrap();
        assert_eq!(
            dict.get("ProgramArguments"),
            Some(&Value::Array(vec![
                string(ctx.artifact_path),
                string(value),
                string("$MAINPID % \\ 雪"),
            ])),
            "{var:?}"
        );
        assert_eq!(
            dict.get("WorkingDirectory"),
            Some(&string(value)),
            "{var:?}"
        );
        assert_eq!(
            dict.get("EnvironmentVariables")
                .unwrap()
                .as_dictionary()
                .unwrap()
                .get("VALUE"),
            Some(&string(value)),
            "{var:?}"
        );
    }
}

type InvalidTemplateCase = (fn(&mut LaunchdTemplate), ModuleSpecError);

#[test]
fn every_invalid_field_is_refused_by_validation_and_rendering() {
    let cases: [InvalidTemplateCase; 13] = [
        (
            |t| t.program_arguments.clear(),
            ModuleSpecError::EmptyProgramArguments,
        ),
        (
            |t| *t.program_arguments.first_mut().unwrap() = Arg::Literal("/bin/x".into()),
            ModuleSpecError::ProgramArgumentsNotArtifactPath,
        ),
        (
            |t| *t.program_arguments.first_mut().unwrap() = Arg::Var(RenderVar::ConfigPath),
            ModuleSpecError::ProgramArgumentsNotArtifactPath,
        ),
        (
            |t| t.program_arguments.push(Arg::Var(RenderVar::MainPid)),
            ModuleSpecError::MainPidOutsideExecReload,
        ),
        (
            |t| t.working_directory = Some(Arg::Var(RenderVar::MainPid)),
            ModuleSpecError::MainPidOutsideExecReload,
        ),
        (
            |t| t.environment.first_mut().unwrap().1 = Arg::Var(RenderVar::MainPid),
            ModuleSpecError::MainPidOutsideExecReload,
        ),
        (
            |t| t.environment.first_mut().unwrap().0 = "1NAME".into(),
            ModuleSpecError::InvalidEnvironmentKey("1NAME".into()),
        ),
        (
            |t| t.throttle_interval = 0,
            ModuleSpecError::ZeroThrottleInterval,
        ),
        (|t| t.exit_timeout = 0, ModuleSpecError::ZeroExitTimeout),
        (
            |t| t.program_arguments.push(Arg::Literal(String::new())),
            ModuleSpecError::EmptyLiteral,
        ),
        (
            |t| t.working_directory = Some(Arg::Literal(String::new())),
            ModuleSpecError::EmptyLiteral,
        ),
        (
            |t| t.environment.first_mut().unwrap().1 = Arg::Literal(String::new()),
            ModuleSpecError::EmptyLiteral,
        ),
        (
            |t| *t.program_arguments.first_mut().unwrap() = Arg::Var(RenderVar::MainPid),
            ModuleSpecError::ProgramArgumentsNotArtifactPath,
        ),
    ];
    for (edit, expected) in cases {
        let mut spec = spec();
        edit(spec.launchd.as_mut().unwrap());
        let error = validate_for_os(&spec, "flared", ArtifactKind::NativeBinary, TargetOs::Macos)
            .unwrap_err();
        assert_eq!(discriminant(&error), discriminant(&expected), "{error:?}");
        let RenderError::InvalidSpec(error) = render_launchd(&spec, &context()).unwrap_err() else {
            panic!("expected invalid spec")
        };
        assert_eq!(discriminant(&error), discriminant(&expected), "{error:?}");
    }
    for key in ["", "A-B", "A B", "A\n", "é", "A=", "_GOOD!", "GOOD\0"] {
        let mut spec = spec();
        spec.launchd
            .as_mut()
            .unwrap()
            .environment
            .first_mut()
            .unwrap()
            .0 = key.into();
        assert!(matches!(
            validate_for_os(&spec, "flared", ArtifactKind::NativeBinary, TargetOs::Macos),
            Err(ModuleSpecError::InvalidEnvironmentKey(_))
        ));
        assert!(render_launchd(&spec, &context()).is_err());
    }
    for key in ["_", "NAME", "_Name_012"] {
        let mut spec = spec();
        spec.launchd
            .as_mut()
            .unwrap()
            .environment
            .first_mut()
            .unwrap()
            .0 = key.into();
        render_launchd(&spec, &context()).unwrap();
    }
}

#[test]
fn every_unicode_control_is_refused_in_literals_and_resolved_values() {
    for control in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}') {
        let invalid = format!("a{control}b");
        for slot in 0..3 {
            let mut spec = spec();
            let t = spec.launchd.as_mut().unwrap();
            match slot {
                0 => t.program_arguments.push(Arg::Literal(invalid.clone())),
                1 => t.working_directory = Some(Arg::Literal(invalid.clone())),
                2 => t.environment.first_mut().unwrap().1 = Arg::Literal(invalid.clone()),
                _ => unreachable!(),
            }
            assert!(
                validate_for_os(&spec, "flared", ArtifactKind::NativeBinary, TargetOs::Macos)
                    .is_err()
            );
            assert!(matches!(
                render_launchd(&spec, &context()),
                Err(RenderError::InvalidSpec(_))
            ));
        }
        for ctx in [
            RenderContext {
                artifact_path: &invalid,
                ..context()
            },
            RenderContext {
                config_path: &invalid,
                ..context()
            },
            RenderContext {
                data_dir: &invalid,
                ..context()
            },
        ] {
            assert!(matches!(
                render_launchd(&spec(), &ctx),
                Err(RenderError::UnrepresentableValue { .. })
            ));
        }
        let mut spec = spec();
        spec.launchd
            .as_mut()
            .unwrap()
            .environment
            .first_mut()
            .unwrap()
            .1 = Arg::Var(RenderVar::Hostname);
        let ctx = RenderContext {
            hostname: &invalid,
            ..context()
        };
        assert!(matches!(
            render_launchd(&spec, &ctx),
            Err(RenderError::UnrepresentableValue { .. })
        ));
    }
}

#[test]
fn absent_accounts_templates_and_selected_profiles_are_refused() {
    let ctx = RenderContext {
        service_account: None,
        ..context()
    };
    assert!(matches!(
        render_launchd(&spec(), &ctx),
        Err(RenderError::MissingServiceAccount)
    ));
    let mut root = spec();
    root.launchd.as_mut().unwrap().run_as = Some(RunAs::Root);
    assert_eq!(
        render_launchd(&root, &ctx).unwrap(),
        render_launchd(&root, &context()).unwrap()
    );
    let mut missing = spec();
    missing.launchd = None;
    assert!(matches!(
        render_launchd(&missing, &context()),
        Err(RenderError::InvalidSpec(ModuleSpecError::MissingLaunchd))
    ));
    for profile in [PrivilegeProfileName::Root, PrivilegeProfileName::Replay] {
        let ctx = RenderContext {
            privilege_profile: Some(profile),
            ..context()
        };
        assert!(matches!(
            render_launchd(&spec(), &ctx),
            Err(RenderError::UnexpectedPrivilegeProfile { .. })
        ));
    }
    let mut spec = spec();
    spec.launchd
        .as_mut()
        .unwrap()
        .environment
        .first_mut()
        .unwrap()
        .1 = Arg::Var(RenderVar::ManagerEndpoint);
    assert!(matches!(
        render_launchd(&spec, &context()),
        Err(RenderError::UnresolvedVariable {
            var: RenderVar::ManagerEndpoint
        })
    ));
}

#[test]
fn invalid_label_components_report_their_context_field() {
    for (field, ctx) in [
        (
            NameField::Namespace,
            RenderContext {
                namespace: "bad/name",
                ..context()
            },
        ),
        (
            NameField::ServiceName,
            RenderContext {
                service_name: "Bad",
                ..context()
            },
        ),
        (
            NameField::Instance,
            RenderContext {
                instance: Some(""),
                ..context()
            },
        ),
    ] {
        assert!(
            matches!(render_launchd(&spec(), &ctx), Err(RenderError::InvalidNameComponent { field: got, .. }) if got == field)
        );
    }
}

#[test]
fn every_artifact_kind_obeys_os_pairing() {
    for kind in [
        ArtifactKind::NativeBinary,
        ArtifactKind::ComposeBundle,
        ArtifactKind::StaticAssets,
        ArtifactKind::ContainerImage,
    ] {
        assert!(matches!(
            validate_for_os(&spec(), "flared", kind, TargetOs::Linux),
            Err(ModuleSpecError::UnexpectedLaunchd)
        ));
        assert!(matches!(
            validate(&spec(), "flared", kind),
            Err(ModuleSpecError::UnexpectedLaunchd)
        ));
        let mut missing = spec();
        missing.launchd = None;
        if kind == ArtifactKind::NativeBinary {
            validate_for_os(&spec(), "flared", kind, TargetOs::Macos).unwrap();
            assert!(matches!(
                validate_for_os(&missing, "flared", kind, TargetOs::Macos),
                Err(ModuleSpecError::MissingLaunchd)
            ));
        } else {
            for spec in [spec(), missing] {
                assert!(
                    matches!(validate_for_os(&spec, "flared", kind, TargetOs::Macos), Err(ModuleSpecError::UnsupportedKindOnMacos(got)) if got == kind)
                );
                let ctx = RenderContext { kind, ..context() };
                assert!(
                    matches!(render_launchd(&spec, &ctx), Err(RenderError::InvalidSpec(ModuleSpecError::UnsupportedKindOnMacos(got))) if got == kind)
                );
            }
        }
    }
}

#[test]
fn launchd_serde_round_trips_and_stays_closed() {
    let template = template();
    let wire = serde_json::to_string(&template).unwrap();
    assert_eq!(
        wire,
        r#"{"program_arguments":[{"var":"artifact-path"},{"literal":"--config"},{"var":"config-path"}],"working_directory":{"var":"data-dir"},"environment":[["NAME",{"literal":"value"}]],"keep_alive":"always","throttle_interval":10,"exit_timeout":30}"#
    );
    assert_eq!(
        serde_json::from_str::<LaunchdTemplate>(&wire).unwrap(),
        template
    );
    let spec = spec();
    assert_eq!(
        serde_json::from_str::<ModuleSpec>(&serde_json::to_string(&spec).unwrap()).unwrap(),
        spec
    );
    for field in ["raw_plist", "ProcessType", "user", "surprise"] {
        let bad = wire.replacen('{', &format!("{{\"{field}\":\"x\","), 1);
        assert!(serde_json::from_str::<LaunchdTemplate>(&bad).is_err());
    }
    for policy in ["Always", "never", "on-failure", "true", ""] {
        assert!(
            serde_json::from_str::<LaunchdTemplate>(
                &wire.replace("\"always\"", &format!("\"{policy}\""))
            )
            .is_err()
        );
    }
    let mut root = template;
    root.run_as = Some(RunAs::Root);
    root.working_directory = None;
    assert_eq!(
        serde_json::from_str::<LaunchdTemplate>(&serde_json::to_string(&root).unwrap()).unwrap(),
        root
    );
}

#[test]
fn restart_reload_is_also_rejected_by_the_renderer() {
    let mut spec = spec();
    spec.registration.reload = ReloadSpec::Restart;
    assert!(matches!(
        render_launchd(&spec, &context()),
        Err(RenderError::InvalidSpec(ModuleSpecError::RestartOnMacos))
    ));
}

#[cfg(feature = "test-support")]
#[test]
fn account_strings_are_escaped_and_control_characters_are_refused() {
    let ctx = RenderContext {
        service_account: Some(ServiceAccount::Fixture("a&<>")),
        ..context()
    };
    let rendered = render_launchd(&spec(), &ctx).unwrap();
    assert!(rendered.text.contains("<string>a&amp;&lt;&gt;</string>"));
    let parsed = Value::from_reader_xml(rendered.text.as_bytes()).unwrap();
    assert_eq!(
        parsed.as_dictionary().unwrap().get("UserName"),
        Some(&string("a&<>"))
    );
    assert_eq!(
        parsed.as_dictionary().unwrap().get("GroupName"),
        Some(&string("a&<>"))
    );
    let ctx = RenderContext {
        service_account: Some(ServiceAccount::Fixture("bad\naccount")),
        ..context()
    };
    assert!(matches!(
        render_launchd(&spec(), &ctx),
        Err(RenderError::UnrepresentablePlistValue(_))
    ));
}
