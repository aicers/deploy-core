//! ML-DSA compatibility and trust-set rotation regressions.
use rcgen::{
    PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_44, PKCS_ML_DSA_65, PKCS_ML_DSA_87, SignatureAlgorithm,
};
use rustls_pki_types::CertificateDer;
use x509_parser::{
    asn1_rs::{Any, Class, Sequence, Tag},
    prelude::{FromDer, X509Certificate},
};

use super::*;

fn ca(alg: &'static SignatureAlgorithm, name: &str, parent: Option<&Ca>) -> Ca {
    ca_with_serial(alg, name, parent, None)
}

fn ca_with_serial(
    alg: &'static SignatureAlgorithm,
    name: &str,
    parent: Option<&Ca>,
    serial: Option<rcgen::SerialNumber>,
) -> Ca {
    let key = KeyPair::generate_for(alg).unwrap();
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.serial_number = serial;
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let cert = match parent {
        Some(parent) => params.signed_by(&key, &parent.issuer).unwrap(),
        None => params.self_signed(&key).unwrap(),
    };
    Ca {
        pem: cert.pem(),
        issuer: Issuer::new(params, key),
    }
}

fn credential(root: &Ca, alg: &'static SignatureAlgorithm, current: bool) -> (String, String) {
    let key = KeyPair::generate_for(alg).unwrap();
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    let (before, after) = if current { window_now() } else { window() };
    params.not_before = before;
    params.not_after = after;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    (
        params.signed_by(&key, &root.issuer).unwrap().pem(),
        key.serialize_pem(),
    )
}

fn validate(cert: &str, key: &str, bundle: &str, anchors: &str) -> Result<(), TrustError> {
    validate_material(
        cert.as_bytes(),
        key.as_bytes(),
        bundle.as_bytes(),
        anchors.as_bytes(),
        NOW,
    )
}

fn redacted(error: &TrustError) {
    for text in [error.to_string(), format!("{error:?}")] {
        assert!(!text.contains("-----BEGIN"));
        assert!(!text.contains("PRIVATE KEY"));
    }
}

#[test]
fn mixed_leaf_and_issuer_algorithms_and_intermediate_activate() {
    for root_alg in [&PKCS_ECDSA_P256_SHA256, &PKCS_ML_DSA_87] {
        let root = ca(root_alg, "root", None);
        validate_anchor(root.pem.as_bytes()).unwrap();
        for leaf_alg in [&PKCS_ECDSA_P256_SHA256, &PKCS_ML_DSA_87] {
            let (cert, key) = credential(&root, leaf_alg, false);
            validate(&cert, &key, &root.pem, &root.pem).unwrap();
        }
        let intermediate = ca(&PKCS_ML_DSA_87, "intermediate", Some(&root));
        let (cert, key) = credential(&intermediate, &PKCS_ML_DSA_87, false);
        validate(
            &format!("{cert}{}", intermediate.pem),
            &key,
            &root.pem,
            &root.pem,
        )
        .unwrap();
    }
}

#[test]
fn smaller_parameter_sets_are_refused_on_leaves_and_intermediates() {
    let root = ca(&PKCS_ECDSA_P256_SHA256, "root", None);
    for alg in [&PKCS_ML_DSA_44, &PKCS_ML_DSA_65] {
        let foreign = ca(alg, "foreign", None);
        let (cert, key) = credential(&foreign, &PKCS_ECDSA_P256_SHA256, false);
        let error = validate(&cert, &key, &foreign.pem, &foreign.pem).unwrap_err();
        assert!(matches!(error, TrustError::ChainInvalid(_)));
        redacted(&error);
        // The leaf signature is supported; only the intermediate's signature
        // uses the excluded parameter set.
        let supported_intermediate = ca(&PKCS_ML_DSA_87, "supported", Some(&foreign));
        let (cert, key) = credential(&supported_intermediate, &PKCS_ML_DSA_87, false);
        let error = validate(&cert, &key, &supported_intermediate.pem, &foreign.pem).unwrap_err();
        assert!(matches!(error, TrustError::ChainInvalid(_)));
        redacted(&error);
        let intermediate = ca(alg, "intermediate", Some(&root));
        let (cert, key) = credential(&intermediate, &PKCS_ML_DSA_87, false);
        let error = validate(&cert, &key, &intermediate.pem, &root.pem).unwrap_err();
        assert!(matches!(error, TrustError::ChainInvalid(_)));
        redacted(&error);
        let (cert, key) = credential(&root, alg, false);
        let error = validate(&cert, &key, &root.pem, &root.pem).unwrap_err();
        assert!(matches!(error, TrustError::UnsupportedKey));
        redacted(&error);
    }
}

#[test]
fn mldsa_keys_still_require_exactly_one_pkcs8_pem_block() {
    let root = ca(&PKCS_ML_DSA_87, "root", None);
    let (cert, key) = credential(&root, &PKCS_ML_DSA_87, false);
    for invalid in [
        key.replace("PRIVATE KEY", "EC PRIVATE KEY"),
        key.replace("PRIVATE KEY", "ML-DSA PRIVATE KEY"),
        format!("{key}{key}"),
        "not PEM".to_string(),
    ] {
        let error = validate(&cert, &invalid, &root.pem, &root.pem).unwrap_err();
        assert!(matches!(error, TrustError::Pem { .. }));
        // PEM errors can identify a block's label, but must never carry its
        // encoded body (or the body of the certificate).
        for text in [error.to_string(), format!("{error:?}")] {
            for pem in [&key, &cert] {
                assert!(!text.contains(pem));
                assert!(!text.contains(pem.lines().nth(1).unwrap()));
            }
        }
    }
    assert_eq!(
        TrustError::UnsupportedKey.to_string(),
        "roxyd private key is not a supported PKCS#8 ECDSA, RSA, or ML-DSA-87 key"
    );
    redacted(&TrustError::UnsupportedKey);
}

#[test]
fn rotation_uses_both_roots_in_either_order_and_accepts_duplicates() {
    let old = ca(&PKCS_ECDSA_P256_SHA256, "old", None);
    let new = ca(&PKCS_ML_DSA_87, "new", None);
    let third = ca(&PKCS_ECDSA_P256_SHA256, "third", None);
    for anchors in [
        format!("{}{}", old.pem, new.pem),
        format!("{}{}", new.pem, old.pem),
    ] {
        validate_anchor(anchors.as_bytes()).unwrap();
        for (root, trusted) in [(&old, true), (&new, true), (&third, false)] {
            let (cert, key) = credential(root, &PKCS_ECDSA_P256_SHA256, false);
            let result = validate(&cert, &key, &root.pem, &anchors);
            if trusted {
                result.unwrap();
            } else {
                assert!(matches!(result, Err(TrustError::ChainInvalid(_))));
            }
        }
    }
    let anchors = format!("{}{}", new.pem, new.pem);
    validate_anchor(anchors.as_bytes()).unwrap();
    let (cert, key) = credential(&new, &PKCS_ML_DSA_87, false);
    validate(&cert, &key, &new.pem, &anchors).unwrap();
}

#[test]
fn every_anchor_is_shape_checked_with_its_position() {
    let root = ca(&PKCS_ML_DSA_87, "root", None);
    let intermediate = ca(&PKCS_ML_DSA_87, "intermediate", Some(&root));
    let key = KeyPair::generate().unwrap();
    let non_ca = CertificateParams::new(Vec::new())
        .unwrap()
        .self_signed(&key)
        .unwrap()
        .pem();
    let malformed = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n";
    for (invalid, reason) in [
        (&intermediate.pem[..], "not self-signed"),
        (&non_ca[..], "not a CA"),
        (malformed, "not a certificate"),
    ] {
        for (anchors, position) in [
            (format!("{invalid}{}", root.pem), 1),
            (format!("{}{invalid}", root.pem), 2),
        ] {
            let error = validate_anchor(anchors.as_bytes()).unwrap_err();
            assert!(
                matches!(&error, TrustError::BadAnchor(message) if message.contains(&format!("certificate {position} of 2")) && message.contains(reason))
            );
            redacted(&error);
        }
    }
    let (cert, key) = credential(&root, &PKCS_ML_DSA_87, false);
    for anchors in [
        format!("{malformed}{}", root.pem),
        format!("{}{malformed}", root.pem),
    ] {
        assert!(matches!(
            validate(&cert, &key, &root.pem, &anchors),
            Err(TrustError::ChainInvalid(_))
        ));
    }
}

#[test]
fn mldsa_validity_eku_and_key_mismatch_are_enforced() {
    let root = ca(&PKCS_ML_DSA_87, "root", None);
    let (cert, _) = credential(&root, &PKCS_ML_DSA_87, false);
    let (_, other_key) = credential(&root, &PKCS_ML_DSA_87, false);
    let error = validate(&cert, &other_key, &root.pem, &root.pem).unwrap_err();
    assert!(matches!(error, TrustError::KeyMismatch));
    redacted(&error);
    let key = KeyPair::generate_for(&PKCS_ML_DSA_87).unwrap();
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.not_before = now_offset() - time::Duration::days(10);
    params.not_after = now_offset() - time::Duration::days(1);
    let cert = params.signed_by(&key, &root.issuer).unwrap().pem();
    assert!(matches!(
        validate(&cert, &key.serialize_pem(), &root.pem, &root.pem),
        Err(TrustError::Validity { .. })
    ));
    let (before, after) = window();
    params.not_before = before;
    params.not_after = after;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.signed_by(&key, &root.issuer).unwrap().pem();
    assert!(matches!(
        validate(&cert, &key.serialize_pem(), &root.pem, &root.pem),
        Err(TrustError::ClientAuthMissing)
    ));
}

#[test]
fn activation_installs_mldsa_and_a_leaf_under_the_second_root() {
    for two_roots in [false, true] {
        let fx = fixture();
        let new = ca(&PKCS_ML_DSA_87, "new", None);
        let anchors = if two_roots {
            format!("{}{}", fx.root.pem, new.pem)
        } else {
            new.pem.clone()
        };
        let (cert, key) = credential(&new, &PKCS_ML_DSA_87, true);
        std::fs::write(&fx.paths.anchor, anchors).unwrap();
        std::fs::write(&fx.paths.staging_cert, &cert).unwrap();
        std::fs::write(&fx.paths.staging_key, key).unwrap();
        std::fs::write(&fx.paths.staging_ca, &new.pem).unwrap();
        assert_eq!(
            activate_with_paths(&fx.paths).unwrap(),
            Activation {
                generation: 1,
                changed: true
            }
        );
        assert_eq!(active_target(&fx), "gen-1");
        assert_eq!(
            std::fs::read_to_string(fx.paths.active_link().join("roxyd-cert.pem")).unwrap(),
            cert
        );
    }
}

fn non_ca(alg: &'static SignatureAlgorithm) -> Ca {
    let key = KeyPair::generate_for(alg).unwrap();
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, "non-ca");
    let cert = params.self_signed(&key).unwrap();
    Ca {
        pem: cert.pem(),
        issuer: Issuer::new(params, key),
    }
}

/// Exercises both entry points, including preservation of an installed generation.
fn check_anchor_activation(root: &Ca, anchors: &str, refusal: Option<(&str, &str)>) {
    let (cert, key) = credential(root, &PKCS_ECDSA_P256_SHA256, false);
    let result = validate(&cert, &key, &root.pem, anchors);
    let check_error = |error: TrustError| {
        let (position, reason) = refusal.unwrap();
        assert!(
            matches!(&error, TrustError::ChainInvalid(message)
            if message.contains(position) && message.contains(reason)),
            "{error:?}"
        );
        redacted(&error);
        for text in [error.to_string(), format!("{error:?}")] {
            for pem in [anchors, &cert, &key] {
                assert!(!text.contains(pem.lines().nth(1).unwrap()));
            }
        }
    };
    if refusal.is_some() {
        check_error(result.unwrap_err());
    } else {
        result.unwrap();
    }

    let fx = fixture();
    stage_valid(&fx);
    activate_with_paths(&fx.paths).unwrap();
    let installed = std::fs::read(fx.paths.active_link().join("roxyd-cert.pem")).unwrap();
    let (cert, key) = credential(root, &PKCS_ECDSA_P256_SHA256, true);
    std::fs::write(&fx.paths.anchor, anchors).unwrap();
    std::fs::write(&fx.paths.staging_cert, &cert).unwrap();
    std::fs::write(&fx.paths.staging_key, key).unwrap();
    std::fs::write(&fx.paths.staging_ca, &root.pem).unwrap();
    let result = activate_with_paths(&fx.paths);
    if refusal.is_some() {
        check_error(result.unwrap_err());
        assert_eq!(active_target(&fx), "gen-1");
        assert!(!fx.paths.generation_dir(2).exists());
        assert!(!fx.paths.tls_dir.join("gen-2.tmp").exists());
        assert_eq!(
            std::fs::read(fx.paths.active_link().join("roxyd-cert.pem")).unwrap(),
            installed
        );
    } else {
        assert_eq!(
            result.unwrap(),
            Activation {
                generation: 2,
                changed: true
            }
        );
        assert_eq!(active_target(&fx), "gen-2");
        assert_eq!(
            std::fs::read_to_string(fx.paths.active_link().join("roxyd-cert.pem")).unwrap(),
            cert
        );
    }
}

#[test]
fn later_anchors_fail_closed_for_both_algorithms_even_when_unused() {
    let root = ca(&PKCS_ECDSA_P256_SHA256, "valid", None);
    for alg in [&PKCS_ECDSA_P256_SHA256, &PKCS_ML_DSA_87] {
        let issued = ca(alg, "issued", Some(&root));
        let not_ca = non_ca(alg);
        for (invalid, reason) in [(&issued, "not self-signed"), (&not_ca, "not a CA")] {
            let anchors = format!("{}{}", root.pem, invalid.pem);
            for signer in [&root, invalid] {
                check_anchor_activation(
                    signer,
                    &anchors,
                    Some(("anchor certificate 2 of 2", reason)),
                );
            }
        }
    }
}

#[test]
fn first_anchor_shape_checks_preserve_classical_compatibility() {
    let root = ca(&PKCS_ECDSA_P256_SHA256, "valid", None);
    for (alg, mldsa) in [(&PKCS_ECDSA_P256_SHA256, false), (&PKCS_ML_DSA_87, true)] {
        let issued = ca(alg, "issued", Some(&root));
        let not_ca = non_ca(alg);
        for (invalid, reason) in [(&issued, "not self-signed"), (&not_ca, "not a CA")] {
            check_anchor_activation(
                invalid,
                &invalid.pem,
                mldsa.then_some(("anchor certificate 1 of 1", reason)),
            );
            let anchors = format!("{}{}", invalid.pem, root.pem);
            for signer in [invalid, &root] {
                check_anchor_activation(
                    signer,
                    &anchors,
                    mldsa.then_some(("anchor certificate 1 of 2", reason)),
                );
            }
        }
    }
}

#[test]
fn first_anchor_oid_detection_ignores_parameters() {
    use super::super::anchor_has_mldsa87_key;

    let oid = webpki::aws_lc_rs::ML_DSA_87.public_key_alg_id();
    for parameters in [&[][..], &[5, 0][..], &[0xff][..]] {
        let mut spki = vec![
            0x30,
            u8::try_from(oid.as_ref().len() + parameters.len()).unwrap(),
        ];
        spki.extend_from_slice(oid.as_ref());
        spki.extend_from_slice(parameters);
        // SPKI contents start with AlgorithmIdentifier; the public key is irrelevant.
        spki.extend_from_slice(&[3, 1, 0]);
        assert!(anchor_has_mldsa87_key(&spki));
    }
    assert!(!anchor_has_mldsa87_key(&[0x30, 3, 6, 1, 42]));
}

#[test]
fn leaf_errors_precede_new_anchor_shape_errors() {
    let root = ca(&PKCS_ECDSA_P256_SHA256, "valid", None);
    let invalid = non_ca(&PKCS_ML_DSA_87);
    let anchors = format!("{}{}", root.pem, invalid.pem);
    for failure in ["validity", "clientAuth", "key mismatch"] {
        let fx = fixture();
        stage_valid(&fx);
        activate_with_paths(&fx.paths).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        let (before, after) = window_now();
        params.not_before = before;
        params.not_after = after;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        match failure {
            "validity" => {
                params.not_before = now_offset() - time::Duration::days(10);
                params.not_after = now_offset() - time::Duration::days(1);
            }
            "clientAuth" => {
                params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            }
            _ => {}
        }
        let cert = params.signed_by(&key, &root.issuer).unwrap().pem();
        let key = if failure == "key mismatch" {
            KeyPair::generate().unwrap().serialize_pem()
        } else {
            key.serialize_pem()
        };
        std::fs::write(&fx.paths.anchor, &anchors).unwrap();
        std::fs::write(&fx.paths.staging_cert, &cert).unwrap();
        std::fs::write(&fx.paths.staging_key, &key).unwrap();
        std::fs::write(&fx.paths.staging_ca, &root.pem).unwrap();
        for error in [
            validate_material(
                cert.as_bytes(),
                key.as_bytes(),
                root.pem.as_bytes(),
                anchors.as_bytes(),
                super::super::now_unix(),
            )
            .unwrap_err(),
            activate_with_paths(&fx.paths).unwrap_err(),
        ] {
            assert!(
                matches!(
                    (failure, &error),
                    ("validity", TrustError::Validity { .. })
                        | ("clientAuth", TrustError::ClientAuthMissing)
                        | ("key mismatch", TrustError::KeyMismatch)
                ),
                "{failure}: {error:?}"
            );
            redacted(&error);
        }
        assert_eq!(active_target(&fx), "gen-1");
        assert!(!fx.paths.generation_dir(2).exists());
        assert!(!fx.paths.tls_dir.join("gen-2.tmp").exists());
    }
}

// Returns the offset of notBefore's contents, after checking its encoding.
fn not_before_offset(der: &[u8]) -> usize {
    let (_, certificate) = Sequence::from_der(der).unwrap();
    let (_, tbs) = Sequence::from_der(&certificate.content).unwrap();
    let (mut fields, version) = Any::from_der(&tbs.content).unwrap();
    assert_eq!(version.class(), Class::ContextSpecific);
    assert_eq!(version.tag(), Tag(0));
    // Skip serialNumber, signature, and issuer.
    for tag in [Tag::Integer, Tag::Sequence, Tag::Sequence] {
        let (rest, field) = Any::from_der(fields).unwrap();
        assert_eq!(field.tag(), tag);
        fields = rest;
    }
    let (_, validity) = Sequence::from_der(fields).unwrap();
    let (_, not_before) = Any::from_der(&validity.content).unwrap();
    assert_eq!(not_before.tag(), Tag::UtcTime);
    assert_eq!(not_before.data.len(), 13);
    not_before.data.as_ptr().addr() - der.as_ptr().addr()
}

#[test]
fn unparseable_anchor_is_checked_only_where_required() {
    use base64::Engine as _;

    let valid = ca(&PKCS_ECDSA_P256_SHA256, "valid", None);
    for (alg, mldsa) in [(&PKCS_ECDSA_P256_SHA256, false), (&PKCS_ML_DSA_87, true)] {
        // The old byte search matched this serial number before validity.
        let root = ca_with_serial(
            alg,
            "root",
            None,
            Some(rcgen::SerialNumber::from_slice(&[0x17, 0x0d])),
        );
        let mut der = parse_pem_strict(root.pem.as_bytes(), "anchor")
            .unwrap()
            .remove(0)
            .der;
        // webpki does not parse a trust anchor's validity, but x509-parser does.
        let (_, parsed) = X509Certificate::from_der(&der).unwrap();
        assert_eq!(parsed.raw_serial(), &[0x17, 0x0d]);
        let offset = not_before_offset(&der);
        assert!(der.windows(2).position(|w| w == [0x17, 0x0d]).unwrap() < offset - 2);
        assert_eq!(der.get(offset + 2..offset + 4).unwrap(), b"01");
        der[offset + 2..offset + 4].copy_from_slice(b"99");
        assert!(X509Certificate::from_der(&der).is_err());
        let cert = CertificateDer::from(der.as_slice());
        webpki::anchor_from_trusted_cert(&cert).unwrap();
        let invalid = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(&der)
        );
        check_anchor_activation(
            &root,
            &invalid,
            mldsa.then_some(("anchor certificate 1 of 1", "not a certificate")),
        );
        check_anchor_activation(
            &valid,
            &format!("{}{invalid}", valid.pem),
            Some(("anchor certificate 2 of 2", "not a certificate")),
        );
    }
}
