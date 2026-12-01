//! Deterministic TLS fixtures for the production renewal diagnostic boundary.
//! They do not claim qualification of OpenBao policy behavior or host recovery.
use super::*;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use spki::der::EncodePem;
use std::{io, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const OWNER: &str = "12345678-1234-4234-8234-123456789abc";
const AUTHORITY: &str = "synthetic-authority-secret-1234567890";
const OLD_TOKEN: &str = "synthetic-old-secret-token-1234567890";
const NEW_TOKEN: &str = "synthetic-new-secret-token-1234567890";
const BACKEND_SECRET: &str = "backend-secret-body-must-never-reach-diagnostics";

#[derive(Clone)]
struct Reply {
    method: &'static str,
    path: String,
    status: u16,
    body: Value,
    stage: RenewalStage,
}

fn fixture() -> (IngressIdentity, BTreeMap<String, Vec<u8>>, Vec<Reply>) {
    let identity = IngressIdentity::new(Some("marty.example.com"), None).unwrap();
    let name = resource_name(OWNER).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.distinguished_name = DistinguishedName::new();
    ca_params.distinguished_name.push(
        DnType::CommonName,
        format!("Marty local CA {}", OWNER.replace('-', "")),
    );
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    ca_params.not_before = epoch + now - Duration::from_secs(60);
    ca_params.not_after = epoch + now + Duration::from_secs(TTL * 4);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = |ttl| {
        let mut params = CertificateParams::new(identity.dns_names()).unwrap();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, identity.common_name());
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = ca_params.not_before;
        params.not_after = epoch + now + Duration::from_secs(ttl);
        params.signed_by(&key, &issuer).unwrap().pem()
    };
    let before_leaf = leaf(7200);
    let next_leaf = leaf(TTL - 60);
    let public = certificate(&before_leaf)
        .unwrap()
        .tbs_certificate
        .subject_public_key_info
        .to_pem(spki::der::pem::LineEnding::LF)
        .unwrap();
    old_identity(&ca.pem(), &before_leaf, &public, &name, &identity).unwrap();
    check_certificates_for(
        &ca.pem(),
        &next_leaf,
        &public,
        &name,
        now.as_secs(),
        &identity,
    )
    .unwrap();
    let random = ring::rand::SystemRandom::new();
    let signer = ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &key.serialize_der(),
        &random,
    )
    .unwrap();
    let signature = signer
        .sign(&random, b"marty-installer-ingress-custody-proof")
        .unwrap();
    let signature = format!("vault:v1:{}", STANDARD.encode(signature.as_ref()));
    verify_signing_proof(&public, &signature).unwrap();
    let before = [
        (OUTPUTS[0].into(), ca.pem().into_bytes()),
        (OUTPUTS[1].into(), before_leaf.into_bytes()),
        (OUTPUTS[2].into(), OLD_TOKEN.as_bytes().to_vec()),
    ]
    .into();
    let mut role = identity.role_body();
    role["max_ttl"] = json!(TTL);
    let steps = [
        ("POST", "auth/token/lookup".into(), 200,
            json!({"data":{"policies":["selfhost-kms-renewal"],"path":"auth/selfhost-renew/login","ttl":TTL}}), RenewalStage::Authority),
        ("GET", format!("transit/keys/{name}"), 200,
            json!({"data":{"type":"ecdsa-p256","exportable":false,"allow_plaintext_backup":false,"latest_version":1,"keys":{"1":{"public_key":public}}}}), RenewalStage::KeyRead),
        ("GET", format!("{name}/cert/ca"), 200,
            json!({"data":{"certificate":ca.pem()}}), RenewalStage::CaRead),
        ("GET", format!("sys/policies/acl/{name}"), 200,
            json!({"data":{"policy":signer_policy(&name).unwrap()}}), RenewalStage::PolicyRead),
        ("GET", format!("{name}/roles/localhost"), 200,
            json!({"data":role}), RenewalStage::RoleRead),
        ("POST", format!("transit/keys/{name}/csr"), 200,
            json!({"data":{"csr":"synthetic fixture CSR"}}), RenewalStage::CsrCreate),
        ("POST", format!("{name}/sign/localhost"), 200,
            json!({"data":{"certificate":next_leaf}}), RenewalStage::CertificateIssue),
        ("POST", "auth/token/create/selfhost-renew-leaf".into(), 200,
            json!({"auth":{"client_token":NEW_TOKEN}}), RenewalStage::TokenCreate),
        ("POST", "auth/token/lookup".into(), 200,
            json!({"data":{"policies":[name],"orphan":true,"renewable":false,"path":"auth/token/create/selfhost-renew-leaf","explicit_max_ttl":TTL,"ttl":TTL}}), RenewalStage::TokenLookup),
        ("POST", format!("transit/sign/{name}"), 200,
            json!({"data":{"signature":signature}}), RenewalStage::SignerSign),
        ("POST", format!("transit/keys/{name}/rotate"), 403,
            json!({"errors":[BACKEND_SECRET]}), RenewalStage::DenyRotation),
        ("POST", "auth/token/create".into(), 403,
            json!({"errors":[BACKEND_SECRET]}), RenewalStage::DenyTokenMint),
        ("POST", format!("{name}/root/generate/internal"), 403,
            json!({"errors":[BACKEND_SECRET]}), RenewalStage::DenyCaMutation),
        ("GET", format!("transit/export/signing-key/{name}"), 403,
            json!({"errors":[BACKEND_SECRET]}), RenewalStage::DenyExport),
    ].into_iter().map(|(method, path, status, body, stage)| Reply {method, path, status, body, stage}).collect();
    (identity, before, steps)
}

async fn scripted_bao(
    replies: Vec<Reply>,
) -> (
    tempfile::TempDir,
    OpenBaoHttp,
    tokio::task::JoinHandle<usize>,
) {
    let files = tempfile::tempdir().unwrap();
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let ca_path = files.path().join("ca.pem");
    std::fs::write(&ca_path, cert.pem()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let bao = OpenBaoHttp::connect(&origin, Some(&ca_path), Duration::from_secs(5)).unwrap();
    let task = tokio::spawn(async move {
        let count = replies.len();
        for reply in replies {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(tcp).await.unwrap();
            let mut received = Vec::new();
            let (header_end, body_len) = loop {
                let mut block = [0u8; 4096];
                let read = stream.read(&mut block).await.unwrap();
                assert!(read > 0 && received.len() + read <= 65536);
                received.extend_from_slice(&block[..read]);
                if let Some(offset) = received.windows(4).position(|part| part == b"\r\n\r\n") {
                    let header = std::str::from_utf8(&received[..offset]).unwrap();
                    assert_eq!(
                        header.lines().next().unwrap(),
                        format!("{} /v1/{} HTTP/1.1", reply.method, reply.path)
                    );
                    let length = header
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                        .map_or(0, |(_, value)| value.trim().parse::<usize>().unwrap());
                    break (offset + 4, length);
                }
            };
            while received.len() < header_end + body_len {
                let mut block = [0u8; 4096];
                let read = stream.read(&mut block).await.unwrap();
                assert!(read > 0 && received.len() + read <= 65536);
                received.extend_from_slice(&block[..read]);
            }
            let body = serde_json::to_vec(&reply.body).unwrap();
            let response = format!("HTTP/1.1 {} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", reply.status, body.len());
            let mut response = response.into_bytes();
            response.extend_from_slice(&body);
            stream.write_all(&response).await.unwrap();
            // Refusal/denial callers may close after the headers. The full
            // response is already written; close-notify is best effort only.
            let _ = stream.shutdown().await;
        }
        count
    });
    (files, bao, task)
}

async fn run(
    replies: Vec<Reply>,
    identity: &IngressIdentity,
    before: &BTreeMap<String, Vec<u8>>,
) -> (Result<RenewedIngress>, RenewalStage, String) {
    let expected = replies.len();
    let (_files, bao, server) = scripted_bao(replies).await;
    let mut stage = RenewalStage::Authority;
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        renew_staged(&bao, AUTHORITY, OWNER, before, identity, &mut stage),
    )
    .await
    .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap(),
        expected
    );
    let mut diagnostic = Vec::new();
    let result = report_failure(result, stage, &mut diagnostic);
    (result, stage, String::from_utf8(diagnostic).unwrap())
}

fn diagnostic(stage: RenewalStage) -> String {
    format!(
        "Ingress renewal refused at {}; preserve owned state for recovery\n",
        stage.label()
    )
}

#[tokio::test]
async fn renewal_request_failures_report_only_the_exact_closed_stage() {
    let (identity, before, replies) = fixture();
    for (index, reply) in replies.iter().enumerate() {
        let mut prefix = replies[..=index].to_vec();
        // Unexpected 500 is terminal even for the deliberately denied probes.
        prefix[index].status = 500;
        prefix[index].body =
            json!({"errors":[BACKEND_SECRET, AUTHORITY, OLD_TOKEN, NEW_TOKEN, OWNER, reply.path]});
        let (result, stage, output) = run(prefix, &identity, &before).await;
        assert!(result.is_err());
        assert_eq!(stage, reply.stage);
        assert_eq!(output, diagnostic(reply.stage));
        for secret in [
            BACKEND_SECRET,
            AUTHORITY,
            OLD_TOKEN,
            NEW_TOKEN,
            OWNER,
            reply.path.as_str(),
        ] {
            assert!(!output.contains(secret));
        }
    }
}

#[tokio::test]
async fn renewal_validation_failures_are_distinct_from_request_failures() {
    let (identity, before, replies) = fixture();
    let cases = [
        (
            1,
            json!({"data":{"type":"rsa-2048"}}),
            RenewalStage::KeyValidation,
        ),
        (
            2,
            json!({"data":{"certificate":BACKEND_SECRET}}),
            RenewalStage::CaMatch,
        ),
        (
            3,
            json!({"data":{"policy":BACKEND_SECRET}}),
            RenewalStage::PolicyMatch,
        ),
        (
            4,
            json!({"data":{"allow_any_name":true}}),
            RenewalStage::RoleMatch,
        ),
        (5, json!({"data":{"csr":null}}), RenewalStage::CsrResponse),
        (
            6,
            json!({"data":{"private_key":BACKEND_SECRET}}),
            RenewalStage::CertificateResponse,
        ),
        (
            6,
            json!({"data":{"certificate":BACKEND_SECRET}}),
            RenewalStage::CertificateValidation,
        ),
        (
            7,
            json!({"auth":{"client_token":AUTHORITY}}),
            RenewalStage::TokenResponse,
        ),
        (
            8,
            json!({"data":{"ttl":TTL,"policies":["root"]}}),
            RenewalStage::TokenValidation,
        ),
        (
            9,
            json!({"data":{"signature":BACKEND_SECRET}}),
            RenewalStage::SignatureProof,
        ),
    ];
    for (index, body, expected) in cases {
        let mut prefix = replies[..=index].to_vec();
        prefix[index].body = body;
        let (result, stage, output) = run(prefix, &identity, &before).await;
        assert!(result.is_err());
        assert_eq!(stage, expected);
        assert_eq!(output, diagnostic(expected));
    }
    // A wrong retained identity must fail before policy/CSR/issuer requests.
    let wrong = IngressIdentity::new(Some("other.example.com"), None).unwrap();
    let (result, stage, output) = run(replies[..3].to_vec(), &wrong, &before).await;
    assert!(result.is_err());
    assert_eq!(stage, RenewalStage::RetainedIdentity);
    assert_eq!(output, diagnostic(stage));
}

#[tokio::test]
async fn successful_renewal_and_expected_denials_emit_no_diagnostic() {
    let (identity, before, replies) = fixture();
    let (result, _, output) = run(replies, &identity, &before).await;
    let renewed = result.unwrap();
    assert!(output.is_empty());
    assert_eq!(renewed.files.len(), 3);
    assert_eq!(renewed.files[OUTPUTS[0]], before[OUTPUTS[0]]);
    assert_ne!(renewed.files[OUTPUTS[1]], before[OUTPUTS[1]]);
    assert_eq!(renewed.files[OUTPUTS[2]], NEW_TOKEN.as_bytes());
    validate_recorded_replacement(OWNER, &before, &renewed.files, &renewed.metadata, &identity)
        .unwrap();
}

#[test]
fn diagnostics_cannot_disclose_or_replace_the_primary_error() {
    let secret_error = format!("{BACKEND_SECRET} {AUTHORITY} {OWNER}");
    let mut output = Vec::new();
    let returned = report_failure::<()>(
        Err(secret_error.clone()),
        RenewalStage::RoleRead,
        &mut output,
    );
    assert_eq!(returned, Err(secret_error.clone()));
    assert_eq!(
        String::from_utf8(output).unwrap(),
        diagnostic(RenewalStage::RoleRead)
    );
    struct RefusedWriter;
    impl Write for RefusedWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("synthetic diagnostic output failure"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    assert_eq!(
        report_failure::<()>(
            Err(secret_error.clone()),
            RenewalStage::RoleRead,
            &mut RefusedWriter
        ),
        Err(secret_error)
    );
    for stage in [
        RenewalStage::DenyRotation,
        RenewalStage::DenyTokenMint,
        RenewalStage::DenyCaMutation,
        RenewalStage::DenyExport,
    ] {
        let mut output = Vec::new();
        assert_eq!(report_failure(Ok(7), stage, &mut output), Ok(7));
        assert!(output.is_empty());
    }
}
