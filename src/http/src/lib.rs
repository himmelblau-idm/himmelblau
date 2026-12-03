//! HTTPS transport policy shared by the clients constructed in this repository.
//!
//! Only X25519MLKEM768 is offered. Merely preferring it would still permit a
//! classical-only TLS 1.3 handshake. Certificate authentication remains classical.

use std::sync::Arc;

use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls_platform_verifier::BuilderVerifierExt;

fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    })
}

fn tls_config() -> Result<rustls::ClientConfig, rustls::Error> {
    let mut config = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_platform_verifier()?
        .with_no_client_auth();
    config.enable_early_data = false;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

/// Construct an HTTPS-only client builder whose connections require hybrid PQ
/// key exchange. Servers without X25519MLKEM768 support fail the handshake.
///
/// The system certificate verifier remains enabled. TLS settings on reqwest's
/// builder do not override this preconfigured TLS backend.
pub fn client_builder() -> Result<reqwest::ClientBuilder, rustls::Error> {
    Ok(reqwest::Client::builder()
        .https_only(true)
        .tls_backend_preconfigured(tls_config()?))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use openssl::asn1::Asn1Time;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
    use openssl::x509::{X509NameBuilder, X509};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{NamedGroup, ServerConfig, ServerConnection, StreamOwned};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    fn certificate() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        let serial = openssl::bn::BigNum::from_u32(1)
            .unwrap()
            .to_asn1_integer()
            .unwrap();
        cert.set_serial_number(&serial).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        cert.append_extension(BasicConstraints::new().critical().build().unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .ip("127.0.0.1")
            .build(&cert.x509v3_context(None, None))
            .unwrap();
        cert.append_extension(san).unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        (
            CertificateDer::from(cert.build().to_der().unwrap()),
            PrivatePkcs8KeyDer::from(key.private_key_to_pkcs8().unwrap()).into(),
        )
    }

    async fn handshake(
        version: &'static rustls::SupportedProtocolVersion,
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        trust_certificate: bool,
    ) -> (bool, Option<NamedGroup>) {
        let (cert, key) = certificate();
        let server_config = ServerConfig::builder_with_provider(Arc::new(CryptoProvider {
            kx_groups: groups,
            ..aws_lc_rs::default_provider()
        }))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::task::spawn_blocking(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            let socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "client did not connect");
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => panic!("accept failed: {e}"),
                }
            };
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut stream = StreamOwned::new(
                ServerConnection::new(Arc::new(server_config)).unwrap(),
                socket,
            );
            while stream.conn.is_handshaking() {
                if stream.conn.complete_io(&mut stream.sock).is_err() {
                    return None;
                }
            }
            let group = stream.conn.negotiated_key_exchange_group().unwrap().name();
            let mut request = [0; 4096];
            assert!(stream.read(&mut request).unwrap() > 0);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            stream.flush().unwrap();
            Some(group)
        });

        let builder = if trust_certificate {
            // Change only certificate trust; exercise the production TLS policy.
            let mut config = tls_config().unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert).unwrap();
            let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                config.crypto_provider().clone(),
            )
            .build()
            .unwrap();
            config.dangerous().set_certificate_verifier(verifier);
            reqwest::Client::builder().tls_backend_preconfigured(config)
        } else {
            client_builder().unwrap()
        };
        let client = builder
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let response = client.get(format!("https://{address}/")).send().await;
        let success = match response {
            Ok(response) => {
                assert_eq!(response.status(), reqwest::StatusCode::OK);
                assert_eq!(response.text().await.unwrap(), "ok");
                true
            }
            Err(error) => {
                assert!(error.is_connect(), "unexpected error: {error:?}");
                false
            }
        };
        (success, server.await.unwrap())
    }

    #[tokio::test]
    async fn rejects_plain_http_before_connecting() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = client_builder().unwrap().no_proxy().build().unwrap();
        assert!(client
            .get(format!("http://{}/", listener.local_addr().unwrap()))
            .send()
            .await
            .is_err());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
        );
    }

    #[tokio::test]
    async fn rejects_tls_1_2() {
        assert_eq!(
            handshake(
                &rustls::version::TLS12,
                vec![aws_lc_rs::kx_group::X25519],
                true,
            )
            .await,
            (false, None),
        );
    }

    #[tokio::test]
    async fn rejects_classical_tls_1_3() {
        for group in [aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1] {
            assert_eq!(
                handshake(&rustls::version::TLS13, vec![group], true).await,
                (false, None),
            );
        }
    }

    #[tokio::test]
    async fn negotiates_hybrid_even_when_server_offers_classical_first() {
        assert_eq!(
            handshake(
                &rustls::version::TLS13,
                vec![
                    aws_lc_rs::kx_group::X25519,
                    aws_lc_rs::kx_group::X25519MLKEM768,
                ],
                true,
            )
            .await,
            (true, Some(NamedGroup::X25519MLKEM768)),
        );
    }

    #[tokio::test]
    async fn rejects_untrusted_certificate_with_hybrid_key_exchange() {
        assert_eq!(
            handshake(
                &rustls::version::TLS13,
                vec![aws_lc_rs::kx_group::X25519MLKEM768],
                false,
            )
            .await,
            (false, None),
        );
    }
}
