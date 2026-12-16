//! Whole TLS 1.3 handshakes with the provider of `qb::tls` (ADR-0002): in memory between two
//! rustls ends, and (ignored, needs the network) against a vendor endpoint.

#![allow(clippy::unwrap_used)]

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::sync::Arc;

use qb::tls;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, Connection, NamedGroup, RootCertStore, ServerConfig,
    ServerConnection,
};

/// A test CA and a `localhost` leaf it signed (ECDSA P-256), made for these tests only.
const CA: &[u8] = include_bytes!("fixtures/tls/ca.der");
const LEAF: &[u8] = include_bytes!("fixtures/tls/leaf.der");
const LEAF_KEY: &[u8] = include_bytes!("fixtures/tls/leaf.key.der");

/// A peer without the hybrid group that settles on X25519: aws-lc-rs with that group alone.
///
/// Not a classical default: since 0.23.48 a rustls server ranks its groups itself (post-quantum,
/// then secp384r1, then X25519) whatever either side's order, so a peer with every classical
/// group would pick secp384r1 and ask for its share with a retry.
fn classic() -> Arc<CryptoProvider> {
    let mut provider = (*tls::provider()).clone();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    Arc::new(provider)
}

fn client(provider: Arc<CryptoProvider>) -> Connection {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(CA)).unwrap();
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from("localhost").unwrap();
    Connection::Client(ClientConnection::new(Arc::new(config), name).unwrap())
}

fn server(provider: Arc<CryptoProvider>) -> Connection {
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(LEAF_KEY));
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(LEAF)], key)
        .unwrap();
    Connection::Server(ServerConnection::new(Arc::new(config)).unwrap())
}

/// Writes every pending record of `from` into `to`; true when there was one.
fn pump(from: &mut Connection, to: &mut Connection) -> bool {
    let mut records = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut records).unwrap();
    }
    let mut rest = records.as_slice();
    while !rest.is_empty() {
        to.read_tls(&mut rest).unwrap();
        to.process_new_packets().unwrap();
    }
    !records.is_empty()
}

/// Runs the handshake and one message each way; returns the group the client negotiated and
/// the number of client flights, so a `HelloRetryRequest` shows as a third flight.
fn connect(client: &mut Connection, server: &mut Connection) -> (NamedGroup, usize) {
    let mut client_flights = 0;
    for _ in 0..10 {
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
        if pump(client, server) {
            client_flights += 1;
        }
        pump(server, client);
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());

    client.writer().write_all(b"ping").unwrap();
    pump(client, server);
    let mut got = [0u8; 4];
    server.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ping");
    server.writer().write_all(b"pong").unwrap();
    pump(server, client);
    client.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"pong");

    let group = client.negotiated_key_exchange_group().unwrap().name();
    let server_group = server.negotiated_key_exchange_group().unwrap().name();
    assert_eq!(group, server_group);
    (group, client_flights)
}

#[test]
fn the_provider_is_aws_lc_rs_with_the_hybrid_group_first_and_x25519_beside_it() {
    let groups: Vec<_> = tls::provider().kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(
        groups,
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ]
    );
}

#[test]
fn two_hybrid_ends_agree_on_the_hybrid_group_in_one_round_trip() {
    let (mut client, mut server) = (client(tls::provider()), server(tls::provider()));
    assert_eq!(
        connect(&mut client, &mut server),
        (NamedGroup::X25519MLKEM768, 2)
    );
}

#[test]
fn a_server_without_the_hybrid_group_gets_x25519_with_no_retry() {
    let classic = classic();
    let (mut client, mut server) = (client(tls::provider()), server(classic));
    assert_eq!(connect(&mut client, &mut server), (NamedGroup::X25519, 2));
}

#[test]
fn a_client_without_the_hybrid_group_still_connects() {
    let classic = classic();
    let (mut client, mut server) = (client(classic), server(tls::provider()));
    assert_eq!(connect(&mut client, &mut server), (NamedGroup::X25519, 2));
}

#[test]
fn a_hybrid_only_client_and_a_hybrid_server_need_no_classical_group() {
    let mut only = aws_lc_rs::default_provider();
    only.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    let (mut client, mut server) = (client(Arc::new(only)), server(tls::provider()));
    assert_eq!(
        connect(&mut client, &mut server),
        (NamedGroup::X25519MLKEM768, 2)
    );
}

/// Interop with independent implementations: a client offering only the hybrid group completes
/// a handshake with each vendor endpoint qb talks to. Needs the network:
/// `cargo test -p qb --test tls -- --ignored`.
#[test]
#[ignore = "needs the network"]
fn vendor_endpoints_accept_the_hybrid_group() {
    let mut only = aws_lc_rs::default_provider();
    only.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    let only = Arc::new(only);
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for host in ["api.anthropic.com", "api.openai.com", "chatgpt.com"] {
        let config = ClientConfig::builder_with_provider(only.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let name = ServerName::try_from(host).unwrap();
        let connection = ClientConnection::new(Arc::new(config), name).unwrap();
        let socket = TcpStream::connect((host, 443)).unwrap();
        let mut tls = rustls::StreamOwned::new(connection, socket);
        let request = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        tls.write_all(request.as_bytes()).unwrap();
        let mut first = [0u8; 4];
        tls.read_exact(&mut first).unwrap();
        assert_eq!(&first, b"HTTP", "{host}");
        let group = tls.conn.negotiated_key_exchange_group().unwrap().name();
        assert_eq!(group, NamedGroup::X25519MLKEM768, "{host}");
    }
}
