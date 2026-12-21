use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::proxy::negotiate;
use super::Target;
use crate::proxy::{Credentials, ProxyCandidate, ProxyScheme};

fn credentials() -> Option<Credentials> {
    Some(Credentials {
        username: "user".to_owned(),
        password: "p@ss".to_owned(),
    })
}

#[tokio::test]
async fn http_connect_mengirim_basic_auth_dan_target() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut request = Vec::new();
        let mut buffer = [0_u8; 256];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let count = socket.read(&mut buffer).await.expect("read");
            request.extend_from_slice(&buffer[..count]);
        }
        let request = String::from_utf8(request).expect("utf8");
        assert!(request.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
        assert!(request.contains("Proxy-Authorization: Basic dXNlcjpwQHNz\r\n"));
        socket
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .expect("reply");
    });
    let exit = ProxyCandidate {
        scheme: ProxyScheme::Http,
        host: address.ip().to_string(),
        port: address.port(),
        credentials: credentials(),
    };
    let stream = TcpStream::connect(address).await.expect("connect");
    let _stream = negotiate(
        stream,
        &exit,
        &Target::new("example.com", 443, "example.com"),
    )
    .await
    .expect("CONNECT");
    server.await.expect("server");
}

#[tokio::test]
async fn http_connect_mempertahankan_sisa_byte_setelah_header() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut request = Vec::new();
        let mut buffer = [0_u8; 256];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let count = socket.read(&mut buffer).await.expect("read");
            request.extend_from_slice(&buffer[..count]);
        }
        let tail = b"\x16\x03\x03\x00\x05\xff\xfe";
        let mut reply = b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec();
        reply.extend_from_slice(tail);
        socket.write_all(&reply).await.expect("reply");
        let mut mark = [0_u8; 1];
        socket.read_exact(&mut mark).await.expect("mark");
        assert_eq!(mark, [b'x']);
        socket.write_all(b"hello").await.expect("payload");
    });
    let exit = ProxyCandidate {
        scheme: ProxyScheme::Http,
        host: address.ip().to_string(),
        port: address.port(),
        credentials: None,
    };
    let stream = TcpStream::connect(address).await.expect("connect");
    let mut stream = negotiate(
        stream,
        &exit,
        &Target::new("example.com", 443, "example.com"),
    )
    .await
    .expect("CONNECT");
    let mut prefix = [0_u8; 7];
    stream.read_exact(&mut prefix).await.expect("prefix");
    assert_eq!(&prefix, b"\x16\x03\x03\x00\x05\xff\xfe");
    stream.write_all(b"x").await.expect("write");
    stream.flush().await.expect("flush");
    let mut body = [0_u8; 5];
    stream.read_exact(&mut body).await.expect("body");
    assert_eq!(&body, b"hello");
    server.await.expect("server");
}

#[tokio::test]
async fn socks4_mengirim_userid_kosong_dan_menerima_sukses() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut request = [0_u8; 9];
        socket.read_exact(&mut request).await.expect("request");
        assert_eq!(request[0], 4);
        assert_eq!(request[1], 1);
        assert_eq!(&request[2..4], &443_u16.to_be_bytes());
        assert_eq!(&request[4..8], &[127, 0, 0, 1]);
        assert_eq!(request[8], 0);
        socket
            .write_all(&[0, 90, 0, 0, 127, 0, 0, 1])
            .await
            .expect("reply");
    });
    let exit = ProxyCandidate {
        scheme: ProxyScheme::Socks4,
        host: address.ip().to_string(),
        port: address.port(),
        credentials: None,
    };
    let stream = TcpStream::connect(address).await.expect("connect");
    let _stream = negotiate(stream, &exit, &Target::new("127.0.0.1", 443, "127.0.0.1"))
        .await
        .expect("SOCKS4");
    server.await.expect("server");
}

#[tokio::test]
async fn socks4a_mengirim_hostname_dan_userid_dari_kredensial() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        // Spesifikasi SOCKS4a: 8 header + "user\0" (5) + "example.com\0" (12) = 25 byte
        let mut request = vec![0_u8; 25];
        socket.read_exact(&mut request).await.expect("request");
        assert_eq!(&request[0..8], &[4_u8, 1, 1, 187, 0, 0, 0, 1]);
        assert_eq!(&request[8..12], b"user");
        assert_eq!(request[12], 0);
        assert_eq!(&request[13..24], b"example.com");
        assert_eq!(request[24], 0);
        socket
            .write_all(&[0, 90, 0, 0, 0, 0, 0, 0])
            .await
            .expect("reply");
    });
    let exit = ProxyCandidate {
        scheme: ProxyScheme::Socks4a,
        host: address.ip().to_string(),
        port: address.port(),
        credentials: credentials(),
    };
    let stream = TcpStream::connect(address).await.expect("connect");
    let _stream = negotiate(
        stream,
        &exit,
        &Target::new("example.com", 443, "example.com"),
    )
    .await
    .expect("SOCKS4a");
    server.await.expect("server");
}

#[tokio::test]
async fn socks4a_tanpa_kredensial_mengirim_userid_kosong_lalu_domain() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        // 8 header + "\0" (1) + "example.com\0" (12) = 21 byte
        let mut request = vec![0_u8; 21];
        socket.read_exact(&mut request).await.expect("request");
        assert_eq!(&request[0..8], &[4_u8, 1, 1, 187, 0, 0, 0, 1]);
        assert_eq!(request[8], 0);
        assert_eq!(&request[9..20], b"example.com");
        assert_eq!(request[20], 0);
        socket
            .write_all(&[0, 90, 0, 0, 0, 0, 0, 0])
            .await
            .expect("reply");
    });
    let exit = ProxyCandidate {
        scheme: ProxyScheme::Socks4a,
        host: address.ip().to_string(),
        port: address.port(),
        credentials: None,
    };
    let stream = TcpStream::connect(address).await.expect("connect");
    let _stream = negotiate(
        stream,
        &exit,
        &Target::new("example.com", 443, "example.com"),
    )
    .await
    .expect("SOCKS4a");
    server.await.expect("server");
}

#[tokio::test]
async fn socks4_ditolak_saat_status_bukan_90() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut request = [0_u8; 8];
        socket.read_exact(&mut request).await.expect("request");
        socket
            .write_all(&[0, 91, 0, 0, 0, 0, 0, 0])
            .await
            .expect("reply");
    });
    let exit = ProxyCandidate {
        scheme: ProxyScheme::Socks4,
        host: address.ip().to_string(),
        port: address.port(),
        credentials: None,
    };
    let stream = TcpStream::connect(address).await.expect("connect");
    let error = negotiate(stream, &exit, &Target::new("127.0.0.1", 443, "127.0.0.1"))
        .await
        .err()
        .expect("SOCKS4 harus gagal");
    assert!(matches!(error, super::TransportError::Proxy(_)));
    server.await.expect("server");
}

#[tokio::test]
async fn socks5_menjalankan_auth_dan_connect_domain() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut greeting = [0_u8; 4];
        socket.read_exact(&mut greeting).await.expect("greeting");
        assert_eq!(greeting, [5, 2, 0, 2]);
        socket.write_all(&[5, 2]).await.expect("method");
        let mut auth_header = [0_u8; 2];
        socket.read_exact(&mut auth_header).await.expect("auth");
        let username_length = usize::from(auth_header[1]);
        let mut username = vec![0_u8; username_length];
        socket.read_exact(&mut username).await.expect("username");
        let mut password_length = [0_u8; 1];
        socket
            .read_exact(&mut password_length)
            .await
            .expect("password length");
        let mut password = vec![0_u8; usize::from(password_length[0])];
        socket.read_exact(&mut password).await.expect("password");
        assert_eq!(username, b"user");
        assert_eq!(password, b"p@ss");
        socket.write_all(&[1, 0]).await.expect("auth ok");
        let mut request = [0_u8; 5];
        socket.read_exact(&mut request).await.expect("request");
        assert_eq!(request[..4], [5, 1, 0, 3]);
        let host_length = usize::from(request[4]);
        let mut rest = vec![0_u8; host_length + 2];
        socket.read_exact(&mut rest).await.expect("target");
        assert_eq!(&rest[..host_length], b"example.com");
        assert_eq!(&rest[host_length..], &443_u16.to_be_bytes());
        socket
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .expect("connected");
    });
    let exit = ProxyCandidate {
        scheme: ProxyScheme::Socks5,
        host: address.ip().to_string(),
        port: address.port(),
        credentials: credentials(),
    };
    let stream = TcpStream::connect(address).await.expect("connect");
    let _stream = negotiate(
        stream,
        &exit,
        &Target::new("example.com", 443, "example.com"),
    )
    .await
    .expect("SOCKS5");
    server.await.expect("server");
}
