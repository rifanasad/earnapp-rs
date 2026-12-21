use std::io;
use std::net::Ipv6Addr;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use super::{BoxStream, Target, TransportError};
use crate::proxy::{Credentials, ProxyCandidate, ProxyScheme};

pub(crate) async fn negotiate(
    mut stream: TcpStream,
    exit: &ProxyCandidate,
    target: &Target,
) -> Result<BoxStream, TransportError> {
    let prefix = match exit.scheme {
        ProxyScheme::Http => http_connect(&mut stream, exit.credentials.as_ref(), target).await?,
        ProxyScheme::Socks4 | ProxyScheme::Socks4a => {
            socks4_connect(&mut stream, exit, target).await?;
            Vec::new()
        }
        ProxyScheme::Socks5 => {
            socks5_connect(&mut stream, exit.credentials.as_ref(), target).await?;
            Vec::new()
        }
    };
    if prefix.is_empty() {
        Ok(Box::new(stream))
    } else {
        Ok(Box::new(PrefixedStream::new(prefix, stream)))
    }
}

/// Stream TCP dengan sisa byte yang sudah terbaca dari handshake proxy (mis. awal
/// TLS server hello yang ikut terbaca bersama header CONNECT). Byte sisa disajikan
/// lebih dulu ke pembaca sebelum membaca dari socket.
struct PrefixedStream {
    prefix: Vec<u8>,
    offset: usize,
    inner: TcpStream,
}

impl PrefixedStream {
    fn new(prefix: Vec<u8>, inner: TcpStream) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let remaining = this.prefix.len().saturating_sub(this.offset);
        if remaining > 0 {
            let take = remaining.min(buf.remaining());
            let start = this.offset;
            let end = start + take;
            if let Some(chunk) = this.prefix.get(start..end) {
                buf.put_slice(chunk);
            }
            this.offset = end;
            if this.offset >= this.prefix.len() {
                this.prefix.clear();
                this.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn http_connect(
    stream: &mut TcpStream,
    credentials: Option<&Credentials>,
    target: &Target,
) -> Result<Vec<u8>, TransportError> {
    let mut request = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\n",
        target.socket_address(),
        target.socket_address()
    );
    if let Some(credentials) = credentials {
        let token = STANDARD.encode(format!("{}:{}", credentials.username, credentials.password));
        request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    request.push_str("Proxy-Connection: keep-alive\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let (head, leftover) = read_headers(stream).await?;
    let head =
        std::str::from_utf8(&head).map_err(|error| TransportError::Proxy(error.to_string()))?;
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| TransportError::Proxy("status CONNECT tidak valid".to_owned()))?;
    if status != 200 {
        return Err(TransportError::Proxy(format!(
            "CONNECT ditolak dengan HTTP {status}"
        )));
    }
    Ok(leftover)
}

async fn read_headers(stream: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>), TransportError> {
    let mut bytes = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 512];
    loop {
        if let Some(position) = find_header_end(&bytes) {
            if position > 16 * 1024 {
                return Err(TransportError::Proxy(
                    "header CONNECT melebihi 16 KiB".to_owned(),
                ));
            }
            let (head, rest) = bytes.split_at(position);
            if let Some(leftover) = rest.strip_prefix(b"\r\n\r\n") {
                return Ok((head.to_vec(), leftover.to_vec()));
            }
        }
        if bytes.len() > 16 * 1024 {
            return Err(TransportError::Proxy(
                "header CONNECT melebihi 16 KiB".to_owned(),
            ));
        }
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            return Err(TransportError::Proxy(
                "EOF sebelum header CONNECT".to_owned(),
            ));
        }
        let slice = chunk
            .get(..count)
            .ok_or_else(|| TransportError::Proxy("buffer CONNECT tidak valid".to_owned()))?;
        bytes.extend_from_slice(slice);
    }
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

/// SOCKS4/4a (RFC-style "CD=1 CONNECT"). SOCKS4 requires an IPv4 target that has
/// already been resolved on the client side; SOCKS4a sends the placeholder IP
/// `0.0.0.x` followed by the hostname so the proxy side can do the DNS resolution.
async fn socks4_connect(
    stream: &mut TcpStream,
    exit: &ProxyCandidate,
    target: &Target,
) -> Result<(), TransportError> {
    let mut request = vec![4_u8, 1_u8];
    request.extend_from_slice(&target.port.to_be_bytes());
    match exit.scheme {
        ProxyScheme::Socks4a => request.extend_from_slice(&[0, 0, 0, 1]),
        _ => {
            let address = resolve_ipv4_target(target).await?;
            request.extend_from_slice(&address.octets());
        }
    }
    let userid = match exit.credentials.as_ref() {
        Some(credentials) => credentials.username.as_bytes().to_vec(),
        None => Vec::new(),
    };
    if userid.len() > 255 {
        return Err(TransportError::Proxy(
            "userid SOCKS4 terlalu panjang".to_owned(),
        ));
    }
    request.extend_from_slice(&userid);
    request.push(0);
    if matches!(exit.scheme, ProxyScheme::Socks4a) {
        // Spesifikasi SOCKS4a: DOMAIN dikirim setelah terminator USERID.
        let host = target.host.as_bytes();
        if host.is_empty() || host.len() > 255 {
            return Err(TransportError::Proxy(
                "hostname SOCKS4a terlalu panjang".to_owned(),
            ));
        }
        request.extend_from_slice(host);
        request.push(0);
    }
    stream.write_all(&request).await?;
    let mut reply = [0_u8; 8];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 0 || reply[1] != 90 {
        return Err(TransportError::Proxy(format!(
            "SOCKS4 CONNECT gagal dengan kode {}",
            reply[1]
        )));
    }
    Ok(())
}

async fn resolve_ipv4_target(target: &Target) -> Result<std::net::Ipv4Addr, TransportError> {
    if let Ok(address) = target.host.parse::<std::net::Ipv4Addr>() {
        return Ok(address);
    }
    let addresses = tokio::net::lookup_host((target.host.as_str(), target.port))
        .await
        .map_err(|error| TransportError::Proxy(format!("resolve target SOCKS4 gagal: {error}")))?;
    let mut resolved: Option<std::net::SocketAddrV4> = None;
    for address in addresses {
        if let std::net::SocketAddr::V4(v4) = address {
            resolved = Some(v4);
            break;
        }
    }
    match resolved {
        Some(v4) => Ok(*v4.ip()),
        None => Err(TransportError::Proxy(
            "SOCKS4 membutuhkan target IPv4".to_owned(),
        )),
    }
}

async fn socks5_connect(
    stream: &mut TcpStream,
    credentials: Option<&Credentials>,
    target: &Target,
) -> Result<(), TransportError> {
    if credentials.is_some() {
        stream.write_all(&[5, 2, 0, 2]).await?;
    } else {
        stream.write_all(&[5, 1, 0]).await?;
    }
    let mut method = [0_u8; 2];
    stream.read_exact(&mut method).await?;
    match method {
        [5, 0] => {}
        [5, 2] => socks5_auth(stream, credentials).await?,
        _ => {
            return Err(TransportError::Proxy(
                "metode auth SOCKS5 ditolak".to_owned(),
            ))
        }
    }
    let mut request = vec![5, 1, 0];
    if let Ok(address) = target.host.parse::<std::net::Ipv4Addr>() {
        request.push(1);
        request.extend_from_slice(&address.octets());
    } else if let Ok(address) = target.host.parse::<Ipv6Addr>() {
        request.push(4);
        request.extend_from_slice(&address.octets());
    } else {
        let host = target.host.as_bytes();
        let length = u8::try_from(host.len())
            .map_err(|_| TransportError::Proxy("hostname SOCKS5 terlalu panjang".to_owned()))?;
        request.push(3);
        request.push(length);
        request.extend_from_slice(host);
    }
    request.extend_from_slice(&target.port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0_u8; 4];
    stream.read_exact(&mut reply).await?;
    if reply.get(1) != Some(&0) {
        return Err(TransportError::Proxy(format!(
            "SOCKS5 CONNECT gagal dengan kode {}",
            reply.get(1).copied().unwrap_or(255)
        )));
    }
    match reply.get(3) {
        Some(1) => skip(stream, 4).await?,
        Some(3) => {
            let mut length = [0_u8; 1];
            stream.read_exact(&mut length).await?;
            skip(stream, usize::from(length[0])).await?;
        }
        Some(4) => skip(stream, 16).await?,
        _ => return Err(TransportError::Proxy("ATYP SOCKS5 tidak valid".to_owned())),
    }
    let mut port = [0_u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(())
}

async fn socks5_auth(
    stream: &mut TcpStream,
    credentials: Option<&Credentials>,
) -> Result<(), TransportError> {
    let credentials =
        credentials.ok_or_else(|| TransportError::Proxy("SOCKS5 meminta kredensial".to_owned()))?;
    let username = credentials.username.as_bytes();
    let password = credentials.password.as_bytes();
    let username_len = u8::try_from(username.len())
        .map_err(|_| TransportError::Proxy("username SOCKS5 terlalu panjang".to_owned()))?;
    let password_len = u8::try_from(password.len())
        .map_err(|_| TransportError::Proxy("password SOCKS5 terlalu panjang".to_owned()))?;
    let mut request = vec![1, username_len];
    request.extend_from_slice(username);
    request.push(password_len);
    request.extend_from_slice(password);
    stream.write_all(&request).await?;
    let mut response = [0_u8; 2];
    stream.read_exact(&mut response).await?;
    if response != [1, 0] {
        return Err(TransportError::Proxy(
            "kredensial SOCKS5 ditolak".to_owned(),
        ));
    }
    Ok(())
}

async fn skip(stream: &mut TcpStream, length: usize) -> Result<(), TransportError> {
    let mut bytes = vec![0_u8; length];
    stream.read_exact(&mut bytes).await?;
    Ok(())
}
