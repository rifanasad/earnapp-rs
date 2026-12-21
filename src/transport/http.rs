use std::collections::BTreeMap;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use super::tls::TlsConfig;
use super::{tcp, BoxStream, Route, Target, TransportError};
use crate::proto::control::USER_AGENT;

const MAX_HEADERS: usize = 16 * 1024;
const MAX_LINE: usize = 8 * 1024;
const MAX_BODY: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub enum Method {
    Get,
    Post,
}

#[derive(Clone, Debug)]
pub struct Request {
    pub method: Method,
    pub target: Target,
    pub path: String,
    pub host_header: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Response {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

pub async fn send(
    route: &Route,
    tls: &TlsConfig,
    request: &Request,
    limit: Duration,
) -> Result<Response, TransportError> {
    send_bounded(route, tls, request, limit, MAX_BODY).await
}

/// Seperti [`send`], tetapi batas body respons ditentukan pemanggil. Dipakai untuk
/// unduhan daftar proxy berukuran besar (beberapa MiB) dengan batas yang tetap jelas.
pub async fn send_bounded(
    route: &Route,
    tls: &TlsConfig,
    request: &Request,
    limit: Duration,
    max_body: usize,
) -> Result<Response, TransportError> {
    validate_request(request)?;
    let mut stream = tcp::connect(route, &request.target, limit).await?;
    stream = tls.connect(stream, &request.target, limit).await?;
    timeout(limit, exchange_bounded(&mut stream, request, max_body))
        .await
        .map_err(|_| TransportError::Timeout("http"))?
}

async fn exchange_bounded(
    stream: &mut BoxStream,
    request: &Request,
    max_body: usize,
) -> Result<Response, TransportError> {
    let method = match request.method {
        Method::Get => "GET",
        Method::Post => "POST",
    };
    let host = request
        .host_header
        .as_deref()
        .unwrap_or(&request.target.host);
    let mut wire = format!(
        "{method} {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\nContent-Length: {}\r\n",
        request.path,
        request.body.len()
    );
    for (name, value) in &request.headers {
        wire.push_str(name);
        wire.push_str(": ");
        wire.push_str(value);
        wire.push_str("\r\n");
    }
    wire.push_str("\r\n");
    stream.write_all(wire.as_bytes()).await?;
    stream.write_all(&request.body).await?;
    stream.flush().await?;
    read_response_with_limit(stream, max_body).await
}

fn validate_request(request: &Request) -> Result<(), TransportError> {
    let valid_path =
        request.path.starts_with('/') && !request.path.bytes().any(|byte| byte.is_ascii_control());
    let valid_headers = request.headers.iter().all(|(name, value)| {
        !name.is_empty()
            && name.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(
                        byte,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                    )
            })
            && !value.bytes().any(|byte| byte.is_ascii_control())
    });
    let valid_host = request
        .host_header
        .as_ref()
        .is_none_or(|host| !host.is_empty() && !host.bytes().any(|byte| byte.is_ascii_control()));
    if !valid_path || !valid_headers || !valid_host || request.body.len() > MAX_BODY {
        return Err(TransportError::Http(
            "request tidak valid/terlalu besar".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) async fn read_response(stream: &mut BoxStream) -> Result<Response, TransportError> {
    read_response_with_limit(stream, MAX_BODY).await
}

async fn read_response_with_limit(
    stream: &mut BoxStream,
    max_body: usize,
) -> Result<Response, TransportError> {
    let mut reader = Reader {
        stream,
        buffer: Vec::new(),
    };
    let status_line = reader.line(MAX_LINE).await?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .filter(|code| (100..=599).contains(code))
        .ok_or_else(|| TransportError::Http("status line tidak valid".to_owned()))?;
    let mut headers = BTreeMap::new();
    let mut header_bytes = status_line.len() + 2;
    loop {
        let line = reader.line(MAX_LINE).await?;
        header_bytes += line.len() + 2;
        if header_bytes > MAX_HEADERS {
            return Err(TransportError::Http("header melebihi 16 KiB".to_owned()));
        }
        if line.is_empty() {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| TransportError::Http("header tanpa titik dua".to_owned()))?;
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
    }
    let chunked = headers
        .get("transfer-encoding")
        .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"));
    let body = if chunked {
        reader.chunked(max_body).await?
    } else if let Some(length) = headers.get("content-length") {
        let length = length
            .parse::<usize>()
            .map_err(|_| TransportError::Http("Content-Length tidak valid".to_owned()))?;
        if length > max_body {
            return Err(TransportError::Http(format!(
                "body melebihi batas {max_body} byte"
            )));
        }
        reader.exact(length).await?
    } else {
        reader.close_delimited(max_body).await?
    };
    Ok(Response {
        status,
        headers,
        body,
    })
}

struct Reader<'a> {
    stream: &'a mut BoxStream,
    buffer: Vec<u8>,
}

impl Reader<'_> {
    async fn fill(&mut self) -> Result<usize, TransportError> {
        let mut chunk = [0_u8; 2048];
        let count = self.stream.read(&mut chunk).await?;
        self.buffer.extend_from_slice(
            chunk
                .get(..count)
                .ok_or_else(|| TransportError::Http("buffer baca tidak valid".to_owned()))?,
        );
        Ok(count)
    }

    async fn line(&mut self, limit: usize) -> Result<String, TransportError> {
        loop {
            if let Some(position) = self.buffer.windows(2).position(|window| window == b"\r\n") {
                let bytes = self.buffer.drain(..position + 2).collect::<Vec<_>>();
                return String::from_utf8(bytes[..bytes.len() - 2].to_vec())
                    .map_err(|error| TransportError::Http(error.to_string()));
            }
            if self.buffer.len() > limit {
                return Err(TransportError::Http(
                    "baris HTTP terlalu panjang".to_owned(),
                ));
            }
            if self.fill().await? == 0 {
                return Err(TransportError::Http("EOF di tengah baris".to_owned()));
            }
        }
    }

    async fn exact(&mut self, length: usize) -> Result<Vec<u8>, TransportError> {
        while self.buffer.len() < length {
            if self.fill().await? == 0 {
                return Err(TransportError::Http("body terpotong".to_owned()));
            }
        }
        Ok(self.buffer.drain(..length).collect())
    }

    async fn chunked(&mut self, max_body: usize) -> Result<Vec<u8>, TransportError> {
        let mut body = Vec::new();
        loop {
            let line = self.line(128).await?;
            let length = usize::from_str_radix(line.split(';').next().unwrap_or(""), 16)
                .map_err(|_| TransportError::Http("ukuran chunk tidak valid".to_owned()))?;
            if length == 0 {
                loop {
                    if self.line(MAX_LINE).await?.is_empty() {
                        return Ok(body);
                    }
                }
            }
            if body.len().saturating_add(length) > max_body {
                return Err(TransportError::Http(format!(
                    "chunked body melebihi batas {max_body} byte"
                )));
            }
            body.extend_from_slice(&self.exact(length).await?);
            if !self.line(2).await?.is_empty() {
                return Err(TransportError::Http("CRLF chunk tidak valid".to_owned()));
            }
        }
    }

    async fn close_delimited(&mut self, max_body: usize) -> Result<Vec<u8>, TransportError> {
        let mut body = std::mem::take(&mut self.buffer);
        while self.fill().await? != 0 {
            if body.len() + self.buffer.len() > max_body {
                return Err(TransportError::Http(format!(
                    "body melebihi batas {max_body} byte"
                )));
            }
            body.extend_from_slice(&self.buffer);
            self.buffer.clear();
        }
        if body.len() > max_body {
            return Err(TransportError::Http(format!(
                "body melebihi batas {max_body} byte"
            )));
        }
        Ok(body)
    }
}
