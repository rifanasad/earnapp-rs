use std::collections::BTreeMap;
use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn invalid(message: &str) -> io::Error {
    io::Error::other(message.to_owned())
}

pub async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Option<HttpRequest>> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 1024];
    let header_end = loop {
        if let Some(position) = find_subslice(&buffer, b"\r\n\r\n") {
            break position;
        }
        if buffer.len() > 16 * 1024 {
            return Err(invalid("header HTTP terlalu besar"));
        }
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            if buffer.is_empty() {
                return Ok(None);
            }
            return Err(invalid("EOF sebelum header HTTP"));
        }
        buffer.extend_from_slice(&chunk[..count]);
    };
    let Some(head_bytes) = buffer.get(..header_end) else {
        return Err(invalid("header HTTP tidak valid"));
    };
    let head = String::from_utf8_lossy(head_bytes);
    let mut lines = head.split("\r\n");
    let first = lines.next().ok_or_else(|| invalid("request line hilang"))?;
    let mut parts = first.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| invalid("method hilang"))?
        .to_ascii_uppercase();
    let path = parts
        .next()
        .ok_or_else(|| invalid("path hilang"))?
        .to_owned();
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    let content_length = headers
        .get("content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > 2 * 1024 * 1024 {
        return Err(invalid("body HTTP terlalu besar"));
    }
    let mut body = buffer
        .get(header_end + 4..)
        .map(<[u8]>::to_vec)
        .unwrap_or_default();
    while body.len() < content_length {
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            return Err(invalid("body HTTP terpotong"));
        }
        body.extend_from_slice(&chunk[..count]);
    }
    body.truncate(content_length);
    Ok(Some(HttpRequest {
        method,
        path,
        headers,
        body,
    }))
}

pub async fn write_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}
