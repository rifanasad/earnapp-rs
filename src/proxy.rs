use std::fmt;
use std::net::Ipv6Addr;

use serde::Serialize;
use thiserror::Error;

pub const PUBLIC_PROXY_SOURCES: &[&str] = &[
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/all/data.txt",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyScheme {
    Http,
    Socks4,
    Socks4a,
    Socks5,
}

#[derive(Clone, PartialEq)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Credentials(***)")
    }
}

#[derive(Clone, Debug)]
pub struct ProxyCandidate {
    pub scheme: ProxyScheme,
    pub host: String,
    pub port: u16,
    pub credentials: Option<Credentials>,
}

impl ProxyCandidate {
    pub fn endpoint(&self) -> String {
        if self.host.parse::<Ipv6Addr>().is_ok() {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// URL lengkap dengan kredensial (percent-encoded) untuk ekspor file proxy.
    /// Hanya untuk penggunaan operator di filesystem lokal; jangan pernah
    /// ditampilkan ke log atau laporan.
    pub fn to_url(&self) -> String {
        let scheme = match self.scheme {
            ProxyScheme::Http => "http",
            ProxyScheme::Socks4 => "socks4",
            ProxyScheme::Socks4a => "socks4a",
            ProxyScheme::Socks5 => "socks5",
        };
        match &self.credentials {
            Some(credentials) => format!(
                "{scheme}://{}:{}@{}",
                encode_user_part(&credentials.username),
                encode_user_part(&credentials.password),
                self.endpoint()
            ),
            None => format!("{scheme}://{}", self.endpoint()),
        }
    }

    pub fn display_safe(&self) -> String {
        let scheme = match self.scheme {
            ProxyScheme::Http => "http",
            ProxyScheme::Socks4 => "socks4",
            ProxyScheme::Socks4a => "socks4a",
            ProxyScheme::Socks5 => "socks5",
        };
        if self.credentials.is_some() {
            format!("{scheme}://***@{}", self.endpoint())
        } else {
            format!("{scheme}://{}", self.endpoint())
        }
    }
}

#[derive(Debug, Default)]
pub struct ProxyBatch {
    pub candidates: Vec<ProxyCandidate>,
    pub parse_errors: usize,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum ProxyParseError {
    #[error("skema proxy tidak didukung")]
    Scheme,
    #[error("endpoint proxy tidak valid")]
    Endpoint,
    #[error("port proxy tidak valid")]
    Port,
    #[error("kredensial proxy tidak valid")]
    Credentials,
}

impl ProxyBatch {
    pub fn parse(input: &str) -> Self {
        let mut batch = Self::default();
        for line in input.lines() {
            if line.len() > 512 {
                batch.parse_errors = batch.parse_errors.saturating_add(1);
                continue;
            }
            match parse_line(line) {
                Ok(Some(candidate)) => batch.candidates.push(candidate),
                Ok(None) => {}
                Err(_) => batch.parse_errors = batch.parse_errors.saturating_add(1),
            }
        }
        batch
    }
}

pub fn parse_line(line: &str) -> Result<Option<ProxyCandidate>, ProxyParseError> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    let (scheme_text, remainder) = match line.split_once("://") {
        Some((scheme, remainder)) => (scheme, remainder),
        None => ("http", line),
    };
    let scheme = match scheme_text.to_ascii_lowercase().as_str() {
        "http" => ProxyScheme::Http,
        "socks4" => ProxyScheme::Socks4,
        "socks4a" => ProxyScheme::Socks4a,
        // socks5h meminta DNS di sisi proxy; handshake-nya identik dengan socks5
        // karena hostname memang dikirim lewat ATYP=3.
        "socks5" | "socks5h" => ProxyScheme::Socks5,
        _ => return Err(ProxyParseError::Scheme),
    };
    let (credentials, endpoint) = match remainder.rsplit_once('@') {
        Some((auth, endpoint)) => (Some(parse_credentials(auth)?), endpoint),
        None => (None, remainder),
    };
    let (host, port) = if let Some(rest) = endpoint.strip_prefix('[') {
        let (host, remainder) = rest.split_once(']').ok_or(ProxyParseError::Endpoint)?;
        if host.parse::<Ipv6Addr>().is_err() {
            return Err(ProxyParseError::Endpoint);
        }
        let port = remainder
            .strip_prefix(':')
            .ok_or(ProxyParseError::Endpoint)?;
        (host, port)
    } else {
        let (host, port) = endpoint.rsplit_once(':').ok_or(ProxyParseError::Endpoint)?;
        if host.contains(':') {
            return Err(ProxyParseError::Endpoint);
        }
        (host, port)
    };
    if host.is_empty() || host.len() > 253 || host.bytes().any(is_invalid_host_byte) {
        return Err(ProxyParseError::Endpoint);
    }
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or(ProxyParseError::Port)?;
    Ok(Some(ProxyCandidate {
        scheme,
        host: host.to_owned(),
        port,
        credentials,
    }))
}

fn encode_user_part(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn is_invalid_host_byte(byte: u8) -> bool {
    byte.is_ascii_whitespace() || byte == b'/' || byte == b'[' || byte == b']'
}

fn parse_credentials(input: &str) -> Result<Credentials, ProxyParseError> {
    let (username, password) = input.split_once(':').ok_or(ProxyParseError::Credentials)?;
    let username = percent_decode(username)?;
    if username.is_empty() {
        return Err(ProxyParseError::Credentials);
    }
    Ok(Credentials {
        username,
        password: percent_decode(password)?,
    })
}

fn percent_decode(input: &str) -> Result<String, ProxyParseError> {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes.get(index) == Some(&b'%') {
            let high = hex(bytes
                .get(index + 1)
                .copied()
                .ok_or(ProxyParseError::Credentials)?)?;
            let low = hex(bytes
                .get(index + 2)
                .copied()
                .ok_or(ProxyParseError::Credentials)?)?;
            decoded.push(high * 16 + low);
            index += 3;
        } else {
            decoded.push(
                bytes
                    .get(index)
                    .copied()
                    .ok_or(ProxyParseError::Credentials)?,
            );
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| ProxyParseError::Credentials)
}

fn hex(byte: u8) -> Result<u8, ProxyParseError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ProxyParseError::Credentials),
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_line, ProxyBatch, ProxyCandidate, ProxyScheme};

    #[test]
    fn parser_menerima_file_dan_daftar_mentah() {
        let batch = ProxyBatch::parse(concat!(
            "# komentar\n",
            "http://user%40x:p%3Aa@proxy.test:8080\n",
            "socks5://10.0.0.1:1080\n",
            "127.0.0.1:9000\n",
            "socks4://10.0.0.2:1081\n",
            "socks4a://10.0.0.3:1082\n",
            "socks5h://10.0.0.4:1083\n",
            "invalid\n",
        ));
        assert_eq!(batch.candidates.len(), 6);
        assert_eq!(batch.parse_errors, 1);
        let first = &batch.candidates[0];
        assert_eq!(first.scheme, ProxyScheme::Http);
        assert_eq!(
            first.credentials.as_ref().map(|c| c.username.as_str()),
            Some("user@x")
        );
        assert_eq!(
            first.credentials.as_ref().map(|c| c.password.as_str()),
            Some("p:a")
        );
        assert_eq!(batch.candidates[1].scheme, ProxyScheme::Socks5);
        assert_eq!(batch.candidates[1].endpoint(), "10.0.0.1:1080");
        assert_eq!(batch.candidates[2].scheme, ProxyScheme::Http);
        assert_eq!(batch.candidates[2].endpoint(), "127.0.0.1:9000");
        assert_eq!(batch.candidates[3].scheme, ProxyScheme::Socks4);
        assert_eq!(batch.candidates[3].endpoint(), "10.0.0.2:1081");
        assert_eq!(batch.candidates[4].scheme, ProxyScheme::Socks4a);
        assert_eq!(batch.candidates[4].endpoint(), "10.0.0.3:1082");
        assert_eq!(batch.candidates[5].scheme, ProxyScheme::Socks5);
        assert_eq!(batch.candidates[5].endpoint(), "10.0.0.4:1083");
    }

    #[test]
    fn to_url_mengkode_kredensial_dan_bisa_diparsing_kembali() {
        let candidate = parse_line("http://user%40x:p%3Aa@proxy.test:8080")
            .expect("proxy")
            .expect("candidate");
        assert_eq!(candidate.to_url(), "http://user%40x:p%3Aa@proxy.test:8080");
        let parsed = parse_line(&candidate.to_url())
            .expect("parse")
            .expect("candidate");
        assert_eq!(parsed.credentials, candidate.credentials);
        let socks = ProxyCandidate {
            scheme: ProxyScheme::Socks4a,
            host: "10.0.0.1".to_owned(),
            port: 1080,
            credentials: None,
        };
        assert_eq!(socks.to_url(), "socks4a://10.0.0.1:1080");
    }

    #[test]
    fn kredensial_tidak_bocor_melalui_debug() {
        let candidate = parse_line("http://name:secret@example.com:80")
            .expect("proxy")
            .expect("candidate");
        let debug = format!("{candidate:?}");
        assert!(!debug.contains("secret"));
        assert!(candidate.display_safe().contains("***@example.com"));
    }

    #[test]
    fn host_ipv6_berkurung_diterima_dan_endpoint_berkurung_kembali() {
        let candidate = parse_line("socks5://user:pass@[2001:db8::1]:1080")
            .expect("parse")
            .expect("candidate");
        assert_eq!(candidate.scheme, ProxyScheme::Socks5);
        assert_eq!(candidate.host, "2001:db8::1");
        assert_eq!(candidate.endpoint(), "[2001:db8::1]:1080");
        assert_eq!(candidate.display_safe(), "socks5://***@[2001:db8::1]:1080");
        assert_eq!(
            parse_line("[::1]:8080")
                .expect("parse")
                .expect("candidate")
                .endpoint(),
            "[::1]:8080"
        );
        assert!(parse_line("http://::1:80").is_err());
        assert!(parse_line("http://[bukan-ipv6]:80").is_err());
        assert!(parse_line("http://[::1]").is_err());
        assert!(parse_line("http://[::1]:80/slash").is_err());
        assert_eq!(
            parse_line("socks4://10.0.0.1:1080")
                .expect("parse")
                .expect("candidate")
                .scheme,
            ProxyScheme::Socks4
        );
        assert!(parse_line("socks3://10.0.0.1:1080").is_err());
    }

    #[test]
    fn baris_panjang_dan_port_invalid_ditolak() {
        assert!(ProxyBatch::parse(&format!("http://{}:80", "a".repeat(600)))
            .candidates
            .is_empty());
        assert!(parse_line("http://localhost:0").is_err());
        assert!(parse_line("http://user:%@example.com:80").is_err());
        assert!(parse_line("http://localhost").is_err());
        assert!(parse_line("http://localhost:80:90").is_err());
    }
}
