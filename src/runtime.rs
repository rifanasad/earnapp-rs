use crate::cli::TestArgs;
use crate::error::{AppError, Result};
use crate::transport::Target;

#[derive(Clone, Debug)]
pub struct Endpoints {
    pub control: Target,
    pub register: Target,
    pub register_fallback: Option<Target>,
    pub config: Target,
    pub config_path: String,
    pub geo: Target,
    pub geo_path: String,
    pub echo: Target,
    pub proxy_sources: Vec<String>,
    pub test_mode: bool,
}

impl Endpoints {
    pub fn from_test(test: &TestArgs, test_mode: bool) -> Result<Self> {
        let control = match &test.test_control {
            Some(value) => parse_host_port(value, test.test_sni.as_deref().unwrap_or("localhost"))?,
            None => Target::new("proxyjs.brdtnet.com", 443, "proxyjs.brdtnet.com"),
        };
        let register = match &test.test_register_host {
            Some(value) => parse_host_port(value, test.test_sni.as_deref().unwrap_or("localhost"))?,
            None => Target::new("client.earnapp.com", 443, "client.earnapp.com"),
        };
        let register_fallback = if test_mode {
            match &test.test_client_host {
                Some(value) => Some(parse_host_port(value, "www.earnapp.com")?),
                None => None,
            }
        } else {
            Some(Target::new("www.earnapp.com", 443, "www.earnapp.com"))
        };
        let (config, config_path) = match &test.test_config_url {
            Some(url) => parse_https_url(url)?,
            None => (
                Target::new("clientsdk.bright-sdk.com", 443, "clientsdk.bright-sdk.com"),
                "/sdk_config_webos.json?appid=node_earnapp.com&ver=1.665.73".to_owned(),
            ),
        };
        let (geo, geo_path) = match &test.test_geo_url {
            Some(url) => parse_https_url(url)?,
            None => (
                Target::new("ipinfo.io", 443, "ipinfo.io"),
                "/widget/demo".to_owned(),
            ),
        };
        let echo = match &test.test_echo {
            Some(value) => parse_host_port(value, test.test_sni.as_deref().unwrap_or("localhost"))?,
            None => Target::new("1.1.1.1", 443, "1.1.1.1"),
        };
        let proxy_sources = test.test_proxy_source.clone();
        Ok(Self {
            control,
            register,
            register_fallback,
            config,
            config_path,
            geo,
            geo_path,
            echo,
            proxy_sources,
            test_mode,
        })
    }

    pub fn test_geo_path(&self, ip: &str) -> String {
        let base = self.geo_path.trim_end_matches('/');
        if ip.is_empty() {
            base.to_owned()
        } else {
            format!("{base}/{ip}")
        }
    }
}

pub fn parse_host_port(input: &str, server_name: &str) -> Result<Target> {
    let (host, port) = input
        .rsplit_once(':')
        .ok_or_else(|| AppError::Config(format!("endpoint '{input}' harus HOST:PORT")))?;
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|port| *port > 0)
        .ok_or_else(|| AppError::Config(format!("port endpoint '{input}' tidak valid")))?;
    if host.is_empty()
        || host
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte == b'/')
    {
        return Err(AppError::Config(format!(
            "host endpoint '{input}' tidak valid"
        )));
    }
    Ok(Target::new(host, port, server_name))
}

pub fn parse_https_url(input: &str) -> Result<(Target, String)> {
    let remainder = input
        .strip_prefix("https://")
        .ok_or_else(|| AppError::Config(format!("URL '{input}' wajib HTTPS")))?;
    let (authority, path) = match remainder.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (remainder, "/".to_owned()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => {
            let port = port
                .parse::<u16>()
                .map_err(|_| AppError::Config(format!("port URL '{input}' tidak valid")))?;
            (host, port)
        }
        None => (authority, 443),
    };
    if host.is_empty()
        || authority.contains('@')
        || path.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(AppError::Config(format!("URL '{input}' tidak valid")));
    }
    Ok((Target::new(host, port, host), path))
}

#[cfg(test)]
mod tests {
    use super::Endpoints;
    use crate::cli::TestArgs;

    #[test]
    fn fallback_registrasi_produksi_dan_test_mode() {
        let production = Endpoints::from_test(&TestArgs::default(), false).expect("endpoints");
        let fallback = production.register_fallback.expect("fallback produksi");
        assert_eq!(fallback.host, "www.earnapp.com");
        assert_eq!(fallback.port, 443);
        assert_eq!(fallback.server_name, "www.earnapp.com");
        let test_default = Endpoints::from_test(&TestArgs::default(), true).expect("endpoints");
        assert!(test_default.register_fallback.is_none());
        let test = TestArgs {
            test_client_host: Some("127.0.0.1:8443".to_owned()),
            ..TestArgs::default()
        };
        let with_fallback = Endpoints::from_test(&test, true).expect("endpoints");
        let target = with_fallback.register_fallback.expect("fallback test");
        assert_eq!(target.host, "127.0.0.1");
        assert_eq!(target.port, 8443);
        assert_eq!(target.server_name, "www.earnapp.com");
    }

    #[test]
    fn sumber_proxy_bawaan_hanya_override_uji() {
        let production = Endpoints::from_test(&TestArgs::default(), false).expect("endpoints");
        assert!(production.proxy_sources.is_empty());
        let test = TestArgs {
            test_proxy_source: vec!["https://localhost:9443/proxies.txt".to_owned()],
            ..TestArgs::default()
        };
        let endpoints = Endpoints::from_test(&test, true).expect("endpoints");
        assert_eq!(
            endpoints.proxy_sources,
            vec!["https://localhost:9443/proxies.txt".to_owned()]
        );
    }
}
