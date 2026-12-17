//! Clients for the emulator only. The endpoint is always explicit, so nothing reaches real AWS.
//!
//! TLS: the emulator's per-run CA is trusted through `SSL_CERT_FILE` (set by the glue).

use aws_config::{BehaviorVersion, Region, SdkConfig};
use aws_credential_types::Credentials;
use aws_smithy_http_client::proxy::ProxyConfig;
use aws_smithy_http_client::{tls, Builder, ConnectorBuilder};

pub const REGION: &str = "us-east-1";

pub async fn config(endpoint: &str, key: &(String, String)) -> SdkConfig {
    // Same HTTPS client the SDK builds by default (rustls + aws-lc, native roots so
    // `SSL_CERT_FILE` works) but with proxies disabled: the SDK otherwise honours
    // `HTTP(S)_PROXY` and would send signed emulator traffic off the machine.
    let http = Builder::new().build_with_connector_fn(|settings, components| {
        let mut b = ConnectorBuilder::default().tls_provider(tls::Provider::Rustls(
            tls::rustls_provider::CryptoMode::AwsLc,
        ));
        b.set_connector_settings(settings.cloned());
        if let Some(c) = components {
            b.set_sleep_impl(c.sleep_impl());
        }
        b.set_proxy_config(Some(ProxyConfig::disabled()));
        b.build()
    });
    aws_config::defaults(BehaviorVersion::latest())
        .http_client(http)
        .region(Region::new(REGION))
        .endpoint_url(endpoint)
        .credentials_provider(Credentials::new(&key.0, &key.1, None, None, "canary-bait"))
        .load()
        .await
}

pub struct Clients {
    pub iam: aws_sdk_iam::Client,
    pub s3: aws_sdk_s3::Client,
    pub lambda: aws_sdk_lambda::Client,
    pub sm: aws_sdk_secretsmanager::Client,
}

/// The TLS stack panics on a missing or empty `SSL_CERT_FILE` (e.g. after the emulator's
/// CA dir was removed), so check it first and return an error instead.
pub fn check_ca_file(path: Option<&std::ffi::OsStr>) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let Some(path) = path else { return Ok(()) };
    let pem = std::fs::read_to_string(path)
        .with_context(|| format!("SSL_CERT_FILE {} unreadable", path.to_string_lossy()))?;
    if !pem.contains("-----BEGIN CERTIFICATE-----") {
        anyhow::bail!(
            "SSL_CERT_FILE {} holds no certificate",
            path.to_string_lossy()
        );
    }
    Ok(())
}

impl Clients {
    pub async fn new(endpoint: &str, key: &(String, String)) -> anyhow::Result<Self> {
        check_ca_file(std::env::var_os("SSL_CERT_FILE").as_deref())?;
        let cfg = config(endpoint, key).await;
        let s3 = aws_sdk_s3::config::Builder::from(&cfg)
            .force_path_style(true)
            .build();
        Ok(Self {
            iam: aws_sdk_iam::Client::new(&cfg),
            s3: aws_sdk_s3::Client::from_conf(s3),
            lambda: aws_sdk_lambda::Client::new(&cfg),
            sm: aws_sdk_secretsmanager::Client::new(&cfg),
        })
    }
}

/// Admin key from env: the glue exports the emulator's per-run credentials.
pub fn admin_key_from_env() -> anyhow::Result<(String, String)> {
    let ak = std::env::var("AWS_ACCESS_KEY_ID")
        .map_err(|_| anyhow::anyhow!("AWS_ACCESS_KEY_ID not set (emulator admin key)"))?;
    let sk = std::env::var("AWS_SECRET_ACCESS_KEY")
        .map_err(|_| anyhow::anyhow!("AWS_SECRET_ACCESS_KEY not set (emulator admin key)"))?;
    Ok((ak, sk))
}

#[cfg(test)]
mod tests {
    use super::Clients;

    /// Signed emulator traffic must never be routed through an env-configured proxy.
    #[tokio::test]
    async fn ignores_proxy_env() {
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        proxy.set_nonblocking(true).unwrap();
        let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", closed.local_addr().unwrap());
        drop(closed);
        for k in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
            "ALL_PROXY",
        ] {
            std::env::set_var(k, &proxy_url);
        }
        for k in ["NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR"] {
            std::env::remove_var(k);
        }
        let c = Clients::new(&endpoint, &("AKIA".into(), "S".into()))
            .await
            .unwrap();
        let call = c
            .iam
            .get_access_key_last_used()
            .access_key_id("AKIA")
            .send();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), call).await;
        let got = proxy.accept();
        assert!(
            matches!(&got, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "proxy received a connection: {got:?}"
        );
    }

    #[test]
    fn missing_or_empty_ca_file_is_an_error_not_a_panic() {
        use super::check_ca_file;
        let dir = std::env::temp_dir().join(format!("canary-bait-ca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let empty = dir.join("empty.pem");
        std::fs::write(&empty, "").unwrap();
        assert!(check_ca_file(None).is_ok());
        assert!(check_ca_file(Some(dir.join("gone.pem").as_os_str())).is_err());
        assert!(check_ca_file(Some(empty.as_os_str())).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
