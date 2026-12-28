//! Asks issuers about certificates. Nothing about the document is sent, only
//! the number of the certificate.

use std::io::Read;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use ureq::tls::TlsConfig;
use ureq::Agent;

/// Lists of revoked certificates can be long, but not this long.
const MOST: u64 = 64 * 1024 * 1024;

fn agent() -> &'static Agent {
    static AGENT: OnceLock<Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        // Only the public is asked for here, so older key exchange is enough, and
        // this one needs no other tools to build.
        #[allow(deprecated)]
        let crypto = Arc::new(rustls::crypto::ring::default_provider());
        let tls = TlsConfig::builder().unversioned_rustls_crypto_provider(crypto).build();
        Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(6)))
            .timeout_global(Some(Duration::from_secs(30)))
            .user_agent("Licna")
            .tls_config(tls)
            .build()
            .into()
    })
}

pub fn fetch(place: &str, send: Option<&[u8]>) -> Option<Vec<u8>> {
    let answer = match send {
        Some(data) => agent().post(place).header("Content-Type", "application/ocsp-request").send(data),
        None => agent().get(place).call(),
    };
    let mut out = vec![];
    answer.ok()?.into_body().into_reader().take(MOST).read_to_end(&mut out).ok()?;
    Some(out)
}
