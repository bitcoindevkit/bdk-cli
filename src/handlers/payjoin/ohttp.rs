use crate::error::BDKCliError as Error;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone)]
pub(crate) struct RelayManager {
    relays: Vec<url::Url>,
    failed_relays: Arc<Mutex<Vec<url::Url>>>,
    /// When a SOCKS5 proxy is configured, fetch OHTTP keys through this proxied
    /// client instead of `payjoin::io::fetch_ohttp_keys`, which connects
    /// directly without honouring `--proxy`.
    proxied_client: Option<reqwest::Client>,
    /// Explicit timeout from `--timeout`; defaults to 10s (matching
    /// `payjoin::io::fetch_ohttp_keys`) when `None`.
    ohttp_keys_timeout: Option<Duration>,
}

impl RelayManager {
    pub(crate) fn new(
        proxied_client: Option<reqwest::Client>,
        ohttp_keys_timeout: Option<Duration>,
    ) -> Self {
        Self {
            relays: Vec::new(),
            failed_relays: Arc::new(Mutex::new(Vec::new())),
            proxied_client,
            ohttp_keys_timeout,
        }
    }

    pub(crate) fn configure(&mut self, relays: Vec<url::Url>) -> Result<(), Error> {
        if relays.is_empty() {
            return Err(Error::Generic(
                "At least one valid OHTTP relay must be provided.".into(),
            ));
        }

        self.relays = relays;
        self.failed_relays
            .lock()
            .expect("Lock should not be poisoned")
            .clear();
        Ok(())
    }

    pub(crate) fn add_failed_relay(&self, relay: url::Url) {
        let mut failed_relays = self
            .failed_relays
            .lock()
            .expect("Lock should not be poisoned");
        if !failed_relays.contains(&relay) {
            failed_relays.push(relay);
        }
    }

    pub(crate) fn choose_relay(&self) -> Result<url::Url, Error> {
        use payjoin::bitcoin::secp256k1::rand::prelude::SliceRandom;

        let failed_relays = self
            .failed_relays
            .lock()
            .expect("Lock should not be poisoned");
        let remaining_relays: Vec<_> = self
            .relays
            .iter()
            .filter(|relay| !failed_relays.contains(relay))
            .cloned()
            .collect();

        remaining_relays
            .choose(&mut payjoin::bitcoin::key::rand::thread_rng())
            .cloned()
            .ok_or_else(|| Error::Generic("No valid OHTTP relays available".to_string()))
    }

    pub(crate) async fn fetch_ohttp_keys(
        &self,
        payjoin_directory: impl payjoin::IntoUrl,
    ) -> Result<payjoin::OhttpKeys, Error> {
        if let Some(client) = &self.proxied_client {
            let ohttp_keys_url = url::Url::parse(payjoin_directory.as_str())
                .and_then(|url| url.join("/.well-known/ohttp-gateway"))
                .map_err(|e| Error::Generic(format!("Invalid Payjoin directory URL: {e}")))?;

            let timeout = self.ohttp_keys_timeout.unwrap_or(Duration::from_secs(10));

            let res = client
                .get(ohttp_keys_url)
                .timeout(timeout)
                .header(reqwest::header::ACCEPT, "application/ohttp-keys")
                .send()
                .await
                .map_err(|e| {
                    Error::Generic(format!(
                        "Failed to fetch OHTTP keys through SOCKS5 proxy: {e}"
                    ))
                })?;

            if !res.status().is_success() {
                return Err(Error::Generic(format!(
                    "Unexpected error occurred when fetching OHTTP keys: {}",
                    res.status()
                )));
            }

            let body = res
                .bytes()
                .await
                .map_err(|e| Error::Generic(format!("Failed to read OHTTP keys response: {e}")))?;

            return payjoin::OhttpKeys::decode(&body).map_err(|e| {
                Error::Generic(format!(
                    "Invalid OHTTP keys returned from payjoin directory: {e}"
                ))
            });
        }

        loop {
            let selected_relay = self.choose_relay()?;
            let ohttp_keys =
                payjoin::io::fetch_ohttp_keys(selected_relay.as_str(), payjoin_directory.as_str())
                    .await;

            match ohttp_keys {
                Ok(keys) => return Ok(keys),
                Err(payjoin::io::Error::UnexpectedStatusCode(e)) => {
                    return Err(Error::Generic(format!(
                        "Unexpected error occurred when fetching OHTTP keys: {e}"
                    )));
                }
                Err(e) => {
                    tracing::debug!(
                        "Failed to connect to OHTTP relay: {}, {}",
                        selected_relay,
                        e
                    );
                    self.add_failed_relay(selected_relay);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RelayManager;

    fn relay(url: &str) -> url::Url {
        url::Url::parse(url).expect("valid relay URL")
    }

    #[test]
    fn choose_relay_excludes_failed_relays() {
        let mut manager = RelayManager::new(None, None);
        let failed = relay("https://failed.example");
        let available = relay("https://available.example");
        manager
            .configure(vec![failed.clone(), available.clone()])
            .expect("relay configuration");

        manager.add_failed_relay(failed);

        assert_eq!(manager.choose_relay().expect("available relay"), available);
    }

    #[test]
    fn choose_relay_fails_when_all_relays_failed() {
        let mut manager = RelayManager::new(None, None);
        let failed = relay("https://failed.example");
        manager
            .configure(vec![failed.clone()])
            .expect("relay configuration");

        manager.add_failed_relay(failed);

        assert!(manager.choose_relay().is_err());
    }

    #[tokio::test]
    async fn fetch_ohttp_keys_routes_through_socks5_proxy() {
        use std::net::TcpListener;
        use std::sync::mpsc::channel;
        use std::thread;
        use std::time::Duration;

        fn spawn_listener() -> (String, std::sync::mpsc::Receiver<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
            let addr = listener.local_addr().unwrap().to_string();
            let (tx, rx) = channel();
            thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    drop(stream);
                    if tx.send(()).is_err() {
                        break;
                    }
                }
            });
            (addr, rx)
        }

        let (proxy_addr, proxy_rx) = spawn_listener();
        let (directory_addr, directory_rx) = spawn_listener();
        let (relay_addr, relay_rx) = spawn_listener();

        let proxy = reqwest::Proxy::all(format!("socks5h://{proxy_addr}")).expect("socks5h proxy");
        let client = reqwest::Client::builder()
            .proxy(proxy)
            .build()
            .expect("proxied client");

        let mut manager = RelayManager::new(Some(client), Some(Duration::from_secs(5)));
        manager
            .configure(vec![relay(&format!("http://{relay_addr}"))])
            .expect("relay configuration");

        let res = manager
            .fetch_ohttp_keys(format!("http://{directory_addr}"))
            .await;
        assert!(
            res.is_err(),
            "stub proxy should fail rather than fall back to a direct fetch"
        );
        assert!(
            proxy_rx.recv_timeout(Duration::from_secs(5)).is_ok(),
            "OHTTP key fetch did not contact the SOCKS5 proxy"
        );
        assert!(
            directory_rx
                .recv_timeout(Duration::from_millis(200))
                .is_err(),
            "OHTTP key fetch connected directly to the payjoin directory despite --proxy"
        );
        assert!(
            relay_rx.recv_timeout(Duration::from_millis(200)).is_err(),
            "OHTTP key fetch connected directly to the OHTTP relay despite --proxy"
        );
    }
}
