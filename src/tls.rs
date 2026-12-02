//! Process-wide rustls crypto provider.
//!
//! Two rustls providers are compiled into this binary: `reqwest 0.13` (pulled in
//! through `petrel`) enables `aws-lc-rs`, while `reqwest 0.12` and
//! `tokio-tungstenite 0.26` enable `ring`. With both present, `rustls 0.23`
//! cannot choose a process default, so any TLS client that relies on the default
//! panics with "Could not automatically determine the process-level
//! CryptoProvider". Installing one provider explicitly before any TLS client is
//! constructed removes that ambiguity.

/// Install `aws-lc-rs` (the rustls default) as the process-level provider.
///
/// Call once at the very start of `main`, before any TLS client or WebSocket is
/// built. A second call is harmless: rustls keeps the first provider and returns
/// an error, which is ignored here because the outcome (a provider is installed)
/// is the same.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

#[cfg(test)]
mod tests {
    use super::install_crypto_provider;

    #[test]
    fn installs_a_provider_so_default_client_config_builds() {
        install_crypto_provider();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
        // Without an installed provider, rustls panics here when both aws-lc-rs
        // and ring are linked into the binary.
        let _ = rustls::ClientConfig::builder();
        // Idempotent on repeated calls.
        install_crypto_provider();
    }
}
