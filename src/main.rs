use std::sync::Arc;
use tracing_subscriber::EnvFilter;

use bird_daemon::bot::{
    canonical_account_did, FederatedBirdBot, FederatedBotConfig, HttpLlmResponder,
};
use bird_daemon::config::{data_dir, load_config, load_secrets};
use catbird_mls::client::REQUIRED_LABYRINTH_OAUTH_SCOPES;

/// Authenticate directly against an ATProto PDS via `com.atproto.server.createSession`.
/// The resulting PDS session token is retained only for PDS calls and per-request service-auth
/// minting; it is never sent to the home DS.
async fn authenticate_with_pds(
    pds_endpoint: &str,
    identifier: &str,
    app_password: &str,
) -> anyhow::Result<(String, String)> {
    let pds_base = url::Url::parse(pds_endpoint)?;
    if pds_base.scheme() != "https"
        || pds_base.host().is_none()
        || !pds_base.username().is_empty()
        || pds_base.password().is_some()
        || pds_base.query().is_some()
        || pds_base.fragment().is_some()
    {
        anyhow::bail!(
            "PDS endpoint must be an HTTPS base URL without credentials, query, or fragment"
        );
    }
    let client =
        petrel::xrpc::XrpcClient::new(pds_base, Arc::new(petrel::net::ReqwestTransport::new()?))?;
    let input = petrel_api::generated::com::atproto::server::create_session::Input::new(
        identifier.to_owned(),
        app_password.to_owned(),
    );
    let mut transport = petrel::net::SendOptions::new();
    transport.timeout = Some(std::time::Duration::from_secs(15));
    let options = petrel::xrpc::CallOptions {
        redirects: petrel::net::RedirectPolicy::Never,
        transport,
        ..Default::default()
    };
    let output = client
        .send::<petrel_api::generated::com::atproto::server::create_session::CreateSession>(
            (),
            input,
            &options,
        )
        .await?;
    Ok((output.did.to_string(), output.access_jwt))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    tracing::info!("BIRDaemon (Clean-Slate Federated MLS + Spaces, zero Nest) starting...");

    let cfg = load_config()?;
    let secrets = load_secrets()?;
    let storage_root = data_dir();
    std::fs::create_dir_all(&storage_root)?;

    let (resolved_did, pds_token) = if let Some(app_pw) = &secrets.app_password {
        let (did, access_jwt) =
            authenticate_with_pds(&cfg.pds_endpoint, &cfg.handle, app_pw).await?;
        (did, secrets.pds_oauth_token.clone().unwrap_or(access_jwt))
    } else {
        let did = cfg
            .bot_did
            .clone()
            .ok_or_else(|| anyhow::anyhow!("botDid required when using BIRD_PDS_OAUTH_TOKEN"))?;
        let token = secrets
            .pds_oauth_token
            .clone()
            .ok_or_else(|| anyhow::anyhow!("missing BIRD_PDS_OAUTH_TOKEN"))?;
        (did, token)
    };

    let responder = Arc::new(HttpLlmResponder::new(
        cfg.llm_base_url.clone(),
        cfg.llm_api_key.clone(),
        cfg.llm_model.clone(),
        cfg.system_prompt.clone(),
    )?);

    let dev_uuid_file = storage_root.join("device_id.uuid");
    let canonical_device_id = uuid::Uuid::parse_str(cfg.device_id.trim())
        .ok()
        .filter(|u| u.get_version_num() == 4)
        .map(|u| u.to_string())
        .or_else(|| {
            std::fs::read_to_string(&dev_uuid_file)
                .ok()
                .and_then(|raw| uuid::Uuid::parse_str(raw.trim()).ok())
                .filter(|u| u.get_version_num() == 4)
                .map(|u| u.to_string())
        })
        .unwrap_or_else(|| {
            let fresh = uuid::Uuid::new_v4().to_string();
            let _ = std::fs::write(&dev_uuid_file, fresh.as_bytes());
            fresh
        });

    let resolved_did = canonical_account_did(&resolved_did)?;

    let bot_cfg = FederatedBotConfig {
        storage_root,
        bot_did: resolved_did,
        bot_handle: cfg.handle.clone(),
        device_id: canonical_device_id,
        home_ds_did: cfg.home_ds_did.clone(),
        home_ds_endpoint: cfg.home_ds_endpoint.clone(),
        pds_endpoint: cfg.pds_endpoint.clone(),
        pds_supports_spaces: true,
        granted_oauth_scopes: REQUIRED_LABYRINTH_OAUTH_SCOPES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        accept_chat_requests: cfg.accept_chat_requests,
        reply_to_all_messages: cfg.reply_to_all_messages,
        max_reply_characters: cfg.max_reply_characters,
    };

    let bot =
        FederatedBirdBot::open_and_enroll_with_pds_token(bot_cfg, responder, Some(pds_token))?;
    if !cfg.admin_dids.is_empty() {
        bot.add_ignored_account_dids(&cfg.admin_dids)?;
    }
    tracing::info!(
        did = %bot.account_did(),
        mailbox_space = %bot.enrollment_receipt().mailbox_space_uri,
        "BIRDaemon enrolled and running without Nest"
    );

    let mut tick = tokio::time::interval(std::time::Duration::from_secs(15));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("Received Ctrl-C; shutting down BIRDaemon cleanly");
                break;
            }
            _ = tick.tick() => {
                if let Err(e) = bot.sync_and_reply().await {
                    tracing::warn!("sync_and_reply failed: {e}");
                }
                if let Err(e) = bot.flush_labyrinth_queue() {
                    tracing::debug!("flush_labyrinth_queue deferred: {e}");
                }
            }
        }
    }

    Ok(())
}
