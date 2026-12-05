//! Bot logic: ties together MLS orchestrator, WebSocket, LLM client, and event loop.

use base64::Engine;
use std::sync::Arc;

use catbird_mls::blob_crypto::decrypt_blob;
use catbird_mls::orchestrator::{MLSOrchestrator, Message};
use catbird_mls::MLSContext;

use crate::bridge_client::BridgeClient;
use crate::config::BirdConfig;
use crate::credentials::FileCredentialStore;
use crate::storage::SqliteStorage;
use crate::websocket::MlsWebSocket;
use crate::xrpc_client::BirdApiClient;
use tokio::sync::{Mutex, Notify};

/// Type alias for our concrete orchestrator (generic params: S, A, C).
type BirdOrchestrator =
    MLSOrchestrator<SqliteStorage, BirdApiClient, FileCredentialStore, MLSContext>;

/// The BIRD bot daemon.
pub struct BirdBot {
    did: String,
    api_client: Arc<BirdApiClient>,
    orchestrator: Arc<BirdOrchestrator>,
    llm: Arc<BridgeClient>,
    config: BirdConfig,
    sync: Arc<Mutex<()>>,
}

impl BirdBot {
    pub fn new(
        did: String,
        api_client: Arc<BirdApiClient>,
        orchestrator: Arc<BirdOrchestrator>,
        llm: BridgeClient,
        config: BirdConfig,
    ) -> Self {
        Self {
            did,
            api_client,
            orchestrator,
            llm: Arc::new(llm),
            config,
            sync: Default::default(),
        }
    }

    /// Run the main event loop.
    ///
    /// Subscribes to WebSocket events, decrypts incoming messages via the MLS
    /// orchestrator, generates LLM responses, and encrypts + sends replies.
    pub async fn run(&self) -> anyhow::Result<()> {
        tracing::info!("BIRD bot starting for DID: {}", self.did);

        // Initial sync to catch up on any missed state
        tracing::info!("Running initial sync with server...");
        if let Err(e) = self.orchestrator.sync_with_server(true).await {
            tracing::warn!("Initial sync failed (non-fatal): {}", e);
        }

        // Log gaps before the subscription reconciles the authenticated inventory.
        self.log_epoch_gaps().await;

        // Create shutdown signal
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

        // Start WebSocket subscription
        let ws = MlsWebSocket::new(
            self.orchestrator.clone(),
            self.did.clone(),
            self.sync.clone(),
        );
        let ws_reconnect = ws.reconnect_handle();
        let mut events = ws.subscribe(shutdown_rx);

        // The inventory service retains up to eight independent snapshots per 15 minutes.
        let mut sync_interval = tokio::time::interval(std::time::Duration::from_secs(125));
        sync_interval.tick().await; // Skip the first immediate tick

        let mut retries = tokio::time::interval(std::time::Duration::from_secs(10));
        retries.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let dispatch = async {
            loop {
                tokio::select! {
                    event=events.recv()=>if event.is_none(){return Ok::<(),anyhow::Error>(())},
                    _=retries.tick()=>{}
                }
                self.process_replies().await?;
            }
        };
        tokio::pin!(dispatch);
        tracing::info!("Bot event loop running. Waiting for messages...");
        loop {
            tokio::select! {
                result=&mut dispatch=>return result,
                _=sync_interval.tick()=>self.sync_and_reconnect_if_needed(&ws_reconnect).await,
                _=tokio::signal::ctrl_c()=>{
                    let _=shutdown_tx.send(true);
                    self.orchestrator.shutdown().await;
                    break;
                }
            }
        }
        tracing::info!("BIRD bot shut down");
        Ok(())
    }

    async fn process_replies(&self) -> anyhow::Result<()> {
        for job in self.orchestrator.storage().ready_replies()? {
            let id = job.message.id.clone();
            let room = job.message.conversation_id.clone();
            let result = async {
                let state = self.api_client.current_conversation_state(&room).await?;
                let coords = &state.coordinates;
                anyhow::ensure!(
                    coords.conversation_id.as_str() == room
                        && coords.lifecycle.as_str() == "active"
                        && hex::encode(&coords.group_id.0) == job.group
                        && coords.generation == job.generation
                        && state
                            .participants
                            .iter()
                            .any(|p| p.user_did.as_str() == self.did
                                && p.status.as_str() == "active")
                        && state.leaves.iter().any(|l| l.user_did.as_str() == self.did
                            && l.device_id.as_str() == job.device
                            && l.device_status.as_str() == "active"),
                    "pending reply no longer matches active membership"
                );
                if let Some(prepared) = job.prepared {
                    let _guard = self.sync.lock().await;
                    crate::replies::REPLY
                        .scope(
                            (
                                self.orchestrator.storage().clone(),
                                id.clone(),
                                room.clone(),
                            ),
                            crate::replies::replay(&self.orchestrator, &room, prepared),
                        )
                        .await?;
                } else {
                    let response = if let Some(text) = job.response {
                        text
                    } else {
                        let text = generate_reply(&self.api_client, &self.llm, job.message).await?;
                        self.orchestrator.storage().record_response(&id, &text)?;
                        text
                    };
                    if !response.is_empty() {
                        crate::replies::REPLY
                            .scope(
                                (
                                    self.orchestrator.storage().clone(),
                                    id.clone(),
                                    room.clone(),
                                ),
                                self.orchestrator.send_message(&room, &response),
                            )
                            .await?;
                    }
                }
                self.orchestrator.storage().finish_reply(&id)
            }
            .await;
            if let Err(error) = result {
                tracing::warn!(conversation_id=%room,%error,"Reply remains pending");
            }
        }
        Ok(())
    }

    // handle_message is now the free function handle_message_bg() below

    async fn begin_typing_signal(
        &self,
        conversation_id: &str,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if let Err(e) = self
            .api_client
            .send_typing_indicator(conversation_id, true)
            .await
        {
            tracing::debug!("Failed to send typing start: {}", e);
        }

        let api_client = Arc::clone(&self.api_client);
        let convo_id = conversation_id.to_string();
        Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                if let Err(e) = api_client.send_typing_indicator(&convo_id, true).await {
                    tracing::debug!("Failed to send typing heartbeat: {}", e);
                }
            }
        }))
    }

    async fn end_typing_signal(
        &self,
        conversation_id: &str,
        heartbeat: Option<tokio::task::JoinHandle<()>>,
    ) {
        if let Some(handle) = heartbeat {
            handle.abort();
        }

        if let Err(e) = self
            .api_client
            .send_typing_indicator(conversation_id, false)
            .await
        {
            tracing::debug!("Failed to send typing stop: {}", e);
        }
    }

    /// Download an encrypted image blob and decrypt it.
    async fn download_and_decrypt_image(
        &self,
        image: &catbird_mls::orchestrator::types::MLSImageEmbed,
    ) -> anyhow::Result<Vec<u8>> {
        tracing::info!(blob_id = %image.blob_id, "Downloading image blob");
        let encrypted = self.api_client.get_blob(&image.blob_id).await?;
        let plaintext = decrypt_blob(&encrypted, &image.key, &image.iv, &image.sha256)?;
        tracing::info!(
            blob_id = %image.blob_id,
            size = plaintext.len(),
            "Image blob decrypted"
        );
        Ok(plaintext)
    }

    /// Run periodic sync and trigger WebSocket reconnect if new conversations are discovered.
    async fn sync_and_reconnect_if_needed(&self, ws_reconnect: &Arc<Notify>) {
        let _guard = self.sync.lock().await;
        if let Err(error) =
            crate::replies::resume_accepted_welcomes(&self.orchestrator, &self.did).await
        {
            tracing::warn!(%error,"Accepted Welcome deferred");
        }
        let count_before = self.orchestrator.conversations().lock().await.len();

        if let Err(e) = self.orchestrator.sync_with_server(false).await {
            tracing::warn!("Periodic sync failed: {}", e);
            return;
        }

        if let Err(error) = crate::replies::catch_up(&self.orchestrator, &self.did).await {
            tracing::warn!(%error,"Reply catch-up deferred");
        }
        let count_after = self.orchestrator.conversations().lock().await.len();

        if count_after > count_before {
            tracing::info!(
                before = count_before,
                after = count_after,
                new = count_after - count_before,
                "New conversations discovered during sync — triggering WebSocket reconnect"
            );
            ws_reconnect.notify_one();
        }
    }

    /// Log conversations with epoch gaps at startup for observability.
    ///
    /// We intentionally do NOT force-rejoin here. External Commits advance the
    /// group epoch, which pushes the bot ahead of participants who haven't yet
    /// processed the commit. The reactive rejoin in `handle_message` is the
    /// correct recovery path — it only triggers when decryption actually fails.
    async fn log_epoch_gaps(&self) {
        let conversations = self.orchestrator.conversations().lock().await.clone();
        let group_states = self.orchestrator.group_states().lock().await.clone();

        let mut behind = 0u32;
        let mut ahead = 0u32;
        for (convo_id, convo) in &conversations {
            let local_epoch = group_states.get(convo_id).map(|gs| gs.epoch).unwrap_or(0);

            if convo.epoch > local_epoch {
                behind += 1;
                tracing::info!(
                    convo = %convo_id,
                    local_epoch,
                    server_epoch = convo.epoch,
                    gap = convo.epoch - local_epoch,
                    "Bot behind server (will rejoin reactively on decrypt failure)"
                );
            } else if local_epoch > convo.epoch {
                ahead += 1;
                tracing::warn!(
                    convo = %convo_id,
                    local_epoch,
                    server_epoch = convo.epoch,
                    gap = local_epoch - convo.epoch,
                    "Bot ahead of server (may drop old-epoch messages beyond retention window)"
                );
            }
        }

        if behind == 0 && ahead == 0 {
            tracing::info!("All conversations at matching epochs");
        } else {
            tracing::info!(
                behind,
                ahead,
                total = conversations.len(),
                "Epoch gap summary"
            );
        }
    }
}

// ── Background message handler (spawned per-message, never blocks event loop) ──

async fn generate_reply(
    api_client: &Arc<BirdApiClient>,
    llm: &Arc<BridgeClient>,
    decrypted: Message,
) -> anyhow::Result<String> {
    let conversation_id = decrypted.conversation_id.as_str();
    tracing::info!(
        sender = %decrypted.sender_did,
        message_id = %decrypted.id,
        has_image = decrypted.image_embed().is_some(),
        "Decrypted message"
    );

    // Start typing indicator
    if let Err(e) = api_client
        .send_typing_indicator(conversation_id, true)
        .await
    {
        tracing::debug!("Failed to send typing start: {}", e);
    }
    let typing_api = Arc::clone(api_client);
    let typing_convo = conversation_id.to_string();
    let typing_handle = tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            if let Err(e) = typing_api.send_typing_indicator(&typing_convo, true).await {
                tracing::debug!("Failed to send typing heartbeat: {}", e);
            }
        }
    });

    // Download and decrypt image if present
    let image_data = if let Some(image) = decrypted.image_embed() {
        tracing::info!(blob_id = %image.blob_id, "Downloading image blob");
        match api_client.get_blob(&image.blob_id).await {
            Ok(encrypted) => match decrypt_blob(&encrypted, &image.key, &image.iv, &image.sha256) {
                Ok(plaintext) => {
                    tracing::info!(blob_id = %image.blob_id, size = plaintext.len(), "Image blob decrypted");
                    Some((plaintext, image.content_type.clone()))
                }
                Err(e) => {
                    tracing::warn!("Failed to decrypt image blob: {}", e);
                    None
                }
            },
            Err(e) => {
                tracing::warn!("Failed to fetch image blob: {}", e);
                None
            }
        }
    } else {
        None
    };

    let image_b64 = image_data.as_ref().map(|(data, content_type)| {
        (
            base64::engine::general_purpose::STANDARD.encode(data),
            content_type.clone(),
        )
    });
    let image_param = image_b64
        .as_ref()
        .map(|(b64, ct)| (b64.as_str(), ct.as_str()));

    let embed_context = decrypted.payload().and_then(|payload| {
        payload.embed.as_ref().and_then(|embed| {
            if embed.kind == "image" {
                None
            } else {
                Some(format!(
                    "[attachment type={}, data={}]",
                    embed.kind, embed.data
                ))
            }
        })
    });
    let embed_ctx_ref = embed_context.as_deref();

    tracing::info!("Calling OpenClaw for conversation {}", conversation_id);
    let response = match llm
        .generate(
            conversation_id,
            &decrypted.sender_did,
            &decrypted.text,
            image_param,
            embed_ctx_ref,
        )
        .await
    {
        Ok(resp) => resp,
        Err(e) => {
            tracing::error!("LLM call failed: {}", e);
            typing_handle.abort();
            let _ = api_client
                .send_typing_indicator(conversation_id, false)
                .await;
            return Err(e.into());
        }
    };

    if response.is_empty() {
        tracing::warn!("LLM returned empty response, not sending");
        typing_handle.abort();
        let _ = api_client
            .send_typing_indicator(conversation_id, false)
            .await;
        return Ok(response);
    }

    tracing::info!(
        convo = %conversation_id,
        response_len = response.len(),
        "Sending LLM response"
    );

    // Stop typing before sending
    typing_handle.abort();
    let _ = api_client
        .send_typing_indicator(conversation_id, false)
        .await;

    Ok(response)
}
