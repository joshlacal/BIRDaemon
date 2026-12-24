//! Consume the delivery service's typed subscription and apply its event cursor in the MLS store.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use catbird_mls::orchestrator::subscription::SubscriptionDispatchOutcome;
use futures_util::{SinkExt, StreamExt};
use petrel_core::{decode_subscription_frame, DecodedSubscriptionFrame};
use tokio::sync::{mpsc, watch, Mutex, Notify};
use tokio_tungstenite::{connect_async, tungstenite::Message as Frame};
use url::Url;

use crate::{chat::subscribe_events::SubscribeEvents, BirdOrchestrator};

pub(crate) fn subscription_url(endpoint: &str, ticket: &str, cursor: &str) -> Result<Url> {
    let mut url = Url::parse(endpoint)?;
    url.query_pairs_mut()
        .append_pair("ticket", ticket)
        .append_pair("cursor", cursor);
    Ok(url)
}

// Petrel emits unpadded AT JSON for bytes. The chat transcript requires padded
// standard base64. Convert typed CBOR bytes only, preserving text and signed byte content.
fn encode_subscription_bytes(value: &mut petrel_core::Value) {
    use base64::Engine as _;
    use petrel_core::Value;
    match value {
        Value::Bytes(bytes) => {
            *value = Value::String(base64::engine::general_purpose::STANDARD.encode(bytes))
        }
        Value::Array(items) => items.iter_mut().for_each(encode_subscription_bytes),
        Value::Object(map) => map.values_mut().for_each(encode_subscription_bytes),
        _ => {}
    }
}

pub struct MlsWebSocket {
    orchestrator: Arc<BirdOrchestrator>,
    reconnect: Arc<Notify>,
    did: String,
    sync: Arc<Mutex<()>>,
    accept_invitations_from: Vec<String>,
}

impl MlsWebSocket {
    pub fn new(
        orchestrator: Arc<BirdOrchestrator>,
        did: String,
        sync: Arc<Mutex<()>>,
        accept_invitations_from: Vec<String>,
    ) -> Self {
        Self {
            orchestrator,
            did,
            sync,
            accept_invitations_from,
            reconnect: Arc::new(Notify::new()),
        }
    }

    pub fn reconnect_handle(&self) -> Arc<Notify> {
        self.reconnect.clone()
    }

    pub fn subscribe(self, mut shutdown: watch::Receiver<bool>) -> mpsc::Receiver<()> {
        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(async move {
            let mut backoff = Duration::from_secs(1);
            loop {
                tokio::select! {
                    _ = shutdown.changed() => break,
                    result = self.stream(&tx) => {
                        match result {
                            Ok(()) => backoff = Duration::from_secs(1),
                            Err(error) => tracing::warn!(%error, "Subscription interrupted"),
                        }
                    }
                }
                tokio::select! {
                    _ = shutdown.changed() => break,
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(120));
            }
        });
        rx
    }

    async fn stream(&self, tx: &mpsc::Sender<()>) -> Result<()> {
        let guard = self.sync.lock().await;
        crate::replies::resume_accepted_welcomes(&self.orchestrator, &self.did).await?;
        let ticket = self.orchestrator.prepare_subscription().await?;
        self.orchestrator
            .initialize_subscription_cursor(&ticket)
            .await?;
        let endpoint = subscription_url(&ticket.endpoint, &ticket.ticket, &ticket.event_cursor)?;

        // The URL contains a one-use credential. Keep it out of errors and logs.
        let (mut socket, _) = connect_async(endpoint.as_str())
            .await
            .map_err(|_| anyhow::anyhow!("WebSocket upgrade failed"))?;
        crate::replies::catch_up(&self.orchestrator, &self.did).await?;
        drop(guard);
        let _ = tx.try_send(());
        tracing::info!("WebSocket connected");
        loop {
            let frame = tokio::select! {
                _ = self.reconnect.notified() => return Ok(()),
                frame = socket.next() => frame.context("WebSocket stream ended")??,
            };
            match frame {
                Frame::Binary(bytes) => {
                    let typed = match decode_subscription_frame::<SubscribeEvents>(&bytes)? {
                        DecodedSubscriptionFrame::Message { message, .. } => message,
                        DecodedSubscriptionFrame::Error { .. } => {
                            anyhow::bail!("Subscription error frame")
                        }
                        _ => continue,
                    };
                    let mut value = petrel_core::ToValue::to_value(&typed)?;
                    encode_subscription_bytes(&mut value);
                    let event = serde_json::to_string(&value)?;
                    let _guard = self.sync.lock().await;
                    let outcome = self.orchestrator.apply_subscription_frame(&event).await?;
                    if let SubscriptionDispatchOutcome::OtherEvent { event_type, .. } = &outcome {
                        // This event has just refreshed the inventory.
                        crate::invitations::accept_listed(
                            &self.orchestrator,
                            &self.did,
                            &self.accept_invitations_from,
                        )
                        .await;
                        if event_type == "blue.catbird.chat.defs#welcomeAvailableEvent" {
                            crate::replies::resume_accepted_welcomes(&self.orchestrator, &self.did)
                                .await?;
                        }
                        crate::replies::catch_up(&self.orchestrator, &self.did).await?;
                    }
                    let _ = tx.try_send(());
                }
                Frame::Ping(data) => socket.send(Frame::Pong(data)).await?,
                Frame::Close(_) => return Ok(()),
                _ => {}
            }
        }
    }
}
