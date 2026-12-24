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

use crate::{chat::subscribe_events::SubscribeEvents, invitations::Invitations, BirdOrchestrator};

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

fn event_type(event: &str) -> Option<String> {
    let event: serde_json::Value = serde_json::from_str(event).ok()?;
    event["payload"]["$type"].as_str().map(str::to_owned)
}

pub struct MlsWebSocket {
    orchestrator: Arc<BirdOrchestrator>,
    reconnect: Arc<Notify>,
    did: String,
    sync: Arc<Mutex<()>>,
    invitations: Arc<Invitations>,
}

impl MlsWebSocket {
    pub fn new(
        orchestrator: Arc<BirdOrchestrator>,
        did: String,
        sync: Arc<Mutex<()>>,
        invitations: Arc<Invitations>,
    ) -> Self {
        Self {
            orchestrator,
            did,
            sync,
            invitations,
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
                    _ = self.reconnect.notified() => {}
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(120));
            }
        });
        rx
    }

    /// Read messages by polling until this device is in every room it accepted.
    ///
    /// The subscription's inventory sync fails while an accepted room has not let this
    /// device in, and each attempt spends one of the eight inventory reads the delivery
    /// service allows per 15 minutes. One read after 20 seconds catches a member who is
    /// online; after that the periodic sync looks, and `reconnect` ends the wait.
    async fn wait_for_welcomes(&self, tx: &mpsc::Sender<()>) -> Result<()> {
        let mut pause = Duration::from_secs(20);
        {
            let _guard = self.sync.lock().await;
            if self.orchestrator.storage().accepted_welcomes()?.is_empty() {
                return Ok(());
            }
            if !self.waiting().await? {
                match crate::replies::sync_accepted(&self.orchestrator, &self.did).await {
                    Ok(false) => return Ok(()),
                    Ok(true) => {}
                    Err(error) => tracing::warn!(%error, "Accepted conversations not synced"),
                }
            }
            self.poll(tx).await?;
        }
        tracing::info!("Waiting for a member to let this device in; polling other conversations");
        let mut look = true;
        loop {
            tokio::select! {
                _ = self.reconnect.notified() => {}
                _ = tokio::time::sleep(pause) => {}
            }
            let _guard = self.sync.lock().await;
            if !self.waiting().await? {
                return Ok(());
            }
            if std::mem::take(&mut look) {
                pause = Duration::from_secs(30);
                match crate::replies::sync_accepted(&self.orchestrator, &self.did).await {
                    Ok(false) => return Ok(()),
                    Ok(true) => {}
                    Err(error) => tracing::warn!(%error, "Accepted Welcome deferred"),
                }
            }
            self.poll(tx).await?;
        }
    }

    async fn waiting(&self) -> Result<bool> {
        Ok(
            !crate::replies::waiting_rooms(&self.orchestrator, &self.did)
                .await?
                .is_empty(),
        )
    }

    async fn poll(&self, tx: &mpsc::Sender<()>) -> Result<()> {
        crate::replies::catch_up(&self.orchestrator, &self.did).await?;
        let _ = tx.try_send(());
        Ok(())
    }

    async fn stream(&self, tx: &mpsc::Sender<()>) -> Result<()> {
        self.wait_for_welcomes(tx).await?;
        let guard = self.sync.lock().await;
        let ticket = self.orchestrator.prepare_subscription().await?;
        self.orchestrator
            .initialize_subscription_cursor(&ticket)
            .await?;
        let endpoint = subscription_url(&ticket.endpoint, &ticket.ticket, &ticket.event_cursor)?;

        // The URL contains a one-use credential. Keep it out of errors and logs.
        // The sync lock is held here, so a connection that never answers must not wait long.
        let connecting = connect_async(endpoint.as_str());
        let (mut socket, _) = tokio::time::timeout(Duration::from_secs(30), connecting)
            .await
            .map_err(|_| anyhow::anyhow!("WebSocket upgrade timed out"))?
            .map_err(|_| anyhow::anyhow!("WebSocket upgrade failed"))?;
        crate::replies::catch_up(&self.orchestrator, &self.did).await?;
        drop(guard);
        let _ = tx.try_send(());
        tracing::info!("WebSocket connected");
        // Set once an event was read without being applied. The saved cursor then trails
        // this connection, so a new one has to start before events can be applied again.
        let mut behind = false;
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
                    if self.waiting().await? {
                        // Applying an event would fail here, for the reason given on
                        // `wait_for_welcomes`. Messages are still read; only a Welcome
                        // is worth an inventory read.
                        behind = true;
                        match event_type(&event).as_deref() {
                            Some("blue.catbird.chat.defs#welcomeAvailableEvent") => {
                                match crate::replies::sync_accepted(&self.orchestrator, &self.did)
                                    .await
                                {
                                    Ok(false) => return Ok(()),
                                    Ok(true) => {}
                                    Err(error) => {
                                        tracing::warn!(%error, "Accepted Welcome deferred")
                                    }
                                }
                            }
                            // The room that closed may be one this device waits for.
                            Some(
                                "blue.catbird.chat.defs#accessEndedEvent"
                                | "blue.catbird.chat.defs#conversationClosedEvent",
                            ) => {
                                crate::replies::resume_accepted_welcomes(
                                    &self.orchestrator,
                                    &self.did,
                                )
                                .await?;
                                if !self.waiting().await? {
                                    return Ok(());
                                }
                            }
                            // Frequent, and never a message to read.
                            Some(
                                "blue.catbird.chat.defs#typingEvent"
                                | "blue.catbird.chat.defs#watermarkEvent",
                            ) => continue,
                            _ => {}
                        }
                        self.poll(tx).await?;
                        continue;
                    }
                    if behind {
                        return Ok(());
                    }
                    let outcome = self.orchestrator.apply_subscription_frame(&event).await?;
                    if let SubscriptionDispatchOutcome::OtherEvent { event_type, .. } = &outcome {
                        // This event has just refreshed the inventory.
                        self.invitations
                            .accept_listed(&self.orchestrator, &self.did)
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

#[cfg(test)]
mod tests {
    #[test]
    fn event_type_comes_from_the_payload() {
        let envelope = r##"{"$type":"blue.catbird.chat.subscribeEvents#eventEnvelope","cursor":"2","payload":{"$type":"blue.catbird.chat.defs#welcomeAvailableEvent"}}"##;
        assert_eq!(
            super::event_type(envelope).as_deref(),
            Some("blue.catbird.chat.defs#welcomeAvailableEvent")
        );
        assert_eq!(super::event_type(r##"{"$type":"x#typingEvent"}"##), None);
    }
}
