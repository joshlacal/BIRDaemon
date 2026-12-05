use crate::{storage::SqliteStorage, BirdOrchestrator};
use anyhow::{Context, Result};
use catbird_mls::orchestrator::{
    api_client::MLSAPIClient,
    canonical_transport::{CanonicalOperation, PreparedRequest},
    MlsCryptoContext,
};
use std::sync::Arc;

tokio::task_local! {
    pub(crate) static EXPLICIT_ACCEPT: (Arc<SqliteStorage>, String);
}
tokio::task_local! {
    pub(crate) static REPLY: (Arc<SqliteStorage>, String, String);
}

pub(crate) async fn resume_accepted_welcomes(orch: &BirdOrchestrator, did: &str) -> Result<()> {
    for (room, recovery) in orch.storage().accepted_welcomes()? {
        let result = async {
            match orch
                .api_client()
                .pending_welcome_for_invitation(&room, Some(&recovery))
                .await
            {
                Ok(bytes) => {
                    orch.join_or_rejoin_from_available_welcome(&room, bytes)
                        .await?;
                    crate::initialize_joined_coordinates(orch, orch.credentials(), did).await?;
                    orch.storage().finish_welcome(&room, &recovery)?;
                }
                Err(catbird_mls::orchestrator::error::OrchestratorError::ServerError {
                    status: 404,
                    ..
                }) => {}
                Err(error) => return Err(error.into()),
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(conversation_id=%room,%error,"Accepted Welcome deferred");
        }
    }
    Ok(())
}

pub(crate) async fn catch_up(orch: &BirdOrchestrator, did: &str) -> Result<()> {
    crate::initialize_joined_coordinates(orch, orch.credentials(), did).await?;
    let rooms = orch.conversations().lock().await.clone();
    for (id, room) in rooms {
        let Some(state) = room.canonical_state else {
            continue;
        };
        if state.coordinates.lifecycle.as_str() != "active"
            || !state
                .participants
                .iter()
                .any(|p| p.user_did.as_str() == did && p.status.as_str() == "active")
        {
            continue;
        }
        let result = async {
            let prior = orch
                .mls_context()
                .read_request_value("entryCursor", &id)?
                .map(|raw| serde_json::from_slice::<u64>(&raw))
                .transpose()?;
            let head = u64::try_from(state.snapshot_seq)?;
            let mut cursor = orch.storage().reply_cursor(&id, prior, head)?;
            for _ in 0..100 {
                let (_, next) = orch
                    .fetch_messages(&id, Some(&cursor.to_string()), 100, None, None, None)
                    .await?;
                let Some(next) = next else { break };
                let seq = next.parse::<u64>()?;
                anyhow::ensure!(seq > cursor, "non-advancing reply cursor");
                orch.storage().advance_reply_cursor(&id, seq)?;
                cursor = seq;
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(conversation_id=%id,%error,"Room catch-up deferred");
        }
    }
    Ok(())
}

// A reply may have reached the service just before the process stopped. Re-submit the
// exact device-signed request, then consume its authenticated ledger echo through MLS.
pub(crate) async fn replay(orch: &BirdOrchestrator, room: &str, bytes: Vec<u8>) -> Result<()> {
    let response = orch
        .api_client()
        .submit_prepared_request(PreparedRequest {
            operation: CanonicalOperation::SendMessage,
            method: "POST".into(),
            path: CanonicalOperation::SendMessage.path().into(),
            body: Some(bytes.clone()),
        })
        .await?;
    anyhow::ensure!(
        response.status == 200,
        "pending reply returned HTTP {}",
        response.status
    );
    let out: serde_json::Value = serde_json::from_slice(&response.body)?;
    let entry = &out["entry"];
    anyhow::ensure!(entry["conversationId"] == room, "reply ledger room changed");
    let seq = entry["seq"]
        .as_u64()
        .filter(|s| *s > 0)
        .context("missing reply ledger position")?;
    let _ = orch
        .fetch_messages(room, Some(&(seq - 1).to_string()), 1, None, None, None)
        .await?;
    // A crash between spending the SDK send reservation and projecting the local
    // own-message row leaves only its durable echo proof; confirm that exact proof.
    use base64::Engine as _;
    use sha2::Digest as _;
    let submitted: serde_json::Value = serde_json::from_slice(&bytes)?;
    let body = &submitted["signedRequest"]["body"];
    let decode = |v: &serde_json::Value| -> Result<Vec<u8>> {
        Ok(base64::engine::general_purpose::STANDARD.decode(
            v.as_str()
                .or(v["$bytes"].as_str())
                .context("missing reply bytes")?,
        )?)
    };
    let group = decode(&body["prior"]["groupId"])?;
    let epoch = body["prior"]["epoch"]
        .as_u64()
        .context("missing reply epoch")?;
    let eid = entry["entryId"].as_str().context("missing reply entry")?;
    let digest: [u8; 32] = decode(&body["applicationMessage"]["sha256"])?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid reply digest"))?;
    let aad = catbird_mls::orchestrator::canonical_transport::canonical_application_aad_bytes(
        &body["aad"],
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    let aad_hash = sha2::Sha256::digest(&aad).into();
    anyhow::ensure!(
        orch.mls_context()
            .has_own_echo_proof(room, &group, eid, epoch, &aad_hash, &digest)?,
        "signed reply is awaiting its verified echo"
    );
    Ok(())
}
