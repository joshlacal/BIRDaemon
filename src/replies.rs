use crate::{
    storage::{Access, SqliteStorage},
    BirdOrchestrator,
};
use anyhow::{Context, Result};
use catbird_mls::orchestrator::{
    api_client::MLSAPIClient,
    canonical_transport::{CanonicalOperation, PreparedRequest},
    error::OrchestratorError,
    MlsCryptoContext,
};
use std::{collections::HashSet, sync::Arc};

/// An acceptance this process decided on, checked again as the signed request leaves.
#[derive(Clone)]
pub(crate) struct ExplicitAccept {
    pub storage: Arc<SqliteStorage>,
    pub room: String,
    /// Accounts whose invitation may be accepted; `None` when the operator named the room.
    pub inviters: Option<Vec<String>>,
}
tokio::task_local! {
    pub(crate) static EXPLICIT_ACCEPT: ExplicitAccept;
}
tokio::task_local! {
    pub(crate) static REPLY: (Arc<SqliteStorage>, String, String);
}

/// Where an accepted room stands in the last synced inventory, corrected by any newer answer.
#[derive(Debug, PartialEq)]
enum Standing {
    /// The acceptance has no confirmed effect yet: the server still lists an invitation.
    Invited,
    /// Accepted, but no member's device has let this one in yet.
    Waiting,
    /// Accepted by an account whose device was in the room before. The server withholds
    /// the room from that device until a member lets it back in.
    Withheld,
    /// This device is in the room's current group.
    Joined,
    /// The room closed or this account left it, so no Welcome will come.
    Ended,
}

fn standing(
    state: &crate::chat::defs::ConversationState,
    did: &str,
    device: &str,
    holds_group: impl FnOnce(&[u8]) -> bool,
) -> Standing {
    let status = state
        .participants
        .iter()
        .find(|participant| participant.user_did.as_str() == did)
        .map(|participant| participant.status.as_str());
    match status {
        _ if state.coordinates.lifecycle.as_str() != "active" => return Standing::Ended,
        Some("active") => {}
        Some("pending") => return Standing::Invited,
        _ => return Standing::Ended,
    }
    let listed = state.leaves.iter().any(|leaf| {
        leaf.user_did.as_str() == did
            && leaf.device_id.as_str() == device
            && leaf.device_status.as_str() == "active"
    });
    if listed && holds_group(&state.coordinates.group_id.0) {
        Standing::Joined
    } else {
        Standing::Waiting
    }
}

/// Accepted rooms and their recovery IDs. Rooms outside the synced inventory have no standing.
async fn accepted_rooms(
    orch: &BirdOrchestrator,
    did: &str,
) -> Result<Vec<(String, String, Option<Standing>)>> {
    let accepted = orch.storage().accepted_welcomes()?;
    if accepted.is_empty() {
        return Ok(Vec::new());
    }
    let device = orch
        .credentials()
        .get_admitted_device_tuple(did)?
        .context("admitted device is missing")?
        .device_uuid;
    let rooms = orch.conversations().lock().await;
    Ok(accepted
        .into_iter()
        .map(|(room, recovery)| {
            let standing = rooms
                .get(&room)
                .and_then(|view| view.canonical_state.as_ref())
                .map(|state| {
                    standing(state, did, &device, |group| {
                        orch.mls_context().group_exists(group.to_vec())
                            && orch
                                .mls_context()
                                .group_is_active(group.to_vec())
                                .unwrap_or(false)
                    })
                });
            let standing = match (standing, orch.storage().access(&recovery)) {
                (Some(Standing::Invited), Some(Access::Open)) => Some(Standing::Waiting),
                (Some(Standing::Waiting), Some(Access::Withheld)) => Some(Standing::Withheld),
                (standing, _) => standing,
            };
            (room, recovery, standing)
        })
        .collect())
}

/// What the server says about reading a room's state.
#[derive(Debug, PartialEq)]
enum Refusal {
    /// The room closed, or this account is no longer in it.
    Ended,
    /// This device was in the room before and is not in it now.
    Withheld,
}

/// Read the error code rather than the status: the server answers 400 for each of these.
fn refusal(error: &OrchestratorError) -> Option<Refusal> {
    let OrchestratorError::ServerError { body, .. } = error else {
        return None;
    };
    let body: serde_json::Value = serde_json::from_str(body).ok()?;
    match body["error"].as_str()? {
        "ConversationNotFound" | "NotEntitled" => Some(Refusal::Ended),
        "AccessOutsideMembershipInterval" => Some(Refusal::Withheld),
        _ => None,
    }
}

/// Whether reading this room failed because it is closed to this device.
pub(crate) fn closed_to_this_device(error: &OrchestratorError) -> bool {
    refusal(error).is_some()
        || matches!(
            error,
            OrchestratorError::ServerError {
                status: 403 | 404,
                ..
            }
        )
}

/// Accepted rooms this device is not in yet. The subscription's own inventory sync fails
/// while there is one, so callers must not start or apply it until this is empty.
pub(crate) async fn waiting_rooms(orch: &BirdOrchestrator, did: &str) -> Result<HashSet<String>> {
    Ok(accepted_rooms(orch, did)
        .await?
        .into_iter()
        .filter(|(_, _, standing)| *standing == Some(Standing::Waiting))
        .map(|(room, _, _)| room)
        .collect())
}

/// Settle accepted invitations against the inventory that `sync_with_server` has just read.
/// The delivery service allows eight inventory reads per 15 minutes, so this makes none
/// unless a Welcome is there to join with. Sync joins most rooms by itself; what is left
/// here is to record that, or to join from the exact Welcome this device asked for.
///
/// The inventory drops a room that closed or removed this account, and sync then keeps the
/// room's old view. So each room not joined yet is also read directly.
pub(crate) async fn resume_accepted_welcomes(orch: &BirdOrchestrator, did: &str) -> Result<()> {
    for (room, recovery, standing) in accepted_rooms(orch, did).await? {
        let result = async {
            match standing {
                Some(Standing::Ended) => {
                    orch.storage().finish_welcome(&room, &recovery)?;
                    tracing::info!(conversation_id=%room,"Accepted conversation has ended");
                }
                Some(Standing::Joined) => {
                    crate::initialize_joined_coordinates(orch, orch.credentials(), did).await?;
                    orch.storage().finish_welcome(&room, &recovery)?;
                    tracing::info!(conversation_id=%room,"Joined accepted conversation");
                }
                Some(Standing::Invited | Standing::Waiting | Standing::Withheld) | None => {
                    match orch.api_client().current_conversation_state(&room).await {
                        Ok(state) => {
                            match self::standing(&state, did, "", |_| false) {
                                Standing::Ended => {
                                    orch.storage().finish_welcome(&room, &recovery)?;
                                    tracing::info!(conversation_id=%room,"Accepted conversation has ended");
                                    return Ok(());
                                }
                                Standing::Invited => {
                                    // Invited anew after the server confirmed the earlier
                                    // acceptance, so that one no longer brings a Welcome.
                                    if orch.storage().access(&recovery).is_some() {
                                        orch.storage().finish_welcome(&room, &recovery)?;
                                    }
                                    return Ok(());
                                }
                                _ => orch.storage().set_access(&recovery, Access::Open),
                            }
                        }
                        Err(error) => match refusal(&error) {
                            Some(Refusal::Ended) => {
                                orch.storage().finish_welcome(&room, &recovery)?;
                                tracing::info!(conversation_id=%room,"Accepted conversation has ended");
                                return Ok(());
                            }
                            Some(Refusal::Withheld) => {
                                orch.storage().set_access(&recovery, Access::Withheld);
                                return Ok(());
                            }
                            // A Welcome may still be there to join with.
                            None => tracing::warn!(conversation_id=%room,%error,"Accepted conversation unreadable"),
                        },
                    }
                    match orch
                        .api_client()
                        .pending_welcome_in_synced_inventory(&room, Some(&recovery))
                        .await
                    {
                        Ok(bytes) => {
                            orch.join_or_rejoin_from_available_welcome(&room, bytes)
                                .await?;
                            crate::initialize_joined_coordinates(orch, orch.credentials(), did)
                                .await?;
                            orch.storage().finish_welcome(&room, &recovery)?;
                            tracing::info!(conversation_id=%room,"Joined accepted conversation");
                        }
                        Err(OrchestratorError::ServerError { status: 404, .. }) => {}
                        Err(error) => return Err(error.into()),
                    }
                }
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

/// One inventory read that lets this device into every accepted room whose Welcome is
/// ready. Returns whether any is still waiting.
pub(crate) async fn sync_accepted(orch: &BirdOrchestrator, did: &str) -> Result<bool> {
    orch.sync_with_server(false).await?;
    resume_accepted_welcomes(orch, did).await?;
    Ok(!waiting_rooms(orch, did).await?.is_empty())
}

pub(crate) async fn catch_up(orch: &BirdOrchestrator, did: &str) -> Result<()> {
    if let Err(error) = crate::initialize_joined_coordinates(orch, orch.credentials(), did).await {
        tracing::warn!(%error,"Joined conversation not verified yet");
    }
    let outside: HashSet<String> = accepted_rooms(orch, did)
        .await?
        .into_iter()
        .filter(|(_, _, standing)| matches!(standing, Some(Standing::Waiting | Standing::Withheld)))
        .map(|(room, _, _)| room)
        .collect();
    let rooms = orch.conversations().lock().await.clone();
    for (id, room) in rooms {
        if outside.contains(&id) {
            continue;
        }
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

#[cfg(test)]
mod standing_tests {
    use super::{refusal, standing, OrchestratorError, Refusal, Standing};
    use serde_json::{json, Value};

    const DID: &str = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
    const DEVICE: &str = "44444444-4444-4444-9444-444444444444";

    fn check(holds_group: bool, change: impl FnOnce(&mut Value)) -> Standing {
        let mut value: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/canonical-conversation-state.json"
        ))
        .unwrap();
        value["participants"][1]["status"] = json!("active");
        change(&mut value);
        standing(&serde_json::from_value(value).unwrap(), DID, DEVICE, |_| {
            holds_group
        })
    }

    fn let_in(value: &mut Value) {
        let mut leaf = value["leaves"][0].clone();
        leaf["userDid"] = json!(DID);
        leaf["deviceId"] = json!(DEVICE);
        value["leaves"].as_array_mut().unwrap().push(leaf);
    }

    #[test]
    fn accepted_room_waits_until_this_device_is_in_its_group() {
        assert_eq!(check(false, |_| {}), Standing::Waiting);
        assert_eq!(check(true, |_| {}), Standing::Waiting);
        assert_eq!(check(false, let_in), Standing::Waiting);
        assert_eq!(check(true, let_in), Standing::Joined);
    }

    #[test]
    fn unconfirmed_acceptance_is_not_waiting() {
        assert_eq!(
            check(false, |value| value["participants"][1]["status"] =
                json!("pending")),
            Standing::Invited
        );
    }

    #[test]
    fn refusals_are_read_from_the_error_code() {
        let refused = |status, code: &str| {
            refusal(&OrchestratorError::ServerError {
                status,
                body: json!({"error": code, "message": ""}).to_string(),
            })
        };
        assert_eq!(refused(400, "NotEntitled"), Some(Refusal::Ended));
        assert_eq!(refused(400, "ConversationNotFound"), Some(Refusal::Ended));
        assert_eq!(
            refused(400, "AccessOutsideMembershipInterval"),
            Some(Refusal::Withheld)
        );
        assert_eq!(refused(400, "DeviceRevoked"), None);
        assert_eq!(refused(503, "TemporarilyUnavailable"), None);
    }

    #[test]
    fn closed_or_left_room_no_longer_waits() {
        assert_eq!(
            check(false, |value| value["coordinates"]["lifecycle"] =
                json!("closed")),
            Standing::Ended
        );
        assert_eq!(
            check(true, |value| {
                let_in(value);
                value["participants"].as_array_mut().unwrap().pop();
            }),
            Standing::Ended
        );
    }
}
