//! Accept group invitations sent by the accounts a profile lists.

use crate::{replies, BirdOrchestrator};

/// Whether `did` holds a pending group invitation sent by a listed account.
/// Direct requests carry their own consent flow and never match.
pub(crate) fn invited_by_listed_account(
    state: &crate::chat::defs::ConversationState,
    did: &str,
    allowed: &[String],
) -> bool {
    state.direct_request.is_none()
        && state.coordinates.lifecycle.as_str() == "active"
        && state.participants.iter().any(|participant| {
            participant.user_did.as_str() == did
                && participant.status.as_str() == "pending"
                && participant
                    .invitation_provenance
                    .as_ref()
                    .is_some_and(|invitation| {
                        allowed
                            .iter()
                            .any(|allowed| allowed == invitation.invited_by_did.as_str())
                    })
        })
}

/// Accept every pending invitation from a listed account in the synced inventory.
/// The caller holds the sync lock. An accepted Welcome is stored durably and joined
/// by `replies::resume_accepted_welcomes`, once a member's device has produced it.
pub(crate) async fn accept_listed(orch: &BirdOrchestrator, did: &str, allowed: &[String]) {
    if allowed.is_empty() {
        return;
    }
    let invited: Vec<String> = orch
        .conversations()
        .lock()
        .await
        .iter()
        .filter(|(_, room)| {
            room.canonical_state
                .as_ref()
                .is_some_and(|state| invited_by_listed_account(state, did, allowed))
        })
        .map(|(id, _)| id.clone())
        .collect();
    for id in invited {
        let result = async {
            // The inventory is a retained snapshot, so check the inviter again.
            let state = orch.api_client().current_conversation_state(&id).await?;
            if !invited_by_listed_account(&state, did, allowed) {
                return Ok::<bool, anyhow::Error>(false);
            }
            replies::EXPLICIT_ACCEPT
                .scope(
                    (orch.storage().clone(), id.clone()),
                    orch.accept_conversation(&id),
                )
                .await?;
            Ok(true)
        }
        .await;
        match result {
            Ok(true) => {
                tracing::info!(conversation_id=%id,"Invitation from a listed account accepted")
            }
            Ok(false) => {}
            Err(error) => tracing::warn!(conversation_id=%id,%error,"Invitation not accepted yet"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::invited_by_listed_account;
    use serde_json::{json, Value};

    const BOT: &str = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb";
    const INVITER: &str = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa";

    fn check(change: impl FnOnce(&mut Value), did: &str, allowed: &[&str]) -> bool {
        let mut value: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/canonical-conversation-state.json"
        ))
        .unwrap();
        change(&mut value);
        let allowed: Vec<String> = allowed.iter().map(|did| did.to_string()).collect();
        invited_by_listed_account(&serde_json::from_value(value).unwrap(), did, &allowed)
    }

    #[test]
    fn only_a_pending_invitation_from_a_listed_account_matches() {
        assert!(check(|_| {}, BOT, &[INVITER]));
        assert!(!check(|_| {}, BOT, &[]));
        assert!(!check(|_| {}, BOT, &["did:plc:cccccccccccccccccccccccc"]));
        // The bot's own DID on the list never stands in for the inviter.
        assert!(!check(|_| {}, BOT, &[BOT]));
        assert!(!check(|_| {}, INVITER, &[INVITER]));
    }

    #[test]
    fn accepted_unattributed_and_closed_invitations_do_not_match() {
        assert!(!check(
            |state| state["participants"][1]["status"] = json!("active"),
            BOT,
            &[INVITER]
        ));
        assert!(!check(
            |state| {
                state["participants"][1]
                    .as_object_mut()
                    .unwrap()
                    .remove("invitationProvenance");
            },
            BOT,
            &[INVITER]
        ));
        assert!(!check(
            |state| state["coordinates"]["lifecycle"] = json!("closed"),
            BOT,
            &[INVITER]
        ));
    }
}
