//! Accept group invitations sent by the accounts a profile lists.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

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

/// The accounts a profile lists, and the invitations that could not be accepted yet.
pub(crate) struct Invitations {
    allowed: Vec<String>,
    retries: Mutex<HashMap<String, Retry>>,
}

struct Retry {
    failures: u32,
    at: Instant,
}

impl Invitations {
    pub(crate) fn new(allowed: Vec<String>) -> Self {
        Self {
            allowed,
            retries: Mutex::default(),
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        !self.allowed.is_empty()
    }

    fn due(&self, room: &str, now: Instant) -> bool {
        self.retries
            .lock()
            .unwrap()
            .get(room)
            .is_none_or(|retry| retry.at <= now)
    }

    /// Wait a minute after the first failure, doubling up to an hour.
    fn failed(&self, room: &str, now: Instant) {
        let mut retries = self.retries.lock().unwrap();
        let failures = retries.get(room).map_or(0, |retry| retry.failures);
        let delay = Duration::from_secs((60 << failures.min(6)).min(3600));
        retries.insert(
            room.to_owned(),
            Retry {
                failures: failures + 1,
                at: now + delay,
            },
        );
    }

    /// Accept every pending invitation from a listed account in the synced inventory.
    /// The caller holds the sync lock. An acceptance is stored durably, and
    /// `replies::sync_accepted` joins the room once a member's device lets this one in.
    pub(crate) async fn accept_listed(&self, orch: &BirdOrchestrator, did: &str) {
        if !self.enabled() {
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
                    .is_some_and(|state| invited_by_listed_account(state, did, &self.allowed))
            })
            .map(|(id, _)| id.clone())
            .collect();
        self.retries
            .lock()
            .unwrap()
            .retain(|room, _| invited.contains(room));
        for id in invited {
            if !self.due(&id, Instant::now()) {
                continue;
            }
            match self.accept(orch, did, &id).await {
                Ok(true) => {
                    self.retries.lock().unwrap().remove(&id);
                    tracing::info!(conversation_id=%id,"Invitation from a listed account accepted");
                }
                Ok(false) => {}
                Err(error) => {
                    self.failed(&id, Instant::now());
                    tracing::warn!(conversation_id=%id,%error,"Invitation not accepted yet");
                }
            }
        }
    }

    async fn accept(&self, orch: &BirdOrchestrator, did: &str, id: &str) -> anyhow::Result<bool> {
        // The inventory is a retained snapshot, so check the inviter again.
        let state = orch.api_client().current_conversation_state(id).await?;
        if !invited_by_listed_account(&state, did, &self.allowed) {
            return Ok(false);
        }
        replies::EXPLICIT_ACCEPT
            .scope(
                replies::ExplicitAccept {
                    storage: orch.storage().clone(),
                    room: id.to_owned(),
                    inviters: Some(self.allowed.clone()),
                },
                orch.accept_conversation(id),
            )
            .await?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::{invited_by_listed_account, Invitations};
    use serde_json::{json, Value};
    use std::time::{Duration, Instant};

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

    #[test]
    fn failed_acceptances_wait_longer_each_time() {
        let invitations = Invitations::new(vec![INVITER.into()]);
        let mut now = Instant::now();
        assert!(invitations.due("room", now));
        for minutes in [1, 2, 4, 8, 16, 32, 60, 60] {
            invitations.failed("room", now);
            let due = now + Duration::from_secs(minutes * 60);
            assert!(!invitations.due("room", due - Duration::from_secs(1)));
            assert!(invitations.due("room", due));
            assert!(invitations.due("another room", now));
            now = due;
        }
    }
}
