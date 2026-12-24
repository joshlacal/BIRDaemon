#![forbid(unsafe_code)]

mod bot;
mod bridge_client;
mod chat_authority;
mod config;
mod credentials;
mod invitations;
mod keychain;

mod replies;
mod storage;
mod tls;
mod websocket;
mod xrpc_client;

#[cfg(test)]
mod canonical_runtime_tests;

use std::sync::Arc;
use tracing_subscriber::EnvFilter;

use crate::chat_authority::{AuthorityError, AuthoritySnapshot, AuthorityState, NestClient};
use crate::config::{data_dir, load_config, load_secrets};
use crate::credentials::{FileCredentialStore, PendingEnrollment};
use crate::keychain::FileKeychain;
use crate::storage::SqliteStorage;
use crate::xrpc_client::BirdApiClient;

use crate::chat::{
    defs::{
        CipherSuite, DeviceCapability, DeviceEnrollmentBody, KeyPackageArtifact, ProtocolVersion,
    },
    enroll_device::Output as EnrollDeviceOutput,
};
use crate::pds_session::PdsSession;
use catbird_mls::orchestrator::credentials::CredentialStore;
use catbird_mls::orchestrator::{
    CanonicalOperation, CleanChatSigningContext, MLSOrchestrator, OrchestratorConfig,
};
use catbird_mls::MLSContext;
use chrono::{SecondsFormat, Utc};
use petrel_catbird::generated::blue::catbird::chat;
use sha2::Digest as _;
mod pds_session;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tls::install_crypto_provider();

    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let invitation = match arguments.as_slice() {
        [] => None,
        [flag] if flag == "--help" || flag == "-h" => {
            println!("bird-daemon [--accept-invitation <conversation-uuid>]\nRun the bot, or accept one invitation and exit.");
            return Ok(());
        }
        [flag, id] if flag == "--accept-invitation" => {
            let parsed = uuid::Uuid::parse_str(id)?;
            anyhow::ensure!(
                parsed.get_version_num() == 4 && parsed.to_string() == *id,
                "expected a canonical conversation UUID"
            );
            Some(id.as_str())
        }
        _ => anyhow::bail!("expected bird-daemon [--accept-invitation <conversation-uuid>]"),
    };

    // Init tracing
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    tracing::info!("BIRD Daemon starting...");

    // Load config
    let config = load_config()?;
    let secrets = load_secrets()?;
    tracing::info!("Handle: {}", config.handle);
    tracing::info!("LLM: {} at {}", config.llm_model, config.llm_base_url);

    tracing::info!("Authenticating as {}...", config.handle);
    let session = PdsSession::new()?;
    let login = session.login(&config.handle, &secrets.app_password).await?;
    let did = login.did.to_string();
    let pds_endpoint = login.pds_url.as_str().trim_end_matches('/').to_owned();

    tracing::info!("Authenticated! DID: {}", did);
    tracing::info!("PDS endpoint: {}", pds_endpoint);

    let data_dir = data_dir();
    std::fs::create_dir_all(&data_dir)?;
    let creds_path = data_dir.join("credentials.json");
    let credentials = Arc::new(
        FileCredentialStore::new(creds_path)
            .map_err(|e| anyhow::anyhow!("Failed to open MLS credentials: {e}"))?,
    );

    // The Petrel app-password session remains available for legacy non-chat identity
    // resolution only. Clean-chat calls are wired to the opaque Nest session
    // below and never use this bearer.
    let invalidation_credentials = credentials.clone();
    let invalidation_did = did.clone();
    let authority_state = Arc::new(AuthorityState::with_invalidation_hook(Arc::new(
        move |reason| {
            let result = match reason {
                crate::chat_authority::InvalidationReason::LoggedOut => {
                    invalidation_credentials.delete_opaque_chat_session(&invalidation_did)
                }
                _ => invalidation_credentials.clear_clean_chat_authority(&invalidation_did),
            };
            result.map_err(|_| AuthorityError::Unavailable)
        },
    )));
    let nest = match std::env::var("BIRD_NEST_BASE_URL") {
        Ok(base_url) => {
            Some(Arc::new(NestClient::new(&base_url).map_err(|_| {
                anyhow::anyhow!("BIRD_NEST_BASE_URL is invalid")
            })?))
        }
        Err(_) => None,
    };
    let api_client = BirdApiClient::new(
        pds_endpoint.clone(),
        session,
        did.clone(),
        secrets.app_password.clone(),
    );
    let api_client = if let Some(nest) = &nest {
        Arc::new(api_client.with_chat_authority(
            nest.clone(),
            authority_state.clone(),
            credentials.clone(),
        ))
    } else {
        Arc::new(api_client)
    };

    // Create MLS state directory
    let mls_state_dir = data_dir.join("mls-state");
    std::fs::create_dir_all(&mls_state_dir)?;

    // Create keychain
    let keychain_path = data_dir.join("keychain.json");
    let keychain = FileKeychain::new(keychain_path)
        .map_err(|e| anyhow::anyhow!("Failed to open MLS keychain: {e}"))?;
    let epoch_secret_storage = keychain
        .with_epoch_secret_owner(&did)
        .map_err(|e| anyhow::anyhow!("Failed to scope MLS epoch-secret storage: {e}"))?;

    // Create MLS crypto context
    // Use a sanitized DID for the database filename (replace : and . with _)
    let did_sanitized = did.replace([':', '.'], "_");
    let mls_db_path = mls_state_dir.join(format!("{}.db", did_sanitized));
    let mls_db_key =
        get_or_create_mls_db_key(&mls_state_dir, &did_sanitized, &secrets.app_password)?;
    let mls_context = MLSContext::new(
        mls_db_path.to_string_lossy().to_string(),
        mls_db_key,
        Box::new(keychain),
    )
    .map_err(|e| anyhow::anyhow!("Failed to create MLS context: {}", e))?;
    mls_context
        .set_epoch_secret_storage(Box::new(epoch_secret_storage))
        .map_err(|e| anyhow::anyhow!("Failed to install MLS epoch-secret storage: {e}"))?;

    // Create storage backend
    let storage_db_path = data_dir.join("bird.db");
    let storage = Arc::new(SqliteStorage::new(storage_db_path, did.clone())?);

    // Create orchestrator
    let orchestrator = Arc::new(MLSOrchestrator::new(
        mls_context,
        storage,
        api_client.clone(),
        credentials.clone(),
        OrchestratorConfig::default(),
    ));
    api_client.set_signer(orchestrator.clone());

    // Initialize orchestrator with user DID
    tracing::info!("Initializing MLS orchestrator...");
    orchestrator
        .initialize(&did)
        .await
        .map_err(|e| anyhow::anyhow!("Orchestrator init failed: {}", e))?;
    tracing::info!("Orchestrator initialized");

    let Some(nest) = nest else {
        anyhow::ensure!(
            invitation.is_none(),
            "accepting an invitation requires BIRD_NEST_BASE_URL"
        );
        tracing::warn!(
            "Clean-chat authority disabled: BIRD_NEST_BASE_URL is not configured; chat bot loop will not start"
        );
        return Ok(());
    };
    match establish_or_restore_authority(
        nest,
        authority_state,
        &did,
        &config.handle,
        &orchestrator,
        &credentials,
    )
    .await
    {
        Ok(()) => {
            let device = credentials
                .get_admitted_device_tuple(&did)?
                .ok_or_else(|| anyhow::anyhow!("admitted device missing"))?;
            orchestrator
                .storage()
                .initialize_reply_tracking(&device.device_uuid, device.auth_generation)?;
            use catbird_mls::orchestrator::MlsCryptoContext as _;
            for room in orchestrator.storage().unseeded_reply_rooms()? {
                if let Some(raw) = orchestrator
                    .mls_context()
                    .read_request_value("entryCursor", &room)?
                {
                    let prior = serde_json::from_slice::<u64>(&raw)?;
                    orchestrator
                        .storage()
                        .reply_cursor(&room, Some(prior), prior)?;
                }
            }
            if let Err(error) =
                initialize_joined_coordinates(&orchestrator, &credentials, &did).await
            {
                // One unreadable room must not stop the others; catch-up tries again.
                tracing::warn!(%error, "Joined conversation not verified yet");
            }
            if let Some(conversation_id) = invitation {
                let accepted = replies::EXPLICIT_ACCEPT
                    .scope(
                        replies::ExplicitAccept {
                            storage: orchestrator.storage().clone(),
                            room: conversation_id.to_owned(),
                            inviters: None,
                        },
                        orchestrator.accept_conversation(conversation_id),
                    )
                    .await?;
                let recovery = accepted["recovery"]["recoveryRequestId"].as_str();
                tracing::info!(conversation_id, "Invitation accepted");
                let mut joined = false;
                for delay in [0, 4, 12, 30] {
                    tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
                    match api_client
                        .pending_welcome_for_invitation(conversation_id, recovery)
                        .await
                    {
                        Ok(welcome) => {
                            orchestrator
                                .join_or_rejoin_from_available_welcome(conversation_id, welcome)
                                .await?;
                            initialize_joined_coordinates(&orchestrator, &credentials, &did)
                                .await?;
                            if let Some(id) = recovery {
                                orchestrator.storage().finish_welcome(conversation_id, id)?;
                            }
                            joined = true;
                            tracing::info!(conversation_id, "Joined invited group");
                            break;
                        }
                        Err(catbird_mls::orchestrator::error::OrchestratorError::ServerError {
                            status: 404,
                            ..
                        }) => continue,
                        Err(error) => return Err(error.into()),
                    }
                }
                if !joined {
                    tracing::info!(
                        conversation_id,
                        "Invitation accepted; awaiting the owner’s Welcome"
                    );
                }
                orchestrator.shutdown().await;
                return Ok(());
            }
            if !config.accept_invitations_from.is_empty() {
                // The delivery service refuses invitations to an account that has not
                // declared encrypted chat, so none could arrive without this record.
                // Rooms the account is already in work without it, so a failure is not fatal.
                if let Err(error) = api_client
                    .ensure_chat_declaration_published(&config.chat_delivery_service)
                    .await
                {
                    tracing::warn!(%error, "Chat declaration not published; restart to try again");
                }
            }
            tracing::info!("Clean-chat authority established; starting BIRD bot loop");
            let llm = crate::bridge_client::BridgeClient::new("http://127.0.0.1:8789");
            let bot = crate::bot::BirdBot::new(
                did.clone(),
                api_client.clone(),
                orchestrator.clone(),
                llm,
                config.clone(),
            );
            bot.run().await?;
        }
        Err(error) => {
            orchestrator.shutdown().await;
            return Err(error.context("could not establish chat authority"));
        }
    }

    Ok(())
}

fn get_or_create_mls_db_key(
    dir: &std::path::Path,
    did_sanitized: &str,
    fallback_app_password: &str,
) -> anyhow::Result<String> {
    let key_path = dir.join(format!("{}.key", did_sanitized));
    let db_path = dir.join(format!("{}.db", did_sanitized));
    if key_path.exists() {
        let key = std::fs::read_to_string(&key_path)?;
        let trimmed = key.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    // Backward compatibility: if the database existed before independent keying, reuse the app password
    let hex_key = if db_path.exists() {
        fallback_app_password.to_string()
    } else {
        use rand::RngCore;
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        hex::encode(raw)
    };
    let tmp = key_path.with_extension("key.tmp");
    std::fs::write(&tmp, &hex_key)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, &key_path)?;
    Ok(hex_key)
}

type BirdOrchestrator =
    MLSOrchestrator<SqliteStorage, BirdApiClient, FileCredentialStore, MLSContext>;

/// Restore only a protected opaque Nest session after restart, and admit it
/// only after both `/auth/session` and `getOwnDevices` prove the exact tuple.
/// A definitive Nest session expiration renews the login and revalidates the saved device.
async fn establish_or_restore_authority(
    nest: Arc<NestClient>,
    authority_state: Arc<AuthorityState>,
    did: &str,
    handle: &str,
    orchestrator: &Arc<BirdOrchestrator>,
    credentials: &Arc<FileCredentialStore>,
) -> anyhow::Result<()> {
    let tuple = credentials.get_admitted_device_tuple(did)?;
    let pending = credentials.get_pending_enrollment(did)?;
    anyhow::ensure!(
        tuple.is_none() || pending.is_none(),
        "conflicting saved enrollment state"
    );
    let session = credentials.get_opaque_chat_session(did)?;
    let saved = match session {
        Some(session) => match nest.session_info(&session).await {
            Ok(info) => Some((session, info)),
            Err(AuthorityError::SessionExpired) => None,
            Err(error) => return Err(error.into()),
        },
        None => None,
    };
    let (session, session_info) = match saved {
        Some(pair) => pair,
        None => {
            let session = nest.establish_session(handle).await?;
            let info = nest.session_info(&session).await?;
            anyhow::ensure!(
                info.did == did,
                "Nest browser account does not match daemon DID"
            );
            credentials.store_opaque_chat_session(did, &session)?;
            (session, info)
        }
    };
    anyhow::ensure!(
        session_info.did == did,
        "saved Nest account does not match daemon DID"
    );
    if let Some(tuple) = tuple {
        let snapshot = admit_validated_session(
            &nest,
            &session,
            &session_info,
            did,
            &tuple.device_uuid,
            tuple.auth_generation,
            credentials,
        )
        .await?;
        authority_state.install(snapshot);
        return prepare_admitted_device_runtime(orchestrator, credentials, did).await;
    }
    if let Some(pending) = pending {
        if pending.prepared_body.is_some() {
            let snapshot =
                reconcile_pending_enrollment(&nest, &session, did, &pending, credentials).await?;
            authority_state.install(snapshot);
            return prepare_admitted_device_runtime(orchestrator, credentials, did).await;
        }
        // No request bytes were persisted or sent before this incomplete preparation.
        credentials.clear_clean_chat_binding(did)?;
    }

    // The v2 device identifier is fresh for every enrollment attempt. It is
    // never read from or reused from the legacy mlsChat credential map.
    let device_id = uuid::Uuid::new_v4().to_string();
    let mls_did = format!("{did}#{device_id}");
    let key_package = orchestrator
        .mls_context()
        .create_key_package(mls_did.as_bytes().to_vec())
        .map_err(|e| anyhow::anyhow!("failed to create v2 key package: {e}"))?;
    let key_data = orchestrator
        .mls_context()
        .export_identity_key(mls_did.clone())
        .map_err(|e| anyhow::anyhow!("failed to export device-scoped signer material: {e}"))?;
    credentials.store_signing_key(did, &key_data).await?;
    let signer_handle = crate::chat_authority::derive_key_id(&key_package.signature_public_key);
    let idempotency_key = uuid::Uuid::new_v4().to_string();
    credentials.begin_pending_enrollment(did, &device_id, &mls_did, &idempotency_key)?;

    let enrollment_body = enrollment_body(
        did,
        &device_id,
        &signer_handle,
        &idempotency_key,
        &key_package,
    )?;
    let prepared = orchestrator
        .prepare_clean_chat_signed_request(
            CleanChatSigningContext {
                actor_did: did.to_owned(),
                device_id: device_id.clone(),
                auth_generation: None,
            },
            CanonicalOperation::EnrollDevice,
            enrollment_body,
        )
        .await
        .map_err(|error| anyhow::anyhow!("could not sign device enrollment: {error}"))?;
    if prepared.operation != CanonicalOperation::EnrollDevice
        || prepared.method != "POST"
        || prepared.path != CanonicalOperation::EnrollDevice.path()
    {
        return Err(anyhow::anyhow!(
            "Task 1 returned a noncanonical enrollment request target"
        ));
    }
    let body = prepared
        .body
        .ok_or_else(|| anyhow::anyhow!("Task 1 returned an empty enrollment body"))?;
    credentials.finalize_pending_enrollment(did, &idempotency_key, &body)?;
    let pending = credentials
        .get_pending_enrollment(did)?
        .ok_or_else(|| anyhow::anyhow!("pending enrollment disappeared before submission"))?;
    let admitted =
        reconcile_pending_enrollment(&nest, &session, did, &pending, credentials).await?;
    authority_state.install(admitted);
    prepare_admitted_device_runtime(orchestrator, credentials, did).await?;
    Ok(())
}

async fn initialize_joined_coordinates(
    orchestrator: &BirdOrchestrator,
    credentials: &FileCredentialStore,
    did: &str,
) -> anyhow::Result<()> {
    use catbird_mls::orchestrator::mls_provider::MlsCryptoContext;
    let groups = orchestrator.storage().joined_groups_missing_coordinates()?;
    if groups.is_empty() {
        return Ok(());
    }
    let device = credentials
        .get_admitted_device_tuple(did)?
        .ok_or_else(|| anyhow::anyhow!("admitted device is missing"))?;
    let mut failure = None;
    for (id, group_hex, epoch) in groups {
        let state = match orchestrator
            .api_client()
            .current_conversation_state(&id)
            .await
        {
            Ok(state) => state,
            Err(error) if replies::closed_to_this_device(&error) => {
                tracing::warn!(conversation_id=%id,"Joined conversation is no longer accessible");
                continue;
            }
            Err(error) => {
                // Check the other rooms too, then report the first failure.
                tracing::warn!(conversation_id=%id,%error,"Joined conversation unreadable");
                failure.get_or_insert(error);
                continue;
            }
        };
        let c = &state.coordinates;
        let group = c.group_id.0.clone();
        let native = orchestrator.mls_context();
        if c.conversation_id.as_str() != id
            || c.lifecycle.as_str() != "active"
            || hex::encode(&group) != group_hex
            || u64::try_from(c.epoch).ok() != Some(epoch)
            || !state
                .participants
                .iter()
                .any(|p| p.user_did.as_str() == did && p.status.as_str() == "active")
            || !state.leaves.iter().any(|l| {
                l.user_did.as_str() == did
                    && l.device_id.as_str() == device.device_uuid
                    && l.device_status.as_str() == "active"
            })
            || !native.group_exists(group.clone())
            || native.get_epoch(group.clone())? != epoch
            || !native.group_is_active(group.clone())?
            || !native
                .group_member_identities(group.clone())?
                .iter()
                .any(|leaf| leaf.as_slice() == device.mls_did.as_bytes())
            || native.get_confirmation_tag(group.clone())? != c.confirmation_tag.0
            || native.get_group_context_hash(group)? != c.group_context_hash.0
        {
            tracing::warn!(conversation_id=%id,"Stored Welcome membership differs from current conversation state");
            continue;
        }
        if orchestrator.storage().initialize_joined_coordinates(
            &id,
            &group_hex,
            epoch,
            c.generation,
            c.state_version,
        )? {
            tracing::info!(conversation_id=%id,"Restored lifecycle coordinates for verified Welcome membership");
        }
    }
    failure.map_or(Ok(()), |error| Err(error.into()))
}

async fn prepare_admitted_device_runtime(
    orchestrator: &Arc<BirdOrchestrator>,
    credentials: &Arc<FileCredentialStore>,
    did: &str,
) -> anyhow::Result<()> {
    let admitted = credentials
        .get_admitted_device_tuple(did)?
        .ok_or_else(|| anyhow::anyhow!("admitted clean-chat device tuple disappeared"))?;
    let orchestrator_identity = orchestrator
        .ensure_device_registered()
        .await
        .map_err(|error| anyhow::anyhow!("admitted MLS device readiness failed: {error}"))?;
    if orchestrator_identity != admitted.mls_did {
        return Err(anyhow::anyhow!(
            "shared orchestrator selected a different MLS device identity"
        ));
    }
    let public_key = orchestrator
        .mls_context()
        .identity_public_key(admitted.mls_did)?;
    orchestrator
        .api_client()
        .ensure_device_record_published(&admitted.device_uuid, &public_key)
        .await?;
    orchestrator
        .replenish_if_needed()
        .await
        .map_err(|error| anyhow::anyhow!("device-scoped key-package replenishment failed: {error}"))
}

#[cfg(test)]
pub(crate) async fn admit_existing_session(
    nest: &NestClient,
    session: &str,
    did: &str,
    device_id: &str,
    generation: i64,
    credentials: &Arc<FileCredentialStore>,
) -> Result<AuthoritySnapshot, AuthorityError> {
    let session_info = nest.session_info(session).await?;
    admit_validated_session(
        nest,
        session,
        &session_info,
        did,
        device_id,
        generation,
        credentials,
    )
    .await
}

async fn admit_validated_session(
    nest: &NestClient,
    session: &str,
    session_info: &crate::chat_authority::SessionInfo,
    did: &str,
    device_id: &str,
    generation: i64,
    credentials: &Arc<FileCredentialStore>,
) -> Result<AuthoritySnapshot, AuthorityError> {
    let signer = credentials
        .get_signing_key(did)
        .await
        .map_err(|_| AuthorityError::Unavailable)?
        .and_then(|key| {
            serde_json::from_slice::<openmls_basic_credential::SignatureKeyPair>(&key).ok()
        })
        .ok_or(AuthorityError::Unavailable)?;
    let devices = nest.own_devices(session, device_id, did, &signer).await?;
    let signer_handle = crate::chat_authority::derive_key_id(signer.public());
    let signer_public_key = signer.public().to_vec();
    AuthoritySnapshot::admit(
        session.to_owned(),
        session_info,
        did,
        &devices,
        device_id,
        generation,
        signer_handle,
        &signer_public_key,
        1,
    )
}

async fn reconcile_pending_enrollment(
    nest: &NestClient,
    session: &str,
    did: &str,
    pending: &PendingEnrollment,
    credentials: &Arc<FileCredentialStore>,
) -> anyhow::Result<AuthoritySnapshot> {
    let body = pending
        .prepared_body
        .clone()
        .ok_or_else(|| anyhow::anyhow!("pending enrollment has no prepared request bytes"))?;
    let response = nest
        .post_signed_enrollment(session, &pending.device_uuid, body)
        .await
        .map_err(|error| anyhow::anyhow!("Nest enrollment transport failed: {error}"))?;
    if !(200..300).contains(&response.status) {
        return Err(anyhow::anyhow!(
            "Nest enrollment returned HTTP {}: {}",
            response.status,
            String::from_utf8_lossy(&response.body)
        ));
    }
    if response
        .content_type
        .as_deref()
        .is_some_and(|content_type| {
            !content_type
                .to_ascii_lowercase()
                .starts_with("application/json")
        })
    {
        return Err(anyhow::anyhow!(
            "Nest enrollment returned non-JSON content type"
        ));
    }
    let output: EnrollDeviceOutput = serde_json::from_slice(&response.body)
        .map_err(|error| anyhow::anyhow!("Nest enrollment response is invalid: {error}"))?;
    if output.device.device_id.as_str() != pending.device_uuid
        || output.device.auth_generation < 1
        || output.device.status.as_str() != "active"
    {
        return Err(anyhow::anyhow!(
            "Nest enrollment response does not admit the pending device"
        ));
    }

    let session_info = nest
        .session_info(session)
        .await
        .map_err(|error| anyhow::anyhow!("Nest session reconciliation failed: {error}"))?;
    let signer = credentials
        .get_signing_key(did)
        .await?
        .and_then(|key| {
            serde_json::from_slice::<openmls_basic_credential::SignatureKeyPair>(&key).ok()
        })
        .ok_or_else(|| anyhow::anyhow!("pending enrollment signer is unavailable"))?;
    let devices = nest
        .own_devices(session, &pending.device_uuid, did, &signer)
        .await
        .map_err(|error| anyhow::anyhow!("Nest getOwnDevices reconciliation failed: {error}"))?;
    let signer_handle = crate::chat_authority::derive_key_id(signer.public());
    let signer_public_key = signer.public().to_vec();
    if output.device.key_id.as_str() != signer_handle
        || output.device.signature_public_key.0.as_slice() != signer_public_key
    {
        return Err(anyhow::anyhow!(
            "Nest enrollment response signer does not match the pending identity"
        ));
    }
    let admitted = AuthoritySnapshot::admit(
        session.to_owned(),
        &session_info,
        did,
        &devices,
        &pending.device_uuid,
        output.device.auth_generation,
        signer_handle,
        &signer_public_key,
        1,
    )
    .map_err(|error| anyhow::anyhow!("Nest device tuple could not be admitted: {error}"))?;
    credentials.install_admitted_device_tuple(
        did,
        admitted.device_id(),
        &pending.mls_did,
        admitted.auth_generation(),
    )?;
    Ok(admitted)
}

fn enrollment_body(
    did: &str,
    device_id: &str,
    signer_handle: &str,
    idempotency_key: &str,
    key_package: &catbird_mls::KeyPackageResult,
) -> anyhow::Result<Vec<u8>> {
    let package_sha256 = sha2::Sha256::digest(&key_package.key_package_data);
    let signed_at = crate::chat::defs::CanonicalDatetime::parse(
        Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
    )
    .map_err(|error| anyhow::anyhow!("failed to construct canonical enrollment time: {error}"))?;
    let body = DeviceEnrollmentBody {
        actor_did: petrel_core::Did::parse(did)
            .map_err(|error| anyhow::anyhow!("invalid enrollment actor DID: {error}"))?,
        capability: Box::new(DeviceCapability {
            add_by_value: "supported".into(),
            application_frame_profile: "dagCborApplication1".into(),
            attachment_profile: "aes256GcmBlob1".into(),
            cipher_suite: CipherSuite::MLS128MLKEM768X25519AES128GCMSHA256Ed25519,
            control_profile: "publicGroup1".into(),
            credential_type: "basic".into(),
            external_pub_group_info: "presentButExternalCommitsForbidden".into(),
            metadata_profile: "exporterAes256Gcm1".into(),
            mls_version: "1.0".into(),
            protocol_version: ProtocolVersion::Value1,
            direct_request_profile: None,
            ratchet_tree_group_info: "supported".into(),
            remove_by_value: "supported".into(),
            typing_profile: "signedClearEphemeral1".into(),
            update_path: "supported".into(),
            extra_data: None,
        }),
        device_id: device_id.to_owned(),
        device_name: "BIRDaemon".into(),
        expected_auth_generation: 0,
        idempotency_key: idempotency_key.to_owned(),
        key_id: signer_handle.to_owned(),
        key_packages: vec![KeyPackageArtifact {
            bytes: petrel_core::Bytes(key_package.key_package_data.clone()),
            content_type: "keyPackage".into(),
            framing: "mlsMessage".into(),
            key_package_ref: petrel_core::Bytes(key_package.hash_ref.clone()),
            sha256: petrel_core::Bytes(package_sha256.to_vec()),
            extra_data: None,
        }],
        signature_domain: "CATBIRD-CHAT-DEVICE-ENROLL\0".into(),
        signature_public_key: petrel_core::Bytes(key_package.signature_public_key.clone()),
        signed_at,
        extra_data: None,
    };
    catbird_mls::atproto::json::to_vec(
        &crate::chat::defs::SignedDeviceEnrollmentBody::DeviceEnrollmentBody(Box::new(body)),
    )
    .map_err(|error| anyhow::anyhow!("failed to serialize generated enrollment DTO: {error}"))
}
