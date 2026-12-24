use std::sync::Arc;

use catbird_mls::orchestrator::error::{OrchestratorError, Result};
use petrel::account::AccountManager;
use petrel::auth::{LegacyPasswordStrategy, PasswordLoginResult};
use petrel::identity::{HickoryResolver, IdentityResolver};
use petrel::net::{RedirectPolicy, ReqwestTransport, SharedTransport};
use petrel::oauth::OAuthIdentityAdapter;
use petrel::storage::{MemorySecretStore, SessionStore};
use petrel::xrpc::{AuthError, CallOptions, Error, XrpcBody, XrpcClient};
use petrel_core::Did;
use url::Url;

/// The bot signs in on startup. PDS bearer tokens are confined to this
/// in-memory provider; chat requests authenticate separately via Nest.
pub struct PdsSession {
    accounts: Arc<AccountManager>,
    strategy: Arc<LegacyPasswordStrategy>,
    transport: SharedTransport,
    requests: tokio::sync::Mutex<()>,
}

impl PdsSession {
    pub fn new() -> anyhow::Result<Self> {
        let transport = Arc::new(ReqwestTransport::new()?);
        let identity = IdentityResolver::new(
            transport.clone(),
            HickoryResolver::system()?,
            Default::default(),
        );
        let accounts = Arc::new(AccountManager::new(SessionStore::new(
            Arc::new(MemorySecretStore::new()),
            "birdaemon",
        )?));
        let strategy = Arc::new(LegacyPasswordStrategy::new(
            accounts.clone(),
            transport.clone(),
            Arc::new(OAuthIdentityAdapter::new(identity)),
            Url::parse("https://bsky.social")?,
        ));
        Ok(Self {
            accounts,
            strategy,
            transport,
            requests: Default::default(),
        })
    }

    pub async fn login(
        &self,
        identifier: &str,
        password: &str,
    ) -> anyhow::Result<PasswordLoginResult> {
        Ok(self
            .strategy
            .login_with_password(identifier, password, None)
            .await?)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn exchange(
        &self,
        endpoint: &str,
        did: &str,
        password: &str,
        method: reqwest::Method,
        nsid: &str,
        query: &[(&str, &str)],
        body: Option<XrpcBody>,
    ) -> Result<serde_json::Value> {
        let _guard = self.requests.lock().await;
        let credential_error =
            |error: &dyn std::fmt::Display| OrchestratorError::Credential(error.to_string());
        let did = Did::parse(did).map_err(|e| credential_error(&e))?;
        let base = Url::parse(endpoint).map_err(|e| credential_error(&e))?;
        let client = XrpcClient::new(base.clone(), self.transport.clone())
            .map_err(|e| credential_error(&e))?
            .with_auth_provider(Arc::new(self.strategy.clone()));
        let options = CallOptions {
            redirects: RedirectPolicy::Never,
            ..Default::default()
        };
        for attempt in 0..2 {
            let account = self
                .accounts
                .get_current_account()
                .await
                .map_err(|e| credential_error(&e))?;
            if !account
                .is_some_and(|a| a.did == did && a.pds == base.origin().ascii_serialization())
            {
                return Err(OrchestratorError::Credential(
                    "PDS account binding changed; restart required".into(),
                ));
            }
            match client
                .exchange(
                    method.clone(),
                    nsid,
                    query.iter().copied(),
                    body.clone(),
                    &options,
                )
                .await
            {
                Ok(response) if response.status().is_success() => {
                    return serde_json::from_slice(response.body())
                        .map_err(|e| OrchestratorError::Serialization(e.to_string()));
                }
                Ok(response) => {
                    return Err(OrchestratorError::ServerError {
                        status: response.status().as_u16(),
                        body: String::from_utf8_lossy(response.body()).into_owned(),
                    })
                }
                Err(Error::Auth(AuthError::SessionExpired(_) | AuthError::NoSession))
                    if attempt == 0 =>
                {
                    self.login(did.as_str(), password)
                        .await
                        .map_err(|e| credential_error(&e))?;
                }
                Err(e) => return Err(OrchestratorError::Api(e.to_string())),
            }
        }
        Err(OrchestratorError::Credential(
            "PDS re-authentication failed".into(),
        ))
    }
}

/// Resolve the owner's repository independently of the chat server. This
/// client has no auth provider and sends no secret to a peer's PDS.
pub(crate) async fn public_device_keys(did: &str) -> Result<Vec<Vec<u8>>> {
    let failure = |error: &dyn std::fmt::Display| OrchestratorError::Credential(error.to_string());
    let transport = Arc::new(ReqwestTransport::new().map_err(|e| failure(&e))?);
    let resolver = IdentityResolver::new(
        transport.clone(),
        HickoryResolver::system().map_err(|e| failure(&e))?,
        Default::default(),
    );
    let pds = resolver
        .resolve_did_to_pds_url(did)
        .await
        .map_err(|e| failure(&e))?;
    let client = XrpcClient::new(pds, transport).map_err(|e| failure(&e))?;
    let mut public_options = petrel::net::SendOptions::new();
    public_options.anonymous = true;
    public_options.max_response_bytes = Some(512 * 1024);
    let options = CallOptions {
        redirects: RedirectPolicy::Never,
        transport: public_options,
        ..Default::default()
    };
    let mut cursor = None::<String>;
    let mut seen = std::collections::HashSet::new();
    let mut keys = std::collections::BTreeSet::new();
    for _ in 0..20 {
        let mut query = vec![
            ("repo", did),
            ("collection", crate::chat::device::NSID),
            ("limit", "100"),
        ];
        if let Some(c) = cursor.as_deref() {
            query.push(("cursor", c));
        }
        let res = client
            .exchange(
                reqwest::Method::GET,
                "com.atproto.repo.listRecords",
                query,
                None,
                &options,
            )
            .await
            .map_err(|e| failure(&e))?;
        if !res.status().is_success() {
            return Err(failure(&format!(
                "device repository returned {}",
                res.status()
            )));
        }
        let page: serde_json::Value =
            serde_json::from_slice(res.body()).map_err(|e| failure(&e))?;
        let rows = page["records"]
            .as_array()
            .filter(|rows| rows.len() <= 100)
            .ok_or_else(|| failure(&"invalid device repository page"))?;
        for row in rows {
            let uri = petrel_core::AtUri::parse(row["uri"].as_str().unwrap_or_default())
                .map_err(|e| failure(&e))?;
            if uri.is_space()
                || uri.authority().as_str() != did
                || uri.collection().map(|n| n.as_str()) != Some(crate::chat::device::NSID)
                || uri.rkey().is_none()
                || row["value"]["$type"] != crate::chat::device::NSID
            {
                return Err(failure(
                    &"device record belongs to another repository or collection",
                ));
            }
            let record: crate::chat::device::Device =
                serde_json::from_value(row["value"].clone()).map_err(|e| failure(&e))?;
            if record.algorithm == "ed25519" && record.mls_signature_public_key.0.len() == 32 {
                keys.insert(record.mls_signature_public_key.0);
            }
        }
        if page["cursor"].is_null() {
            return Ok(keys.into_iter().collect());
        }
        let next = page["cursor"]
            .as_str()
            .filter(|c| !c.is_empty() && c.len() <= 2048)
            .ok_or_else(|| failure(&"invalid device repository cursor"))?;
        if !seen.insert(next.to_owned()) {
            break;
        }
        cursor = Some(next.to_owned());
    }
    Err(failure(&"device repository pagination did not complete"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::{Request, Response};
    use petrel::net::{HttpTransport, SendOptions, TransportError};
    use petrel::oauth::{OAuthIdentity, OAuthIdentityError, OAuthIdentityResolver};
    use petrel::rt::BoxFuture;
    use petrel_core::AtIdentifier;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const ENDPOINT: &str = "https://bird-pds.test";
    const DID: &str = "did:plc:birdfixture";
    const HANDLE: &str = "bird.test";

    struct LocalPds(AtomicUsize);

    impl OAuthIdentityResolver for LocalPds {
        fn resolve_identity<'a>(
            &'a self,
            id: &'a AtIdentifier,
            _: bool,
        ) -> BoxFuture<'a, std::result::Result<OAuthIdentity, OAuthIdentityError>> {
            Box::pin(async move {
                assert!(matches!(id.as_str(), HANDLE | DID));
                Ok(OAuthIdentity {
                    did: DID.parse().unwrap(),
                    handle: Some(HANDLE.parse().unwrap()),
                    pds: ENDPOINT.parse().unwrap(),
                })
            })
        }
    }

    impl HttpTransport for LocalPds {
        async fn send(
            &self,
            request: Request<Bytes>,
            _: &SendOptions,
        ) -> std::result::Result<Response<Bytes>, TransportError> {
            assert_eq!(request.uri().host(), Some("bird-pds.test"));
            let path = request.uri().path().rsplit('.').next().unwrap();
            let auth = request
                .headers()
                .get("authorization")
                .map(|value| value.to_str().unwrap());
            let number = self.0.fetch_add(1, Ordering::SeqCst);
            let (status, body) = match (number, path, auth) {
                (0 | 4, "createSession", None) => {
                    let input: serde_json::Value = serde_json::from_slice(request.body()).unwrap();
                    assert_eq!(input["identifier"], HANDLE);
                    assert_eq!(input["password"], "test-password");
                    (
                        200,
                        json!({"did":DID, "handle":HANDLE, "accessJwt":"initial", "refreshJwt":"refresh"}),
                    )
                }
                (1, "listRecords", Some("Bearer initial")) => {
                    (401, json!({"error":"ExpiredToken"}))
                }
                (2, "refreshSession", Some("Bearer refresh")) => (
                    200,
                    json!({"did":DID, "handle":HANDLE, "accessJwt":"renewed", "refreshJwt":"next"}),
                ),
                (3, "listRecords", Some("Bearer renewed")) => (200, json!({"records":[]})),
                other => panic!("unexpected call {} {}", other.0, other.1),
            };
            Ok(Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Bytes::from(serde_json::to_vec(&body).unwrap()))
                .unwrap())
        }
    }

    /// A repository that starts with `records` and accepts one declaration.
    struct RecordPds {
        records: std::sync::Mutex<Vec<serde_json::Value>>,
        created: std::sync::Mutex<Vec<serde_json::Value>>,
    }

    impl OAuthIdentityResolver for RecordPds {
        fn resolve_identity<'a>(
            &'a self,
            id: &'a AtIdentifier,
            force: bool,
        ) -> BoxFuture<'a, std::result::Result<OAuthIdentity, OAuthIdentityError>> {
            Box::pin(async move {
                LocalPds(AtomicUsize::new(0))
                    .resolve_identity(id, force)
                    .await
            })
        }
    }

    impl HttpTransport for RecordPds {
        async fn send(
            &self,
            request: Request<Bytes>,
            _: &SendOptions,
        ) -> std::result::Result<Response<Bytes>, TransportError> {
            let body = match request.uri().path().rsplit('.').next().unwrap() {
                "createSession" => {
                    json!({"did":DID, "handle":HANDLE, "accessJwt":"a", "refreshJwt":"r"})
                }
                "listRecords" => json!({"records": *self.records.lock().unwrap()}),
                "createRecord" => {
                    let input: serde_json::Value = serde_json::from_slice(request.body()).unwrap();
                    let uri = format!(
                        "at://{DID}/{}/{}",
                        input["collection"].as_str().unwrap(),
                        input["rkey"].as_str().unwrap()
                    );
                    self.records
                        .lock()
                        .unwrap()
                        .push(json!({"uri": uri, "cid": "test", "value": input["record"]}));
                    self.created.lock().unwrap().push(input);
                    json!({"uri": uri, "cid": "test"})
                }
                other => panic!("unexpected call {other}"),
            };
            Ok(Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(Bytes::from(serde_json::to_vec(&body).unwrap()))
                .unwrap())
        }
    }

    async fn declare(records: Vec<serde_json::Value>) -> Vec<serde_json::Value> {
        let pds = Arc::new(RecordPds {
            records: std::sync::Mutex::new(records),
            created: Default::default(),
        });
        let session = session(pds.clone());
        session.login(HANDLE, "test-password").await.unwrap();
        let client = crate::xrpc_client::BirdApiClient::new(
            ENDPOINT.into(),
            session,
            DID.into(),
            "test-password".into(),
        );
        for _ in 0..2 {
            client
                .ensure_chat_declaration_published("did:web:chat.example.com")
                .await
                .unwrap();
        }
        let created = pds.created.lock().unwrap().clone();
        created
    }

    #[tokio::test]
    async fn chat_declaration_is_published_once_and_never_replaced() {
        let created = declare(vec![]).await;
        assert_eq!(created.len(), 1);
        assert_eq!(created[0]["repo"], DID);
        assert_eq!(created[0]["collection"], "blue.catbird.chat.declaration");
        assert_eq!(created[0]["rkey"], "self");
        assert_eq!(
            created[0]["record"]["$type"],
            "blue.catbird.chat.declaration"
        );
        assert_eq!(created[0]["record"]["protocolVersion"], "2");
        assert!(created[0]["record"]["createdAt"]
            .as_str()
            .unwrap()
            .ends_with('Z'));
        assert_eq!(created[0]["record"]["allowIncoming"], "all");
        assert_eq!(
            created[0]["record"]["deliveryService"],
            "did:web:chat.example.com"
        );

        let owner_choice = json!({
            "uri": format!("at://{DID}/blue.catbird.chat.declaration/self"),
            "cid": "test",
            "value": {"allowIncoming": "none"}
        });
        assert!(declare(vec![owner_choice]).await.is_empty());
    }

    fn session<T>(pds: Arc<T>) -> PdsSession
    where
        T: HttpTransport + OAuthIdentityResolver + 'static,
    {
        let accounts = Arc::new(AccountManager::new(
            SessionStore::new(Arc::new(MemorySecretStore::new()), "birdaemon").unwrap(),
        ));
        let strategy = Arc::new(LegacyPasswordStrategy::new(
            accounts.clone(),
            pds.clone(),
            pds.clone(),
            ENDPOINT.parse().unwrap(),
        ));
        PdsSession {
            accounts,
            strategy,
            transport: pds,
            requests: Default::default(),
        }
    }

    #[tokio::test]
    async fn app_password_session_renews_retries_and_signs_in_after_restart() {
        let pds = Arc::new(LocalPds(AtomicUsize::new(0)));
        let first = session(pds.clone());
        let login = first.login(HANDLE, "test-password").await.unwrap();
        assert_eq!(login.did.as_str(), DID);
        let reply = first
            .exchange(
                ENDPOINT,
                DID,
                "test-password",
                reqwest::Method::GET,
                "com.atproto.repo.listRecords",
                &[("repo", DID)],
                None,
            )
            .await
            .unwrap();
        assert_eq!(reply, json!({"records":[]}));
        assert!(first
            .exchange(
                "https://elsewhere.test",
                DID,
                "test-password",
                reqwest::Method::GET,
                "com.atproto.repo.listRecords",
                &[],
                None
            )
            .await
            .is_err());
        drop(first);
        session(pds.clone())
            .login(HANDLE, "test-password")
            .await
            .unwrap();
        assert_eq!(pds.0.load(Ordering::SeqCst), 5);
    }
}
