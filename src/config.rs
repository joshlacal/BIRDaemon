use serde::Deserialize;
use std::path::PathBuf;

/// BIRDaemon configuration loaded from JSON + .env files.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct BirdConfig {
    pub handle: String,
    pub llm_backend: String,
    #[serde(rename = "llmBaseURL")]
    pub llm_base_url: String,
    pub llm_api_key: String,
    pub llm_model: String,
    pub system_prompt: String,
    pub accept_chat_requests: bool,
    pub reply_to_all_messages: bool,
    pub max_reply_characters: u32,
    /// Accounts whose group invitations the daemon accepts by itself. Empty accepts none.
    #[serde(default)]
    pub accept_invitations_from: Vec<String>,
    /// Delivery service named in the chat declaration published with that list.
    #[serde(default = "default_delivery_service")]
    pub chat_delivery_service: String,
}

fn default_delivery_service() -> String {
    "did:web:chat.catbird.blue".into()
}

impl BirdConfig {
    fn validate(&self) -> anyhow::Result<()> {
        for did in &self.accept_invitations_from {
            petrel_core::Did::parse(did.as_str())
                .map_err(|e| anyhow::anyhow!("acceptInvitationsFrom needs account DIDs: {e}"))?;
        }
        petrel_core::Did::parse(self.chat_delivery_service.as_str())
            .map_err(|e| anyhow::anyhow!("chatDeliveryService needs a service DID: {e}"))?;
        Ok(())
    }
}

/// Secrets loaded from .env file.
#[derive(Debug, Clone)]
pub struct BirdSecrets {
    pub app_password: String,
}

/// Get the Application Support directory for BIRDaemon.
pub fn data_dir() -> PathBuf {
    if let Some(path) = std::env::var_os("BIRD_DATA_DIR") {
        return PathBuf::from(path);
    }
    let home = dirs::home_dir().expect("could not find home directory");
    home.join("Library/Application Support/BirdDaemon")
}

/// Load configuration from ~/Library/Application Support/BirdDaemon/config.json
pub fn load_config() -> anyhow::Result<BirdConfig> {
    let config_path = data_dir().join("config.json");
    tracing::info!("Loading config from {}", config_path.display());
    let contents = std::fs::read_to_string(&config_path)?;
    let config: BirdConfig = serde_json::from_str(&contents)?;
    config.validate()?;
    Ok(config)
}

/// Load secrets from ~/Library/Application Support/BirdDaemon/.env
pub fn load_secrets() -> anyhow::Result<BirdSecrets> {
    let env_path = data_dir().join(".env");
    tracing::info!("Loading secrets from {}", env_path.display());
    dotenvy::from_path(&env_path)?;
    let app_password = std::env::var("BIRD_APP_PASSWORD")
        .map_err(|_| anyhow::anyhow!("BIRD_APP_PASSWORD not set in .env"))?;
    Ok(BirdSecrets { app_password })
}

#[cfg(test)]
mod tests {
    use super::BirdConfig;
    use serde_json::json;

    fn config(extra: serde_json::Value) -> BirdConfig {
        let mut value = json!({
            "handle": "bot.example.com", "llmBackend": "bridge", "llmBaseURL": "",
            "llmApiKey": "", "llmModel": "", "systemPrompt": "",
            "acceptChatRequests": false, "replyToAllMessages": false, "maxReplyCharacters": 1000
        });
        value
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn existing_profiles_accept_no_invitations() {
        let config = config(json!({}));
        config.validate().unwrap();
        assert!(config.accept_invitations_from.is_empty());
        assert_eq!(config.chat_delivery_service, "did:web:chat.catbird.blue");
    }

    #[test]
    fn invitation_list_takes_account_dids_only() {
        config(json!({"acceptInvitationsFrom": ["did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"]}))
            .validate()
            .unwrap();
        for wrong in ["*", "", "alice.example.com"] {
            assert!(config(json!({"acceptInvitationsFrom": [wrong]}))
                .validate()
                .is_err());
        }
    }
}
