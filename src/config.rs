use anyhow::Context as _;
use serde::Deserialize;
use std::path::{Path, PathBuf};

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
        anyhow::ensure!(
            !self.handle.trim().is_empty(),
            "handle in config.json must not be empty"
        );
        for did in &self.accept_invitations_from {
            petrel_core::Did::parse(did.as_str())
                .map_err(|e| anyhow::anyhow!("acceptInvitationsFrom needs account DIDs: {e}"))?;
        }
        petrel_core::Did::parse(self.chat_delivery_service.as_str())
            .map_err(|e| anyhow::anyhow!("chatDeliveryService needs a service DID: {e}"))?;
        Ok(())
    }
}

/// Read the selected profile once, before loading any variables from its .env.
pub fn data_dir() -> anyhow::Result<PathBuf> {
    if let Some(path) = std::env::var_os("BIRD_DATA_DIR") {
        anyhow::ensure!(!path.is_empty(), "BIRD_DATA_DIR must not be empty");
        return Ok(PathBuf::from(path));
    }
    let home = dirs::home_dir().context(
        "Could not locate a home directory. Set BIRD_DATA_DIR to the profile directory.",
    )?;
    Ok(home.join("Library/Application Support/BirdDaemon"))
}

pub fn load_config(dir: &Path) -> anyhow::Result<BirdConfig> {
    let path = dir.join("config.json");
    let contents = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "could not read {} (set BIRD_DATA_DIR to choose a profile)",
            path.display()
        )
    })?;
    // A serde type error can include a value from a secret-bearing field.
    let config: BirdConfig = serde_json::from_str(&contents).map_err(|error| {
        anyhow::anyhow!("invalid configuration in {} at line {}, column {}. Check the JSON syntax and required fields.", path.display(), error.line(), error.column())
    })?;
    config.validate()?;
    Ok(config)
}

/// Call before starting Tokio. Preserve process variables and the first .env
/// definition, including any gateway URL used by the running bot.
pub fn load_app_password(dir: &Path) -> anyhow::Result<String> {
    let path = dir.join(".env");
    if let Err(error) = dotenvy::from_path(&path) {
        if !error.not_found() {
            // dotenvy can include the raw credential line in a parse error.
            anyhow::bail!("unable to read or parse {}", path.display());
        }
    }
    let password = std::env::var("BIRD_APP_PASSWORD").map_err(|_| {
        anyhow::anyhow!(
            "set BIRD_APP_PASSWORD in the environment or {}",
            path.display()
        )
    })?;
    anyhow::ensure!(
        !password.trim().is_empty(),
        "BIRD_APP_PASSWORD must not be empty (check the environment or {})",
        path.display()
    );
    Ok(password)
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

    #[test]
    fn validate_rejects_empty_handle_and_keeps_legacy_limit_values() {
        assert!(config(json!({"handle": "   "})).validate().is_err());
        assert!(config(json!({"maxReplyCharacters": 0})).validate().is_ok());
    }
}
