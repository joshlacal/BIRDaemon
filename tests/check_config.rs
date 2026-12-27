use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const CONFIG: &str = r#"{
    "handle":"bot.example.com", "llmBackend":"bridge", "llmBaseURL":"",
    "llmApiKey":"private-fixture-key", "llmModel":"", "systemPrompt":"",
    "acceptChatRequests":false, "replyToAllMessages":false, "maxReplyCharacters":1000
}"#;

fn check(dir: &Path, password: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bird-daemon"));
    cmd.arg("--check-config")
        .env_clear()
        .env("BIRD_DATA_DIR", dir);
    if let Some(password) = password {
        cmd.env("BIRD_APP_PASSWORD", password);
    }
    let output = cmd.output().unwrap();
    for bytes in [&output.stdout, &output.stderr] {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains("private-fixture"));
    }
    output
}

#[test]
fn validates_profile_offline_without_echoing_secrets_or_creating_state() {
    let dir = std::env::temp_dir().join(format!("bird-config-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let missing = check(&dir, None);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("BIRD_DATA_DIR"));

    fs::write(dir.join("config.json"), CONFIG).unwrap();
    let missing = check(&dir, None);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("BIRD_APP_PASSWORD"));
    let ok = check(&dir, Some("private-fixture-from-process"));
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("disabled"));

    let declined = Command::new(env!("CARGO_BIN_EXE_bird-daemon"))
        .args([
            "--accept-invitation",
            "11111111-1111-4111-8111-111111111111",
        ])
        .env_clear()
        .env("BIRD_DATA_DIR", &dir)
        .env("BIRD_APP_PASSWORD", "private-fixture-from-process")
        .output()
        .unwrap();
    assert!(!declined.status.success());
    let diagnostic = String::from_utf8_lossy(&declined.stderr);
    assert!(diagnostic.contains("requires BIRD_NEST_BASE_URL"));
    assert!(!diagnostic.contains("private-fixture"));
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);

    let path = dir.join(".env");
    fs::write(
        &path,
        "BIRD_APP_PASSWORD=private-fixture-password\nBIRD_NEST_BASE_URL=http://127.0.0.1:9\n",
    )
    .unwrap();
    let ok = check(&dir, None);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ok.stdout).contains("configured"));
    assert!(!check(&dir, Some(" ")).status.success());
    fs::write(
        &path,
        "BIRD_APP_PASSWORD=private-fixture\nBIRD_NEST_BASE_URL=bad-url\n",
    )
    .unwrap();
    assert!(!check(&dir, None).status.success());
    fs::write(&path, "BIRD_APP_PASSWORD=\"private-fixture-unfinished").unwrap();
    let malformed = check(&dir, Some("private-fixture-override"));
    assert!(!malformed.status.success());
    assert!(String::from_utf8_lossy(&malformed.stderr).contains(".env"));
    fs::write(
        dir.join("config.json"),
        CONFIG.replace("1000", "\"private-fixture\""),
    )
    .unwrap();
    assert!(!check(&dir, None).status.success());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    fs::remove_dir_all(dir).unwrap();
}
