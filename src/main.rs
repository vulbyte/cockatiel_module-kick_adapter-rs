use base64::Engine as _;
use cockatiel_client::proto::container_for_engine::Payload as EnginePayload;
use cockatiel_client::proto::container_for_module::Payload as ModulePayload;
use cockatiel_client::proto::*;
use cockatiel_client::{CockatielClient, PromptKind};
use futures_util::{SinkExt, StreamExt};
use prost::Message;
use rsa::pkcs8::DecodePublicKey;
use rsa::{Pkcs1v15Sign, RsaPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, protocol::Message as WsMessage},
};
use tracing::{error, info, warn, Level};
use tracing_subscriber::FmtSubscriber;

type WsWriteHalf = futures_util::stream::SplitSink<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    WsMessage,
>;

/// The module's engine-session identity (auth token + assigned instance + name).
/// Held in a shared Mutex so a reconnect can swap it in place and every other
/// task (read loop, platform send path) always uses the CURRENT session's
/// credentials — a stale token after a reconnect would be rejected by the
/// engine and the module would look dead.
#[derive(Clone, Default)]
struct EngineIdentity {
    auth: String,
    instance: String,
    module: String,
}

/// Item sent through the bounded outbound queue to the Kick API worker.
/// `Drain` is a shutdown barrier: the worker acks it only after every earlier
/// queued message has been attempted.
enum OutboundMessage {
    Send(String),
    Drain(tokio::sync::oneshot::Sender<()>),
}

const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(4);

/// Flush the outbound send queue on shutdown, then return. Bounded so a dead
/// Kick API cannot hang process exit forever.
async fn drain_outbound_queue(tx: &mpsc::Sender<OutboundMessage>, timeout: Duration) {
    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    match tokio::time::timeout(timeout, tx.send(OutboundMessage::Drain(ack_tx))).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            warn!("Outbound queue closed before shutdown drain");
            return;
        }
        Err(_) => {
            warn!("Timed out enqueueing shutdown drain marker");
            return;
        }
    }
    match tokio::time::timeout(timeout, ack_rx).await {
        Ok(Ok(())) => info!("Outbound queue drained"),
        Ok(Err(_)) => warn!("Outbound worker dropped before shutdown drain ack"),
        Err(_) => warn!("Timed out waiting for outbound queue to drain"),
    }
}

/// Re-register the adapter's chat commands with the engine (called on the
/// initial connect AND after every reconnect — the engine forgets a session's
/// commands when the socket drops).
async fn register_commands(
    write: &Arc<tokio::sync::Mutex<WsWriteHalf>>,
    identity: &Arc<tokio::sync::Mutex<EngineIdentity>>,
) {
    let (auth, module, instance) = {
        let id = identity.lock().await;
        (id.auth.clone(), id.module.clone(), id.instance.clone())
    };
    let commands = ContainerForEngine {
        version: 3,
        auth_token: auth.clone(),
        module_name: module.clone(),
        module_instance_uuid7: instance.clone(),
        payload: Some(EnginePayload::Commands(Commands {
            commands: vec![
                Command {
                    command_name: "ban".to_string(),
                    command_flag: "!".to_string(),
                    command_description: "ban a user".to_string(),
                    command_flags: vec![],
                    raw_args: String::new(),
                },
                Command {
                    command_name: "timeout".to_string(),
                    command_flag: "!".to_string(),
                    command_description: "timeout a user".to_string(),
                    command_flags: vec![],
                    raw_args: String::new(),
                },
                Command {
                    command_name: "kick".to_string(),
                    command_flag: "!".to_string(),
                    command_description: "kick a user".to_string(),
                    command_flags: vec![],
                    raw_args: String::new(),
                },
                Command {
                    command_name: "unban".to_string(),
                    command_flag: "!".to_string(),
                    command_description: "unban a user".to_string(),
                    command_flags: vec![],
                    raw_args: String::new(),
                },
                Command {
                    command_name: "untimeout".to_string(),
                    command_flag: "!".to_string(),
                    command_description: "remove a timeout from a user".to_string(),
                    command_flags: vec![],
                    raw_args: String::new(),
                },
            ],
            alert_on_unknown_command: false,
        })),
    };
    let mut cbuf = Vec::new();
    if commands.encode(&mut cbuf).is_ok() {
        let mut w = write.lock().await;
        let _ = w.send(WsMessage::Binary(cbuf)).await;
    }
    info!("registered !ban, !timeout, !kick, !unban and !untimeout commands");
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(default)]
struct KickAdapterConfig {
    channel_name: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    oauth_token: Option<String>,
    default_timeout_secs: i32,
    http_timeout_secs: u32,
    outbound_queue_cap: usize,
    reconnect_base_secs: u32,
    reconnect_max_secs: u32,
    chatroom_resolve_base_secs: u32,
    chatroom_resolve_max_secs: u32,
    pusher_ping_interval_secs: u32,
    pusher_reconnect_delay_secs: u32,
    ws_retry_delay_secs: u32,
    prompt_timeout_secs: u32,
    /// Base URL for Kick's web API that negotiates the realtime (Centrifugo)
    /// endpoint + token. Overridable for region/proxy changes.
    #[serde(default = "default_realtime_base_url")]
    realtime_base_url: String,
    /// How often (seconds) the adapter polls Kick's channel API for live status.
    #[serde(default = "default_stream_poll_interval_secs")]
    stream_poll_interval_secs: u32,
    /// Whether the Kick webhook listener is started. Kicks/subs arrive only
    /// through webhooks; chat still uses the realtime Centrifugo socket.
    #[serde(default)]
    webhook_enabled: bool,
    /// Address the webhook HTTP listener binds to.
    #[serde(default = "default_webhook_bind")]
    webhook_bind: String,
    /// Path Kick posts events to (must match the subscribed webhook URL).
    #[serde(default = "default_webhook_path")]
    webhook_path: String,
    /// Hard cap on the webhook request body, in bytes.
    #[serde(default = "default_webhook_max_body_bytes")]
    webhook_max_body_bytes: u32,
    /// Best-effort POST to Kick's event-subscriptions API on startup.
    #[serde(default = "default_webhook_auto_subscribe")]
    webhook_auto_subscribe: bool,
    /// Approximate USD micros credited per Kick.
    #[serde(default = "default_kick_usd_micros")]
    kick_usd_micros: i64,
    /// USD micros credited per subscription month (4990 score).
    #[serde(default = "default_kick_sub_usd_micros")]
    kick_sub_usd_micros: i64,
}

fn default_webhook_bind() -> String {
    "0.0.0.0:8099".to_string()
}

fn default_webhook_path() -> String {
    "/kick/webhook".to_string()
}

fn default_webhook_max_body_bytes() -> u32 {
    1_048_576
}

fn default_webhook_auto_subscribe() -> bool {
    true
}

fn default_kick_usd_micros() -> i64 {
    10_900
}

fn default_kick_sub_usd_micros() -> i64 {
    4_990_000
}

/// Default interval (seconds) between Kick live-status polls.
fn default_stream_poll_interval_secs() -> u32 {
    30
}

/// Default Kick web API base URL (realtime negotiation/auth live here).
fn default_realtime_base_url() -> String {
    "https://web.kick.com".to_string()
}

impl Default for KickAdapterConfig {
    fn default() -> Self {
        Self {
            channel_name: None,
            client_id: None,
            client_secret: None,
            oauth_token: None,
            default_timeout_secs: 300,
            http_timeout_secs: 15,
            outbound_queue_cap: 64,
            reconnect_base_secs: 1,
            reconnect_max_secs: 30,
            chatroom_resolve_base_secs: 1,
            chatroom_resolve_max_secs: 30,
            pusher_ping_interval_secs: 30,
            pusher_reconnect_delay_secs: 5,
            ws_retry_delay_secs: 5,
            prompt_timeout_secs: 300,
            realtime_base_url: default_realtime_base_url(),
            stream_poll_interval_secs: 30,
            webhook_enabled: false,
            webhook_bind: default_webhook_bind(),
            webhook_path: default_webhook_path(),
            webhook_max_body_bytes: default_webhook_max_body_bytes(),
            webhook_auto_subscribe: default_webhook_auto_subscribe(),
            kick_usd_micros: default_kick_usd_micros(),
            kick_sub_usd_micros: default_kick_sub_usd_micros(),
        }
    }
}

/// Build a moderator query from the engine-routed command. The engine already
/// parsed + routed `!ban`/`!timeout`; here we map command_name -> query and
/// extract the target/reason from the engine's `raw_args` (no re-parsing).
fn build_mod_query(
    command_name: &str,
    raw_args: &str,
    author: &str,
    channel_id: &str,
    default_timeout_secs: i32,
) -> Option<(String, serde_json::Value)> {
    let mut tokens = raw_args.split_whitespace();
    match command_name {
        "ban" => {
            let target = tokens.next()?.trim_start_matches('@').to_string();
            if target.is_empty() {
                return None;
            }
            Some((
                "mod_ban".to_string(),
                serde_json::json!({
                    "platform": "kick",
                    "handle": target,
                    "reason": tokens.collect::<Vec<_>>().join(" "),
                    "channel_id": channel_id,
                    "actor": { "platform": "kick", "handle": author },
                }),
            ))
        }

        "timeout" => {
            let target = tokens.next()?.trim_start_matches('@').to_string();
            if target.is_empty() {
                return None;
            }
            let mut duration_secs = default_timeout_secs;
            let mut reason = String::new();
            if let Some(d) = tokens.next() {
                if let Ok(secs) = d.parse::<i32>() {
                    duration_secs = secs;
                } else {
                    reason = d.to_string();
                }
            }
            let rest: Vec<&str> = tokens.collect();
            if !rest.is_empty() {
                if !reason.is_empty() {
                    reason = format!("{} {}", reason, rest.join(" "));
                } else {
                    reason = rest.join(" ");
                }
            }
            Some((
                "mod_timeout".to_string(),
                serde_json::json!({
                    "platform": "kick",
                    "handle": target,
                    "duration_secs": duration_secs,
                    "reason": reason,
                    "channel_id": channel_id,
                    "actor": { "platform": "kick", "handle": author },
                }),
            ))
        }

        "kick" => {
            let target = tokens.next()?.trim_start_matches('@').to_string();
            if target.is_empty() {
                return None;
            }
            let reason = tokens.collect::<Vec<_>>().join(" ");
            Some((
                "mod_kick".to_string(),
                serde_json::json!({
                    "platform": "kick",
                    "handle": target,
                    "reason": reason,
                    "channel_id": channel_id,
                    "actor": { "platform": "kick", "handle": author },
                }),
            ))
        }

        "unban" => {
            let target = tokens.next()?.trim_start_matches('@').to_string();
            if target.is_empty() {
                return None;
            }
            let reason = tokens.collect::<Vec<_>>().join(" ");
            Some((
                "mod_unban".to_string(),
                serde_json::json!({
                    "platform": "kick",
                    "handle": target,
                    "reason": reason,
                    "channel_id": channel_id,
                    "actor": { "platform": "kick", "handle": author },
                }),
            ))
        }

        "untimeout" => {
            let target = tokens.next()?.trim_start_matches('@').to_string();
            if target.is_empty() {
                return None;
            }
            let reason = tokens.collect::<Vec<_>>().join(" ");
            Some((
                "mod_untimeout".to_string(),
                serde_json::json!({
                    "platform": "kick",
                    "handle": target,
                    "reason": reason,
                    "channel_id": channel_id,
                    "actor": { "platform": "kick", "handle": author },
                }),
            ))
        }

        _ => None,
    }
}

const KICK_MODERATION_BANS_URL: &str = "https://api.kick.com/public/v1/moderation/bans";
const KICK_USER_ID_MAP_CAP: usize = 4096;

/// Bounded username/display-name (lowercase) -> Kick numeric user id map,
/// populated from incoming chat senders and the resolved broadcaster.
type KickUserIdMap = Arc<tokio::sync::Mutex<HashMap<String, u64>>>;

fn remember_kick_user(map: &mut HashMap<String, u64>, key: &str, id: u64) {
    let key = key.trim().trim_start_matches('@').to_ascii_lowercase();
    if key.is_empty() || id == 0 {
        return;
    }
    if !map.contains_key(&key) && map.len() >= KICK_USER_ID_MAP_CAP {
        if let Some(evict) = map.keys().next().cloned() {
            map.remove(&evict);
        }
    }
    map.insert(key, id);
}

fn remember_kick_sender(map: &mut HashMap<String, u64>, raw: &serde_json::Value, sender: &str) {
    let Some(sender_obj) = raw.get("sender") else {
        return;
    };
    let id = sender_obj.get("id").and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
    });
    let Some(id) = id else {
        return;
    };
    remember_kick_user(map, sender, id);
    for field in ["username", "slug", "displayname", "display_name"] {
        if let Some(name) = sender_obj.get(field).and_then(|v| v.as_str()) {
            remember_kick_user(map, name, id);
        }
    }
}

fn resolve_kick_user_id(map: &HashMap<String, u64>, handle: &str) -> Option<u64> {
    let key = handle.trim().trim_start_matches('@').to_ascii_lowercase();
    if key.is_empty() {
        return None;
    }
    map.get(&key).copied().or_else(|| {
        map.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&key))
            .map(|(_, v)| *v)
    })
}

fn resolve_kick_broadcaster_id(channel_id: &str, map: &HashMap<String, u64>) -> Option<u64> {
    let trimmed = channel_id.trim();
    if let Ok(id) = trimmed.parse::<u64>() {
        if id > 0 {
            return Some(id);
        }
    }
    resolve_kick_user_id(map, trimmed)
}

/// Kick's ban API takes duration in whole minutes, 1..=10080 (7 days).
fn kick_timeout_minutes(duration_secs: i64) -> u32 {
    if duration_secs <= 0 {
        return 1;
    }
    let minutes = (duration_secs.saturating_add(59)) / 60;
    minutes.clamp(1, 10080) as u32
}

fn truncate_kick_reason(reason: &str) -> String {
    reason.chars().take(100).collect()
}

fn build_kick_ban_body(
    broadcaster_id: u64,
    user_id: u64,
    reason: &str,
    duration_minutes: Option<u32>,
) -> serde_json::Value {
    let mut body = json!({
        "broadcaster_user_id": broadcaster_id,
        "user_id": user_id,
    });
    let reason = truncate_kick_reason(reason.trim());
    if !reason.is_empty() {
        body["reason"] = json!(reason);
    }
    if let Some(minutes) = duration_minutes {
        body["duration"] = json!(minutes.clamp(1, 10080));
    }
    body
}

fn build_kick_unban_body(broadcaster_id: u64, user_id: u64) -> serde_json::Value {
    json!({
        "broadcaster_user_id": broadcaster_id,
        "user_id": user_id,
    })
}

/// Apply a recorded moderation action to Kick via the official public API
/// (`/public/v1/moderation/bans`). Requires a user token with the
/// `moderation:ban` scope.
async fn execute_native_mod_action(
    client: &reqwest::Client,
    token: &str,
    payload: &serde_json::Value,
    user_ids: &KickUserIdMap,
) {
    let action = payload.get("action").and_then(|v| v.as_str()).unwrap_or("");
    let handle = payload.get("handle").and_then(|v| v.as_str()).unwrap_or("");
    let reason = payload
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let channel_id = payload
        .get("channel_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if token.is_empty() {
        warn!(
            "Kick moderation {} for '{}' skipped: no KICK_OAUTH_TOKEN (re-auth with moderation:ban scope)",
            action, handle
        );
        return;
    }

    let (broadcaster_resolved, target_resolved) = {
        let map = user_ids.lock().await;
        (
            resolve_kick_broadcaster_id(channel_id, &map),
            resolve_kick_user_id(&map, handle),
        )
    };
    let Some(broadcaster_id) = broadcaster_resolved else {
        warn!(
            "Kick moderation {} for '{}': could not resolve broadcaster user id from channel '{}'",
            action, handle, channel_id
        );
        return;
    };
    let Some(target_id) = target_resolved else {
        warn!(
            "Kick moderation {} for '{}': no numeric Kick user id seen for this handle (the user must chat once first)",
            action, handle
        );
        return;
    };

    let result = match action {
        "ban" => {
            let body = build_kick_ban_body(broadcaster_id, target_id, reason, None);
            send_kick_ban_request(client, token, reqwest::Method::POST, &body).await
        }
        "timeout" => {
            let duration_secs = payload
                .get("duration_secs")
                .and_then(|v| v.as_i64())
                .unwrap_or(300);
            let minutes = kick_timeout_minutes(duration_secs);
            let body = build_kick_ban_body(broadcaster_id, target_id, reason, Some(minutes));
            send_kick_ban_request(client, token, reqwest::Method::POST, &body).await
        }
        "kick" => {
            warn!(
                "Kick has no kick endpoint — implementing kick for '{}' as a permanent ban (not an unban)",
                handle
            );
            let body = build_kick_ban_body(broadcaster_id, target_id, reason, None);
            send_kick_ban_request(client, token, reqwest::Method::POST, &body).await
        }
        "unban" | "untimeout" => {
            let body = build_kick_unban_body(broadcaster_id, target_id);
            send_kick_ban_request(client, token, reqwest::Method::DELETE, &body).await
        }
        other => Err(format!("unknown moderation action '{}'", other)),
    };

    match result {
        Ok(()) => info!(
            "Kick moderation {} applied to '{}' (user id {})",
            action, handle, target_id
        ),
        Err(e) => warn!(
            "Kick moderation {} failed for '{}' (user id {}): {}",
            action, handle, target_id, e
        ),
    }
}

async fn send_kick_ban_request(
    client: &reqwest::Client,
    token: &str,
    method: reqwest::Method,
    body: &serde_json::Value,
) -> Result<(), String> {
    let req = client
        .request(method, KICK_MODERATION_BANS_URL)
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .json(body)
        .timeout(Duration::from_secs(15));
    let res = req
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;
    let status = res.status();
    if status.is_success() {
        return Ok(());
    }
    let text = res.text().await.unwrap_or_default();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        Err(format!(
            "{status}: {text} — re-authenticate KICK_OAUTH_TOKEN with the moderation:ban scope"
        ))
    } else {
        Err(format!("{status}: {text}"))
    }
}

/// Backfill any missing tunables into `module_specific` with their defaults,
/// so every setting is always present and editable in place. Leaves
/// `channel_name` (managed by save_adapter_config) untouched.
fn backfill_adapter_config_defaults() {
    let path = PathBuf::from("config.json");
    let mut json_val = std::fs::read_to_string(&path)
        .ok()
        .and_then(|data| serde_json::from_str::<serde_json::Value>(&data).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    let mut ms = json_val
        .get("module_specific")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    let before = ms.clone();
    if ms.get("realtime_base_url").is_none() {
        ms["realtime_base_url"] = serde_json::json!(default_realtime_base_url());
    }
    if ms.get("webhook_enabled").is_none() {
        ms["webhook_enabled"] = serde_json::json!(false);
    }
    if ms.get("webhook_bind").is_none() {
        ms["webhook_bind"] = serde_json::json!(default_webhook_bind());
    }
    if ms.get("webhook_path").is_none() {
        ms["webhook_path"] = serde_json::json!(default_webhook_path());
    }
    if ms.get("webhook_max_body_bytes").is_none() {
        ms["webhook_max_body_bytes"] = serde_json::json!(default_webhook_max_body_bytes());
    }
    if ms.get("webhook_auto_subscribe").is_none() {
        ms["webhook_auto_subscribe"] = serde_json::json!(default_webhook_auto_subscribe());
    }
    if ms.get("kick_usd_micros").is_none() {
        ms["kick_usd_micros"] = serde_json::json!(default_kick_usd_micros());
    }
    if ms.get("kick_sub_usd_micros").is_none() {
        ms["kick_sub_usd_micros"] = serde_json::json!(default_kick_sub_usd_micros());
    }
    let defaults: [(&str, i32); 12] = [
        ("default_timeout_secs", 300),
        ("http_timeout_secs", 15),
        ("outbound_queue_cap", 64),
        ("reconnect_base_secs", 1),
        ("reconnect_max_secs", 30),
        ("chatroom_resolve_base_secs", 1),
        ("chatroom_resolve_max_secs", 30),
        ("pusher_ping_interval_secs", 30),
        ("pusher_reconnect_delay_secs", 5),
        ("ws_retry_delay_secs", 5),
        ("prompt_timeout_secs", 300),
        ("stream_poll_interval_secs", 30),
    ];
    for (key, value) in defaults {
        if ms.get(key).is_none() {
            ms[key] = serde_json::json!(value);
        }
    }
    if ms != before {
        json_val["module_specific"] = ms;
        if let Ok(pretty) = serde_json::to_string_pretty(&json_val) {
            let _ = std::fs::write(&path, pretty);
        }
    }
}

/// Expected `.env` keys for this adapter. Each is a SECRET with no meaningful
/// default, so it is written EMPTY as a placeholder — the operator (or the TUI
/// credential flow) fills the value in. A real environment variable always wins
/// over the file at load (load_env_file only sets unset vars).
const ENV_KEYS: &[&str] = &["KICK_CLIENT_ID", "KICK_CLIENT_SECRET", "KICK_OAUTH_TOKEN"];

/// Create `.env` if missing and ensure every expected key is present (empty
/// `KEY=` line). Existing keys/values are NEVER overwritten. The file is kept
/// owner-only (0o600 on unix) since it holds secrets.
fn ensure_env_file() {
    ensure_env_file_at(std::path::Path::new(".env"));
}

fn ensure_env_file_at(path: &std::path::Path) {
    let mut lines: Vec<String> = std::fs::read_to_string(path)
        .map(|c| c.lines().map(|l| l.to_string()).collect())
        .unwrap_or_default();
    for key in ENV_KEYS {
        let prefix = format!("{}=", key);
        if !lines.iter().any(|l| l.trim().starts_with(&prefix)) {
            lines.push(prefix);
        }
    }
    let mut content = lines.join("\n");
    if !content.ends_with('\n') {
        content.push('\n');
    }
    if std::fs::write(path, content).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
    }
}

fn load_adapter_config() -> Option<KickAdapterConfig> {
    // The channel name is PUBLIC (visible to anyone on the stream) → config.json;
    // client id/secret/oauth are secrets → `.env` (env vars loaded at startup).
    // Missing tuning keys are backfilled with their defaults into module_specific.
    backfill_adapter_config_defaults();
    let saved = std::fs::read_to_string("config.json")
        .ok()
        .and_then(|data| serde_json::from_str::<serde_json::Value>(&data).ok())
        .and_then(|v| v.get("module_specific").cloned())
        .unwrap_or_else(|| serde_json::json!({}));
    let channel_name = saved
        .get("channel_name")
        .and_then(|c| c.as_str().map(|s| s.to_string()))
        .unwrap_or_else(|| std::env::var("KICK_CHANNEL_NAME").unwrap_or_default());
    let mut cfg: KickAdapterConfig = serde_json::from_value(saved).unwrap_or_default();
    if cfg.realtime_base_url.trim().is_empty() {
        cfg.realtime_base_url = default_realtime_base_url();
    }
    cfg.channel_name = Some(channel_name);
    cfg.client_id = Some(std::env::var("KICK_CLIENT_ID").unwrap_or_default());
    cfg.client_secret = Some(std::env::var("KICK_CLIENT_SECRET").unwrap_or_default());
    cfg.oauth_token = Some(std::env::var("KICK_OAUTH_TOKEN").unwrap_or_default());
    Some(cfg).filter(|c| {
        !c.channel_name.as_deref().unwrap_or("").is_empty()
            && !c.client_id.as_deref().unwrap_or("").is_empty()
            && !c.client_secret.as_deref().unwrap_or("").is_empty()
    })
}

fn save_adapter_config(
    channel_name: &str,
    client_id: &str,
    client_secret: &str,
    oauth_token: &str,
) {
    // The channel name is public → config.json; secrets → `.env`.
    // Merge the channel name in WITHOUT clobbering the tuning knobs, so a
    // re-configure never resets tuned values back to their defaults. Creates
    // config.json if it doesn't exist yet.
    let path = PathBuf::from("config.json");
    let mut json_val = std::fs::read_to_string(&path)
        .ok()
        .and_then(|data| serde_json::from_str::<serde_json::Value>(&data).ok())
        .unwrap_or_else(|| json!({}));
    if json_val
        .get("module_specific")
        .and_then(|v| v.as_object())
        .is_none()
    {
        json_val["module_specific"] = serde_json::json!({});
    }
    let ms = json_val["module_specific"].as_object_mut().unwrap();
    ms.insert("channel_name".to_string(), serde_json::json!(channel_name));
    if let Ok(pretty) = serde_json::to_string_pretty(&json_val) {
        let _ = std::fs::write(&path, pretty);
    }
    // Ensure the tuning knobs exist on disk even on a first run.
    backfill_adapter_config_defaults();
    cockatiel_client::write_env_file(
        ".env",
        &[
            ("KICK_CLIENT_ID", client_id),
            ("KICK_CLIENT_SECRET", client_secret),
            ("KICK_OAUTH_TOKEN", oauth_token),
        ],
    );
    info!("Successfully saved Kick configuration (channel → config.json, secrets → .env)");
}

/// The operator's choice when a configured Kick channel is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TieChoice {
    /// Re-test the same channel (the failure may be transient).
    Retry,
    /// Keep the channel but skip it for now (noted in the log).
    Ignore,
    /// Remove the channel from the config.
    Remove,
    /// Prompt for a replacement value, save it, and re-test.
    Edit,
    /// Stop asking and leave the channel as-is for now.
    Stop,
}

fn parse_tie_choice(answer: &str) -> Option<TieChoice> {
    match answer.trim().to_ascii_lowercase().as_str() {
        "1" | "t" | "try" | "retry" | "try again" => Some(TieChoice::Retry),
        "2" | "i" | "ignore" => Some(TieChoice::Ignore),
        "3" | "r" | "remove" => Some(TieChoice::Remove),
        "4" => Some(TieChoice::Stop),
        "e" | "edit" => Some(TieChoice::Edit),
        _ => None,
    }
}

fn tie_choices_help() -> String {
    "Choose one:\n  1. Try again\n  2. Keep watching and check later\n  3. Change channel\n  4. Stop asking for now".to_string()
}

/// Ask the operator how to handle an invalid entry: (t)ry / (i)gnore /
/// (r)emove / (e)dit. Reprompts until a valid choice (or None on cancel).
async fn prompt_tie_choice(
    write_ws: &tokio::sync::Mutex<WsWriteHalf>,
    prompt_rx: &mut mpsc::UnboundedReceiver<PromptResponse>,
    auth_token: &str,
    module_name: &str,
    instance_uuid: &str,
    subject: &str,
    prompt_timeout_secs: u32,
) -> Option<TieChoice> {
    let mut notice = String::new();
    loop {
        let answer = prompt_for_input(
            write_ws,
            prompt_rx,
            auth_token,
            module_name,
            instance_uuid,
            "What should Cockatiel do?",
            &format!("{}\n\n{}{}", subject, notice, tie_choices_help()),
            "Choice (1-4)",
            PromptKind::String,
            prompt_timeout_secs,
        )
        .await;
        match answer.as_deref().and_then(parse_tie_choice) {
            Some(c) => return Some(c),
            None if answer.is_some() => {
                notice = format!(
                    "\"{}\" is not a choice. Please enter 1, 2, 3 or 4.\n\n",
                    answer.unwrap_or_default().trim()
                );
                warn!("Unrecognized choice — expected 1-4 (or the old t/i/r/e keys).");
            }
            None => return None, // cancelled
        }
    }
}

/// Send a Prompt to the engine (forwarded to connected UIs) and wait for the
/// operator's response (`PromptResponse.reason`). Returns None on cancel/timeout.
///
/// The write lock is taken ONLY to send the prompt and released before waiting
/// for the answer — holding it across the wait would block the read loop's
/// AuthVerify reply and make the module look unresponsive to the engine's
/// liveness probe (which severs it).
#[allow(clippy::too_many_arguments)]
async fn prompt_for_input(
    write_ws: &tokio::sync::Mutex<WsWriteHalf>,
    prompt_rx: &mut mpsc::UnboundedReceiver<PromptResponse>,
    auth_token: &str,
    module_name: &str,
    instance_uuid: &str,
    title: &str,
    details: &str,
    input_label: &str,
    kind: PromptKind,
    timeout: u32,
) -> Option<String> {
    prompt_for_input_with_meta(
        write_ws,
        prompt_rx,
        auth_token,
        module_name,
        instance_uuid,
        title,
        details,
        "",
        "",
        input_label,
        kind,
        timeout,
    )
    .await
}

/// Like [`prompt_for_input`] but also carries a help page (`link`) and a short
/// `instructions` block so the setup copy can stay plain-language.
#[allow(clippy::too_many_arguments)]
async fn prompt_for_input_with_meta(
    write_ws: &tokio::sync::Mutex<WsWriteHalf>,
    prompt_rx: &mut mpsc::UnboundedReceiver<PromptResponse>,
    auth_token: &str,
    module_name: &str,
    instance_uuid: &str,
    title: &str,
    details: &str,
    instructions: &str,
    link: &str,
    input_label: &str,
    kind: PromptKind,
    timeout: u32,
) -> Option<String> {
    let prompt_id = uuid::Uuid::now_v7().to_string();
    let prompt_type = match kind {
        PromptKind::Boolean => PromptType::Boolean,
        PromptKind::String => PromptType::String,
        PromptKind::Credential => PromptType::Credential,
    };
    let prompt = Prompt {
        prompt_id_uuid7: prompt_id.clone(),
        prompt: title.to_string(),
        details: details.to_string(),
        yes_dialog: "Submit".to_string(),
        no_dialog: "Cancel".to_string(),
        timeout,
        origin: module_name.to_string(),
        origin_uuid7: String::new(),
        instructions: instructions.to_string(),
        link: link.to_string(),
        input_label: input_label.to_string(),
        prompt_type: prompt_type as i32,
        fields: Vec::new(),
    };
    let container = ContainerForEngine {
        version: 3,
        auth_token: auth_token.to_string(),
        module_name: module_name.to_string(),
        module_instance_uuid7: instance_uuid.to_string(),
        payload: Some(EnginePayload::Prompt(prompt)),
    };
    let mut buf = Vec::new();
    if container.encode(&mut buf).is_err() {
        return None;
    }
    {
        let mut w = write_ws.lock().await;
        if w.send(WsMessage::Binary(buf)).await.is_err() {
            return None;
        }
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout as u64 + 10);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(10), prompt_rx.recv()).await {
            Ok(Some(resp)) if resp.prompt_id_uuid7 == prompt_id => {
                return if resp.accepted {
                    // Boolean prompts carry the answer in `accepted`, not
                    // `reason`; normalise it so callers can simply test `Some`.
                    if kind == PromptKind::Boolean && resp.reason.trim().is_empty() {
                        Some("true".to_string())
                    } else {
                    Some(resp.reason)
                    }
                } else {
                    None
                };
            }
            Ok(Some(_)) => continue, // a different prompt's response
            Ok(None) => return None,
            // The 10s poll interval elapsed with no response yet: keep waiting
            // until the real deadline (the `timeout` seconds above), rather than
            // bailing out 10 seconds in and auto-cancelling every prompt.
            Err(_) => continue,
        }
    }
    None
}

/// Resolve a Kick channel name to its `(chatroom_id, channel_id)`. The realtime
/// (Centrifugo) subscriptions need BOTH: `chatroom_<id>` / `chatrooms.<id>` use
/// the chatroom id, while `channel_<id>` uses the channel id. The channel id is
/// the top-level `id` (with `chatroom.channel_id` as a fallback).
/// Fetch a Kick user's avatar by id via the official public API
/// (`GET /public/v1/users?id=<id>`, AppAccessToken). Returns `Some(url)` when the
/// API yields a non-empty `profile_picture`; `None` on any failure.
async fn fetch_kick_user_avatar(
    client: &reqwest::Client,
    token: &str,
    user_id: &str,
) -> Option<String> {
    let res = client
        .get("https://api.kick.com/public/v1/users")
        .query(&[("id", user_id)])
        .header("Authorization", format!("Bearer {token}"))
        .header("User-Agent", KICK_WEB_UA)
        .send()
        .await
        .ok()?;
    if !res.status().is_success() {
        return None;
    }
    let json = res.json::<serde_json::Value>().await.ok()?;
    let url = json
        .get("data")
        .and_then(|d| d.get(0))
        .and_then(|u| u.get("profile_picture"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if url.is_empty() {
        None
    } else {
        Some(url.to_string())
    }
}

/// Fetch a Kick channel's avatar (`user.profile_pic`) from the public channel
/// endpoint. Best-effort: empty on any failure. (Kick's chat payload carries no
/// avatar, and the channel endpoint only covers the broadcaster.)
async fn fetch_kick_avatar(client: &reqwest::Client, name: &str) -> String {
    let clean = name.trim().strip_prefix('@').unwrap_or(name.trim());
    let res = match client
        .get(format!("https://kick.com/api/v2/channels/{clean}"))
        .header(
            "User-Agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        )
        .send()
        .await
    {
        Ok(r) => r,
        Err(_) => return String::new(),
    };
    if !res.status().is_success() {
        return String::new();
    }
    let json = match res.json::<serde_json::Value>().await {
        Ok(j) => j,
        Err(_) => return String::new(),
    };
    json.get("user")
        .and_then(|u| u.get("profile_pic").or_else(|| u.get("profile_picture")))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

async fn fetch_chatroom_id(
    client: &reqwest::Client,
    name: &str,
) -> Result<(u64, u64), Box<dyn std::error::Error>> {
    let clean_name = name.trim().strip_prefix('@').unwrap_or(name.trim());
    let url = format!("https://kick.com/api/v2/channels/{}", clean_name);

    let res = client
        .get(&url)
        .header(
            "User-Agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        )
        .send()
        .await?
        .json::<serde_json::Value>()
        .await?;

    if let Some(chatroom) = res.get("chatroom") {
        if let Some(id) = chatroom.get("id").and_then(|i| i.as_u64()) {
            let channel_id = res
                .get("id")
                .and_then(|i| i.as_u64())
                .or_else(|| chatroom.get("channel_id").and_then(|i| i.as_u64()))
                .unwrap_or(0);
            return Ok((id, channel_id));
        }
    }

    Err(format!(
        "Could not find chatroom ID for Kick channel: {}",
        clean_name
    )
    .into())
}

async fn fetch_app_access_token(
    client: &reqwest::Client,
    client_id: &str,
    client_secret: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let params = [
        ("grant_type", "client_credentials"),
        ("client_id", client_id),
        ("client_secret", client_secret),
    ];

    let res = client
        .post("https://id.kick.com/oauth/token")
        .form(&params)
        .send()
        .await?;

    if res.status().is_success() {
        let json_res: serde_json::Value = res.json().await?;
        if let Some(token) = json_res.get("access_token").and_then(|t| t.as_str()) {
            return Ok(token.to_string());
        }
    } else {
        let err_text = res.text().await.unwrap_or_default();
        return Err(format!("Failed to obtain OAuth token from Kick: {}", err_text).into());
    }

    Err("Invalid response structure from Kick OAuth server".into())
}

/// Browser-like UA — Kick's web API rejects requests without one.
const KICK_WEB_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36";

/// Body posted to `/realtime/connection` and the channel "accept" endpoint:
/// declares the client id + which realtime providers we support. Kick picks
/// Centrifugo and returns its regional WebSocket URL in the response.
fn realtime_client_body(client_id: &str) -> serde_json::Value {
    json!({
        "client": { "id": client_id, "type": "web" },
        "capabilities": {
            "accepted_providers": [
                { "provider": "pusher" },
                { "provider": "centrifugo" }
            ]
        }
    })
}

/// Step 2: negotiate the realtime provider and return its WebSocket URL
/// (`data.connections[0].credentials.url`) — never hardcode the region.
async fn fetch_realtime_ws_url(
    client: &reqwest::Client,
    base_url: &str,
    client_id: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let url = format!(
        "{}/api/v1/realtime/connection",
        base_url.trim_end_matches('/')
    );
    let res = client
        .post(&url)
        .header("User-Agent", KICK_WEB_UA)
        .json(&realtime_client_body(client_id))
        .send()
        .await?;
    if !res.status().is_success() {
        let err_text = res.text().await.unwrap_or_default();
        return Err(format!("Kick realtime connection failed: {}", err_text).into());
    }
    let json_res: serde_json::Value = res.json().await?;
    json_res
        .get("data")
        .and_then(|d| d.get("connections"))
        .and_then(|c| c.as_array())
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("credentials"))
        .and_then(|c| c.get("url"))
        .and_then(|u| u.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "Kick realtime response had no connection URL".into())
}

/// Step 3: fetch the Centrifugo connect JWT (`data.token`).
async fn fetch_realtime_token(
    client: &reqwest::Client,
    base_url: &str,
    client_id: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let url = format!(
        "{}/api/v1/realtime/auth/connection",
        base_url.trim_end_matches('/')
    );
    let res = client
        .post(&url)
        .header("User-Agent", KICK_WEB_UA)
        .json(&json!({ "client_id": client_id }))
        .send()
        .await?;
    if !res.status().is_success() {
        let err_text = res.text().await.unwrap_or_default();
        return Err(format!("Kick realtime auth failed: {}", err_text).into());
    }
    let json_res: serde_json::Value = res.json().await?;
    json_res
        .get("data")
        .and_then(|d| d.get("token"))
        .and_then(|t| t.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "Kick realtime auth response had no token".into())
}

/// Step 4: "accept" the chat connection for this chatroom BEFORE subscribing.
async fn accept_realtime_chat(
    client: &reqwest::Client,
    base_url: &str,
    chatroom_id: u64,
    client_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let url = format!(
        "{}/api/v1/realtime/channels/{}/chat/connection",
        base_url.trim_end_matches('/'),
        chatroom_id
    );
    let res = client
        .post(&url)
        .header("User-Agent", KICK_WEB_UA)
        .json(&realtime_client_body(client_id))
        .send()
        .await?;
    if !res.status().is_success() {
        let err_text = res.text().await.unwrap_or_default();
        return Err(format!("Kick chat connection accept failed: {}", err_text).into());
    }
    Ok(())
}

/// Kick wraps a chat payload either directly, or as a JSON-encoded string in a
/// `data` field. Unwrap to the inner message object when it looks like one.
fn normalize_chat_payload(value: serde_json::Value) -> serde_json::Value {
    if let Some(inner) = value.get("data") {
        let parsed = match inner {
            serde_json::Value::String(s) => serde_json::from_str::<serde_json::Value>(s).ok(),
            serde_json::Value::Object(_) => Some(inner.clone()),
            _ => None,
        };
        if let Some(p) = parsed {
            if p.get("sender").is_some() || p.get("content").is_some() {
                return p;
            }
        }
    }
    value
}

/// Replace `[emote:<id>:<name>]` tokens with the Kick CDN image URL. Malformed
/// tokens (non-numeric id, missing pieces, unterminated) are left untouched.
fn expand_kick_emotes(content: &str) -> String {
    const PREFIX: &str = "[emote:";
    let mut out = String::with_capacity(content.len());
    let mut rest = content;
    while let Some(start) = rest.find(PREFIX) {
        out.push_str(&rest[..start]);
        let after = &rest[start + PREFIX.len()..];
        let parsed = after.find(':').and_then(|colon| {
            let id = &after[..colon];
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let name_and_close = &after[colon + 1..];
            let close = name_and_close.find(']')?;
            if name_and_close[..close].is_empty() {
                return None;
            }
            Some((id, start + PREFIX.len() + colon + 1 + close + 1))
        });
        match parsed {
            Some((id, token_end)) => {
                out.push_str("https://files.kick.com/emotes/");
                out.push_str(id);
                out.push_str("/fullsize");
                rest = &rest[token_end..];
            }
            None => {
                out.push_str(PREFIX);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// A `push` frame's chat message as `(sender, content, raw_payload)`, or None
/// if it isn't a chat message (no sender/content).
fn extract_chat_from_push(push: &serde_json::Value) -> Option<(String, String, serde_json::Value)> {
    let data = push.get("pub")?.get("data")?;
    let data_json = match data {
        serde_json::Value::String(s) => serde_json::from_str::<serde_json::Value>(s).ok()?,
        other => other.clone(),
    };
    let data_json = normalize_chat_payload(data_json);
    let sender = data_json
        .get("sender")
        .and_then(|s| {
            s.get("username")
                .or_else(|| s.get("slug"))
                .and_then(|v| v.as_str())
        })
        .or_else(|| data_json.get("username").and_then(|v| v.as_str()))
        .unwrap_or("Unknown");
    let content = data_json
        .get("content")
        .and_then(|c| c.as_str())
        .unwrap_or("");
    if content.is_empty() {
        return None;
    }
    Some((sender.to_string(), content.to_string(), data_json))
}

/// Forward one Kick chat message to the engine on the SAME
/// `MessagePreProcess` path the old Pusher loop used. Reads the CURRENT session
/// identity so a reconnect never leaves stale credentials behind.
async fn send_chat_to_engine(
    write_ws: &Arc<tokio::sync::Mutex<WsWriteHalf>>,
    identity: &Arc<tokio::sync::Mutex<EngineIdentity>>,
    channel_name: &str,
    avatar: &str,
    sender: &str,
    content: &str,
    raw_payload: &serde_json::Value,
) {
    let pre_process = MessagePreProcess {
        audio: vec![],
        audio_type: String::new(),
        message_uuid7: String::new(),
        raw_message: Some(ChatMessage {
            platform: "kick".into(),
            raw_data: raw_payload.to_string().as_bytes().to_vec(),
            raw_message: expand_kick_emotes(content),
            user_uuid7: sender.to_string(),
            command: None,
            channel_id: channel_name.to_string(),
            user_data: {
                let sender_id = raw_payload
                    .get("sender")
                    .and_then(|s| s.get("id"))
                    .map(|v| {
                        v.as_u64()
                            .map(|n| n.to_string())
                            .or_else(|| v.as_str().map(str::to_string))
                            .unwrap_or_default()
                    })
                    .unwrap_or_default();
                let mut platform_ids = std::collections::HashMap::new();
                if !sender_id.is_empty() {
                    platform_ids.insert("kick".to_string(), sender_id);
                }
                if avatar.is_empty() && platform_ids.is_empty() {
                    None
                } else {
                    Some(cockatiel_client::proto::UserData {
                        username: sender.to_string(),
                        avatar_url: avatar.to_string(),
                        platform_ids,
                        ..Default::default()
                    })
                }
            },
        }),
    };
    let (auth, instance, module) = {
        let id = identity.lock().await;
        (id.auth.clone(), id.instance.clone(), id.module.clone())
    };
    let container = cockatiel_client::proto::ContainerForEngine {
        version: 3,
        auth_token: auth,
        module_name: module,
        module_instance_uuid7: instance,
        payload: Some(EnginePayload::MessagePreProcess(pre_process)),
    };
    let mut buf = Vec::new();
    if container.encode(&mut buf).is_ok() {
        if let Err(e) = write_ws.lock().await.send(WsMessage::Binary(buf)).await {
            error!("Failed to send message to engine: {}", e);
        }
    }
}

// ---------------------------------------------------------------------------
// Kick webhook ingestion (Kicks, subscriptions, gifted subscriptions)
// ---------------------------------------------------------------------------

const KICK_PUBLIC_KEY_URL: &str = "https://api.kick.com/public/v1/public-key";
const KICK_EVENT_SUBSCRIPTIONS_URL: &str = "https://api.kick.com/public/v1/events/subscriptions";
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const WEBHOOK_IDEMPOTENCY_CAP: usize = 4096;
const WEBHOOK_CONNECTION_TIMEOUT_SECS: u64 = 15;

/// A normalized Kick donation event, ready to become the existing adapter
/// donation `raw_data` contract and a `MessagePreProcess` chat payload.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DonationEvent {
    user: String,
    channel_id: String,
    kind: String,
    amount_micros: i64,
    display: String,
    message: String,
    raw_message: String,
}

#[derive(Debug, Default, Deserialize)]
struct KickBroadcaster {
    #[serde(default)]
    channel_slug: String,
}

#[derive(Debug, Default, Deserialize)]
struct KickUserRef {
    #[serde(default)]
    username: String,
}

#[derive(Debug, Default, Deserialize)]
struct KickGift {
    #[serde(default)]
    amount: i64,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Default, Deserialize)]
struct KicksGiftedBody {
    #[serde(default)]
    broadcaster: KickBroadcaster,
    #[serde(default)]
    sender: KickUserRef,
    #[serde(default)]
    gift: KickGift,
}

#[derive(Debug, Default, Deserialize)]
struct SubscriptionBody {
    #[serde(default)]
    broadcaster: KickBroadcaster,
    #[serde(default)]
    subscriber: KickUserRef,
    #[serde(default)]
    duration: i64,
}

#[derive(Debug, Default, Deserialize)]
struct SubscriptionGiftsBody {
    #[serde(default)]
    broadcaster: KickBroadcaster,
    #[serde(default)]
    gifter: KickUserRef,
    #[serde(default)]
    giftees: Vec<KickUserRef>,
}

fn kick_user_name(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        "Anonymous".to_string()
    } else {
        trimmed.to_string()
    }
}

fn kick_channel_id(broadcaster: &KickBroadcaster, fallback: &str) -> String {
    let slug = broadcaster.channel_slug.trim();
    if slug.is_empty() {
        fallback.to_string()
    } else {
        slug.to_string()
    }
}

/// Parse a Kick webhook event into a donation. Unknown event types are ignored
/// (`Ok(None)`); malformed payloads for known events are errors.
fn parse_kick_event(
    event_type: &str,
    body: &[u8],
    cfg: &KickAdapterConfig,
) -> Result<Option<DonationEvent>, serde_json::Error> {
    let fallback_channel = cfg.channel_name.as_deref().unwrap_or("");
    match event_type {
        "kicks.gifted" => {
            let payload: KicksGiftedBody = serde_json::from_slice(body)?;
            let amount = payload.gift.amount;
            let display = format!("{amount} Kicks");
            let message = payload.gift.message;
            let raw_message = if display.trim().is_empty() {
                message.clone()
            } else {
                display.clone()
            };
            Ok(Some(DonationEvent {
                user: kick_user_name(&payload.sender.username),
                channel_id: kick_channel_id(&payload.broadcaster, fallback_channel),
                kind: "kick".to_string(),
                amount_micros: amount.saturating_mul(cfg.kick_usd_micros),
                display,
                message,
                raw_message,
            }))
        }
        "channel.subscription.new" | "channel.subscription.renewal" => {
            let payload: SubscriptionBody = serde_json::from_slice(body)?;
            let user = kick_user_name(&payload.subscriber.username);
            let months = payload.duration.max(1);
            let display = format!("Kick sub ({months} months)");
            let action = if event_type == "channel.subscription.renewal" {
                "renewed"
            } else {
                "subscribed"
            };
            let message = format!("{user} {action} for {months} month(s)");
            Ok(Some(DonationEvent {
                user,
                channel_id: kick_channel_id(&payload.broadcaster, fallback_channel),
                kind: "sub".to_string(),
                amount_micros: months.saturating_mul(cfg.kick_sub_usd_micros),
                raw_message: display.clone(),
                display,
                message,
            }))
        }
        "channel.subscription.gifts" => {
            let payload: SubscriptionGiftsBody = serde_json::from_slice(body)?;
            let user = kick_user_name(&payload.gifter.username);
            let count = payload.giftees.len().max(1) as i64;
            let display = format!("{count} gifted sub(s)");
            let message = format!("{user} gifted {count} sub(s)");
            Ok(Some(DonationEvent {
                user,
                channel_id: kick_channel_id(&payload.broadcaster, fallback_channel),
                kind: "gift".to_string(),
                amount_micros: count.saturating_mul(cfg.kick_sub_usd_micros),
                raw_message: display.clone(),
                display,
                message,
            }))
        }
        _ => Ok(None),
    }
}

/// Serialize an event in the engine's established donation `raw_data` format.
fn donation_json_bytes(event: &DonationEvent) -> Vec<u8> {
    json!({
        "donation": {
            "kind": event.kind,
            "amount_micros": event.amount_micros,
            "currency": "USD",
            "display": event.display,
            "message": event.message,
        }
    })
    .to_string()
    .into_bytes()
}

/// Forward a webhook donation through `MessagePreProcess`, exactly like chat.
async fn send_donation_to_engine(
    write_ws: &Arc<tokio::sync::Mutex<WsWriteHalf>>,
    identity: &Arc<tokio::sync::Mutex<EngineIdentity>>,
    event: &DonationEvent,
) {
    let pre_process = MessagePreProcess {
        audio: vec![],
        audio_type: String::new(),
        message_uuid7: String::new(),
        raw_message: Some(ChatMessage {
            platform: "kick".into(),
            raw_data: donation_json_bytes(event),
            raw_message: event.raw_message.clone(),
            user_uuid7: event.user.clone(),
            command: None,
            channel_id: event.channel_id.clone(),
            user_data: None,
        }),
    };
    let (auth, instance, module) = {
        let id = identity.lock().await;
        (id.auth.clone(), id.instance.clone(), id.module.clone())
    };
    let container = cockatiel_client::proto::ContainerForEngine {
        version: 3,
        auth_token: auth,
        module_name: module,
        module_instance_uuid7: instance,
        payload: Some(EnginePayload::MessagePreProcess(pre_process)),
    };
    let mut buf = Vec::new();
    if container.encode(&mut buf).is_ok() {
        if let Err(e) = write_ws.lock().await.send(WsMessage::Binary(buf)).await {
            error!("Failed to send donation to engine: {}", e);
        }
    }
}

// --- Minimal HTTP/1.1 request parsing --------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
enum HttpParseError {
    BadRequest,
    PayloadTooLarge,
}

#[derive(Debug, PartialEq, Eq)]
enum HttpParseOutcome {
    Incomplete,
    Complete(ParsedHttpRequest),
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Parse a complete-or-partial HTTP/1.x request. Returns `Incomplete` until the
/// headers and declared body are present. Extra headers are ignored; chunked
/// bodies are not supported (Kick sends Content-Length).
fn parse_http_request(raw: &[u8], max_body: usize) -> Result<HttpParseOutcome, HttpParseError> {
    let Some(header_end) = find_header_end(raw) else {
        if raw.len() > MAX_HTTP_HEADER_BYTES {
            return Err(HttpParseError::BadRequest);
        }
        return Ok(HttpParseOutcome::Incomplete);
    };
    if header_end > MAX_HTTP_HEADER_BYTES {
        return Err(HttpParseError::BadRequest);
    }
    let head = std::str::from_utf8(&raw[..header_end]).map_err(|_| HttpParseError::BadRequest)?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or(HttpParseError::BadRequest)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(HttpParseError::BadRequest)?.to_string();
    let path = parts.next().ok_or(HttpParseError::BadRequest)?.to_string();
    let version = parts.next().ok_or(HttpParseError::BadRequest)?;
    if !version.starts_with("HTTP/1.") || parts.next().is_some() {
        return Err(HttpParseError::BadRequest);
    }

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.split_once(':').ok_or(HttpParseError::BadRequest)?;
        headers.insert(key.trim().to_ascii_lowercase(), value.trim().to_string());
    }

    let content_length = match headers.get("content-length") {
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| HttpParseError::BadRequest)?,
        None => 0,
    };
    if content_length > max_body {
        return Err(HttpParseError::PayloadTooLarge);
    }
    let body_start = header_end + 4;
    let body_end = body_start
        .checked_add(content_length)
        .ok_or(HttpParseError::PayloadTooLarge)?;
    if raw.len() < body_end {
        return Ok(HttpParseOutcome::Incomplete);
    }
    Ok(HttpParseOutcome::Complete(ParsedHttpRequest {
        method,
        path,
        headers,
        body: raw[body_start..body_end].to_vec(),
    }))
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
    max_body: usize,
) -> Result<ParsedHttpRequest, HttpParseError> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if let HttpParseOutcome::Complete(request) = parse_http_request(&raw, max_body)? {
            return Ok(request);
        }
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|_| HttpParseError::BadRequest)?;
        if read == 0 {
            return Err(HttpParseError::BadRequest);
        }
        raw.extend_from_slice(&chunk[..read]);
        if raw.len()
            > max_body
                .saturating_add(MAX_HTTP_HEADER_BYTES)
                .saturating_add(4)
        {
            return Err(HttpParseError::PayloadTooLarge);
        }
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Error",
    }
}

async fn respond_http(stream: &mut tokio::net::TcpStream, status: u16) -> std::io::Result<()> {
    let reason = status_reason(status);
    let body = format!("{status} {reason}\n");
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/plain\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}

// --- RSA signature verification --------------------------------------------

/// Verify Kick's detached PKCS#1 v1.5 SHA-256 signature over
/// `"{message_id}.{timestamp}.{body}"`.
fn verify_signature_with_key(
    key: &RsaPublicKey,
    message_id: &str,
    timestamp: &str,
    body: &[u8],
    signature: &[u8],
) -> bool {
    let mut signed = Vec::with_capacity(message_id.len() + timestamp.len() + body.len() + 2);
    signed.extend_from_slice(message_id.as_bytes());
    signed.push(b'.');
    signed.extend_from_slice(timestamp.as_bytes());
    signed.push(b'.');
    signed.extend_from_slice(body);
    let digest = Sha256::digest(&signed);
    key.verify(Pkcs1v15Sign::new::<Sha256>(), &digest, signature)
        .is_ok()
}

async fn fetch_kick_public_key(
    client: &reqwest::Client,
) -> Result<RsaPublicKey, Box<dyn std::error::Error + Send + Sync>> {
    let response = client.get(KICK_PUBLIC_KEY_URL).send().await?;
    if !response.status().is_success() {
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        return Err(format!("Kick public-key fetch {status}: {text}").into());
    }
    let pem = response.text().await?;
    RsaPublicKey::from_public_key_pem(pem.trim())
        .map_err(|e| format!("Kick public-key parse failed: {e}").into())
}

#[derive(Clone)]
struct WebhookVerifier {
    client: reqwest::Client,
    key: Arc<tokio::sync::RwLock<Option<RsaPublicKey>>>,
}

impl WebhookVerifier {
    fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            key: Arc::new(tokio::sync::RwLock::new(None)),
        }
    }

    async fn load_initial(&self) {
        match fetch_kick_public_key(&self.client).await {
            Ok(key) => {
                *self.key.write().await = Some(key);
                info!("Fetched Kick webhook public key");
            }
            Err(e) => warn!("Could not fetch Kick webhook public key at startup: {e}"),
        }
    }

    async fn verify(
        &self,
        message_id: &str,
        timestamp: &str,
        body: &[u8],
        signature_b64: &str,
    ) -> bool {
        let Ok(signature) = base64::engine::general_purpose::STANDARD.decode(signature_b64) else {
            return false;
        };
        let cached = self.key.read().await.clone();
        if let Some(key) = cached.as_ref() {
            if verify_signature_with_key(key, message_id, timestamp, body, &signature) {
                return true;
            }
        }
        // Kick rotates keys: refetch exactly once then retry.
        match fetch_kick_public_key(&self.client).await {
            Ok(key) => {
                let valid =
                    verify_signature_with_key(&key, message_id, timestamp, body, &signature);
                *self.key.write().await = Some(key);
                valid
            }
            Err(e) => {
                warn!("Kick public-key refetch failed during verification: {e}");
                false
            }
        }
    }
}

// --- Idempotency ------------------------------------------------------------

#[derive(Debug)]
struct IdempotencyCache {
    cap: usize,
    order: VecDeque<String>,
    seen: HashSet<String>,
}

impl IdempotencyCache {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            order: VecDeque::new(),
            seen: HashSet::new(),
        }
    }

    fn contains(&self, id: &str) -> bool {
        self.seen.contains(id)
    }

    fn insert(&mut self, id: &str) {
        while self.order.len() >= self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        self.order.push_back(id.to_string());
        self.seen.insert(id.to_string());
    }
}

// --- Webhook server + subscription -----------------------------------------

#[allow(clippy::too_many_arguments)]
async fn handle_webhook_connection(
    mut stream: tokio::net::TcpStream,
    path: &str,
    max_body: usize,
    verifier: &WebhookVerifier,
    dedupe: &Arc<tokio::sync::Mutex<IdempotencyCache>>,
    write_ws: &Arc<tokio::sync::Mutex<WsWriteHalf>>,
    identity: &Arc<tokio::sync::Mutex<EngineIdentity>>,
    cfg: &KickAdapterConfig,
) {
    let request = match read_http_request(&mut stream, max_body).await {
        Ok(request) => request,
        Err(HttpParseError::PayloadTooLarge) => {
            let _ = respond_http(&mut stream, 413).await;
            return;
        }
        Err(HttpParseError::BadRequest) => {
            let _ = respond_http(&mut stream, 400).await;
            return;
        }
    };

    if request.method != "POST" {
        let _ = respond_http(&mut stream, 400).await;
        return;
    }
    let request_path = request.path.split('?').next().unwrap_or("");
    if request_path != path {
        let _ = respond_http(&mut stream, 404).await;
        return;
    }

    let message_id = request
        .headers
        .get("kick-event-message-id")
        .cloned()
        .unwrap_or_default();
    let timestamp = request
        .headers
        .get("kick-event-message-timestamp")
        .cloned()
        .unwrap_or_default();
    let signature = request
        .headers
        .get("kick-event-signature")
        .cloned()
        .unwrap_or_default();
    if message_id.is_empty() || timestamp.is_empty() || signature.is_empty() {
        let _ = respond_http(&mut stream, 400).await;
        return;
    }

    if !verifier
        .verify(&message_id, &timestamp, &request.body, &signature)
        .await
    {
        warn!("Rejected Kick webhook with invalid signature (message {message_id})");
        let _ = respond_http(&mut stream, 401).await;
        return;
    }

    let event_type = request
        .headers
        .get("kick-event-type")
        .cloned()
        .unwrap_or_default();
    // Hold the dedupe lock across parse+insert. A malformed event must NOT be
    // recorded as seen: Kick's retry has to be processed, not answered 200.
    let mut dedupe = dedupe.lock().await;
    if dedupe.contains(&message_id) {
        info!("Ignoring duplicate Kick webhook {message_id}");
        let _ = respond_http(&mut stream, 200).await;
        return;
    }
    match parse_kick_event(&event_type, &request.body, cfg) {
        Ok(Some(event)) => {
            dedupe.insert(&message_id);
            drop(dedupe);
            info!(
                "[Kick webhook] {} {} amount_micros={}",
                event_type, event.user, event.amount_micros
            );
            send_donation_to_engine(write_ws, identity, &event).await;
            let _ = respond_http(&mut stream, 200).await;
        }
        Ok(None) => {
            dedupe.insert(&message_id);
            drop(dedupe);
            info!("Ignoring unhandled Kick webhook event type '{event_type}'");
            let _ = respond_http(&mut stream, 200).await;
        }
        Err(e) => {
            drop(dedupe);
            warn!("Malformed Kick webhook '{event_type}' payload: {e}");
            let _ = respond_http(&mut stream, 400).await;
        }
    }
}

const KICK_WEBHOOK_EVENTS: [&str; 4] = [
    "kicks.gifted",
    "channel.subscription.new",
    "channel.subscription.renewal",
    "channel.subscription.gifts",
];

async fn subscribe_kick_events(client: &reqwest::Client) -> Result<(), String> {
    let token = std::env::var("KICK_OAUTH_TOKEN").unwrap_or_default();
    if token.trim().is_empty() {
        warn!(
            "Kick webhook auto-subscribe skipped: KICK_OAUTH_TOKEN is empty \
             (a user token with events:subscribe is required)"
        );
        return Ok(());
    }
    let token = token.trim();

    // Restarts must not pile up duplicate subscriptions. Ask Kick what is
    // already registered; if the list call fails, fall through and let the
    // POST report the real error.
    let mut missing: Vec<&str> = KICK_WEBHOOK_EVENTS.to_vec();
    match client
        .get(KICK_EVENT_SUBSCRIPTIONS_URL)
        .bearer_auth(token)
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => {
            #[derive(Deserialize)]
            struct Row {
                #[serde(default)]
                event: String,
            }
            #[derive(Deserialize)]
            struct Body {
                #[serde(default)]
                data: Vec<Row>,
            }
            if let Ok(body) = response.json::<Body>().await {
                missing.retain(|wanted| !body.data.iter().any(|row| row.event == *wanted));
            }
        }
        Ok(response) => {
            warn!(
                "Kick event subscription list returned {}",
                response.status()
            );
        }
        Err(e) => warn!("Kick event subscription list failed: {e}"),
    }
    if missing.is_empty() {
        info!("Kick webhook events already subscribed");
        return Ok(());
    }

    let events: Vec<serde_json::Value> = missing
        .iter()
        .map(|name| json!({"name": name, "version": 1}))
        .collect();
    let body = json!({"events": events, "method": "webhook"});
    let response = client
        .post(KICK_EVENT_SUBSCRIPTIONS_URL)
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("event subscription request failed: {e}"))?;
    if !response.status().is_success() {
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        return Err(format!("event subscription {status}: {text}"));
    }
    info!("Subscribed Kick webhook events: {}", missing.join(", "));
    Ok(())
}

fn spawn_webhook_tasks(
    cfg: Arc<KickAdapterConfig>,
    http_client: reqwest::Client,
    write_ws: Arc<tokio::sync::Mutex<WsWriteHalf>>,
    identity: Arc<tokio::sync::Mutex<EngineIdentity>>,
) {
    static WEBHOOK_STARTED: AtomicBool = AtomicBool::new(false);
    if !cfg.webhook_enabled {
        return;
    }
    // The configure loop can rerun after credential rejection. A second bind
    // would fail and spam the log, and a second subscription is pointless.
    if WEBHOOK_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }

    if cfg.webhook_auto_subscribe {
        let client = http_client.clone();
        tokio::spawn(async move {
            loop {
                if let Err(e) = subscribe_kick_events(&client).await {
                    warn!("Kick webhook auto-subscribe failed: {e}");
                }
                // Re-check periodically: Kick unsubscribes apps that keep
                // failing delivery, and an operator can rotate credentials.
                tokio::time::sleep(Duration::from_secs(6 * 60 * 60)).await;
            }
        });
    }

    let verifier = WebhookVerifier::new(http_client);
    tokio::spawn(async move {
        verifier.load_initial().await;
        let bind = cfg.webhook_bind.clone();
        let listener = match tokio::net::TcpListener::bind(&bind).await {
            Ok(listener) => listener,
            Err(e) => {
                error!("Failed to bind Kick webhook listener on {bind}: {e}");
                return;
            }
        };
        info!("Kick webhook listener bound on {bind}{}", cfg.webhook_path);
        let dedupe = Arc::new(tokio::sync::Mutex::new(IdempotencyCache::new(
            WEBHOOK_IDEMPOTENCY_CAP,
        )));
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    warn!("Kick webhook accept failed: {e}");
                    continue;
                }
            };
            let path = cfg.webhook_path.clone();
            let max_body = cfg.webhook_max_body_bytes as usize;
            let verifier = verifier.clone();
            let dedupe = dedupe.clone();
            let write_ws = write_ws.clone();
            let identity = identity.clone();
            let cfg = cfg.clone();
            tokio::spawn(async move {
                let handler = handle_webhook_connection(
                    stream, &path, max_body, &verifier, &dedupe, &write_ws, &identity, &cfg,
                );
                if tokio::time::timeout(
                    Duration::from_secs(WEBHOOK_CONNECTION_TIMEOUT_SECS),
                    handler,
                )
                .await
                .is_err()
                {
                    warn!("Kick webhook connection from {peer} timed out");
                }
            });
        }
    });
}

/// One Centrifugo session: negotiate URL/token, accept the chat, connect and
/// subscribe, then read until the socket drops. Returns `Err` on any failure so
/// the caller applies its exponential reconnect backoff.
#[allow(clippy::too_many_arguments)]
async fn run_centrifugo_session(
    http_client: &reqwest::Client,
    base_url: &str,
    channel_name: &str,
    channel_id: u64,
    chatroom_id: u64,
    keepalive_secs: u64,
    write_ws_cockatiel: &Arc<tokio::sync::Mutex<WsWriteHalf>>,
    identity: &Arc<tokio::sync::Mutex<EngineIdentity>>,
    shared_token: &Arc<tokio::sync::Mutex<String>>,
    kick_user_ids: &KickUserIdMap,
    consecutive_failures: &mut u32,
) -> Result<(), Box<dyn std::error::Error>> {
    // Steps 1-4: negotiate a fresh client id, WS URL and connect token, and
    // "accept" the chatroom. Done per attempt so a reconnect always uses a
    // fresh, unexpired credentials set.
    // Best-effort broadcaster avatar (fallback when a per-user lookup fails).
    let broadcaster_avatar = fetch_kick_avatar(http_client, channel_name).await;
    // App access token for per-user avatar lookups (empty => skip per-user).
    let app_token = shared_token.lock().await.clone();
    // id -> avatar (empty cached too, so unknown users aren't re-queried).
    let mut avatar_cache: std::collections::HashMap<String, String> = std::collections::HashMap::new();

    let client_id = uuid::Uuid::new_v4().to_string();
    let ws_url = fetch_realtime_ws_url(http_client, base_url, &client_id).await?;
    let token = fetch_realtime_token(http_client, base_url, &client_id).await?;
    accept_realtime_chat(http_client, base_url, chatroom_id, &client_id).await?;
    info!("Connecting to Kick Centrifugo WebSocket: {}", ws_url);

    // Step 5: open the WS and send the `connect` frame.
    let mut req = ws_url.into_client_request()?;
    let headers = req.headers_mut();
    headers.insert("Origin", "https://kick.com".parse().unwrap());
    headers.insert("User-Agent", KICK_WEB_UA.parse().unwrap());

    let (mut ws_stream, _) = connect_async(req).await?;
    info!("Connected to Kick Centrifugo layer!");

    let connect_frame = json!({ "connect": { "token": token, "name": "js" }, "id": 1 });
    ws_stream
        .send(WsMessage::Text(connect_frame.to_string()))
        .await?;

    // Step 6: subscribe to every channel Kick's web client uses. `next_id`
    // increments for each subscribe (the connect used id 1).
    let subscriptions = [
        format!("channel_{}", channel_id),
        format!("chatroom_{}", chatroom_id),
        format!("chatrooms.{}", chatroom_id),
        format!("chatrooms.{}.v2", chatroom_id),
    ];
    let mut next_id: u64 = 2;
    let mut connect_seen = false;
    let mut sub_acks: u32 = 0;

    let idle = Duration::from_secs(keepalive_secs.max(5));
    let mut next_keepalive = tokio::time::Instant::now() + idle;

    loop {
        tokio::select! {
            // Idle keepalive: only fires if the server stopped pinging; the
            // healthy server pings every ~25s and resets this deadline. (An
            // UNSOLICITED `{}` while the connection is healthy is rejected by
            // the server with 3501, so we never send one proactively.)
            _ = tokio::time::sleep_until(next_keepalive) => {
                let _ = ws_stream.send(WsMessage::Text("{}".into())).await;
                next_keepalive = tokio::time::Instant::now() + idle;
            }
            msg = ws_stream.next() => {
                match msg {
                    Some(Ok(WsMessage::Text(text))) => {
                        next_keepalive = tokio::time::Instant::now() + idle;
                        // Centrifugo batches multiple JSON commands into ONE
                        // text frame, newline-delimited — parse each line.
                        for line in text.split('\n') {
                            let line = line.trim();
                            if line.is_empty() {
                                continue;
                            }
                            let parsed: serde_json::Value = match serde_json::from_str(line) {
                                Ok(v) => v,
                                Err(e) => {
                                    warn!("Unparseable Kick realtime frame: {} ({})", line, e);
                                    continue;
                                }
                            };

                            // Server ping: an empty object — reply in kind.
                            if parsed.as_object().map(|o| o.is_empty()).unwrap_or(false) {
                                let _ = ws_stream.send(WsMessage::Text("{}".into())).await;
                            } else if parsed.get("connect").is_some() || parsed.get("id") == Some(&json!(1)) {
                                info!("Centrifugo connect ack: {}", parsed);
                                if !connect_seen {
                                    connect_seen = true;
                                    for channel in &subscriptions {
                                        let sub = json!({
                                            "subscribe": { "channel": channel, "flag": 1 },
                                            "id": next_id,
                                        });
                                        if let Err(e) = ws_stream.send(WsMessage::Text(sub.to_string())).await {
                                            error!("Failed to send subscription frame: {}", e);
                                            return Err(e.into());
                                        }
                                        next_id += 1;
                                    }
                                }
                            } else if parsed.get("subscribe").is_some() {
                                sub_acks += 1;
                                info!("Centrifugo subscribe ack {}/{}: {}", sub_acks, subscriptions.len(), parsed);
                                if sub_acks as usize >= subscriptions.len() {
                                    info!("Successfully subscribed to Kick chatroom {}", chatroom_id);
                                    *consecutive_failures = 0;
                                }
                            } else if let Some(push) = parsed.get("push") {
                                if let Some((sender, content, raw)) = extract_chat_from_push(push) {
                                    info!("[Kick Chat] {}: {}", sender, content);
                                    // Kick chat payloads carry no avatar; resolve it
                                    // per user id via the official API (cached). Fall
                                    // back to the broadcaster avatar for the owner.
                                    let sender_id = raw
                                        .get("sender")
                                        .and_then(|s| s.get("id"))
                                        .map(|v| {
                                            v.as_u64()
                                                .map(|n| n.to_string())
                                                .or_else(|| v.as_str().map(str::to_string))
                                                .unwrap_or_default()
                                        })
                                        .unwrap_or_default();
                                    let avatar = if !sender_id.is_empty() && !app_token.is_empty() {
                                        match avatar_cache.get(&sender_id) {
                                            Some(a) => a.clone(),
                                            None => {
                                                let a = fetch_kick_user_avatar(
                                                    http_client,
                                                    &app_token,
                                                    &sender_id,
                                                )
                                                .await
                                                .unwrap_or_default();
                                                avatar_cache.insert(sender_id.clone(), a.clone());
                                                a
                                            }
                                        }
                                    } else {
                                        String::new()
                                    };
                                    let avatar = if avatar.is_empty()
                                        && sender.eq_ignore_ascii_case(channel_name)
                                    {
                                        broadcaster_avatar.clone()
                                    } else {
                                        avatar
                                    };
                                    {
                                        let mut map = kick_user_ids.lock().await;
                                        remember_kick_sender(&mut map, &raw, &sender);
                                    }
                                    send_chat_to_engine(
                                        write_ws_cockatiel,
                                        identity,
                                        channel_name,
                                        &avatar,
                                        &sender,
                                        &content,
                                        &raw,
                                    )
                                    .await;
                                }
                            } else if let Some(err) = parsed.get("error") {
                                error!("Kick realtime error frame: {}", err);
                            }
                        }
                    }
                    Some(Ok(WsMessage::Ping(p))) => {
                        let _ = ws_stream.send(WsMessage::Pong(p)).await;
                    }
                    Some(Ok(WsMessage::Close(frame))) => {
                        error!("Kick Centrifugo connection closed: {:?}. Reconnecting...", frame);
                        return Err("Kick Centrifugo connection closed".into());
                    }
                    Some(Err(e)) => {
                        error!("Kick realtime WebSocket error: {}. Reconnecting...", e);
                        return Err(e.into());
                    }
                    None => {
                        error!("Kick Centrifugo connection closed. Reconnecting...");
                        return Err("Kick Centrifugo connection ended".into());
                    }
                    _ => {}
                }
            }
        }
    }
}

async fn send_kick_message(
    client: &reqwest::Client,
    oauth_token: &str,
    message: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if oauth_token.is_empty() {
        return Ok(());
    }

    let url = "https://api.kick.com/public/v1/chat";
    let body = json!({
        "content": message,
        "type": "user"
    });

    let res = client
        .post(url)
        .header("Authorization", format!("Bearer {}", oauth_token))
        .header("Content-Type", "application/json")
        .json(&body)
        .send()
        .await?;

    if res.status().is_success() {
        info!("[Kick Outbound] Successfully sent message to chat.");
    } else {
        let err_text = res.text().await.unwrap_or_default();
        error!("[Kick Outbound] Failed to send message: {}", err_text);
    }

    Ok(())
}

/// Format the current UTC time as ISO 8601 (`YYYY-MM-DDTHH:MM:SSZ`) without
/// pulling in chrono, for when Kick's `livestream.created_at` is missing.
fn now_utc_iso8601() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (year, month, day) = civil_from_days((secs / 86_400) as i64);
    let hour = secs / 3_600 % 24;
    let minute = secs / 60 % 60;
    let second = secs % 60;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hour, minute, second
    )
}

/// Convert days since 1970-01-01 to a (year, month, day) civil date.
/// (Howard Hinnant's `civil_from_days` algorithm.)
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// Build the exact `[stream-start]` event message.
fn stream_start_message(channel: &str, started_at: &str, title: &str) -> String {
    format!(
        "[stream-start] kick: channel '{}' went live at {} — title: \"{}\"",
        channel, started_at, title
    )
}

/// Build the exact `[stream-end]` event message.
fn stream_end_message(channel: &str, ended_at: &str) -> String {
    format!(
        "[stream-end] kick: channel '{}' went offline at {}",
        channel, ended_at
    )
}

/// Offline→online transition detector. Emits exactly once per stream: only when
/// the channel WAS offline and IS now live.
fn should_emit_stream_start(was_live: bool, is_live: bool) -> bool {
    !was_live && is_live
}

/// Poll Kick's channel API and return the live status. `Some((created_at,
/// session_title))` when the top-level `livestream` object is present; `None`
/// when it is null/missing (channel offline).
async fn fetch_stream_status(
    client: &reqwest::Client,
    name: &str,
) -> Result<Option<(String, String, i32)>, Box<dyn std::error::Error + Send + Sync>> {
    let clean_name = name.trim().strip_prefix('@').unwrap_or(name.trim());
    let url = format!("https://kick.com/api/v2/channels/{}", clean_name);

    let res = client
        .get(&url)
        .header(
            "User-Agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        )
        .send()
        .await?
        .json::<serde_json::Value>()
        .await?;

    let Some(livestream) = res.get("livestream") else {
        return Ok(None);
    };
    if livestream.is_null() {
        return Ok(None);
    }
    let started_at = livestream
        .get("created_at")
        .and_then(|c| c.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(now_utc_iso8601);
    let title = livestream
        .get("session_title")
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_string();
    let viewers = livestream
        .get("viewers")
        .and_then(|v| v.as_i64())
        .map(|n| n as i32)
        .unwrap_or(0);
    Ok(Some((started_at, title, viewers)))
}

/// Push this channel's current viewer count to the engine via a `ChannelStats`
/// payload. The engine stores it and serves it to other modules through the
/// `channel_viewers` virtual query. Reads the session identity at send time.
async fn push_channel_stats(
    write: &Arc<tokio::sync::Mutex<WsWriteHalf>>,
    identity: &Arc<tokio::sync::Mutex<EngineIdentity>>,
    platform: &str,
    channel: &str,
    viewers: i32,
    is_live: bool,
    title: &str,
) {
    let (auth, module, instance) = {
        let id = identity.lock().await;
        (id.auth.clone(), id.module.clone(), id.instance.clone())
    };
    let container = ContainerForEngine {
        version: 3,
        auth_token: auth,
        module_name: module,
        module_instance_uuid7: instance,
        payload: Some(EnginePayload::ChannelStats(
            cockatiel_client::proto::ChannelStats {
                platform: platform.to_string(),
                channel: channel.to_string(),
                viewers,
                is_live,
                title: title.to_string(),
                updated_at: now_unix_millis(),
            },
        )),
    };
    let mut buf = Vec::new();
    if container.encode(&mut buf).is_ok() {
        let mut w = write.lock().await;
        let _ = w.send(WsMessage::Binary(buf)).await;
    }
}

fn now_unix_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Send an adapter Log to the engine (broadcast to the TUI + persisted to the
/// timeline). Reads the CURRENT session identity at send time so a reconnect's
/// fresh credentials are used.
async fn emit_stream_log(
    write: &Arc<tokio::sync::Mutex<WsWriteHalf>>,
    identity: &Arc<tokio::sync::Mutex<EngineIdentity>>,
    log: String,
) {
    let (auth, module, instance) = {
        let id = identity.lock().await;
        (id.auth.clone(), id.module.clone(), id.instance.clone())
    };
    let container = ContainerForEngine {
        version: 3,
        auth_token: auth,
        module_name: module,
        module_instance_uuid7: instance,
        payload: Some(EnginePayload::Log(cockatiel_client::proto::Log {
            log,
            blob: vec![],
        })),
    };
    let mut buf = Vec::new();
    if container.encode(&mut buf).is_ok() {
        let mut w = write.lock().await;
        let _ = w.send(WsMessage::Binary(buf)).await;
    }
}

/// Send a `[stream-start]` Log to the engine.
async fn emit_stream_start(
    write: &Arc<tokio::sync::Mutex<WsWriteHalf>>,
    identity: &Arc<tokio::sync::Mutex<EngineIdentity>>,
    channel: &str,
    started_at: &str,
    title: &str,
) {
    emit_stream_log(
        write,
        identity,
        stream_start_message(channel, started_at, title),
    )
    .await;
    info!("Emitted stream-start event for channel '{}'", channel);
}

/// Send a `[stream-end]` Log to the engine.
async fn emit_stream_end(
    write: &Arc<tokio::sync::Mutex<WsWriteHalf>>,
    identity: &Arc<tokio::sync::Mutex<EngineIdentity>>,
    channel: &str,
) {
    emit_stream_log(write, identity, stream_end_message(channel, &now_utc_iso8601())).await;
    info!("Emitted stream-end event for channel '{}'", channel);
}

/// Background task: every `poll_interval_secs`, poll Kick's channel API and
/// emit a `[stream-start]` event on the offline→online transition. Failed polls
/// are skipped quietly. Outlives engine reconnects because the identity + write
/// half are re-read on every emit.
fn spawn_stream_monitor(
    client: reqwest::Client,
    channel: String,
    poll_interval_secs: u32,
    write: Arc<tokio::sync::Mutex<WsWriteHalf>>,
    identity: Arc<tokio::sync::Mutex<EngineIdentity>>,
) {
    tokio::spawn(async move {
        let mut was_live = false;
        let mut interval =
            tokio::time::interval(Duration::from_secs(poll_interval_secs.max(1) as u64));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await; // burn the immediate first tick
        loop {
            interval.tick().await;
            match fetch_stream_status(&client, &channel).await {
                Ok(Some((started_at, title, viewers))) => {
                    push_channel_stats(&write, &identity, "kick", &channel, viewers, true, &title)
                        .await;
                    if should_emit_stream_start(was_live, true) {
                        emit_stream_start(&write, &identity, &channel, &started_at, &title).await;
                    }
                    was_live = true;
                }
                Ok(None) => {
                    push_channel_stats(&write, &identity, "kick", &channel, 0, false, "").await;
                    if was_live {
                        emit_stream_end(&write, &identity, &channel).await;
                    }
                    was_live = false;
                }
                Err(_) => {} // failed poll — skip this tick quietly
            }
        }
    });
}

/// Kick's official public API endpoint for updating channel/livestream
/// metadata. Requires a USER token with the `channel:write` scope — an app
/// (client-credentials) token is rejected by Kick.
const KICK_CHANNELS_URL: &str = "https://api.kick.com/public/v1/channels";

/// Apply the stream control to the operator's own Kick channel. Kick exposes a
/// title update (`PATCH /public/v1/channels` with `stream_title`) but NO
/// schedule or thumbnail API, so only the title is applied. Best-effort: a
/// failure (e.g. an app token without `channel:write`) is returned verbatim so
/// the operator sees exactly what Kick said.
async fn apply_kick_stream_control(
    client: &reqwest::Client,
    oauth_token: &str,
    control: &serde_json::Value,
) -> Result<String, String> {
    let title = control.get("title").and_then(|v| v.as_str()).unwrap_or("");
    let scheduled_start_ms = control
        .get("scheduled_start_ms")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    if oauth_token.is_empty() {
        return Err(
            "no Kick token — set KICK_OAUTH_TOKEN to a user token with channel:write".to_string(),
        );
    }
    if title.is_empty() {
        // Kick has no schedule API; report it rather than silently dropping it.
        return Ok(if scheduled_start_ms != 0 {
            "kick supports title only (no schedule API)".to_string()
        } else {
            "nothing to apply".to_string()
        });
    }
    let res = client
        .patch(KICK_CHANNELS_URL)
        .header("Authorization", format!("Bearer {oauth_token}"))
        .header("Content-Type", "application/json")
        .json(&json!({ "stream_title": title }))
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| format!("channels update failed: {e}"))?;
    if !res.status().is_success() {
        let s = res.status();
        let text = res.text().await.unwrap_or_default();
        return Err(format!("channels update {s}: {text}"));
    }
    Ok("set title".to_string())
}

/// Poll the engine's `stream_schedule` and apply each new revision's title to
/// the operator's Kick channel, reporting the result via `stream_control_status`
/// (platform `kick`). Reads the current token from `shared_token` at apply time
/// so a token rotation is honored.
async fn kick_stream_control_task(
    token: Arc<tokio::sync::Mutex<String>>,
    poll_interval_secs: u32,
    http_client: reqwest::Client,
    write_ws: Arc<tokio::sync::Mutex<WsWriteHalf>>,
    identity: Arc<tokio::sync::Mutex<EngineIdentity>>,
    mut schedule_rx: mpsc::Receiver<serde_json::Value>,
) {
    let mut interval = tokio::time::interval(Duration::from_secs(poll_interval_secs.max(5) as u64));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await; // burn the immediate first tick
    let mut last_applied = 0u64;
    loop {
        interval.tick().await;
        let (auth, module, instance) = {
            let id = identity.lock().await;
            (id.auth.clone(), id.module.clone(), id.instance.clone())
        };
        let query = ContainerForEngine {
            version: 3,
            auth_token: auth.clone(),
            module_name: module.clone(),
            module_instance_uuid7: instance.clone(),
            payload: Some(EnginePayload::DatabaseQuery(DatabaseQuery {
                query_id: "stream_schedule".to_string(),
                sql: "{}".to_string(),
                params: vec![],
            })),
        };
        let mut qbuf = Vec::new();
        if query.encode(&mut qbuf).is_err() {
            continue;
        }
        {
            let mut w = write_ws.lock().await;
            if w.send(WsMessage::Binary(qbuf)).await.is_err() {
                continue;
            }
        }
        let control = match tokio::time::timeout(Duration::from_secs(10), schedule_rx.recv()).await
        {
            Ok(Some(v)) => v,
            _ => continue,
        };
        let revision = control
            .get("revision")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        if revision == 0 || revision == last_applied {
            continue;
        }
        let token_now = token.lock().await.clone();
        let (ok, message) =
            match apply_kick_stream_control(&http_client, &token_now, &control).await {
                Ok(m) => (true, m),
                Err(e) => (false, e),
            };
        last_applied = revision;
        info!(
            "[stream-control] rev {} applied={} — {}",
            revision, ok, message
        );
        let status = json!({
            "platform": "kick",
            "revision": revision,
            "ok": ok,
            "message": message,
        });
        let report = ContainerForEngine {
            version: 3,
            auth_token: auth,
            module_name: module,
            module_instance_uuid7: instance,
            payload: Some(EnginePayload::DatabaseQuery(DatabaseQuery {
                query_id: "stream_control_status".to_string(),
                sql: status.to_string(),
                params: vec![],
            })),
        };
        let mut rbuf = Vec::new();
        if report.encode(&mut rbuf).is_ok() {
            let mut w = write_ws.lock().await;
            let _ = w.send(WsMessage::Binary(rbuf)).await;
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let subscriber = FmtSubscriber::builder()
        .with_max_level(Level::INFO)
        .with_ansi(false)
        .with_writer(std::io::stderr)
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();

    info!("Starting Kick Adapter Module...");

    // Credentials live in `.env` (written by the engine via set_credentials);
    // load them first so both load_adapter_config() below and the env-var reads
    // pick them up.
    ensure_env_file();
    cockatiel_client::load_env_file(".env");

    // Tunables live in config.json under `module_specific` (backfilled with
    // defaults on load). Read once and thread the values into the HTTP client,
    // the configure phase, the engine reconnect supervisor, and the Pusher loop.
    let adapter_config = load_adapter_config().unwrap_or_default();

    let http_client = reqwest::Client::builder()
        // A black-holed Kick API must never leak a task: every platform send
        // (and the channel/token fetches, which share this client) times out.
        .timeout(Duration::from_secs(adapter_config.http_timeout_secs as u64))
        .build()?;

    // Re-acquire credentials whenever Kick rejects them (bad channel/oauth).
    // Env vars are read once; on rejection the locals are cleared so the
    // prompt path runs and asks for fresh, valid credentials.
    let env_channel = std::env::var("KICK_CHANNEL_NAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            // Channel name is public → config.json.
            std::fs::read_to_string("config.json")
                .ok()
                .and_then(|d| serde_json::from_str::<serde_json::Value>(&d).ok())
                .and_then(|v| v.get("module_specific").cloned())
                .and_then(|s| s.get("channel_name").cloned())
                .and_then(|c| c.as_str().map(|s| s.to_string()))
        })
        .unwrap_or_default();
    let env_client_id = std::env::var("KICK_CLIENT_ID").unwrap_or_default();
    let env_client_secret = std::env::var("KICK_CLIENT_SECRET").unwrap_or_default();
    let env_oauth = std::env::var("KICK_OAUTH_TOKEN").unwrap_or_default();

    // Connect to the engine BEFORE any prompts so the engine WebSocket exists
    // when the first `prompt_for_input` fires.
    let cockatiel = CockatielClient::connect("config.json").await?;

    let (write_ws_cockatiel, read_ws_cockatiel) = cockatiel.stream.split();
    let write_ws_cockatiel = Arc::new(tokio::sync::Mutex::new(write_ws_cockatiel));
    // Shared session identity: the read loop AND the platform send path read
    // the CURRENT token/instance here, so a reconnect (which swaps this) never
    // leaves stale credentials behind.
    let identity: Arc<tokio::sync::Mutex<EngineIdentity>> =
        Arc::new(tokio::sync::Mutex::new(EngineIdentity {
            auth: cockatiel.auth_token.clone(),
            instance: cockatiel.instance_uuid7.clone(),
            module: cockatiel.config.module_name.clone(),
        }));

    // Initial identity, used by the (one-time) setup phase prompts. Runtime
    // sends read the CURRENT identity from the shared handle instead.
    let (auth_token, instance_uuid, module_name) = {
        let id = identity.lock().await;
        (id.auth.clone(), id.instance.clone(), id.module.clone())
    };

    // Register the mod commands with the engine command system: the engine now
    // parses `!ban` / `!timeout` and routes them back with the parsed Command.
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    register_commands(&write_ws_cockatiel, &identity).await;

    // Channel carrying PromptResponses from the engine to the configure loop,
    // so `prompt_for_input` can await the operator's typed answer.
    let (prompt_tx, mut prompt_rx) = mpsc::unbounded_channel::<PromptResponse>();
    let prompt_tx_task = prompt_tx.clone();

    // Values threaded into the engine reconnect supervisor spawn below.
    let default_timeout_secs = adapter_config.default_timeout_secs;
    let reconnect_base_secs = adapter_config.reconnect_base_secs;
    let reconnect_max_secs = adapter_config.reconnect_max_secs;

    // Shared OAuth token: the configure loop refreshes it each iteration and
    // the outbound worker uses the latest value for platform sends. It's a
    // tokio Mutex so no `.lock().unwrap()` can panic a task on a poisoned lock.
    let shared_token: Arc<tokio::sync::Mutex<String>> =
        Arc::new(tokio::sync::Mutex::new(String::new()));
    let token_for_task = shared_token.clone();
    let client_clone = http_client.clone();
    let write_task = write_ws_cockatiel.clone();
    let identity_task = identity.clone();

    // Bounded outbound send queue: the read loop try_sends (never blocks, never
    // spawns a per-message task) and a single fixed worker drains it. A reply
    // flood can't spawn unbounded tasks, and a black-holed Kick API can't leak
    // them indefinitely — at most 64 messages sit in the queue.
    let (outbound_tx, outbound_rx) =
        mpsc::channel::<OutboundMessage>(adapter_config.outbound_queue_cap);
    let outbound_tx_task = outbound_tx.clone();

    // Stream-manager wiring: the read loop forwards `stream_schedule` poll
    // results into this channel; the stream-control task (spawned after setup)
    // awaits them, applies the title to the Kick channel and reports back.
    let (schedule_tx, schedule_rx) = mpsc::channel::<serde_json::Value>(8);
    let client_worker = client_clone.clone();
    let token_worker = token_for_task.clone();
    tokio::spawn(async move {
        let mut outbound_rx = outbound_rx;
        while let Some(item) = outbound_rx.recv().await {
            match item {
                OutboundMessage::Send(msg) => {
                    // Fresh token at send time — a reconnect may have rotated creds.
                    let token = token_worker.lock().await.clone();
                    if let Err(err) = send_kick_message(&client_worker, &token, &msg).await {
                        error!("Error sending outbound Kick message: {}", err);
                    }
                }
                OutboundMessage::Drain(ack) => {
                    let _ = ack.send(());
                }
            }
        }
    });
    // Shared bounded map of Kick handles -> numeric user ids, populated from
    // incoming chat senders (and the broadcaster slug once resolved) so the
    // mod_execute callback can resolve a handle to the id the API requires.
    let kick_user_ids: KickUserIdMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let kick_user_ids_task = kick_user_ids.clone();
    let mod_client_task = http_client.clone();
    let mod_token_task = shared_token.clone();

    tokio::spawn(async move {
        // Read-loop + engine-session supervisor. When the socket drops the
        // module RECONNECTS instead of going zombie on a dead socket (the old
        // behavior: the platform loop kept pushing into a dead WS forever).
        let mut read = read_ws_cockatiel;
        let outbound_tx = outbound_tx_task;
        loop {
            // Read until the connection dies.
            while let Some(msg) = read.next().await {
                match msg {
                    Ok(WsMessage::Binary(data)) => {
                        if let Ok(container) =
                            cockatiel_client::proto::ContainerForModule::decode(data.as_ref())
                        {
                            // Use the CURRENT session identity (a reconnect swaps it).
                            let (auth, instance, module) = {
                                let id = identity_task.lock().await;
                                (id.auth.clone(), id.instance.clone(), id.module.clone())
                            };

                            if let Some(ModulePayload::AuthVerify(_)) = container.payload {
                                // Answer the engine's liveness probe with our auth
                                // token so a quiet period never severs us.
                                let reply = ContainerForEngine {
                                    version: 3,
                                    auth_token: auth.clone(),
                                    module_name: module.clone(),
                                    module_instance_uuid7: instance.clone(),
                                    payload: Some(EnginePayload::AuthVerify(AuthVerify {
                                        cur_auth: auth.clone(),
                                    })),
                                };
                                let mut buf = Vec::new();
                                if reply.encode(&mut buf).is_ok() {
                                    let mut w = write_task.lock().await;
                                    let _ = w.send(WsMessage::Binary(buf)).await;
                                }
                            } else if let Some(ModulePayload::SendToPlatforms(send)) =
                                container.payload
                            {
                                // Bounded handoff to the outbound worker — never
                                // block the read loop and never spawn a task per
                                // message. Overflow is dropped with a warning.
                                match outbound_tx.try_send(OutboundMessage::Send(send.msg)) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        warn!(
                                            "Outbound Kick queue full — dropping platform message"
                                        );
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        error!(
                                            "Outbound Kick queue closed — platform message dropped"
                                        );
                                    }
                                }
                            } else if let Some(ModulePayload::PromptResponse(resp)) =
                                container.payload
                            {
                                // Forward operator answers to the awaiting prompt.
                                let _ = prompt_tx_task.send(resp);
                            }
                            // Routed chat command: the engine parsed `!ban` / `!timeout`
                            // and delivered it here with the parsed Command attached.
                            else if let Some(ModulePayload::MessagePreProcess(pre)) =
                                container.payload
                            {
                                // Receipt ping: confirm delivery to the engine
                                // IMMEDIATELY (pure ack, separate from the stage
                                // echo below) so the engine doesn't resend.
                                if !pre.message_uuid7.is_empty() {
                                    let receipt = ContainerForEngine {
                                        version: 3,
                                        auth_token: auth.clone(),
                                        module_name: module.clone(),
                                        module_instance_uuid7: instance.clone(),
                                        payload: Some(EnginePayload::MessageAck(MessageAck {
                                            message_uuid7: pre.message_uuid7.clone(),
                                        })),
                                    };
                                    let mut rbuf = Vec::new();
                                    if receipt.encode(&mut rbuf).is_ok() {
                                        let mut w = write_task.lock().await;
                                        let _ = w.send(WsMessage::Binary(rbuf)).await;
                                    }
                                }
                                let Some(chat) = pre.raw_message else {
                                    continue;
                                };
                                let Some(cmd) = chat.command.as_ref() else {
                                    continue;
                                };
                                if matches!(
                                    cmd.command_name.as_str(),
                                    "ban" | "timeout" | "kick" | "unban" | "untimeout"
                                ) {
                                    let author = chat
                                        .user_data
                                        .as_ref()
                                        .map(|u| u.username.clone())
                                        .unwrap_or_default();
                                    if chat.platform == "kick" {
                                    if let Some((qid, mut payload)) = build_mod_query(
                                        &cmd.command_name,
                                        &cmd.raw_args,
                                        &author,
                                        &chat.channel_id,
                                        default_timeout_secs,
                                    ) {
                                        if !chat.user_uuid7.trim().is_empty() {
                                            payload["actor"]["uuid7"] =
                                                serde_json::json!(chat.user_uuid7);
                                        }
                                        let query = ContainerForEngine {
                                            version: 3,
                                            auth_token: auth.clone(),
                                            module_name: module.clone(),
                                            module_instance_uuid7: instance.clone(),
                                            payload: Some(EnginePayload::DatabaseQuery(
                                                DatabaseQuery {
                                                    query_id: qid,
                                                    sql: payload.to_string(),
                                                    params: vec![],
                                                },
                                            )),
                                        };
                                        let mut qbuf = Vec::new();
                                        if query.encode(&mut qbuf).is_ok() {
                                            let mut w = write_task.lock().await;
                                            let _ = w.send(WsMessage::Binary(qbuf)).await;
                                        }
                                    } else {
                                        error!(
                                            "Routed {} command unparseable — executing nothing (still acking)",
                                            cmd.command_name
                                        );
                                    }
                                    }
                                }
                                // ACK the stage: echo the raw ChatMessage back with the
                                // SAME message_uuid7 so the engine clears this adapter's
                                // pending pre-process ack and the message doesn't strand
                                // until the timeout sweep. Sent on every routed-command
                                // path (success and error). NEVER ack with an EMPTY
                                // uuid7 — the engine treats that as a NEW message ingest.
                                if !pre.message_uuid7.is_empty() {
                                    let ack = ContainerForEngine {
                                        version: 3,
                                        auth_token: auth.clone(),
                                        module_name: module.clone(),
                                        module_instance_uuid7: instance.clone(),
                                        payload: Some(EnginePayload::MessagePreProcess(
                                            MessagePreProcess {
                                                message_uuid7: pre.message_uuid7.clone(),
                                                raw_message: Some(chat.clone()),
                                                audio: vec![],
                                                audio_type: String::new(),
                                            },
                                        )),
                                    };
                                    let mut abuf = Vec::new();
                                    if ack.encode(&mut abuf).is_ok() {
                                        let mut w = write_task.lock().await;
                                        let _ = w.send(WsMessage::Binary(abuf)).await;
                                    }
                                }
                            } else if let Some(ModulePayload::DatabaseQueryResult(res)) =
                                container.payload
                            {
                                // A `stream_schedule` poll result: forward it to
                                // the stream-control task, which owns the apply.
                                if res.query_id == "stream_schedule" {
                                    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(
                                        &res.result_blob,
                                    ) {
                                        let _ = schedule_tx.try_send(v);
                                    }
                                } else if res.query_id == "mod_execute" {
                                    match serde_json::from_slice::<serde_json::Value>(
                                        &res.result_blob,
                                    ) {
                                        Ok(payload) => {
                                            let client = mod_client_task.clone();
                                            let token = mod_token_task.lock().await.clone();
                                            let user_ids = kick_user_ids_task.clone();
                                            tokio::spawn(async move {
                                                execute_native_mod_action(
                                                    &client,
                                                    &token,
                                                    &payload,
                                                    &user_ids,
                                                )
                                                .await;
                                            });
                                        }
                                        Err(e) => warn!(
                                            "Kick mod_execute payload parse failed: {}",
                                            e
                                        ),
                                    }
                                }
                            } else if let Some(ModulePayload::Shutdown(_)) = container.payload {
                                info!("Engine requested shutdown — draining outbound queue");
                                drain_outbound_queue(&outbound_tx, SHUTDOWN_DRAIN_TIMEOUT)
                                    .await;
                                std::process::exit(0);
                            }
                        }
                    }
                    Ok(WsMessage::Close(_)) => {
                        info!("Engine closed connection");
                        break;
                    }
                    Err(e) => {
                        error!("Engine WebSocket error: {}", e);
                        break;
                    }
                    _ => {}
                }
            }

            // The engine connection dropped — reconnect with backoff instead of
            // leaving the platform loop pushing into a dead socket.
            info!("Engine disconnected — reconnecting...");
            let mut backoff = reconnect_base_secs;
            loop {
                tokio::time::sleep(Duration::from_secs(backoff as u64)).await;
                match CockatielClient::connect("config.json").await {
                    Ok(conn) => {
                        info!("Reconnected to engine");
                        let (w, r) = conn.stream.split();
                        *write_task.lock().await = w;
                        *identity_task.lock().await = EngineIdentity {
                            auth: conn.auth_token,
                            instance: conn.instance_uuid7,
                            module: conn.config.module_name,
                        };
                        // The engine forgets a session's commands when the
                        // socket drops — re-register on the fresh session.
                        register_commands(&write_task, &identity_task).await;
                        read = r;
                        break;
                    }
                    Err(e) => {
                        error!("Engine reconnect failed: {} — retrying in {}s", e, backoff);
                        backoff = (backoff * 2).min(reconnect_max_secs);
                    }
                }
            }
        }
    });

    // Set when Kick rejects the saved credentials (bad channel / failed
    // chatroom lookup); skips the saved-config fast paths so the module prompts
    // for fresh credentials via the prompt subwindow instead of looping.
    // Never set anymore: the old re-acquire-on-bad-channel spin loop was
    // replaced by the bounded t/i/r/e resolution below, so it stays false and
    // the saved-config fast path always runs.
    let force_prompt = false;

    // Linear setup phase: resolve config + channel once, then fall through to
    // the receive-only Pusher loop (never re-prompts in a spin loop).
    {
        let mut channel_name = env_channel.clone();
        let mut client_id = env_client_id.clone();
        let mut client_secret = env_client_secret.clone();
        let mut oauth_token = env_oauth.clone();
        // Clear the shared token so a stale one isn't used while re-acquiring.
        shared_token.lock().await.clear();

        // Non-interactive fast path: if a usable saved config exists, use it without
        // prompting (enables the TUI to supply credentials via file). channel +
        // client_id + client_secret is enough — the OAuth token is generated
        // automatically below from the client id/secret.
        if !force_prompt
            && channel_name.is_empty()
            && client_id.is_empty()
            && client_secret.is_empty()
            && oauth_token.is_empty()
        {
            if let Some(saved) = load_adapter_config() {
                let saved_channel = saved.channel_name.unwrap_or_default();
                let saved_cid = saved.client_id.unwrap_or_default();
                let saved_secret = saved.client_secret.unwrap_or_default();
                let saved_oauth = saved.oauth_token.unwrap_or_default();
                if !saved_channel.is_empty() && !saved_cid.is_empty() && !saved_secret.is_empty() {
                    info!(
                        "Using saved Kick configuration for channel '{}' (no prompt).",
                        saved_channel
                    );
                    channel_name = saved_channel;
                    client_id = saved_cid;
                    client_secret = saved_secret;
                    oauth_token = saved_oauth;
                }
            }
        }

        let saved_setup = if channel_name.is_empty() && !force_prompt {
            load_adapter_config().and_then(|s| s.channel_name.clone().map(|n| (s, n)))
        } else {
            None
        };
        if let Some((saved, saved_name)) = saved_setup {
            let confirm = prompt_for_input(
                &write_ws_cockatiel,
                &mut prompt_rx,
                &auth_token,
                &module_name,
                &instance_uuid,
                "Use your saved Kick setup?",
                &format!(
                    "Cockatiel found a saved Kick setup for {}.\n\n\
                     Press Enter to use it, or Esc to set it up again.",
                    saved_name
                ),
                "",
                PromptKind::Boolean,
                120,
            )
            .await;

            if confirm.is_some() {
                channel_name = saved_name;
                client_id = saved.client_id.unwrap_or_default();
                client_secret = saved.client_secret.unwrap_or_default();
                oauth_token = saved.oauth_token.unwrap_or_default();
            }
        }

        if channel_name.is_empty() {
            let input = prompt_for_input(
                &write_ws_cockatiel,
                &mut prompt_rx,
                &auth_token,
                &module_name,
                &instance_uuid,
                "Connect Cockatiel to your Kick channel",
                "Enter your Kick channel name.\n\n\
                 Where to find it:\n\
                 1. Open your Kick channel page in your browser.\n\
                 2. Look at the address bar: it looks like kick.com/your-name.\n\
                 3. Copy the part after kick.com/ and paste it here.\n\
                 4. Press Enter.\n\n\
                 Press Esc to skip for now.",
                "Your Kick channel name",
                PromptKind::String,
                adapter_config.prompt_timeout_secs,
            )
            .await;
            if let Some(val) = input {
                channel_name = val.trim().to_string();
            }

            let input = prompt_for_input_with_meta(
                &write_ws_cockatiel,
                &mut prompt_rx,
                &auth_token,
                &module_name,
                &instance_uuid,
                "Let Cockatiel reply in your Kick chat",
                "Kick needs a small app before Cockatiel can reply or help moderate.\n\n\
                 1. Open the Kick developer page using the link below and sign in.\n\
                 2. Click \"Create new\".\n\
                 3. Name it \"tielbot\" (or anything you like).\n\
                 4. Description: \"Stream chat helper for Cockatiel\".\n\
                 5. Return address: http://localhost\n\
                 6. Leave the optional event notifications off.\n\
                 7. Under permissions, turn on only what Cockatiel needs: read chat,\n\
                    send chat messages, and moderation if you want Cockatiel to moderate.\n\
                 8. Click Create, then copy the app code Kick shows (it calls this the Client ID) and paste it here.\n\n\
                 Press Enter to continue, or Esc to watch chat without replying.",
                "Opens the Kick developer page where you create the app.",
                "https://kick.com/settings/developer",
                "Kick app code",
                PromptKind::String,
                adapter_config.prompt_timeout_secs,
            )
            .await;
            if let Some(val) = input {
                client_id = val.trim().to_string();
            }

            if !client_id.is_empty() {
                let input = prompt_for_input(
                    &write_ws_cockatiel,
                    &mut prompt_rx,
                    &auth_token,
                    &module_name,
                    &instance_uuid,
                    "Kick app password",
                    "Copy the app password for the Kick app you just created and paste it here.\n\n\
                     Press Enter to save it, or Esc to skip for now.",
                    "Kick app password",
                    PromptKind::Credential,
                    adapter_config.prompt_timeout_secs,
                )
                .await;
                if let Some(val) = input {
                    client_secret = val.trim().to_string();
                }

                if !client_secret.is_empty() {
                    info!("Requesting automated OAuth token from Kick API...");
                    match fetch_app_access_token(&http_client, &client_id, &client_secret).await {
                        Ok(token) => {
                            info!("Successfully generated Kick OAuth Token automatically!");
                            oauth_token = token;
                        }
                        Err(e) => {
                            error!(
                                "Failed to generate OAuth token: {}. Continuing in read-only mode.",
                                e
                            );
                        }
                    }
                }
            }

            if !client_id.is_empty() && !client_secret.is_empty() {
            save_adapter_config(&channel_name, &client_id, &client_secret, &oauth_token);
            } else {
                info!("Kick app setup was skipped or cancelled — not saving blank app details.");
            }
        } else if oauth_token.is_empty() && !client_id.is_empty() && !client_secret.is_empty() {
            if let Ok(token) =
                fetch_app_access_token(&http_client, &client_id, &client_secret).await
            {
                oauth_token = token;
            }
        }
        // Publish the latest token so the outbound worker uses it for platform sends.
        *shared_token.lock().await = oauth_token.clone();

        info!(
            "Resolving Kick channel '{}' to chatroom ID...",
            channel_name
        );
        // Bounded resolution: on failure the operator explicitly picks how to
        // proceed (t/i/r/e). The loop NEVER breaks with chatroom_id 0 — the Pusher
        // subscribe would silently target `chatrooms.0.v2` and idle forever. Any
        // unresolvable outcome logs a clear error and retries with capped backoff.
        let mut setup_log = String::new();
        let mut resolve_backoff = adapter_config.chatroom_resolve_base_secs;
        let (chatroom_id, channel_id) = loop {
            match fetch_chatroom_id(&http_client, &channel_name).await {
                Ok((id, cid)) if id > 0 => {
                    info!(
                        "Successfully resolved chatroom ID: {} (channel ID: {})",
                        id, cid
                    );
                    break (id, cid);
                }
                Ok(_) => {
                    error!(
                    "Kick returned a zero/bogus chatroom ID for channel '{}' — treating as unresolved.",
                    channel_name
                );
                }
                Err(e) => {
                    error!("Failed to resolve Kick chatroom ID: {}", e);
                }
            }

            // Resolution failed for this channel name — ask the operator what to
            // do (t/i/r/e), or fall back to a backoff retry below.
            let subject = format!("Channel '{}' could not be resolved on Kick.", channel_name);
            let replacement = match prompt_tie_choice(
                &write_ws_cockatiel,
                &mut prompt_rx,
                &auth_token,
                &module_name,
                &instance_uuid,
                &subject,
                adapter_config.prompt_timeout_secs,
            )
            .await
            {
                Some(TieChoice::Retry) => {
                    // Re-resolve the same name (the failure may be transient).
                    continue;
                }
                Some(TieChoice::Ignore) | Some(TieChoice::Stop) => {
                    setup_log.push_str(&format!(
                        "channel '{}' invalid — ignored; stopping the retry loop\n",
                        channel_name
                    ));
                    break (0, 0);
                }
                Some(TieChoice::Remove) => {
                    setup_log.push_str(&format!("channel '{}' invalid — removed\n", channel_name));
                    prompt_for_input(
                        &write_ws_cockatiel,
                        &mut prompt_rx,
                        &auth_token,
                        &module_name,
                        &instance_uuid,
                        "Change your Kick channel",
                        "Enter another Kick channel name.\n\n\
                         Press Esc to stop for now.",
                        "Kick channel name",
                        PromptKind::String,
                        adapter_config.prompt_timeout_secs,
                    )
                    .await
                }
                Some(TieChoice::Edit) => {
                    prompt_for_input(
                        &write_ws_cockatiel,
                        &mut prompt_rx,
                        &auth_token,
                        &module_name,
                        &instance_uuid,
                        "Correct your Kick channel",
                        "Enter the corrected Kick channel name.\n\n\
                         Press Esc to stop for now.",
                        "Kick channel name",
                        PromptKind::String,
                        adapter_config.prompt_timeout_secs,
                    )
                    .await
                }
                None => {
                    setup_log.push_str(&format!(
                        "channel '{}' invalid — skipped (cancelled); stopping the retry loop\n",
                        channel_name
                    ));
                    break (0, 0);
                }
            };

            if let Some(t) = replacement {
                let t = t.trim().to_string();
                if !t.is_empty() {
                    channel_name = t;
                    resolve_backoff = adapter_config.chatroom_resolve_base_secs;
                    continue;
                }
            }

            // Never proceed with chatroom_id 0. Log a clear error and retry the
            // resolution with capped backoff (the module self-heals when Kick's
            // API recovers instead of silently subscribing to chatroom 0).
            error!(
            "Kick channel '{}' could not be resolved — NOT subscribing to chatroom 0. Retrying resolution in {}s.",
            channel_name, resolve_backoff
        );
            setup_log.push_str(&format!(
                "channel '{}' unresolved — retrying resolution in {}s\n",
                channel_name, resolve_backoff
            ));
            tokio::time::sleep(Duration::from_secs(resolve_backoff as u64)).await;
            resolve_backoff = (resolve_backoff * 2).min(adapter_config.chatroom_resolve_max_secs);
        };

        if chatroom_id == 0 {
            warn!(
                "Kick chat is not connected — setup was cancelled or the channel was ignored. \
                 Cockatiel will stay idle instead of asking again; restart the module to try later."
            );
            loop {
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
        }
        // The v2 channel id is the broadcaster's numeric user id on Kick.
        {
            let mut map = kick_user_ids.lock().await;
            remember_kick_user(&mut map, &channel_name, channel_id);
        }

        // Kick Kicks/subs arrive only via webhooks: start the listener (and the
        // best-effort event subscription) now that the engine connection, identity
        // and resolved channel name are all available. Chat keeps using Centrifugo.
        if adapter_config.webhook_enabled {
            let mut webhook_cfg = adapter_config.clone();
            webhook_cfg.channel_name = Some(channel_name.clone());
            spawn_webhook_tasks(
                Arc::new(webhook_cfg),
                http_client.clone(),
                write_ws_cockatiel.clone(),
                identity.clone(),
            );
        }

        // Stream-live monitor: polls Kick's channel API and emits a `[stream-start]`
        // event (broadcast to the TUI + persisted to the timeline) the moment the
        // configured channel goes live. Only runs when a usable channel and real
        // credentials exist.
        if !channel_name.is_empty() && (!client_secret.is_empty() || !oauth_token.is_empty()) {
            spawn_stream_monitor(
                http_client.clone(),
                channel_name.clone(),
                adapter_config.stream_poll_interval_secs,
                write_ws_cockatiel.clone(),
                identity.clone(),
            );

            // Stream manager: apply the operator's title to the Kick channel. Kick
            // has no schedule/thumbnail API, so only the title is applied.
            tokio::spawn(kick_stream_control_task(
                shared_token.clone(),
                adapter_config.stream_poll_interval_secs,
                http_client.clone(),
                write_ws_cockatiel.clone(),
                identity.clone(),
                schedule_rx,
            ));
        }

        // Surface the setup summary to the operator (the accumulated log).
        if !setup_log.trim().is_empty() {
            let log = ContainerForEngine {
                version: 3,
                auth_token: auth_token.clone(),
                module_name: module_name.clone(),
                module_instance_uuid7: instance_uuid.clone(),
                payload: Some(EnginePayload::Log(cockatiel_client::proto::Log {
                    log: format!("[kick-adapter] setup:\n{}", setup_log.trim_end()),
                    blob: vec![],
                })),
            };
            let mut lbuf = Vec::new();
            if log.encode(&mut lbuf).is_ok() {
                let _ = write_ws_cockatiel
                    .lock()
                    .await
                    .send(WsMessage::Binary(lbuf))
                    .await;
            }
        }

        // Consecutive connect/read failures, for exponential reconnect backoff.
        let mut consecutive_failures: u32 = 0;
        let realtime_base_url = adapter_config.realtime_base_url.clone();
        let realtime_ping_secs = adapter_config.pusher_ping_interval_secs as u64;

        // Realtime read loop (Centrifugo). Each iteration negotiates a fresh
        // client id / WS URL / token, accepts the chatroom, subscribes, and reads
        // until the socket drops; failures feed the exponential backoff below.
        loop {
            if let Err(err) = run_centrifugo_session(
                &http_client,
                &realtime_base_url,
                &channel_name,
                channel_id,
                chatroom_id,
                realtime_ping_secs,
                &write_ws_cockatiel,
                &identity,
                &shared_token,
                &kick_user_ids,
                &mut consecutive_failures,
            )
            .await
            {
                error!("Kick realtime session ended: {}", err);
            }

            consecutive_failures = consecutive_failures.saturating_add(1);
            // Exponential backoff so a persistent rejection (e.g. Kick changing its
            // realtime config) does not hammer the endpoint every few seconds.
            let backoff_secs = (adapter_config.pusher_reconnect_delay_secs as u64)
                .saturating_mul(1u64 << consecutive_failures.saturating_sub(1).min(6))
                .min(60);
            if consecutive_failures > 1 {
                warn!(
                    "Kick realtime reconnect attempt {} — backing off {}s.",
                    consecutive_failures, backoff_secs
                );
            }
            tokio::time::sleep(tokio::time::Duration::from_secs(backoff_secs)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn drain_marker_waits_for_queued_messages_in_fifo_order() {
        let (tx, mut rx) = mpsc::channel::<OutboundMessage>(8);
        tx.try_send(OutboundMessage::Send("one".into())).unwrap();
        tx.try_send(OutboundMessage::Send("two".into())).unwrap();

        let received = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let received_worker = received.clone();
        let worker = tokio::spawn(async move {
            while let Some(item) = rx.recv().await {
                match item {
                    OutboundMessage::Send(msg) => received_worker.lock().await.push(msg),
                    OutboundMessage::Drain(ack) => {
                        let _ = ack.send(());
                        break;
                    }
                }
            }
        });

        drain_outbound_queue(&tx, Duration::from_secs(2)).await;
        worker.await.unwrap();
        assert_eq!(*received.lock().await, vec!["one".to_string(), "two".to_string()]);
    }

    #[test]
    fn ban_parses_target_and_reason() {
        let (qid, p) = build_mod_query("ban", "@user being awful", "mod", "chan-1", 300).unwrap();
        assert_eq!(qid, "mod_ban");
        assert_eq!(p["handle"], "user");
        assert_eq!(p["reason"], "being awful");
        assert_eq!(p["actor"]["handle"], "mod");
    }

    #[test]
    fn timeout_parses_duration_and_reason() {
        let (qid, p) =
            build_mod_query("timeout", "@user 600 spamming", "mod", "chan-1", 300).unwrap();
        assert_eq!(qid, "mod_timeout");
        assert_eq!(p["duration_secs"], 600);
        assert_eq!(p["reason"], "spamming");
    }

    #[test]
    fn unrouted_command_is_none() {
        assert!(build_mod_query("!help", "", "mod", "chan-1", 300).is_none());
    }

    #[test]
    fn kick_parses_target_and_reason() {
        let (qid, p) = build_mod_query("kick", "@user goodbye", "mod", "chan-1", 300).unwrap();
        assert_eq!(qid, "mod_kick");
        assert_eq!(p["handle"], "user");
        assert_eq!(p["reason"], "goodbye");
        assert_eq!(p["actor"]["handle"], "mod");
    }

    #[test]
    fn unban_and_untimeout_parse_target_and_optional_reason() {
        let (qid, p) = build_mod_query("unban", "@user appeal accepted", "mod", "c", 300).unwrap();
        assert_eq!(qid, "mod_unban");
        assert_eq!(p["platform"], "kick");
        assert_eq!(p["handle"], "user");
        assert_eq!(p["reason"], "appeal accepted");
        assert_eq!(p["channel_id"], "c");
        assert_eq!(p["actor"]["handle"], "mod");

        let (qid, p) = build_mod_query("untimeout", "@user", "mod", "c", 300).unwrap();
        assert_eq!(qid, "mod_untimeout");
        assert_eq!(p["handle"], "user");
        assert_eq!(p["reason"], "");
    }

    #[test]
    fn kick_timeout_minutes_rounds_up_and_clamps() {
        assert_eq!(kick_timeout_minutes(0), 1);
        assert_eq!(kick_timeout_minutes(-5), 1);
        assert_eq!(kick_timeout_minutes(1), 1);
        assert_eq!(kick_timeout_minutes(60), 1);
        assert_eq!(kick_timeout_minutes(61), 2);
        assert_eq!(kick_timeout_minutes(600), 10);
        assert_eq!(kick_timeout_minutes(10080 * 60), 10080);
        assert_eq!(kick_timeout_minutes(i64::MAX), 10080);
    }

    #[test]
    fn kick_ban_body_omits_duration_for_permanent_and_truncates_reason() {
        let long_reason = "x".repeat(150);
        let body = build_kick_ban_body(10, 20, &long_reason, None);
        assert_eq!(body["broadcaster_user_id"], 10);
        assert_eq!(body["user_id"], 20);
        assert_eq!(body["reason"].as_str().unwrap().chars().count(), 100);
        assert!(body.get("duration").is_none());

        let timed = build_kick_ban_body(10, 20, "", Some(15));
        assert_eq!(timed["duration"], 15);
        assert!(timed.get("reason").is_none());

        let clamped = build_kick_ban_body(10, 20, "r", Some(99999));
        assert_eq!(clamped["duration"], 10080);
    }

    #[test]
    fn kick_unban_body_has_ids() {
        let body = build_kick_unban_body(11, 22);
        assert_eq!(body["broadcaster_user_id"], 11);
        assert_eq!(body["user_id"], 22);
    }

    #[test]
    fn kick_user_map_remembers_sender_and_resolves_case_insensitively() {
        let mut map = HashMap::new();
        let raw = json!({"sender": {"id": 925120, "username": "Wubbers", "slug": "wubbers"}});
        remember_kick_sender(&mut map, &raw, "Wubbers");
        remember_kick_user(&mut map, "@Streamer", 42);
        assert_eq!(resolve_kick_user_id(&map, "@wubbers"), Some(925120));
        assert_eq!(resolve_kick_user_id(&map, "WUBBERS"), Some(925120));
        assert_eq!(resolve_kick_user_id(&map, "streamer"), Some(42));
        assert_eq!(resolve_kick_user_id(&map, "unknown"), None);
        assert_eq!(resolve_kick_broadcaster_id("42", &map), Some(42));
        assert_eq!(resolve_kick_broadcaster_id("streamer", &map), Some(42));
    }

    #[test]
    fn tie_choice_parses_all_options() {
        assert_eq!(parse_tie_choice("1"), Some(TieChoice::Retry));
        assert_eq!(parse_tie_choice("2"), Some(TieChoice::Ignore));
        assert_eq!(parse_tie_choice("3"), Some(TieChoice::Remove));
        assert_eq!(parse_tie_choice("4"), Some(TieChoice::Stop));
        assert_eq!(parse_tie_choice("t"), Some(TieChoice::Retry));
        assert_eq!(parse_tie_choice("try"), Some(TieChoice::Retry));
        assert_eq!(parse_tie_choice("retry"), Some(TieChoice::Retry));
        assert_eq!(parse_tie_choice("try again"), Some(TieChoice::Retry));
        assert_eq!(parse_tie_choice("i"), Some(TieChoice::Ignore));
        assert_eq!(parse_tie_choice("IGNORE"), Some(TieChoice::Ignore));
        assert_eq!(parse_tie_choice("r"), Some(TieChoice::Remove));
        assert_eq!(parse_tie_choice("remove"), Some(TieChoice::Remove));
        assert_eq!(parse_tie_choice("e"), Some(TieChoice::Edit));
        assert_eq!(parse_tie_choice("EDIT"), Some(TieChoice::Edit));
        assert_eq!(parse_tie_choice("x"), None);
        assert_eq!(parse_tie_choice(""), None);
        assert_eq!(parse_tie_choice("  edit  "), Some(TieChoice::Edit));
    }

    #[test]
    fn stream_start_message_formats_exact_message() {
        let msg = stream_start_message("vulbyte", "2026-09-24T10:00:00.000Z", "Coffee & Code");
        assert_eq!(
            msg,
            "[stream-start] kick: channel 'vulbyte' went live at 2026-09-24T10:00:00.000Z — title: \"Coffee & Code\""
        );
    }

    #[test]
    fn stream_start_message_defaults_title_to_empty() {
        let msg = stream_start_message("vulbyte", "2026-09-24T10:00:00.000Z", "");
        assert!(msg.ends_with("— title: \"\""));
    }

    #[test]
    fn stream_end_message_formats_exact_message() {
        assert_eq!(
            stream_end_message("vulbyte", "2026-09-24T12:00:00Z"),
            "[stream-end] kick: channel 'vulbyte' went offline at 2026-09-24T12:00:00Z"
        );
    }

    #[tokio::test]
    async fn kick_stream_control_handles_empty_token_and_title_only() {
        let client = reqwest::Client::new();
        // No token → a clear error (nothing is sent).
        let err = apply_kick_stream_control(&client, "", &json!({ "title": "x" }))
            .await
            .unwrap_err();
        assert!(err.contains("no Kick token"), "got: {err}");

        // A schedule with no title → Kick has no schedule API; reported, not sent.
        let msg = apply_kick_stream_control(
            &client,
            "tok",
            &json!({ "scheduled_start_ms": 1_700_000_000_000i64 }),
        )
        .await
        .unwrap();
        assert!(msg.contains("title only"), "got: {msg}");

        // Nothing set → nothing to apply.
        let msg = apply_kick_stream_control(&client, "tok", &json!({}))
            .await
            .unwrap();
        assert_eq!(msg, "nothing to apply");
    }

    #[test]
    fn should_emit_only_on_offline_to_online_transition() {
        assert!(should_emit_stream_start(false, true));
        assert!(!should_emit_stream_start(true, true));
        assert!(!should_emit_stream_start(false, false));
        assert!(!should_emit_stream_start(true, false));
    }

    #[test]
    fn civil_from_days_matches_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
        assert_eq!(civil_from_days(20_332), (2025, 9, 1));
    }

    #[test]
    fn now_utc_iso8601_is_iso_format() {
        let s = now_utc_iso8601();
        assert_eq!(s.len(), 20, "expected YYYY-MM-DDTHH:MM:SSZ");
        assert!(s.ends_with('Z'));
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[7..8], "-");
        assert_eq!(&s[10..11], "T");
        assert_eq!(&s[13..14], ":");
        assert_eq!(&s[16..17], ":");
    }

    #[test]
    fn ensure_env_file_creates_and_merges_placeholders() {
        let dir = std::env::temp_dir().join(format!("kick_env_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".env");
        let _ = std::fs::remove_file(&path);

        // Missing file: created with every expected key as an EMPTY placeholder.
        ensure_env_file_at(&path);
        let created = std::fs::read_to_string(&path).unwrap();
        for key in ENV_KEYS {
            assert!(
                created.lines().any(|l| l == format!("{}=", key)),
                "{} missing",
                key
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, ".env must be owner-only");
        }

        // Existing non-empty values preserved; missing keys appended once.
        let first = format!("{}=", ENV_KEYS[0]);
        std::fs::write(&path, format!("{}{}\nSOME_OTHER=keep\n", first, "abc")).unwrap();
        ensure_env_file_at(&path);
        let merged = std::fs::read_to_string(&path).unwrap();
        assert!(
            merged.contains(&format!("{}{}", first, "abc")),
            "existing value overwritten"
        );
        assert!(merged.contains("SOME_OTHER=keep"), "unrelated key dropped");
        assert_eq!(
            merged.matches(&first).count(),
            1,
            "existing key line duplicated"
        );
        for key in ENV_KEYS {
            assert!(
                merged.lines().any(|l| l.starts_with(&format!("{}=", key))),
                "{} missing after merge",
                key
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn realtime_client_body_declares_centrifugo_capability() {
        let body = realtime_client_body("abc");
        assert_eq!(body["client"]["id"], "abc");
        assert_eq!(body["client"]["type"], "web");
        let providers = body["capabilities"]["accepted_providers"]
            .as_array()
            .unwrap();
        assert!(providers.iter().any(|p| p["provider"] == "centrifugo"));
        assert!(providers.iter().any(|p| p["provider"] == "pusher"));
    }

    #[test]
    fn extract_chat_from_inline_push_object() {
        let push = json!({
            "channel": "chatrooms.1523135.v2",
            "pub": { "data": {
                "content": "hello world",
                "sender": { "username": "alice", "slug": "alice-slug" }
            }, "offset": 7 }
        });
        let (sender, content, raw) = extract_chat_from_push(&push).unwrap();
        assert_eq!(sender, "alice");
        assert_eq!(content, "hello world");
        assert_eq!(raw["content"], "hello world");
    }

    #[test]
    fn extract_chat_from_json_encoded_string_push() {
        let inner = json!({
            "content": "encoded",
            "sender": { "slug": "bob-slug" }
        });
        let push = json!({
            "channel": "chatroom_1523135",
            "pub": { "data": inner.to_string() }
        });
        let (sender, content, _) = extract_chat_from_push(&push).unwrap();
        assert_eq!(sender, "bob-slug");
        assert_eq!(content, "encoded");
    }

    #[test]
    fn extract_chat_sender_falls_back_to_top_level_username() {
        let push = json!({
            "pub": { "data": { "content": "hi", "username": "carol" } }
        });
        let (sender, content, _) = extract_chat_from_push(&push).unwrap();
        assert_eq!(sender, "carol");
        assert_eq!(content, "hi");
    }

    #[test]
    fn extract_chat_ignores_pushes_without_content() {
        let push = json!({ "pub": { "data": { "sender": { "username": "x" } } } });
        assert!(extract_chat_from_push(&push).is_none());
        assert!(extract_chat_from_push(&json!({ "pub": {} })).is_none());
        assert!(extract_chat_from_push(&json!({})).is_none());
    }

    #[test]
    fn expands_single_emote() {
        assert_eq!(
            expand_kick_emotes("[emote:37226:catJAM]"),
            "https://files.kick.com/emotes/37226/fullsize"
        );
    }

    #[test]
    fn expands_multiple_emotes() {
        assert_eq!(
            expand_kick_emotes("[emote:1:a][emote:2:b]"),
            "https://files.kick.com/emotes/1/fullsizehttps://files.kick.com/emotes/2/fullsize"
        );
    }

    #[test]
    fn expands_emote_at_start_and_end() {
        assert_eq!(
            expand_kick_emotes("[emote:1:a] hi [emote:2:b]"),
            "https://files.kick.com/emotes/1/fullsize hi https://files.kick.com/emotes/2/fullsize"
        );
    }

    #[test]
    fn leaves_surrounding_text_and_unicode_unchanged() {
        assert_eq!(
            expand_kick_emotes("héllo [emote:9:wave] 世界"),
            "héllo https://files.kick.com/emotes/9/fullsize 世界"
        );
        assert_eq!(expand_kick_emotes("plain unicode 🦜"), "plain unicode 🦜");
    }

    #[test]
    fn leaves_malformed_emote_tokens_unchanged() {
        for token in [
            "[emote:abc:x]",
            "[emote::x]",
            "[emote:1:]",
            "[emote:1:x",
            "[emote1:x]",
        ] {
            assert_eq!(expand_kick_emotes(token), token);
        }
    }

    #[test]
    fn default_realtime_base_url_is_kick_web() {
        assert_eq!(default_realtime_base_url(), "https://web.kick.com");
        assert_eq!(
            KickAdapterConfig::default().realtime_base_url,
            "https://web.kick.com"
        );
    }

    /// The exact Centrifugo push shape captured live from Kick (2026-10-22):
    /// `pub.data` is an envelope `{event, data:"<json string>"}` and the chat
    /// message lives in the nested `data` string.
    #[test]
    fn extracts_live_centrifugo_push() {
        let inner = r#"{"id":"23cd27de-db82","chatroom_id":668,"content":"oh man he was at the light","type":"message","sender":{"id":925120,"username":"Wubbers","slug":"wubbers"}}"#;
        let frame = json!({
            "push": {
                "channel": "chatrooms.668.v2",
                "pub": {
                    "data": { "event": "App\\Events\\ChatMessageEvent", "data": inner },
                    "offset": 42
                }
            }
        });
        // The caller extracts the `push` object from the frame first.
        let push = frame.get("push").unwrap();
        let (sender, content, _) = extract_chat_from_push(push).unwrap();
        assert_eq!(sender, "Wubbers");
        assert_eq!(content, "oh man he was at the light");
    }

    fn webhook_test_config() -> KickAdapterConfig {
        KickAdapterConfig {
            channel_name: Some("fallback-channel".to_string()),
            ..KickAdapterConfig::default()
        }
    }

    #[test]
    fn kicks_gifted_converts_amount_and_uses_channel_slug() {
        let body = json!({
            "broadcaster": {"username": "streamer", "channel_slug": "streamer-slug"},
            "sender": {"username": "alice"},
            "gift": {
                "amount": 500,
                "name": "100",
                "type": "kick",
                "tier": "1",
                "message": "great stream",
                "pinned_time_seconds": 600
            },
            "created_at": "2026-10-26T00:00:00Z"
        });
        let event = parse_kick_event(
            "kicks.gifted",
            body.to_string().as_bytes(),
            &webhook_test_config(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(event.user, "alice");
        assert_eq!(event.channel_id, "streamer-slug");
        assert_eq!(event.kind, "kick");
        assert_eq!(event.amount_micros, 500 * 10_900);
        assert_eq!(event.display, "500 Kicks");
        assert_eq!(event.message, "great stream");
        assert_eq!(event.raw_message, "500 Kicks");
    }

    #[test]
    fn kicks_gifted_empty_sender_is_anonymous() {
        let body = json!({
            "broadcaster": {"channel_slug": "streamer"},
            "sender": {"username": ""},
            "gift": {"amount": 100, "message": ""}
        });
        let event = parse_kick_event(
            "kicks.gifted",
            body.to_string().as_bytes(),
            &webhook_test_config(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(event.user, "Anonymous");
    }

    #[test]
    fn subscription_uses_duration_months() {
        let body = json!({
            "broadcaster": {"username": "streamer", "channel_slug": "slug"},
            "subscriber": {"username": "bob"},
            "duration": 3,
            "created_at": "2026-10-26T00:00:00Z"
        });
        let event = parse_kick_event(
            "channel.subscription.new",
            body.to_string().as_bytes(),
            &webhook_test_config(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(event.user, "bob");
        assert_eq!(event.kind, "sub");
        assert_eq!(event.amount_micros, 3 * 4_990_000);
        assert_eq!(event.display, "Kick sub (3 months)");
        assert_eq!(event.channel_id, "slug");
    }

    #[test]
    fn subscription_renewal_zero_duration_is_one_month() {
        let body = json!({
            "broadcaster": {"channel_slug": "slug"},
            "subscriber": {"username": "bob"},
            "duration": 0
        });
        let event = parse_kick_event(
            "channel.subscription.renewal",
            body.to_string().as_bytes(),
            &webhook_test_config(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(event.amount_micros, 4_990_000);
        assert_eq!(event.display, "Kick sub (1 months)");
    }

    #[test]
    fn subscription_gifts_counts_giftees() {
        let body = json!({
            "broadcaster": {"channel_slug": "slug"},
            "gifter": {"username": "carol"},
            "giftees": [{"username": "a"}, {"username": "b"}],
            "created_at": "2026-10-26T00:00:00Z"
        });
        let event = parse_kick_event(
            "channel.subscription.gifts",
            body.to_string().as_bytes(),
            &webhook_test_config(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(event.user, "carol");
        assert_eq!(event.kind, "gift");
        assert_eq!(event.amount_micros, 2 * 4_990_000);
        assert_eq!(event.display, "2 gifted sub(s)");
        assert_eq!(event.channel_id, "slug");
    }

    #[test]
    fn empty_giftees_counts_as_one_and_falls_back_channel() {
        let body = json!({
            "broadcaster": {"channel_slug": ""},
            "gifter": {"username": "carol"},
            "giftees": []
        });
        let event = parse_kick_event(
            "channel.subscription.gifts",
            body.to_string().as_bytes(),
            &webhook_test_config(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(event.amount_micros, 4_990_000);
        assert_eq!(event.display, "1 gifted sub(s)");
        assert_eq!(event.channel_id, "fallback-channel");
    }

    #[test]
    fn unknown_event_is_ignored() {
        let result = parse_kick_event(
            "channel.followed",
            br#"{"foo":"bar"}"#,
            &webhook_test_config(),
        )
        .unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn donation_json_matches_engine_contract() {
        let event = DonationEvent {
            user: "alice".to_string(),
            channel_id: "slug".to_string(),
            kind: "kick".to_string(),
            amount_micros: 5_450_000,
            display: "500 Kicks".to_string(),
            message: "hi".to_string(),
            raw_message: "500 Kicks".to_string(),
        };
        let value: serde_json::Value =
            serde_json::from_slice(&donation_json_bytes(&event)).unwrap();
        assert_eq!(value["donation"]["kind"], "kick");
        assert_eq!(value["donation"]["amount_micros"], 5_450_000);
        assert_eq!(value["donation"]["currency"], "USD");
        assert_eq!(value["donation"]["display"], "500 Kicks");
        assert_eq!(value["donation"]["message"], "hi");
    }

    #[test]
    fn http_parser_accepts_post_with_headers_and_body() {
        let raw = b"POST /kick/webhook HTTP/1.1\r\n\
                    Host: localhost\r\n\
                    Kick-Event-Message-Id: 01J\r\n\
                    Content-Length: 5\r\n\
                    \r\nhello";
        let request = match parse_http_request(raw, 1024).unwrap() {
            HttpParseOutcome::Complete(request) => request,
            HttpParseOutcome::Incomplete => panic!("request should be complete"),
        };
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/kick/webhook");
        assert_eq!(
            request.headers.get("kick-event-message-id"),
            Some(&"01J".to_string())
        );
        assert_eq!(request.body, b"hello");
    }

    #[test]
    fn http_parser_waits_for_full_body() {
        let raw = b"POST /kick/webhook HTTP/1.1\r\nContent-Length: 5\r\n\r\nhel";
        assert_eq!(
            parse_http_request(raw, 1024).unwrap(),
            HttpParseOutcome::Incomplete
        );
    }

    #[test]
    fn http_parser_rejects_oversized_and_malformed_requests() {
        let oversized = b"POST /kick/webhook HTTP/1.1\r\nContent-Length: 200\r\n\r\n";
        assert_eq!(
            parse_http_request(oversized, 100),
            Err(HttpParseError::PayloadTooLarge)
        );
        assert_eq!(
            parse_http_request(b"not a request\r\n\r\n", 100),
            Err(HttpParseError::BadRequest)
        );
    }

    #[test]
    fn signature_verification_accepts_valid_and_rejects_tampered() {
        use base64::Engine as _;
        use rand::rngs::OsRng;
        use rsa::RsaPrivateKey;

        let mut rng = OsRng;
        let private = RsaPrivateKey::new(&mut rng, 1024).unwrap();
        let public = RsaPublicKey::from(&private);
        let message_id = "01JABCDEF";
        let timestamp = "2026-10-26T00:00:00Z";
        let body = br#"{"gift":{"amount":500}}"#;

        let mut signed = Vec::new();
        signed.extend_from_slice(message_id.as_bytes());
        signed.push(b'.');
        signed.extend_from_slice(timestamp.as_bytes());
        signed.push(b'.');
        signed.extend_from_slice(body);
        let digest = Sha256::digest(&signed);
        let signature = private
            .sign(Pkcs1v15Sign::new::<Sha256>(), &digest)
            .unwrap();

        assert!(verify_signature_with_key(
            &public, message_id, timestamp, body, &signature
        ));
        assert!(!verify_signature_with_key(
            &public,
            message_id,
            timestamp,
            br#"{"gift":{"amount":501}}"#,
            &signature
        ));

        let encoded = base64::engine::general_purpose::STANDARD.encode(&signature);
        assert!(base64::engine::general_purpose::STANDARD
            .decode(&encoded)
            .is_ok());
        // Malformed base64 cannot form a signature.
        assert!(base64::engine::general_purpose::STANDARD
            .decode("not-valid-!!!")
            .is_err());
    }

    #[test]
    fn idempotency_dedupes_and_stays_bounded() {
        let mut cache = IdempotencyCache::new(2);
        assert!(!cache.contains("a"));
        cache.insert("a");
        assert!(cache.contains("a"));
        cache.insert("b");
        cache.insert("c");
        assert_eq!(cache.order.len(), 2);
        assert_eq!(cache.seen.len(), 2);
        // "a" was evicted, so it is new again after enough unique ids.
        assert!(!cache.contains("a"));
        cache.insert("a");
        assert_eq!(cache.order.len(), 2);
    }
}
