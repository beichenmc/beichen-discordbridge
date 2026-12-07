#![forbid(unsafe_code)]
//! `discordbridge-core` — Pure-Rust Discord webhook payload builder, mention sanitizer,
//! inbound polling parser, rate-limit header parser, and account-link store for
//! `beichen-discordbridge`.

use std::collections::BTreeMap;
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Default `plugins/discordbridge/config.yml`.
pub const DEFAULT_CONFIG: &str = r#"# beichen-discordbridge configuration
# Never commit real tokens or webhook URLs to version control.
webhook-url: ""
bot-token: ""
channel-id: ""

# Custom avatar URL template ({uuid}, {uuid_nodash}, {player})
avatar-url-template: "https://mc-heads.net/avatar/{uuid_nodash}/128"
server-webhook-name: "Server"

# Outbound Minecraft -> Discord relay toggles
relay:
  chat: true
  join: true
  quit: true
  death: true
  advancement: true
  server-start-stop: true

# Optional Discord -> Minecraft polling bridge (requires bot-token + channel-id)
polling:
  enabled: false
  interval-seconds: 4
  ignore-bots: true
  minecraft-format: "<blue>[Discord]</blue> <white>{author}</white><gray>:</gray> <white>{message}</white>"

# Account linking (/discord link)
linking:
  code-expiry-seconds: 300
  invite-url: ""

messages:
  server-start: "Server is now online."
  server-stop: "Server is shutting down."
  join: "**{player}** joined the server."
  quit: "**{player}** left the server."
  death: "{message}"
  advancement: "**{player}** earned advancement **{advancement}**!"
"#;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct RelayConfig {
    pub chat: bool,
    pub join: bool,
    pub quit: bool,
    pub death: bool,
    pub advancement: bool,
    pub server_start_stop: bool,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            chat: true,
            join: true,
            quit: true,
            death: true,
            advancement: true,
            server_start_stop: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct PollingConfig {
    pub enabled: bool,
    pub interval_seconds: u32,
    pub ignore_bots: bool,
    pub minecraft_format: String,
}

impl Default for PollingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_seconds: 4,
            ignore_bots: true,
            minecraft_format:
                "<blue>[Discord]</blue> <white>{author}</white><gray>:</gray> <white>{message}</white>"
                    .to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct LinkingConfig {
    pub code_expiry_seconds: u32,
    pub invite_url: String,
}

impl Default for LinkingConfig {
    fn default() -> Self {
        Self {
            code_expiry_seconds: 300,
            invite_url: String::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MessagesConfig {
    pub server_start: String,
    pub server_stop: String,
    pub join: String,
    pub quit: String,
    pub death: String,
    pub advancement: String,
}

impl Default for MessagesConfig {
    fn default() -> Self {
        Self {
            server_start: "Server is now online.".to_string(),
            server_stop: "Server is shutting down.".to_string(),
            join: "**{player}** joined the server.".to_string(),
            quit: "**{player}** left the server.".to_string(),
            death: "{message}".to_string(),
            advancement: "**{player}** earned advancement **{advancement}**!".to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct BridgeConfig {
    pub webhook_url: String,
    pub bot_token: String,
    pub channel_id: String,
    pub avatar_url_template: String,
    pub server_webhook_name: String,
    pub relay: RelayConfig,
    pub polling: PollingConfig,
    pub linking: LinkingConfig,
    pub messages: MessagesConfig,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        Self {
            webhook_url: String::new(),
            bot_token: String::new(),
            channel_id: String::new(),
            avatar_url_template: "https://mc-heads.net/avatar/{uuid_nodash}/128".to_string(),
            server_webhook_name: "Server".to_string(),
            relay: RelayConfig::default(),
            polling: PollingConfig::default(),
            linking: LinkingConfig::default(),
            messages: MessagesConfig::default(),
        }
    }
}

impl BridgeConfig {
    pub fn from_yaml(raw: &str) -> Result<Self, serde_yaml::Error> {
        serde_yaml::from_str(raw)
    }

    pub fn builtin_default() -> Self {
        Self::from_yaml(DEFAULT_CONFIG).unwrap_or_default()
    }

    pub fn has_webhook(&self) -> bool {
        let u = self.webhook_url.trim();
        u.starts_with("https://") || u.starts_with("http://")
    }

    pub fn polling_active(&self) -> bool {
        self.polling.enabled
            && !self.bot_token.trim().is_empty()
            && !self.channel_id.trim().is_empty()
    }

    pub fn poll_interval_ticks(&self) -> u32 {
        self.polling.interval_seconds.max(2) * 20
    }
}

/// Sanitize Minecraft chat/display text before sending to Discord:
/// - Neutralizes `@everyone` and `@here` with a zero-width space.
/// - Strips Discord role mentions (`<@&123>`) and user mentions (`<@123>`, `<@!123>`).
/// - Truncates to Discord's 2,000-character limit.
pub fn sanitize_discord_mentions(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        // Check `<@` mention tags: `<@&digits>`, `<@!digits>`, `<@digits>`
        if chars[i] == '<' && i + 1 < chars.len() && chars[i + 1] == '@' {
            let mut j = i + 2;
            let is_role = j < chars.len() && chars[j] == '&';
            if j < chars.len() && (chars[j] == '&' || chars[j] == '!') {
                j += 1;
            }
            let digits_start = j;
            while j < chars.len() && chars[j].is_ascii_digit() {
                j += 1;
            }
            if j > digits_start && j < chars.len() && chars[j] == '>' {
                if is_role {
                    out.push_str("@\u{200B}role");
                } else {
                    out.push_str("@\u{200B}user");
                }
                i = j + 1;
                continue;
            }
        }

        // Check `@everyone` / `@here` case-insensitively
        if chars[i] == '@' {
            let rest: String = chars[i + 1..].iter().take(8).collect();
            let lower = rest.to_ascii_lowercase();
            if lower.starts_with("everyone") {
                out.push_str("@\u{200B}");
                out.push_str(&chars[i + 1..i + 9].iter().collect::<String>());
                i += 9;
                continue;
            }
            if lower.starts_with("here") {
                out.push_str("@\u{200B}");
                out.push_str(&chars[i + 1..i + 5].iter().collect::<String>());
                i += 5;
                continue;
            }
        }

        out.push(chars[i]);
        i += 1;
    }

    if out.chars().count() > 2000 {
        out.chars().take(2000).collect()
    } else {
        out
    }
}

/// Escape MiniMessage tag delimiters in untrusted Discord user text so Discord users cannot
/// inject formatting tags into Minecraft chat.
pub fn escape_minimessage(input: &str) -> String {
    input.replace('<', "\\<")
}

/// Format avatar URL from template with `{uuid}`, `{uuid_nodash}`, and `{player}`.
pub fn format_avatar_url(template: &str, uuid: &str, player_name: &str) -> Option<String> {
    let trimmed = template.trim();
    if trimmed.is_empty() {
        return None;
    }
    let nodash = uuid.replace('-', "");
    Some(
        trimmed
            .replace("{uuid}", uuid)
            .replace("{uuid_nodash}", &nodash)
            .replace("{player}", player_name),
    )
}

/// Build a Discord Webhook JSON payload for a player chat message.
/// Always includes `"allowed_mentions": {"parse": []}` as defense-in-depth.
pub fn build_chat_webhook_json(
    username: &str,
    avatar_url: Option<&str>,
    content: &str,
) -> String {
    let safe_content = sanitize_discord_mentions(content);
    let safe_user = sanitize_discord_mentions(username);
    let mut obj = json!({
        "username": safe_user,
        "content": safe_content,
        "allowed_mentions": { "parse": [] }
    });
    if let Some(url) = avatar_url {
        obj["avatar_url"] = json!(url);
    }
    obj.to_string()
}

/// Build a Discord Webhook JSON payload with a single colored embed (join, quit, death,
/// advancement, server start/stop).
pub fn build_embed_webhook_json(
    webhook_name: &str,
    avatar_url: Option<&str>,
    description: &str,
    color_rgb: u32,
) -> String {
    let safe_desc = sanitize_discord_mentions(description);
    let mut embed = json!({
        "description": safe_desc,
        "color": color_rgb,
    });
    if let Some(url) = avatar_url {
        embed["author"] = json!({
            "name": safe_desc,
            "icon_url": url
        });
        embed.as_object_mut().unwrap().remove("description");
    }
    json!({
        "username": webhook_name,
        "embeds": [embed],
        "allowed_mentions": { "parse": [] }
    })
    .to_string()
}

/// Build the Discord REST API v10 channel messages polling URL.
pub fn build_poll_url(channel_id: &str, after_id: Option<&str>, limit: u8) -> String {
    let clean_id = channel_id.trim();
    let lim = limit.clamp(1, 50);
    match after_id.filter(|s| !s.is_empty()) {
        Some(after) => format!(
            "https://discord.com/api/v10/channels/{clean_id}/messages?after={after}&limit={lim}"
        ),
        None => format!("https://discord.com/api/v10/channels/{clean_id}/messages?limit={lim}"),
    }
}

/// One inbound Discord message parsed from `GET /api/v10/channels/{id}/messages`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscordMessage {
    pub id: String,
    pub author_id: String,
    pub author_name: String,
    pub is_bot: bool,
    pub is_webhook: bool,
    pub content: String,
}

#[derive(Debug, Deserialize)]
struct RawDiscordAuthor {
    id: String,
    username: String,
    #[serde(default)]
    global_name: Option<String>,
    #[serde(default)]
    bot: bool,
}

#[derive(Debug, Deserialize)]
struct RawDiscordMessage {
    id: String,
    author: RawDiscordAuthor,
    #[serde(default)]
    webhook_id: Option<String>,
    #[serde(default)]
    content: String,
}

/// Parse Discord's newest-first message array into oldest-first `DiscordMessage` records,
/// returning `(messages_to_relay, newest_message_id)`.
pub fn parse_discord_messages(
    body: &str,
    ignore_bots: bool,
) -> Result<(Vec<DiscordMessage>, Option<String>), serde_json::Error> {
    let raw: Vec<RawDiscordMessage> = serde_json::from_str(body)?;
    // Discord returns newest first; find highest snowflake ID to advance `after`
    let newest_id = raw
        .iter()
        .max_by_key(|m| m.id.parse::<u64>().unwrap_or(0))
        .map(|m| m.id.clone());

    let mut msgs: Vec<DiscordMessage> = raw
        .into_iter()
        .filter(|m| {
            let is_wh = m.webhook_id.is_some();
            if ignore_bots && (m.author.bot || is_wh) {
                return false;
            }
            !m.content.trim().is_empty()
        })
        .map(|m| {
            let display = m
                .author
                .global_name
                .filter(|g| !g.trim().is_empty())
                .unwrap_or(m.author.username);
            DiscordMessage {
                id: m.id,
                author_id: m.author.id,
                author_name: display,
                is_bot: m.author.bot,
                is_webhook: m.webhook_id.is_some(),
                content: m.content,
            }
        })
        .collect();

    // Sort oldest -> newest by snowflake u64
    msgs.sort_by_key(|m| m.id.parse::<u64>().unwrap_or(0));
    Ok((msgs, newest_id))
}

/// Parse Discord HTTP rate-limit headers (`Retry-After`, `X-RateLimit-Remaining`,
/// `X-RateLimit-Reset-After`) and return a recommended cooldown in milliseconds (0 if none).
pub fn parse_rate_limit_backoff_ms(status: u16, headers: &[(String, String)]) -> i64 {
    let find_header = |target: &str| -> Option<&str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(target))
            .map(|(_, v)| v.trim())
    };

    if status == 429 {
        if let Some(ra) = find_header("retry-after") {
            if let Ok(secs) = ra.parse::<f64>() {
                if secs.is_finite() && secs > 0.0 {
                    return ((secs * 1000.0).ceil() as i64).clamp(1000, 60_000);
                }
            }
        }
        return 5_000;
    }

    if let Some(rem) = find_header("x-ratelimit-remaining") {
        if rem == "0" {
            if let Some(reset_after) = find_header("x-ratelimit-reset-after") {
                if let Ok(secs) = reset_after.parse::<f64>() {
                    if secs.is_finite() && secs > 0.0 {
                        return ((secs * 1000.0).ceil() as i64).clamp(500, 60_000);
                    }
                }
            }
            return 2_000;
        }
    }

    0
}

/// Format an inbound Discord message into a safe MiniMessage string for Minecraft chat.
pub fn format_discord_to_mc(template: &str, msg: &DiscordMessage) -> String {
    let safe_author = escape_minimessage(&msg.author_name);
    let safe_content = escape_minimessage(&msg.content);
    template
        .replace("{author}", &safe_author)
        .replace("{message}", &safe_content)
}

/// Pending one-time 6-digit link code.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PendingLinkCode {
    pub code: String,
    pub player_name: String,
    pub expires_at_ms: i64,
}

/// Confirmed MC UUID <-> Discord account link.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct LinkedAccount {
    pub discord_id: String,
    pub discord_name: String,
    pub linked_at_ms: i64,
}

/// Persisted account-linking store (`plugins/discordbridge/links.yml`).
#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct LinkStore {
    pub linked: BTreeMap<String, LinkedAccount>,
    pub pending: BTreeMap<String, PendingLinkCode>,
}

impl LinkStore {
    pub fn from_yaml(raw: &str) -> Self {
        serde_yaml::from_str(raw).unwrap_or_default()
    }

    pub fn to_yaml(&self) -> String {
        serde_yaml::to_string(self).unwrap_or_default()
    }

    /// Generate a 6-digit one-time code (`100000..=999999`) from a random `u64`.
    pub fn create_code(
        &mut self,
        player_uuid: &str,
        player_name: &str,
        now_ms: i64,
        expiry_secs: u32,
        rng_draw: u64,
    ) -> String {
        self.prune_expired(now_ms);
        let code_num = 100_000 + (rng_draw % 900_000);
        let code = format!("{code_num:06}");
        self.pending.insert(
            player_uuid.to_string(),
            PendingLinkCode {
                code: code.clone(),
                player_name: player_name.to_string(),
                expires_at_ms: now_ms.saturating_add(i64::from(expiry_secs.max(30)) * 1000),
            },
        );
        code
    }

    /// Complete a link when a matching non-expired 6-digit code is submitted from Discord.
    /// Returns the linked MC player UUID & name on success.
    pub fn redeem_code(
        &mut self,
        code: &str,
        discord_id: &str,
        discord_name: &str,
        now_ms: i64,
    ) -> Option<(String, String)> {
        self.prune_expired(now_ms);
        let trimmed = code.trim();
        let matched_uuid = self
            .pending
            .iter()
            .find(|(_, p)| p.code == trimmed && p.expires_at_ms > now_ms)
            .map(|(u, _)| u.clone())?;
        let pending = self.pending.remove(&matched_uuid)?;
        self.linked.insert(
            matched_uuid.clone(),
            LinkedAccount {
                discord_id: discord_id.to_string(),
                discord_name: discord_name.to_string(),
                linked_at_ms: now_ms,
            },
        );
        Some((matched_uuid, pending.player_name))
    }

    pub fn unlink(&mut self, player_uuid: &str) -> bool {
        let a = self.linked.remove(player_uuid).is_some();
        let b = self.pending.remove(player_uuid).is_some();
        a || b
    }

    pub fn prune_expired(&mut self, now_ms: i64) {
        self.pending.retain(|_, p| p.expires_at_ms > now_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_parses_cleanly() {
        let cfg = BridgeConfig::from_yaml(DEFAULT_CONFIG).expect("default config parses");
        assert!(!cfg.has_webhook());
        assert!(!cfg.polling_active());
        assert_eq!(cfg.poll_interval_ticks(), 80);
        assert!(cfg.relay.chat);
        assert!(cfg.relay.death);
    }

    #[test]
    fn mention_sanitization_neutralizes_everyone_here_roles_and_users() {
        let raw = "Hello @everyone and @HERE and <@&123456> and <@!987654> and <@555>!";
        let safe = sanitize_discord_mentions(raw);
        assert!(!safe.contains("@everyone"));
        assert!(!safe.contains("@HERE"));
        assert!(!safe.contains("<@&123456>"));
        assert!(!safe.contains("<@!987654>"));
        assert!(!safe.contains("<@555>"));
        assert!(safe.contains("@\u{200B}everyone"));
        assert!(safe.contains("@\u{200B}HERE"));
        assert!(safe.contains("@\u{200B}role"));
        assert!(safe.contains("@\u{200B}user"));
    }

    #[test]
    fn webhook_json_builders_set_allowed_mentions_empty_and_avatar() {
        let avatar = format_avatar_url(
            "https://mc-heads.net/avatar/{uuid_nodash}/128",
            "1234-5678",
            "Alex",
        );
        assert_eq!(
            avatar.as_deref(),
            Some("https://mc-heads.net/avatar/12345678/128")
        );

        let payload = build_chat_webhook_json("Alex", avatar.as_deref(), "ping @everyone");
        let parsed: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(parsed["username"], "Alex");
        assert_eq!(parsed["allowed_mentions"]["parse"], json!([]));
        assert!(!parsed["content"].as_str().unwrap().contains("@everyone"));

        let embed_payload =
            build_embed_webhook_json("Server", avatar.as_deref(), "**Alex** joined", 0x55FF55);
        let ep: serde_json::Value = serde_json::from_str(&embed_payload).unwrap();
        assert_eq!(ep["embeds"][0]["color"], 0x55FF55);
        assert_eq!(ep["allowed_mentions"]["parse"], json!([]));
    }

    #[test]
    fn discord_polling_parser_orders_oldest_first_and_filters_bots() {
        let body = r#"[
            {"id":"200","author":{"id":"2","username":"bob","global_name":"Bob","bot":false},"content":"second"},
            {"id":"150","author":{"id":"9","username":"webhookbot","bot":true},"webhook_id":"999","content":"echo"},
            {"id":"100","author":{"id":"1","username":"alice","bot":false},"content":"first <red>hi"}
        ]"#;
        let (msgs, newest) = parse_discord_messages(body, true).unwrap();
        assert_eq!(newest.as_deref(), Some("200"));
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].id, "100");
        assert_eq!(msgs[0].author_name, "alice");
        assert_eq!(msgs[1].id, "200");
        assert_eq!(msgs[1].author_name, "Bob");

        let rendered = format_discord_to_mc("<blue>[D]</blue> {author}: {message}", &msgs[0]);
        assert!(rendered.contains("\\<red>hi"));
    }

    #[test]
    fn rate_limit_header_parsing_handles_429_and_zero_remaining() {
        let h429 = vec![("Retry-After".into(), "3.5".into())];
        assert_eq!(parse_rate_limit_backoff_ms(429, &h429), 3500);

        let h0 = vec![
            ("X-RateLimit-Remaining".into(), "0".into()),
            ("X-RateLimit-Reset-After".into(), "1.25".into()),
        ];
        assert_eq!(parse_rate_limit_backoff_ms(200, &h0), 1250);

        let h_ok = vec![("X-RateLimit-Remaining".into(), "4".into())];
        assert_eq!(parse_rate_limit_backoff_ms(200, &h_ok), 0);
    }

    #[test]
    fn link_store_creates_redeems_expires_and_round_trips_yaml() {
        let mut store = LinkStore::default();
        let code = store.create_code("uuid-1", "Alex", 1_000, 60, 42);
        assert_eq!(code.len(), 6);

        // Expired attempt fails
        assert!(store.redeem_code(&code, "disc-1", "AlexD", 100_000).is_none());

        // Fresh code succeeds
        let code2 = store.create_code("uuid-1", "Alex", 100_000, 60, 999);
        let redeemed = store.redeem_code(&code2, "disc-1", "AlexD", 110_000);
        assert_eq!(redeemed, Some(("uuid-1".into(), "Alex".into())));
        assert!(store.linked.contains_key("uuid-1"));

        let yaml = store.to_yaml();
        let loaded = LinkStore::from_yaml(&yaml);
        assert_eq!(loaded.linked["uuid-1"].discord_id, "disc-1");
    }
}
