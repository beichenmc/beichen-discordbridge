#![forbid(unsafe_code)]
//! `discordbridge` — Independent Rust/WASM Minecraft <-> Discord bridge plugin for BeichenMC
//! using manifest-gated `[egress]` HTTP.
//!
//! Security: never logs bot tokens or webhook URLs.
//! Performance gate: polling scheduler runs only when `polling.enabled` + token + channel are set,
//! with at most one in-flight HTTP poll at a time and strict Discord rate-limit backoff.

use std::sync::LazyLock;

use beichen_plugin_bindings::Guest;
use beichen_plugin_bindings::bindings;
use beichen_plugin_bindings::bindings::beichenmc::plugin::commands::{CommandSender, SenderKind};
use beichen_plugin_bindings::bindings::beichenmc::plugin::egress::{
    self, HttpHeader, HttpRequest, HttpRetry,
};
use beichen_plugin_bindings::bindings::beichenmc::plugin::events::{self, Event, EventKind};
use beichen_plugin_bindings::bindings::beichenmc::plugin::types::{ChatTarget, Priority};
use beichen_plugin_bindings::bindings::beichenmc::plugin::{
    clock, extras, log, player, scheduler, server, storage,
};
use discordbridge_core::{
    BridgeConfig, DEFAULT_CONFIG, LinkStore, build_chat_webhook_json, build_embed_webhook_json,
    build_poll_url, format_avatar_url, format_discord_to_mc, parse_discord_messages,
    parse_rate_limit_backoff_ms,
};
use parking_lot::Mutex;

const CONFIG_FILE: &str = "config.yml";
const LINKS_FILE: &str = "links.yml";
const PREFIX: &str = "<blue>[Discord]</blue> <gray>";
const COLOR_GREEN: u32 = 0x55FF55;
const COLOR_RED: u32 = 0xFF5555;
const COLOR_GOLD: u32 = 0xFFAA00;
const COLOR_BLUE: u32 = 0x5865F2;

struct Runtime {
    config: BridgeConfig,
    links: LinkStore,
    poll_task: Option<u32>,
    poll_in_flight: Option<u64>,
    last_message_id: Option<String>,
    initialized_cursor: bool,
    rate_limit_until_ms: i64,
}

impl Runtime {
    fn new() -> Self {
        Self {
            config: BridgeConfig::builtin_default(),
            links: LinkStore::default(),
            poll_task: None,
            poll_in_flight: None,
            last_message_id: None,
            initialized_cursor: false,
            rate_limit_until_ms: 0,
        }
    }

    fn load_config(&mut self) {
        match storage::read_config(CONFIG_FILE) {
            Some(raw) => match BridgeConfig::from_yaml(&raw) {
                Ok(cfg) => self.config = cfg,
                Err(err) => {
                    log::log(
                        log::Level::Warn,
                        &format!("failed to parse {CONFIG_FILE}: {err}; using defaults"),
                    );
                    self.config = BridgeConfig::builtin_default();
                }
            },
            None => {
                let _ = storage::write_file(CONFIG_FILE, DEFAULT_CONFIG.as_bytes());
                self.config = BridgeConfig::builtin_default();
            }
        }
    }

    fn load_links(&mut self) {
        if let Some(bytes) = storage::read_file(LINKS_FILE) {
            if let Ok(text) = String::from_utf8(bytes) {
                self.links = LinkStore::from_yaml(&text);
            }
        }
    }

    fn save_links(&self) {
        let yaml = self.links.to_yaml();
        let _ = storage::write_file(LINKS_FILE, yaml.as_bytes());
    }

    fn sync_poll_timer(&mut self) {
        if let Some(id) = self.poll_task.take() {
            scheduler::cancel_task(id);
        }
        self.poll_in_flight = None;

        if self.config.polling_active() {
            let iv = self.config.poll_interval_ticks();
            self.poll_task = Some(scheduler::run_task_timer(iv, iv));
        }
    }
}

static STATE: LazyLock<Mutex<Runtime>> = LazyLock::new(|| Mutex::new(Runtime::new()));

fn send_mm(target: &ChatTarget, mm: &str) {
    server::send_chat(target, &beichen_plugin_fmt::minimessage_to_json(mm));
}

fn sender_target(sender: &CommandSender) -> ChatTarget {
    match sender.kind {
        SenderKind::Console => ChatTarget::Console,
        SenderKind::Player => sender
            .player
            .clone()
            .map(ChatTarget::Player)
            .unwrap_or(ChatTarget::Console),
    }
}

fn sender_has_perm(sender: &CommandSender, node: &str) -> bool {
    match sender.kind {
        SenderKind::Console => true,
        SenderKind::Player => sender
            .player
            .as_deref()
            .is_some_and(|uid| player::has_permission(uid, node)),
    }
}

fn post_webhook(cfg: &BridgeConfig, body_json: &str) {
    if !cfg.has_webhook() {
        return;
    }
    egress::http_post(cfg.webhook_url.trim(), body_json, "application/json");
}

fn process_poll_outcomes(rt: &mut Runtime, now_ms: i64) {
    let outcomes = egress::take_http_outcomes();
    for outcome in outcomes {
        if rt.poll_in_flight == Some(outcome.tag) {
            rt.poll_in_flight = None;
        }
        let header_pairs: Vec<(String, String)> = outcome
            .headers
            .iter()
            .map(|h| (h.name.clone(), h.value.clone()))
            .collect();
        let backoff = parse_rate_limit_backoff_ms(outcome.status, &header_pairs);
        if backoff > 0 {
            rt.rate_limit_until_ms = now_ms.saturating_add(backoff);
        }

        if outcome.status != 200 || outcome.body.is_empty() {
            if outcome.status != 200 && outcome.status != 0 {
                log::log(
                    log::Level::Warn,
                    &format!("discord poll returned HTTP {}", outcome.status),
                );
            }
            continue;
        }

        match parse_discord_messages(&outcome.body, rt.config.polling.ignore_bots) {
            Ok((msgs, newest_id)) => {
                if let Some(id) = newest_id {
                    rt.last_message_id = Some(id);
                }
                // On the very first poll, establish cursor without replaying old history into MC chat.
                if !rt.initialized_cursor {
                    rt.initialized_cursor = true;
                    continue;
                }
                for msg in msgs {
                    // Check if the message is a 6-digit account link code
                    let trimmed = msg.content.trim();
                    if trimmed.len() == 6 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                        if let Some((mc_uuid, mc_name)) = rt.links.redeem_code(
                            trimmed,
                            &msg.author_id,
                            &msg.author_name,
                            now_ms,
                        ) {
                            rt.save_links();
                            send_mm(
                                &ChatTarget::Player(mc_uuid),
                                &format!(
                                    "{PREFIX}<green>Account linked to Discord user <white>{}</white>!</green>",
                                    discordbridge_core::escape_minimessage(&msg.author_name)
                                ),
                            );
                            let confirm = build_embed_webhook_json(
                                &rt.config.server_webhook_name,
                                None,
                                &format!("Linked **{mc_name}** to **{}**.", msg.author_name),
                                COLOR_GREEN,
                            );
                            post_webhook(&rt.config, &confirm);
                            continue;
                        }
                    }

                    let formatted = format_discord_to_mc(&rt.config.polling.minecraft_format, &msg);
                    send_mm(&ChatTarget::All, &formatted);
                }
            }
            Err(err) => {
                log::log(
                    log::Level::Warn,
                    &format!("failed to parse discord poll response: {err}"),
                );
            }
        }
    }
}

fn queue_poll_if_ready(rt: &mut Runtime, now_ms: i64) {
    if !rt.config.polling_active() {
        return;
    }
    if rt.poll_in_flight.is_some() || now_ms < rt.rate_limit_until_ms {
        return;
    }
    let limit = if rt.initialized_cursor { 10 } else { 1 };
    let url = build_poll_url(
        &rt.config.channel_id,
        rt.last_message_id.as_deref(),
        limit,
    );
    let req = HttpRequest {
        method: "GET".to_string(),
        url,
        headers: vec![
            HttpHeader {
                name: "Authorization".to_string(),
                value: format!("Bot {}", rt.config.bot_token.trim()),
            },
            HttpHeader {
                name: "User-Agent".to_string(),
                value: "BeichenMC-DiscordBridge/0.1".to_string(),
            },
        ],
        body: None,
        timeout_secs: 5,
    };
    let retry = HttpRetry {
        max_attempts: 1,
        on_rate_limit: false,
        on_server_error: false,
        backoff_ms: 1000,
        max_retry_wait_ms: 5000,
        max_total_wait_ms: 5000,
    };
    if let Ok(tag) = egress::http_deliver(&[req], retry) {
        rt.poll_in_flight = Some(tag);
    }
}

struct DiscordBridgePlugin;

impl Guest for DiscordBridgePlugin {
    fn on_enable() {
        events::register(EventKind::AsyncChat, Priority::Monitor, true);
        events::register(EventKind::PlayerJoin, Priority::Monitor, false);
        events::register(EventKind::PlayerQuit, Priority::Monitor, false);
        events::register(EventKind::PlayerDeath, Priority::Monitor, false);
        events::register(EventKind::Advancement, Priority::Monitor, false);

        let mut rt = STATE.lock();
        rt.load_config();
        rt.load_links();
        rt.sync_poll_timer();

        if rt.config.relay.server_start_stop && rt.config.has_webhook() {
            let body = build_embed_webhook_json(
                &rt.config.server_webhook_name,
                None,
                &rt.config.messages.server_start,
                COLOR_GREEN,
            );
            post_webhook(&rt.config, &body);
        }
        log::log(
            log::Level::Info,
            &format!(
                "beichen-discordbridge enabled (webhook={}, polling={})",
                rt.config.has_webhook(),
                rt.config.polling_active()
            ),
        );
    }

    fn on_disable() {
        let mut rt = STATE.lock();
        if let Some(id) = rt.poll_task.take() {
            scheduler::cancel_task(id);
        }
        if rt.config.relay.server_start_stop && rt.config.has_webhook() {
            let body = build_embed_webhook_json(
                &rt.config.server_webhook_name,
                None,
                &rt.config.messages.server_stop,
                COLOR_RED,
            );
            post_webhook(&rt.config, &body);
        }
    }

    fn on_event(_handler_id: u32, event: Event) -> Event {
        match &event {
            Event::AsyncChat(ev) => {
                if ev.cancelled || ev.message.trim().is_empty() {
                    return event;
                }
                let rt = STATE.lock();
                if !rt.config.relay.chat || !rt.config.has_webhook() {
                    return event;
                }
                let name = server::get_player_info(&ev.player)
                    .map(|i| i.name)
                    .unwrap_or_else(|| ev.player.clone());
                let avatar =
                    format_avatar_url(&rt.config.avatar_url_template, &ev.player, &name);
                let body = build_chat_webhook_json(&name, avatar.as_deref(), &ev.message);
                post_webhook(&rt.config, &body);
            }
            Event::PlayerJoin(ev) => {
                let rt = STATE.lock();
                if !rt.config.relay.join || !rt.config.has_webhook() {
                    return event;
                }
                let name = server::get_player_info(&ev.player)
                    .map(|i| i.name)
                    .unwrap_or_else(|| ev.player.clone());
                let avatar =
                    format_avatar_url(&rt.config.avatar_url_template, &ev.player, &name);
                let desc = rt.config.messages.join.replace("{player}", &name);
                let body = build_embed_webhook_json(
                    &rt.config.server_webhook_name,
                    avatar.as_deref(),
                    &desc,
                    COLOR_GREEN,
                );
                post_webhook(&rt.config, &body);
            }
            Event::PlayerQuit(ev) => {
                let rt = STATE.lock();
                if !rt.config.relay.quit || !rt.config.has_webhook() {
                    return event;
                }
                let name = server::get_player_info(&ev.player)
                    .map(|i| i.name)
                    .unwrap_or_else(|| ev.player.clone());
                let avatar =
                    format_avatar_url(&rt.config.avatar_url_template, &ev.player, &name);
                let desc = rt.config.messages.quit.replace("{player}", &name);
                let body = build_embed_webhook_json(
                    &rt.config.server_webhook_name,
                    avatar.as_deref(),
                    &desc,
                    COLOR_RED,
                );
                post_webhook(&rt.config, &body);
            }
            Event::PlayerDeath(ev) => {
                let rt = STATE.lock();
                if !rt.config.relay.death || !rt.config.has_webhook() {
                    return event;
                }
                let name = server::get_player_info(&ev.player)
                    .map(|i| i.name)
                    .unwrap_or_else(|| ev.player.clone());
                let avatar =
                    format_avatar_url(&rt.config.avatar_url_template, &ev.player, &name);
                let plain = ev
                    .death_message
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("{name} died."));
                let desc = rt
                    .config
                    .messages
                    .death
                    .replace("{player}", &name)
                    .replace("{message}", &plain);
                let body = build_embed_webhook_json(
                    &rt.config.server_webhook_name,
                    avatar.as_deref(),
                    &desc,
                    COLOR_RED,
                );
                post_webhook(&rt.config, &body);
            }
            Event::Advancement(ev) => {
                let rt = STATE.lock();
                if !rt.config.relay.advancement || !rt.config.has_webhook() {
                    return event;
                }
                let name = server::get_player_info(&ev.player)
                    .map(|i| i.name)
                    .unwrap_or_else(|| ev.player.clone());
                let avatar =
                    format_avatar_url(&rt.config.avatar_url_template, &ev.player, &name);
                let desc = rt
                    .config
                    .messages
                    .advancement
                    .replace("{player}", &name)
                    .replace("{advancement}", &ev.advancement);
                let body = build_embed_webhook_json(
                    &rt.config.server_webhook_name,
                    avatar.as_deref(),
                    &desc,
                    COLOR_GOLD,
                );
                post_webhook(&rt.config, &body);
            }
            _ => {}
        }
        event
    }

    fn on_command(sender: CommandSender, label: String, args: Vec<String>) -> bool {
        if !label.eq_ignore_ascii_case("discord") {
            return false;
        }
        let target = sender_target(&sender);
        let sub = args
            .first()
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();

        match sub.as_str() {
            "link" => {
                if !sender_has_perm(&sender, "discordbridge.link") {
                    send_mm(&target, &format!("{PREFIX}<red>No permission.</red>"));
                    return true;
                }
                let Some(uid) = sender.player.as_deref() else {
                    send_mm(&target, &format!("{PREFIX}<red>Players only.</red>"));
                    return true;
                };
                let now_ms = clock::now_millis();
                let mut rt = STATE.lock();
                if let Some(existing) = rt.links.linked.get(uid) {
                    send_mm(
                        &target,
                        &format!(
                            "{PREFIX}Already linked to <white>{}</white> (<gray>{}</gray>). Use <white>/discord unlink</white> first.",
                            discordbridge_core::escape_minimessage(&existing.discord_name),
                            existing.discord_id
                        ),
                    );
                    return true;
                }
                let expiry = rt.config.linking.code_expiry_seconds;
                let code = rt.links.create_code(
                    uid,
                    &sender.name,
                    now_ms,
                    expiry,
                    extras::rng_u64(),
                );
                rt.save_links();
                send_mm(
                    &target,
                    &format!(
                        "{PREFIX}Your one-time link code is <yellow><bold>{code}</bold></yellow> (expires in <white>{expiry}s</white>). Send it in the linked Discord channel to complete linking."
                    ),
                );
                true
            }
            "linked" => {
                if !sender_has_perm(&sender, "discordbridge.linked") {
                    send_mm(&target, &format!("{PREFIX}<red>No permission.</red>"));
                    return true;
                }
                let lookup = args
                    .get(1)
                    .cloned()
                    .or_else(|| sender.player.clone())
                    .unwrap_or_default();
                let Some(info) = server::get_player_info(&lookup) else {
                    send_mm(&target, &format!("{PREFIX}<red>Player not found.</red>"));
                    return true;
                };
                let rt = STATE.lock();
                if let Some(acc) = rt.links.linked.get(&info.uuid) {
                    send_mm(
                        &target,
                        &format!(
                            "{PREFIX}<white>{}</white> is linked to <aqua>{}</aqua> (<gray>{}</gray>).",
                            info.name,
                            discordbridge_core::escape_minimessage(&acc.discord_name),
                            acc.discord_id
                        ),
                    );
                } else {
                    send_mm(
                        &target,
                        &format!("{PREFIX}<white>{}</white> is <yellow>not linked</yellow>.", info.name),
                    );
                }
                true
            }
            "unlink" => {
                if !sender_has_perm(&sender, "discordbridge.unlink") {
                    send_mm(&target, &format!("{PREFIX}<red>No permission.</red>"));
                    return true;
                }
                let Some(uid) = sender.player.as_deref() else {
                    send_mm(&target, &format!("{PREFIX}<red>Players only.</red>"));
                    return true;
                };
                let mut rt = STATE.lock();
                if rt.links.unlink(uid) {
                    rt.save_links();
                    send_mm(&target, &format!("{PREFIX}<green>Your Discord account has been unlinked.</green>"));
                } else {
                    send_mm(&target, &format!("{PREFIX}Your account is not linked."));
                }
                true
            }
            "reload" => {
                if !sender_has_perm(&sender, "discordbridge.reload")
                    && !sender_has_perm(&sender, "discordbridge.admin")
                {
                    send_mm(&target, &format!("{PREFIX}<red>No permission.</red>"));
                    return true;
                }
                let mut rt = STATE.lock();
                rt.load_config();
                rt.load_links();
                rt.sync_poll_timer();
                send_mm(
                    &target,
                    &format!(
                        "{PREFIX}<green>Reloaded.</green> Webhook=<white>{}</white>, Polling=<white>{}</white>",
                        rt.config.has_webhook(),
                        rt.config.polling_active()
                    ),
                );
                true
            }
            "broadcast" => {
                if !sender_has_perm(&sender, "discordbridge.broadcast")
                    && !sender_has_perm(&sender, "discordbridge.admin")
                {
                    send_mm(&target, &format!("{PREFIX}<red>No permission.</red>"));
                    return true;
                }
                if args.len() < 2 {
                    send_mm(
                        &target,
                        &format!("{PREFIX}Usage: <white>/discord broadcast <message></white>"),
                    );
                    return true;
                }
                let text = args[1..].join(" ");
                let rt = STATE.lock();
                if !rt.config.has_webhook() {
                    send_mm(&target, &format!("{PREFIX}<red>No webhook URL configured.</red>"));
                    return true;
                }
                let body = build_embed_webhook_json(
                    &rt.config.server_webhook_name,
                    None,
                    &text,
                    COLOR_BLUE,
                );
                post_webhook(&rt.config, &body);
                send_mm(&target, &format!("{PREFIX}<green>Broadcast queued to Discord.</green>"));
                true
            }
            _ => {
                let rt = STATE.lock();
                if !rt.config.linking.invite_url.trim().is_empty() {
                    send_mm(
                        &target,
                        &format!(
                            "{PREFIX}Join our Discord: <aqua>{}</aqua>",
                            discordbridge_core::escape_minimessage(rt.config.linking.invite_url.trim())
                        ),
                    );
                } else {
                    send_mm(
                        &target,
                        &format!("{PREFIX}Usage: <white>/discord <link|linked|unlink|reload|broadcast></white>"),
                    );
                }
                true
            }
        }
    }

    fn on_tab_complete(_sender: CommandSender, label: String, args: Vec<String>) -> Vec<String> {
        if !label.eq_ignore_ascii_case("discord") {
            return Vec::new();
        }
        let pfx = args
            .last()
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if args.len() <= 1 {
            ["link", "linked", "unlink", "reload", "broadcast"]
                .into_iter()
                .filter(|s| s.starts_with(&pfx))
                .map(str::to_string)
                .collect()
        } else if args.len() == 2 && args[0].eq_ignore_ascii_case("linked") {
            server::online_players()
                .into_iter()
                .map(|p| p.name)
                .filter(|n| n.to_ascii_lowercase().starts_with(&pfx))
                .collect()
        } else {
            Vec::new()
        }
    }

    fn on_task(task_id: u32) {
        let now_ms = clock::now_millis();
        let mut rt = STATE.lock();
        if rt.poll_task != Some(task_id) {
            return;
        }
        process_poll_outcomes(&mut rt, now_ms);
        queue_poll_if_ready(&mut rt, now_ms);
    }
}

bindings::export!(DiscordBridgePlugin with_types_in bindings);
