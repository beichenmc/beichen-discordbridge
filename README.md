# beichen-discordbridge

Independent Rust/WASM Minecraft-to-Discord bridge plugin for BeichenMC with DiscordSRV-compatible chat/event relay, optional Discord-to-Minecraft polling, and account linking via manifest-gated `[egress]` HTTP.

Target runtime: **BeichenMC `v0.2.0-mc26.3`** (`beichenmc:plugin@0.14.0` / `wasm32-wasip2`).

## Features

- **Manifest-Gated Non-Blocking HTTP**: declares `[egress] allow-hosts = ["discord.com", "discordapp.com"]` and uses `egress::http_post` / `egress::http_deliver` / `egress::take_http_outcomes` off the tick thread. Bot tokens and webhook URLs are never logged.
- **Minecraft → Discord Webhook Relay**: relays chat, player join, player quit, death, advancement, and server start/stop events with customizable UUID-based avatar URLs, sanitized `@everyone` / `@here` / role / user mentions, and `"allowed_mentions": {"parse": []}`.
- **Optional Discord → Minecraft Polling Bridge**: when `polling.enabled`, `bot-token`, and `channel-id` are configured in `plugins/discordbridge/config.yml`, polls `GET /api/v10/channels/{id}/messages?after={last_id}` on a configurable interval (default 4s), respects `Retry-After` / `X-RateLimit-Remaining` / `X-RateLimit-Reset-After` headers, escapes MiniMessage tags in inbound text, and stops the timer completely when disabled.
- **Account Linking**: `/discord link` generates an expiring 6-digit one-time code stored in `plugins/discordbridge/links.yml`, `/discord linked [player]`, `/discord unlink`, `/discord reload`, and `/discord broadcast <message>`.

## Commands & Permissions

| Command | Permission | Description |
|---|---|---|
| `/discord link` | `discordbridge.link` | Generate a 6-digit one-time account link code |
| `/discord linked [player]` | `discordbridge.linked` | Check Discord link status |
| `/discord unlink` | `discordbridge.unlink` | Unlink your Discord account |
| `/discord reload` | `discordbridge.reload` / `discordbridge.admin` | Reload `config.yml` and `links.yml` |
| `/discord broadcast <msg>` | `discordbridge.broadcast` / `discordbridge.admin` | Send a manual embed broadcast to Discord |

## Build & Test

```bash
rustup target add wasm32-wasip2
cargo build --release -p discordbridge --target wasm32-wasip2
```

Output component: `target/wasm32-wasip2/release/discordbridge.wasm` (deploy alongside `discordbridge/plugin.toml` as `discordbridge.toml`).

### Host unit tests (`discordbridge-core`)

```bash
cargo test --target x86_64-pc-windows-gnu -p discordbridge-core
```

## Interoperability Notice

This is an independent Rust implementation built for BeichenMC. No upstream source code is copied or bundled. Not affiliated with or endorsed by DiscordSRV or its authors.

## License

MIT License (see `LICENSE`).
