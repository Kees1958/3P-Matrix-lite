// ── data/messaging-bot-channels.js ───────────────────────────────────────────
// Shared_Extension_Utilities (2026-12-04) — the messaging-bot endpoints that phishing pages send stolen data to,
// straight from the victim's browser. ONE table, copied by 3P Matrix, Safe Surfing Sentinel and 3D Matrix Evolution
// (before: a copy in each). Each extension adds its own fields (rule id, group) where it uses the table.
//
// Almost never called from a web page legitimately: a bot token or webhook URL in page code is readable by anyone, so
// real integrations call them from a server.
//
// Fields per channel:
//   id              warning-page parameter value (stable — extensions key their rule ids on it)
//   label           warning text: "This page tried to send data to <label>"
//   requestDomains  the channel's hosts (host or any subdomain)
//   urlFilter       DNR syntax — plain substring, * and a leading | only (the subset the rule replays understand)
//   ownDomains      the service's own pages, exempt (e.g. Discord's web app calling its own API)
// Hand-maintained: edit here, then tag a new lists version (README.md). Dependencies: none.
// ─────────────────────────────────────────────────────────────────────────────

export const MESSAGING_BOT_CHANNELS = Object.freeze([
  { id: "telegramBot",    label: "a Telegram bot",
    requestDomains: ["api.telegram.org"], urlFilter: "api.telegram.org/bot", ownDomains: ["telegram.org", "t.me"] },
  { id: "discordWebhook", label: "a Discord webhook",
    requestDomains: ["discord.com", "discordapp.com"], urlFilter: "/api/*webhooks/", ownDomains: ["discord.com", "discordapp.com"] },
  { id: "slackWebhook",   label: "a Slack webhook",
    requestDomains: ["hooks.slack.com"], urlFilter: "hooks.slack.com/services/", ownDomains: ["slack.com"] }
].map((c) => Object.freeze({ ...c, requestDomains: Object.freeze(c.requestDomains), ownDomains: Object.freeze(c.ownDomains) })));
