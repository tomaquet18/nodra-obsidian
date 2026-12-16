# Nodra for Obsidian

Open your vault in any browser (a work PC, a Chromebook, a borrowed laptop or your phone) and keep it in two-way encrypted sync with your devices. 14 days of Pro free, then a free plan forever, no credit card.

![Your vault open in Nodra Web, in a desktop browser and on a phone](docs/nodra-listing-hero-mobile.png)

> **Requires a Nodra account.** Nodra is a hosted service with a free plan and optional paid plans. The plugin sends your vault, encrypted, to Nodra's servers. Nodra is in **beta**: keep a backup of any vault you sync.

## Get started in 3 steps

1. **Create a free account** at [app.nodranotes.com](https://app.nodranotes.com) and choose Managed or Private mode.
2. **Install and enable Nodra** from Settings → Community plugins → Browse. The Nodra panel opens in the right sidebar.
3. **Sign in with your browser**, then click **Connect this vault**.

That's it. Sync runs in the background, and your vault is now at [app.nodranotes.com](https://app.nodranotes.com) from any browser. To add another computer, install the plugin there and connect it to the same Nodra vault.

## What you get

- **Your vault in any browser.** Read and edit your notes where you can't install Obsidian.
- **On your phone too.** Open app.nodranotes.com in Safari or Chrome on iPhone or Android to read, search and edit your vault, with a layout made for small screens and no app to install.
- **Two-way sync** between your desktops and the web, attachments included. Non-overlapping edits are merged; real conflicts become a conflict copy, never conflict markers in your note.
- **Encryption on your device** before anything is uploaded.
- **Version history** kept on Nodra's servers: 7 days on Free, 365 on Pro.
- **Device management**: see every connected device and revoke any of them.
- **Personal and work use** allowed on every plan.

## Managed or Private: you choose

| | **Managed** (recommended) | **Private** |
|---|---|---|
| Encryption | On your device, in transit and at rest | On your device; only you hold the keys |
| New device | Your sign-in is enough | Sign-in + Encryption Password + Account Secret Key |
| Forgot your password | Nodra can help you recover your account | Only your Recovery Kit can; Nodra cannot |
| Can Nodra read your notes? | Technically yes: Nodra holds a recovery escrow of your key | No |

Private mode is end-to-end encrypted.

## Plans

| | **Free** | **Pro** |
|---|---|---|
| Price | €0, forever | €3.99/month or €38.99/year |
| Files and storage | 750 files or 200 MB, whichever comes first | Unlimited (fair use) |
| Vaults | 1 | Unlimited |
| Desktop installations of the plugin | 1 | Unlimited |
| Browsers | Unlimited | Unlimited |
| Version history | 7 days | 365 days |

Every new account gets **14 days of Pro free**, no card needed, and then moves to Free unless you upgrade. Over the Free limit nothing is deleted: new files stay in your vault, marked as not synced, until you upgrade or make room. Accounts already on Free before the 750-file limit keep their original limits.

Euro prices include VAT; outside the eurozone, prices are in US dollars plus tax. Full details at [nodranotes.com/#pricing](https://nodranotes.com/#pricing). Payments are handled on nodranotes.com, in Nodra Web, through Stripe; the plugin never asks for payment details.

## Before you start

- **The plugin is desktop only** (Windows, macOS, Linux), Obsidian 1.11.4 or later. On a phone, use Nodra Web in the browser: everything syncs to it from your desktop.
- **Use Nodra as the only sync tool on the vault folder.** Running it next to Obsidian Sync, iCloud Drive, Dropbox, OneDrive, Syncthing or an auto-committing Git plugin creates duplicates. Nodra checks for these locally each time sync starts and pauses until you sort it out.
- Hidden files and the `.obsidian` folder are not synced.

## Network use and privacy

The plugin connects only to:

- `api.nodranotes.com`: the Nodra API, which stores and serves your encrypted vault.
- `zlsckqzllncgreukxhqt.supabase.co`: Nodra's sign-in service (Supabase Auth), to finish the browser sign-in and renew your session.
- `api.github.com`: once when Obsidian starts and once a day, to read the latest release of this plugin and show a notice when there is a new version. Nothing about you or your vault is sent. You can turn it off in the plugin's settings (New version notices). The plugin never updates itself: the Update button in the notice opens the plugin's page in Community plugins, where Obsidian installs the update.

You sign in on Nodra Web in your browser, so the plugin never sees your password. The session is kept in Obsidian's secret storage, outside your vault. The plugin sends **no telemetry and no analytics**. Nodra's servers see your account, your requests (IP address and time) and your encrypted vault data; see the [privacy policy](https://nodranotes.com/privacy).

## Source code

The plugin is open source under the MIT license: [github.com/tomaquet18/nodra-obsidian](https://github.com/tomaquet18/nodra-obsidian). The released `main.js` is not obfuscated and can be rebuilt from source (see [BUILDING.md](BUILDING.md)). Nodra's server is a closed-source hosted service.

## Help

Guides, troubleshooting and recovery: [nodranotes.com/docs](https://nodranotes.com/docs). Bugs and questions: [GitHub issues](https://github.com/tomaquet18/nodra-obsidian/issues).

## Nodra compared

| | Nodra | Syncstone | Obsidian Sync |
|---|---|---|---|
| Edit your vault in any browser | Yes | Yes | No |
| Free plan | Yes, forever (750 files or 200 MB) | 14-day trial | No |
| End-to-end encryption | Private mode, every plan | Always on | Optional (on by default) |
| Work and commercial use | Allowed on every plan | Not allowed (private use only) | Allowed |
| iPhone and Android | In the browser; no app yet | Through the Obsidian app and its web app | Yes |

Last checked: 2026-12-09. Full comparison: https://nodranotes.com/compare/obsidian-sync-options

## About this repository

This repository is generated from Nodra's private monorepo by an export script, and is not developed
here directly. It contains:

- the Obsidian plugin, at the root: `src/`, `styles.css`, `manifest.json`, `versions.json`, the build
  configuration and the plugin's tests that run without the server;
- the client packages bundled into `main.js`, under `packages/`: `sync-client`, `sync-core`, `crypto`,
  `key-lifecycle`, `encoding`, `path-projection` and `protocol`, with their tests.

Nodra's server (API, database and storage) is not included. The plugin tests that run against it stay in
the private repository. Everything here is MIT licensed (see `LICENSE`).

### Build and verify a release

```sh
pnpm install --frozen-lockfile && pnpm build
sha256sum main.js
```

`pnpm build` is the release build. It reads `production.env`: the Nodra API, the Supabase project and its
publishable key, all public (they are in every released `main.js`). The hash must equal the `main.js`
SHA-256 in the release notes. The `verify` workflow (`.github/workflows/verify.yml`) typechecks, tests
and builds every push and pull request, and for each release compares the built `main.js` with the
release asset.

### Issues and pull requests

Issues are welcome. Pull requests are welcome too, but they are not merged here: changes are applied by
hand to the private monorepo and arrive with the next export.
