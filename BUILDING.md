# Building Nodra for Obsidian

## Build

In this repository, the release build is:

```sh
pnpm install --frozen-lockfile
pnpm build
```

It reads `production.env`, next to `package.json`:

```sh
NODRA_API_URL=https://api.nodranotes.com
NODRA_SUPABASE_URL=https://zlsckqzllncgreukxhqt.supabase.co
NODRA_SUPABASE_ANON_KEY=<the project's publishable or anon key>
NODRA_OAUTH_CLIENT_ID=<the client id of "Nodra for Obsidian" in Supabase → Authentication → OAuth Apps>
```

The build refuses to run when any is missing, not https, not a bare origin, when the key is a secret
key, or when the client id is not a UUID (or is the dev server's). All four are public: they are in every
released `main.js`.

In Nodra's private monorepo, the environment is chosen at build time:

```sh
pnpm --filter @nodra/obsidian-plugin build          # production (.env.production)
pnpm --filter @nodra/obsidian-plugin build:staging  # staging, adds the Cloudflare Access fields (.env.staging)
pnpm --filter @nodra/obsidian-plugin build:dev      # the local dev server (pnpm dev:server)
pnpm --filter @nodra/obsidian-plugin dev            # the same, rebuilt on every change
```

The development build needs nothing and talks to `http://127.0.0.1:8787` and its dev OAuth client.

## Verify a release

Rebuild `main.js` from the tagged source and compare its SHA-256 with the one in the release notes:

```sh
pnpm install --frozen-lockfile && pnpm build
sha256sum main.js
```

The `verify` workflow does the same on every push and, for each release, compares the built `main.js`
with the release asset.

## Release

`pnpm run version <x.y.z>` bumps `manifest.json`, `versions.json` and `package.json` together; attach
`main.js`, `manifest.json` and `styles.css` to a GitHub release named after the version.

## Development

```sh
pnpm test
pnpm typecheck
```

`src/fs.ts` is the file-system port over `DataAdapter`; `src/controller.ts` wires sync without the
`obsidian` runtime so it runs in tests; `src/login.ts` and `src/auth-storage.ts` are the sign-in and
where its session is kept; `src/panel.ts` decides what the Nodra panel shows (pure), `src/panel-view.ts`
renders it and `styles.css` styles it; `src/main.ts` wires the plugin to Obsidian. Assumptions about
Obsidian that the tests cannot verify are pinned by the fake adapter in `test/support/fake-obsidian.ts`
and its tests in `test/fs.test.ts`.
