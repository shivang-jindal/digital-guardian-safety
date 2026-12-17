# Digital Guardian Safety

A **local-first safety workbench** for the smallest useful workflow in
`07-documentation/SOFTWARE_PRODUCT_2.md`: paste an item with explicit permission, run local
checks, read evidence/uncertainty/limitations separately, apply a reversible action only through
an approval gate, then export a report or delete the record.

It is an Electron + React + Vite + TypeScript desktop app with a browser fallback. It is **not**
antivirus, not a SOC, not a law-enforcement tool, and it never claims that content is safe.

## Run it

```bash
npm install
npm run dev              # browser fallback (localStorage persistence)
npm run start:desktop    # builds, then opens the Electron window (file-backed persistence)
```

Package an installer / portable app (unsigned; signing is a separate release gate):

```bash
npm run generate:icons   # only needed if you change the icon design
npm run pack:desktop     # Windows NSIS installer + portable exe in release/
npm run pack:dir         # unpacked directory, no installer
npm run pack:zip         # portable zip (useful when NSIS helpers are blocked by policy)
```

On machines with an Application Control policy that blocks electron-builder's
helper executables, the NSIS targets can fail with `spawn UNKNOWN`; the unpacked
directory and zip targets do not use those helpers and still work.

In the desktop app data lives in a JSON file under Electron's `userData` folder. In a browser it
lives in `localStorage` under `digital-guardian.safety.v1`. Both paths validate the document at the
storage boundary and refuse corrupt data instead of crashing.

## Verify it

```bash
npm run typecheck   # tsc --noEmit
npm run lint        # oxlint, warnings denied
npm test            # vitest: 68 tests across 7 files
npm run build       # typecheck + production Vite build
npm run scan:secrets
npm run verify      # all of the above, in order
```

`npm run verify` is the full gate. The suite covers domain defaults, storage-boundary validation,
backup/restore plans, approval tiers (including frozen tiers, self-approval refusal and dual
control), privacy masking, URL verification with a fake fetcher, the SSRF address classifier,
store persistence and audit snapshots, service workflows, and a React Testing Library smoke test
of the real UI.

## What works today

- **Workspace and actors**: two admin actors are created so approval gates are usable; more
  members (admin or user) can be added later. You cannot approve your own request.
- **Local verification** for four input kinds, plus an honest unsupported fifth:
  - **Message**: urgency, credential, payment, prize, attachment, impersonation and threat
    heuristics, with each signal listed as evidence.
  - **URL**: address-shape checks always run. With explicit per-submission opt-in (desktop only),
    the page is fetched by the SSRF-guarded Electron main process and the raw HTML is inspected
    for password forms, cross-origin password posts, recovery-phrase language, account-pressure
    language, frames and meta refresh.
  - **Claim**: sources, absolute language, vague authority, manipulative framing and uncontexted
    statistics. It never claims a claim is true or false.
  - **Privacy**: masked findings for emails, phones, SSNs, Luhn-valid card numbers, IP addresses,
    IBAN-like values, cloud keys, private-key headers and assigned credentials.
  - **Media**: reports `unsupported` with the reason; no fake deepfake score.
- **Masked-by-construction storage**: raw pasted text is discarded after the run. Records keep a
  masked preview and masked findings only. URL previews redact query values and fragments.
- **Quarantine bookkeeping**: idempotent records with a `pending → active → restored/failed`
  lifecycle. No file is ever moved, renamed or deleted; the record is what a human acts on.
- **Approval gates** with `auto`, `review` and `dual` tiers. The tier and payload are frozen on
  the request, so a later policy change cannot weaken the control retroactively. Dual control
  requires two distinct approvers.
- **Append-only audit trail** with actor, time, source and before/after snapshots for every
  transaction. Nothing mutates silently.
- **Report export** to real JSON or Markdown files (save dialog in Electron, download in the
  browser), containing the record, evidence, masked findings, recommendations and limitations.
- **Validated backup/restore** with a dry-run per-domain diff, checksum and schema checks; a
  malformed or edited document cannot replace live data.
- **Settings**: network mode, approval tiers (policy changes are themselves approval-gated),
  team management, backup/restore and a full local-data delete.
- **Persistent failure safety**: if a storage write fails, the in-memory state is not committed.

## Security and privacy model

- No AI provider, reputation service or cloud sync is ever contacted.
- The only optional network use is a URL fetch the user opts into per submission, and only in
  the desktop app. It is `http`/`https` only, rejects embedded credentials, resolves DNS and
  blocks private, loopback, link-local, CGNAT, multicast and unique-local ranges (including
  IPv4-mapped IPv6) before the request and before every redirect. It follows at most three
  redirects, aborts after 8 seconds and reads at most 512 KiB.
- The renderer is sandboxed with `contextIsolation: true`, `nodeIntegration: false` and a narrow
  preload bridge. No filesystem access reaches the page.
- Secrets are never written to disk: findings store only a short mask.

## Architecture

```
src/core/       types, validation, persistence (browser + desktop), store, approval policy,
                verifier (URL + privacy), analysis helpers, backup/restore, service
src/state/      React binding over the store (useSyncExternalStore)
src/ui/         React views
electron/       main process (persistence IPC, SSRF guard, guarded fetch, report saving),
                preload bridge and the standalone SSRF module
tests/          vitest + React Testing Library suites
scripts/        secret scan and deterministic icon generation
```

## Visible limits (also shown in the app)

- The verifier is heuristic. A clean result is not a safety guarantee, and no verdict is given
  when evidence is incomplete.
- Media authenticity, deepfake detection and metadata forensics are not implemented.
- Quarantine is bookkeeping only. The app cannot move, restore or delete files for you.
- URL fetching is unavailable in the browser build; the URL is still checked for address shape.
  DNS is checked before connecting, but a determined attacker could rebind DNS between the check
  and the connection. JavaScript is not executed and pages are not rendered.
- No reputation lookup, no antivirus driver, no kernel protection, no SOC, no law-enforcement
  tooling.
- The Electron build is unsigned. Signing, notarisation, auto-update metadata and an independent
  security review are separate release gates.

See `07-documentation/SOFTWARE_PRODUCT_2.md` for the product and commercial hypotheses.

## Firebase

- **Desktop publish target:** GitHub releases `shivang-jindal/digital-guardian-safety` (electron-builder `publish` config).
- **Firebase project:** `nexhub-github` (all Nex sites share this project).
- **Hosting site:** https://digitalguardian-nexhigh.web.app
- **Web app:** `Digital Guardian Web` (`1:558198861790:web:14a32a2207482437c1b74f`).
- **Web config (public by design - the apiKey is not a secret):**
  ```js
  { apiKey: "AIzaSyARiystwHlevMcBQQRtmhn6ABlLz72Dzos", authDomain: "nexhub-github.firebaseapp.com",
    projectId: "nexhub-github", storageBucket: "nexhub-github.firebasestorage.app",
    messagingSenderId: "558198861790", appId: "1:558198861790:web:14a32a2207482437c1b74f" }
  ```

- **Deploy:** `npm run build`, then `firebase deploy --only hosting:digitalguardian-nexhigh --project nexhub-github` (requires a hosting block with this site and `"public": "dist"`).
- **Authorized domains:** Firebase console -> Authentication -> Settings -> Authorized domains -> add `digitalguardian-nexhigh.web.app`.
- **Project quota:** new Firebase projects cannot be created (the org is at its 9-project limit), so sites live inside existing projects.
