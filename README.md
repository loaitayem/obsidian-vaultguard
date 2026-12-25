# VaultGuard

Audit Obsidian vault links, orphan notes, orphan attachments, duplicate note titles, and YAML frontmatter schemas with safe dry-run repairs — on Desktop, iOS, and Android.

## Free vs Pro & Network Disclosure

**Payment disclosure:** VaultGuard ships with a complete **Free Core** tier and an optional **$19 one-time lifetime Pro license** unlocked via a Polar.sh license key. No subscription is required. Purchasing a Pro license creates a Polar.sh checkout and customer record with your email address so Polar.sh can deliver and manage your license key.

**Network disclosure:**
- **Free Core is 100% offline** and makes **zero network requests**.
- **Optional Pro license validation** makes a single HTTPS `POST` request to Polar.sh (`https://api.polar.sh/v1/customer-portal/license-keys/validate`) **only** when you explicitly enter a license key and click **Activate license** or **Re-verify license** in plugin settings, or during one automatic background re-verification on plugin load when an already-activated Pro cache is within 5 days of its 30-day offline grace expiry.
- **Exact payload sent:** `{"key": "<your-license-key>", "organization_id": "<polar-org-id>"}` — nothing else.
- **Zero telemetry and zero vault data transmission:** VaultGuard never transmits note contents, file paths, metadata, analytics, or usage telemetry to any remote service.
- **30-day offline grace cache:** Once validated, Pro status is stored in a tamper-evident local cache in `.obsidian/plugins/vaultguard-audit/data.json` so Pro features continue to work offline for up to 30 days between re-verifications. Revoked, expired, or invalid keys fall back to Free Core on the next re-verification (or once an explicit expiration timestamp passes).

## Feature Comparison

| Feature | Free Core (`$0`, 100% Offline) | Pro (`$19` One-Time Lifetime) |
|---|---|---|
| Vault Health Score (`0–100`) & interactive sidebar | Full vault & active-note scan | Same + saved trend snapshots displayed in the audit sidebar |
| Broken wikilinks & Markdown links (ignoring code blocks & comments) | Included | Included |
| Broken heading (`#heading`, `#Parent#Child`) & block (`#^block-id`) anchors | Included | Included |
| Orphan notes, orphan attachments (non-Markdown files) & duplicate basenames | Included | Included |
| Malformed YAML frontmatter & empty-property detection | Included | Included |
| Click-to-open findings at exact line number | Included | Included |
| Custom YAML Frontmatter Schema Rulesets per folder/tag | — | Included (`string`, `number`, `boolean`, Gregorian `date`, `array`, enums, bounded regex checks) |
| Safe dry-run bulk repair planner & in-product reversible rollback | Single-note preview (read-only) | Full vault batch diff preview, SHA-256 `vault.process` apply, `vaultguard-rollback-<ts>.json` & **Restore from rollback** |
| Audit report export (Markdown, RFC-4180 CSV, JSON) | Copy summary stats | One-click Markdown, formula-safe CSV, and JSON export (via Export format picker) |

## Commands

- **Scan vault** — Runs a full vault audit (excluding the configured export folder) and opens the VaultGuard sidebar.
- **Scan active note** — Audits the currently focused note for broken links, anchors, and frontmatter issues.
- **Open audit view** — Opens or focuses the VaultGuard sidebar pane (includes format selector and **Restore from rollback**).
- **Export report** *(Pro)* — Writes Markdown, CSV, or JSON audit reports into your configured export folder.
- **Plan bulk repair** — Shows a read-only single-note dry-run preview in Free Core, or a full-vault batch diff preview with SHA-256 protected apply and reversible rollback manifest in Pro.

## Development & Deterministic Build

VaultGuard has **zero external npm dependencies** and produces a clean, readable, byte-reproducible CommonJS `main.js`:

```sh
npm run build
node --check main.js
npm test
```

## Release Configuration (`POLAR-SETUP.md`)

Before publishing a release, follow [POLAR-SETUP.md](./POLAR-SETUP.md) to replace the placeholder `POLAR_ORG_ID` and `POLAR_CHECKOUT_URL` constants in `src/license/polar.js` with your Polar.sh organization UUID and checkout link, then re-run `npm run build` and `npm test`.

## License

[Free to use, not to resell](./LICENSE)

© 2026 FABROQ LLC. Terms of use: see [LICENSE](LICENSE).
