# Polar.sh License & Obsidian Release Setup Guide

Follow these steps before publishing a public VaultGuard release so Pro license activation connects to your live Polar.sh organization.

## 1. Create the Polar.sh Product & License Key Benefit

1. Open your Polar.sh Dashboard and create a one-time product:
   - **Name:** `VaultGuard Pro — Lifetime License`
   - **Price:** `$19 USD` (one-time)
   - **Benefit:** Add a **License Keys** benefit (recommended prefix `VGPRO`, no expiration for lifetime access).
2. Copy your **Organization ID** (UUID format) from **Polar.sh -> Settings -> General**.
3. Create a **Checkout Link** for the product and copy its HTTPS URL (`https://buy.polar.sh/polar_cl_...`).

## 2. Inject Live Polar Constants

Open `src/license/polar.js` and replace the two compile-time placeholders:

- `POLAR_ORG_ID`: replace `'POLAR_ORG_ID_PLACEHOLDER'` with your Polar Organization UUID.
- `POLAR_CHECKOUT_URL`: replace `'https://polar.sh/checkout/POLAR_CHECKOUT_PLACEHOLDER'` with your Polar Checkout Link URL.

VaultGuard intentionally compiles these values into source (rather than user-editable settings) and fails closed if a placeholder remains.

## 3. Rebuild & Verify Determinism

```sh
npm run build
node --check main.js
npm test
```

Confirm two consecutive `npm run build` runs produce byte-identical `main.js` SHA-256 digests before tagging the GitHub release (`1.0.0`) with `main.js`, `manifest.json`, and `styles.css`.

## 4. Publish to the Obsidian Community Directory

1. Create a free Obsidian account and connect your GitHub repository on `https://community.obsidian.md`.
2. Select payment type **Optional payment** (matches the README disclosure).
3. Run the automated directory check and publish once all checks pass.
