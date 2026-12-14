'use strict';
// VaultGuard Polar.sh License Validator (30-Day Offline Grace Cache, zero telemetry).

const { sha256Hex } = require('../engine/parser');

const POLAR_VALIDATE_URL = 'https://api.polar.sh/v1/customer-portal/license-keys/validate';
const POLAR_ORG_ID = 'POLAR_ORG_ID_PLACEHOLDER';
const POLAR_CHECKOUT_URL = 'https://polar.sh/checkout/POLAR_CHECKOUT_PLACEHOLDER';
const OFFLINE_GRACE_MS = 30 * 24 * 60 * 60 * 1000;
const AUTO_REVERIFY_WINDOW_MS = 5 * 24 * 60 * 60 * 1000;
const MAX_BACKWARDS_SKEW_MS = 24 * 60 * 60 * 1000;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VALID_KEY_RE = /^[\x21-\x7E]{6,200}$/;
const FREE_FEATURES = Object.freeze(['scan-vault', 'scan-active-note', 'audit-view', 'copy-summary', 'single-note-preview']);
const PRO_FEATURES = Object.freeze(['schema-validation', 'bulk-repair', 'export-report', 'trend-snapshots', 'scope-presets']);

function isValidUuid(v) { return typeof v === 'string' && UUID_RE.test(v.trim()); }
function isPlaceholderOrgId(id) { return typeof id !== 'string' || !id.trim() || id.includes('PLACEHOLDER') || !isValidUuid(id); }
function redactLicenseKey(raw) { const k = String(raw || '').trim(); return k.length <= 8 ? '****' : `${k.slice(0, 4)}...${k.slice(-4)}`; }
function parseExpiresAt(raw) {
  if (raw === null || raw === undefined || raw === '') return { ok: true, ms: null };
  const ms = typeof raw === 'number' ? raw : Date.parse(String(raw));
  return Number.isFinite(ms) ? { ok: true, ms } : { ok: false, ms: NaN };
}

function computeCacheIntegrity(r) {
  return sha256Hex(`vaultguard-polar-cache-v1|${JSON.stringify({
    version: r.version, keyHash: r.keyHash, organizationId: r.organizationId,
    licenseId: r.licenseId || null, status: r.status, tier: r.tier,
    validatedAt: r.validatedAt, graceUntil: r.graceUntil, expiresAt: r.expiresAt,
  })}`);
}

function verifyCacheIntegrity(r) {
  if (!r || typeof r !== 'object' || typeof r.integrity !== 'string') return false;
  const exp = computeCacheIntegrity(r);
  if (r.integrity.length !== exp.length) return false;
  let diff = 0;
  for (let i = 0; i < exp.length; i += 1) diff |= r.integrity.charCodeAt(i) ^ exp.charCodeAt(i);
  return diff === 0;
}

function isLicenseActive(st, now = Date.now()) {
  if (!st || st.valid !== true || st.tier !== 'pro' || (st.status !== 'granted' && st.status !== 'offline_grace')) {
    return { active: false, reason: 'This feature requires a VaultGuard Pro license key.' };
  }
  if (st.expiresAt !== null && st.expiresAt !== undefined && (!Number.isFinite(st.expiresAt) || now >= st.expiresAt)) {
    return { active: false, reason: 'Your VaultGuard Pro license has expired.' };
  }
  if (typeof st.validatedAt === 'number' && now < st.validatedAt - MAX_BACKWARDS_SKEW_MS) {
    return { active: false, reason: 'System clock skew detected. Please re-verify your license key.' };
  }
  if (typeof st.graceUntil === 'number' && now > st.graceUntil) {
    return { active: false, reason: '30-day offline grace period expired. Please reconnect and re-verify.' };
  }
  return { active: true, reason: '' };
}

function checkFeatureAccess(feature, licenseState, now = Date.now()) {
  const active = isLicenseActive(licenseState, now);
  if (FREE_FEATURES.includes(feature)) {
    return { allowed: true, tier: active.active ? 'pro' : 'free', isProFeature: false, reason: 'Included in VaultGuard Free Core.' };
  }
  if (active.active) {
    return { allowed: true, tier: 'pro', isProFeature: PRO_FEATURES.includes(feature), reason: licenseState.status === 'offline_grace' ? 'Unlocked via 30-day offline grace cache.' : 'Unlocked via Polar.sh Pro license.' };
  }
  return { allowed: false, tier: 'free', isProFeature: true, reason: active.reason };
}

function fail(status, message, extra = {}) {
  return { valid: false, tier: 'free', status, offline: false, message, ...extra };
}

class PolarLicenseManager {
  constructor(opts = {}) {
    this.requestUrl = typeof opts.requestUrl === 'function' ? opts.requestUrl : null;
    this.organizationId = typeof opts.organizationId === 'string' ? opts.organizationId.trim() : POLAR_ORG_ID;
    this.validateUrl = opts.validateUrl || POLAR_VALIDATE_URL;
    this.checkoutUrl = opts.checkoutUrl || POLAR_CHECKOUT_URL;
    this.gracePeriodMs = typeof opts.gracePeriodMs === 'number' ? opts.gracePeriodMs : OFFLINE_GRACE_MS;
    this.nowFn = typeof opts.nowFn === 'function' ? opts.nowFn : () => Date.now();
    this._memoryCache = null;
    this._loadCacheFn = typeof opts.loadCache === 'function' ? opts.loadCache : null;
    this._saveCacheFn = typeof opts.saveCache === 'function' ? opts.saveCache : null;
  }

  _readCache() {
    const raw = this._loadCacheFn ? this._loadCacheFn() : this._memoryCache;
    return raw && typeof raw === 'object' && raw.organizationId === this.organizationId && verifyCacheIntegrity(raw) ? raw : null;
  }

  async _writeCache(record) {
    const sealed = { ...record, integrity: computeCacheIntegrity(record) };
    this._memoryCache = sealed;
    if (this._saveCacheFn) await this._saveCacheFn(sealed);
    return sealed;
  }

  async clearLicense() {
    this._memoryCache = null;
    if (this._saveCacheFn) await this._saveCacheFn(null);
    return fail('unlicensed', 'Pro license cleared. VaultGuard is running in Free Core mode.');
  }

  getCachedState(expectedKey = null) {
    const record = this._readCache();
    if (!record) return fail('unlicensed', 'Running in Free Core mode.');
    if (expectedKey !== null && expectedKey !== undefined && sha256Hex(String(expectedKey).trim()) !== record.keyHash) {
      return fail('key_mismatch', 'Entered key does not match cached license.');
    }
    if (record.status !== 'granted') return fail(record.status || 'revoked', 'Cached license is not granted.');
    const now = this.nowFn();
    if (record.expiresAt !== null && record.expiresAt !== undefined && (!Number.isFinite(record.expiresAt) || now >= record.expiresAt)) {
      return fail('expired', 'Pro license has expired.', { offline: true });
    }
    if (typeof record.validatedAt !== 'number' || now < record.validatedAt - MAX_BACKWARDS_SKEW_MS) {
      return fail('clock_skew', 'System clock skew detected. Reconnect to re-verify.', { offline: true });
    }
    if (now > record.graceUntil) {
      return fail('grace_expired', '30-day offline grace period expired. Reconnect to re-verify.', { offline: true });
    }
    return {
      valid: true, tier: 'pro', status: 'offline_grace', offline: true,
      licenseId: record.licenseId || null, redactedKey: record.redactedKey,
      validatedAt: record.validatedAt, graceUntil: record.graceUntil, expiresAt: record.expiresAt,
      message: 'Pro active via 30-day offline grace cache.',
    };
  }

  async validateLicenseKey(rawKey) {
    const trimmedKey = typeof rawKey === 'string' ? rawKey.trim() : '';
    if (!trimmedKey || !VALID_KEY_RE.test(trimmedKey)) return fail('invalid', 'License key format is invalid.');
    if (isPlaceholderOrgId(this.organizationId)) return fail('misconfigured', 'Polar organization ID is not configured yet. See POLAR-SETUP.md.');
    if (!this.requestUrl) return fail('misconfigured', 'Network adapter is unavailable.');

    let response;
    try {
      response = await this.requestUrl({
        url: this.validateUrl, method: 'POST', contentType: 'application/json',
        body: JSON.stringify({ key: trimmedKey, organization_id: this.organizationId }), throw: false,
      });
    } catch (err) {
      const cached = this.getCachedState(trimmedKey);
      if (cached.valid) return { ...cached, networkError: err && err.message ? err.message : 'Network error' };
      if (['grace_expired', 'expired', 'clock_skew'].includes(cached.status)) return cached;
      return fail('network_error', 'Could not reach Polar.sh to validate license key.', { offline: true });
    }

    const statusCode = response && typeof response.status === 'number' ? response.status : 0;
    let json = null;
    if (response) {
      try {
        const parsedJson = response.json;
        if (parsedJson && typeof parsedJson === 'object') json = parsedJson;
      } catch {
        json = null;
      }
      if (!json && typeof response.text === 'string' && response.text.trim()) {
        try { json = JSON.parse(response.text); } catch { json = null; }
      }
    }

    if (statusCode === 404 || statusCode === 400 || statusCode === 403 || statusCode === 422) {
      await this.clearLicense();
      const detail = json && typeof json.detail === 'string' ? json.detail : statusCode === 404 ? 'License key not found.' : 'License key invalid or revoked.';
      return fail(statusCode === 404 ? 'not_found' : 'revoked', detail, { httpStatus: statusCode });
    }
    if (statusCode >= 500) {
      const cached = this.getCachedState(trimmedKey);
      if (cached.valid || ['grace_expired', 'expired', 'clock_skew'].includes(cached.status)) return { ...cached, httpStatus: statusCode };
      return fail('server_error', `Polar.sh temporarily unavailable (HTTP ${statusCode}).`, { offline: true, httpStatus: statusCode });
    }
    if (statusCode !== 200 || !json || typeof json !== 'object') {
      return fail('error', `Unexpected Polar.sh response (HTTP ${statusCode}).`, { httpStatus: statusCode });
    }

    const apiStatus = String(json.status || '').toLowerCase();
    if (apiStatus !== 'granted' || json.disabled === true) {
      await this.clearLicense();
      return fail(apiStatus || 'revoked', `License key status is "${apiStatus || 'disabled'}".`);
    }

    const now = this.nowFn();
    const exp = parseExpiresAt(json.expires_at);
    if (!exp.ok) { await this.clearLicense(); return fail('invalid_expiry', 'Unparseable license expiration timestamp.'); }
    if (exp.ms !== null && now >= exp.ms) { await this.clearLicense(); return fail('expired', 'License key has expired.'); }

    const rec = {
      version: 1, keyHash: sha256Hex(trimmedKey), redactedKey: redactLicenseKey(trimmedKey),
      organizationId: this.organizationId, licenseId: json.id || null, status: 'granted', tier: 'pro',
      validatedAt: now, graceUntil: now + this.gracePeriodMs, expiresAt: exp.ms,
    };
    await this._writeCache(rec);
    return {
      valid: true, tier: 'pro', status: 'granted', offline: false,
      licenseId: rec.licenseId, redactedKey: rec.redactedKey,
      validatedAt: rec.validatedAt, graceUntil: rec.graceUntil, expiresAt: rec.expiresAt,
      message: 'VaultGuard Pro license activated.',
    };
  }
}

module.exports = {
  POLAR_VALIDATE_URL, POLAR_ORG_ID, POLAR_CHECKOUT_URL, OFFLINE_GRACE_MS, AUTO_REVERIFY_WINDOW_MS, MAX_BACKWARDS_SKEW_MS,
  FREE_FEATURES, PRO_FEATURES, isValidUuid, isPlaceholderOrgId, redactLicenseKey,
  computeCacheIntegrity, verifyCacheIntegrity, isLicenseActive, checkFeatureAccess, PolarLicenseManager,
};
