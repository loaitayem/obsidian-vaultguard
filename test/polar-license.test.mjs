import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const {
  POLAR_VALIDATE_URL,
  POLAR_ORG_ID,
  POLAR_CHECKOUT_URL,
  OFFLINE_GRACE_MS,
  AUTO_REVERIFY_WINDOW_MS,
  PolarLicenseManager,
  checkFeatureAccess,
  verifyCacheIntegrity,
} = require('../src/license/polar.js');

const TEST_ORG_ID = '123e4567-e89b-12d3-a456-426614174000';
const TEST_KEY = 'VGPRO-TEST-KEY-998877';

test('1. unlicensed default state stays in Free Core, allows Free features, blocks Pro features with zero network calls', () => {
  let called = 0;
  const mgr = new PolarLicenseManager({
    organizationId: TEST_ORG_ID,
    requestUrl: async () => {
      called += 1;
      return { status: 200, json: {} };
    },
  });

  const state = mgr.getCachedState();
  assert.equal(state.valid, false);
  assert.equal(state.tier, 'free');
  assert.equal(called, 0);

  assert.equal(checkFeatureAccess('scan-vault', state).allowed, true);
  assert.equal(checkFeatureAccess('scan-active-note', state).allowed, true);
  assert.equal(checkFeatureAccess('copy-summary', state).allowed, true);
  assert.equal(checkFeatureAccess('schema-validation', state).allowed, false);
  assert.equal(checkFeatureAccess('bulk-repair', state).allowed, false);
  assert.equal(checkFeatureAccess('export-report', state).allowed, false);
});

test('2. placeholder organization_id fails closed without making any network request', async () => {
  let called = 0;
  const mgr = new PolarLicenseManager({
    organizationId: POLAR_ORG_ID,
    requestUrl: async () => {
      called += 1;
      return { status: 200, json: { status: 'granted' } };
    },
  });

  const res = await mgr.validateLicenseKey(TEST_KEY);
  assert.equal(res.valid, false);
  assert.equal(res.tier, 'free');
  assert.equal(res.status, 'misconfigured');
  assert.equal(called, 0);
});

test('3. empty, short, or whitespace-containing license keys fail closed with zero network calls', async () => {
  let called = 0;
  const mgr = new PolarLicenseManager({
    organizationId: TEST_ORG_ID,
    requestUrl: async () => {
      called += 1;
      return { status: 200, json: { status: 'granted' } };
    },
  });

  for (const bad of ['', '   ', 'abc', 'KEY WITH SPACES', 'KEY\nINJECT']) {
    const res = await mgr.validateLicenseKey(bad);
    assert.equal(res.valid, false);
    assert.equal(res.tier, 'free');
    assert.equal(res.status, 'invalid');
  }
  assert.equal(called, 0);
});

test('4. validation sends exact minimal POST payload { key, organization_id } to Polar endpoint with zero vault leakage', async () => {
  let captured = null;
  const mgr = new PolarLicenseManager({
    organizationId: TEST_ORG_ID,
    requestUrl: async (req) => {
      captured = req;
      return {
        status: 200,
        json: { id: 'lk_100', status: 'granted', expires_at: null },
      };
    },
  });

  const res = await mgr.validateLicenseKey(`  ${TEST_KEY}  `);
  assert.equal(res.valid, true);
  assert.equal(res.tier, 'pro');
  assert.equal(captured.url, POLAR_VALIDATE_URL);
  assert.equal(captured.method, 'POST');
  assert.equal(captured.contentType, 'application/json');
  assert.equal(captured.headers, undefined);

  const parsedBody = JSON.parse(captured.body);
  assert.deepEqual(Object.keys(parsedBody).sort(), ['key', 'organization_id']);
  assert.equal(parsedBody.key, TEST_KEY);
  assert.equal(parsedBody.organization_id, TEST_ORG_ID);
});

test('5. granted response activates Pro, saves integrity-sealed 30-day offline grace cache, and unlocks Pro features', async () => {
  let persisted = null;
  const t0 = Date.UTC(2026, 11, 14, 12, 0, 0);

  const mgr = new PolarLicenseManager({
    organizationId: TEST_ORG_ID,
    nowFn: () => t0,
    loadCache: () => persisted,
    saveCache: async (rec) => {
      persisted = rec;
    },
    requestUrl: async () => ({
      status: 200,
      json: { id: 'lk_200', status: 'granted', expires_at: null },
    }),
  });

  const res = await mgr.validateLicenseKey(TEST_KEY);
  assert.equal(res.valid, true);
  assert.equal(res.tier, 'pro');
  assert.equal(res.status, 'granted');
  assert.equal(res.graceUntil, t0 + OFFLINE_GRACE_MS);
  assert.ok(persisted && verifyCacheIntegrity(persisted));
  assert.equal(checkFeatureAccess('bulk-repair', res, t0).allowed, true);
  assert.equal(checkFeatureAccess('export-report', res, t0).allowed, true);
});

test('6. revoked or disabled status on HTTP 200 fails closed to Free and clears prior cached grant', async () => {
  let persisted = null;
  let apiResponse = { status: 200, json: { id: 'lk_300', status: 'granted', expires_at: null } };

  const mgr = new PolarLicenseManager({
    organizationId: TEST_ORG_ID,
    loadCache: () => persisted,
    saveCache: async (rec) => {
      persisted = rec;
    },
    requestUrl: async () => apiResponse,
  });

  const first = await mgr.validateLicenseKey(TEST_KEY);
  assert.equal(first.valid, true);
  assert.notEqual(persisted, null);

  apiResponse = { status: 200, json: { id: 'lk_300', status: 'revoked', expires_at: null } };
  const second = await mgr.validateLicenseKey(TEST_KEY);
  assert.equal(second.valid, false);
  assert.equal(second.tier, 'free');
  assert.equal(second.status, 'revoked');
  assert.equal(persisted, null);

  // Disabled flag with status=granted must also fail closed
  apiResponse = { status: 200, json: { id: 'lk_300', status: 'granted', disabled: true } };
  const third = await mgr.validateLicenseKey(TEST_KEY);
  assert.equal(third.valid, false);
  assert.equal(third.tier, 'free');
});

test('7. expired or malformed expires_at fails closed to Free and clears cache', async () => {
  let persisted = null;
  const now = Date.UTC(2026, 11, 14, 12, 0, 0);
  let expiresAt = '2026-12-01T00:00:00Z';

  const mgr = new PolarLicenseManager({
    organizationId: TEST_ORG_ID,
    nowFn: () => now,
    loadCache: () => persisted,
    saveCache: async (rec) => {
      persisted = rec;
    },
    requestUrl: async () => ({
      status: 200,
      json: { id: 'lk_exp', status: 'granted', expires_at: expiresAt },
    }),
  });

  const expiredRes = await mgr.validateLicenseKey(TEST_KEY);
  assert.equal(expiredRes.valid, false);
  assert.equal(expiredRes.tier, 'free');
  assert.equal(expiredRes.status, 'expired');
  assert.equal(persisted, null);

  expiresAt = 'not-a-real-date';
  const badDateRes = await mgr.validateLicenseKey(TEST_KEY);
  assert.equal(badDateRes.valid, false);
  assert.equal(badDateRes.tier, 'free');
  assert.equal(badDateRes.status, 'invalid_expiry');
});

test('8. HTTP 404 immediately clears prior cached grant and fails closed to Free', async () => {
  let persisted = null;
  let status = 200;

  const mgr = new PolarLicenseManager({
    organizationId: TEST_ORG_ID,
    loadCache: () => persisted,
    saveCache: async (rec) => {
      persisted = rec;
    },
    requestUrl: async () =>
      status === 200
        ? { status: 200, json: { id: 'lk_404', status: 'granted', expires_at: null } }
        : { status: 404, json: { detail: 'License key not found' } },
  });

  assert.equal((await mgr.validateLicenseKey(TEST_KEY)).valid, true);
  assert.notEqual(persisted, null);

  status = 404;
  const res = await mgr.validateLicenseKey(TEST_KEY);
  assert.equal(res.valid, false);
  assert.equal(res.tier, 'free');
  assert.equal(res.status, 'not_found');
  assert.equal(persisted, null);
  assert.equal(mgr.getCachedState(TEST_KEY).valid, false);
});

test('9. HTTP 422 and 403 immediately clear prior cached grant and fail closed to Free', async () => {
  let persisted = null;
  let resp = { status: 200, json: { id: 'lk_422', status: 'granted' } };

  const mgr = new PolarLicenseManager({
    organizationId: TEST_ORG_ID,
    loadCache: () => persisted,
    saveCache: async (rec) => {
      persisted = rec;
    },
    requestUrl: async () => resp,
  });

  assert.equal((await mgr.validateLicenseKey(TEST_KEY)).valid, true);
  resp = { status: 422, json: { detail: 'License key revoked' } };
  const r422 = await mgr.validateLicenseKey(TEST_KEY);
  assert.equal(r422.valid, false);
  assert.equal(r422.tier, 'free');
  assert.equal(persisted, null);

  resp = { status: 200, json: { id: 'lk_403', status: 'granted' } };
  assert.equal((await mgr.validateLicenseKey(TEST_KEY)).valid, true);
  resp = { status: 403, json: { detail: 'Forbidden' } };
  const r403 = await mgr.validateLicenseKey(TEST_KEY);
  assert.equal(r403.valid, false);
  assert.equal(r403.tier, 'free');
  assert.equal(persisted, null);
});

test('10. network error honors 30-day offline grace cache when previously granted', async () => {
  let persisted = null;
  let now = Date.UTC(2026, 11, 1, 0, 0, 0);
  let offline = false;

  const mgr = new PolarLicenseManager({
    organizationId: TEST_ORG_ID,
    nowFn: () => now,
    loadCache: () => persisted,
    saveCache: async (rec) => {
      persisted = rec;
    },
    requestUrl: async () => {
      if (offline) throw new Error('ENOTFOUND api.polar.sh');
      return { status: 200, json: { id: 'lk_off', status: 'granted', expires_at: null } };
    },
  });

  assert.equal((await mgr.validateLicenseKey(TEST_KEY)).valid, true);

  // Day 29 offline -> still valid via offline_grace
  offline = true;
  now += 29 * 24 * 60 * 60 * 1000;
  const graceRes = await mgr.validateLicenseKey(TEST_KEY);
  assert.equal(graceRes.valid, true);
  assert.equal(graceRes.tier, 'pro');
  assert.equal(graceRes.status, 'offline_grace');
  assert.equal(graceRes.offline, true);
});

test('11. HTTP 503 server error honors 30-day offline grace cache when previously granted', async () => {
  let persisted = null;
  let now = Date.UTC(2026, 11, 1, 0, 0, 0);
  let status = 200;

  const mgr = new PolarLicenseManager({
    organizationId: TEST_ORG_ID,
    nowFn: () => now,
    loadCache: () => persisted,
    saveCache: async (rec) => {
      persisted = rec;
    },
    requestUrl: async () =>
      status === 200
        ? { status: 200, json: { id: 'lk_503', status: 'granted', expires_at: null } }
        : { status: 503, text: 'Service Unavailable' },
  });

  assert.equal((await mgr.validateLicenseKey(TEST_KEY)).valid, true);
  status = 503;
  now += 5 * 24 * 60 * 60 * 1000;
  const res = await mgr.validateLicenseKey(TEST_KEY);
  assert.equal(res.valid, true);
  assert.equal(res.status, 'offline_grace');
  assert.equal(res.httpStatus, 503);
});

test('12. network error after 30-day grace window expires fails closed to Free (grace_expired)', async () => {
  let persisted = null;
  let now = Date.UTC(2026, 11, 1, 0, 0, 0);
  let offline = false;

  const mgr = new PolarLicenseManager({
    organizationId: TEST_ORG_ID,
    nowFn: () => now,
    loadCache: () => persisted,
    saveCache: async (rec) => {
      persisted = rec;
    },
    requestUrl: async () => {
      if (offline) throw new Error('Offline');
      return { status: 200, json: { id: 'lk_exp30', status: 'granted', expires_at: null } };
    },
  });

  assert.equal((await mgr.validateLicenseKey(TEST_KEY)).valid, true);

  // Day 30 + 1 second offline -> grace expired -> Free
  offline = true;
  now += OFFLINE_GRACE_MS + 1000;
  const res = await mgr.validateLicenseKey(TEST_KEY);
  assert.equal(res.valid, false);
  assert.equal(res.tier, 'free');
  assert.equal(res.status, 'grace_expired');
  assert.equal(checkFeatureAccess('bulk-repair', res, now).allowed, false);
});

test('13. network error with no prior grant fails closed to Free (network_error)', async () => {
  const mgr = new PolarLicenseManager({
    organizationId: TEST_ORG_ID,
    requestUrl: async () => {
      throw new Error('ECONNREFUSED');
    },
  });

  const res = await mgr.validateLicenseKey(TEST_KEY);
  assert.equal(res.valid, false);
  assert.equal(res.tier, 'free');
  assert.equal(res.status, 'network_error');
  assert.equal(res.offline, true);
});

test('14. tampered offline grace cache or backwards clock skew >24h fails closed to Free', async () => {
  let persisted = null;
  let now = Date.UTC(2026, 11, 10, 0, 0, 0);

  const mgr = new PolarLicenseManager({
    organizationId: TEST_ORG_ID,
    nowFn: () => now,
    loadCache: () => persisted,
    saveCache: async (rec) => {
      persisted = rec;
    },
    requestUrl: async () => ({
      status: 200,
      json: { id: 'lk_tamper', status: 'granted', expires_at: null },
    }),
  });

  assert.equal((await mgr.validateLicenseKey(TEST_KEY)).valid, true);

  // Backwards clock skew > 24h
  now -= 48 * 60 * 60 * 1000;
  const skewState = mgr.getCachedState(TEST_KEY);
  assert.equal(skewState.valid, false);
  assert.equal(skewState.status, 'clock_skew');

  // Restore clock, tamper graceUntil in persisted JSON
  now += 48 * 60 * 60 * 1000;
  persisted = { ...persisted, graceUntil: now + 999 * 24 * 60 * 60 * 1000 };
  const tamperedState = mgr.getCachedState(TEST_KEY);
  assert.equal(tamperedState.valid, false);
  assert.equal(tamperedState.tier, 'free');
  assert.equal(tamperedState.status, 'unlicensed');
});

test('15. cached license enforces live expiresAt even inside 30-day offline grace window', async () => {
  let persisted = null;
  let now = Date.UTC(2026, 11, 1, 0, 0, 0);
  const expiresIso = new Date(now + 10 * 24 * 60 * 60 * 1000).toISOString();

  const mgr = new PolarLicenseManager({
    organizationId: TEST_ORG_ID,
    nowFn: () => now,
    loadCache: () => persisted,
    saveCache: async (rec) => {
      persisted = rec;
    },
    requestUrl: async () => ({
      status: 200,
      json: { id: 'lk_ttl', status: 'granted', expires_at: expiresIso },
    }),
  });

  const granted = await mgr.validateLicenseKey(TEST_KEY);
  assert.equal(granted.valid, true);

  // Advance 11 days (inside 30-day grace, past 10-day license expiry)
  now += 11 * 24 * 60 * 60 * 1000;
  const state = mgr.getCachedState(TEST_KEY);
  assert.equal(state.valid, false);
  assert.equal(state.tier, 'free');
  assert.equal(state.status, 'expired');
  assert.equal(checkFeatureAccess('schema-validation', granted, now).allowed, false);
});

test('16. clearLicense removes persisted cache and immediately returns to Free Core', async () => {
  let persisted = null;
  const mgr = new PolarLicenseManager({
    organizationId: TEST_ORG_ID,
    loadCache: () => persisted,
    saveCache: async (rec) => {
      persisted = rec;
    },
    requestUrl: async () => ({
      status: 200,
      json: { id: 'lk_clr', status: 'granted', expires_at: null },
    }),
  });

  assert.equal((await mgr.validateLicenseKey(TEST_KEY)).valid, true);
  assert.notEqual(persisted, null);

  const cleared = await mgr.clearLicense();
  assert.equal(cleared.valid, false);
  assert.equal(cleared.tier, 'free');
  assert.equal(persisted, null);
  assert.equal(mgr.getCachedState(TEST_KEY).valid, false);
});

test('17. non-JSON 502/503 response with throwing response.json getter never throws out of validateLicenseKey (F-20)', async () => {
  const mgr = new PolarLicenseManager({
    organizationId: TEST_ORG_ID,
    requestUrl: async () => ({
      status: 502,
      text: '<html>Bad Gateway</html>',
      get json() { throw new SyntaxError('Unexpected token <'); },
    }),
  });
  const res = await mgr.validateLicenseKey(TEST_KEY);
  assert.equal(res.valid, false);
  assert.equal(res.status, 'server_error');
  assert.equal(res.httpStatus, 502);
});

test('18. near-expiry auto re-verify window is 5 days and placeholder checkout URL stays guarded (F-22, F-24)', () => {
  assert.equal(AUTO_REVERIFY_WINDOW_MS, 5 * 24 * 60 * 60 * 1000);
  assert.match(POLAR_CHECKOUT_URL, /PLACEHOLDER/);
});

test('19. getCachedState(null) preserves active Pro cache independent of unsaved input edits (F-21)', async () => {
  let persisted = null;
  const mgr = new PolarLicenseManager({
    organizationId: TEST_ORG_ID,
    loadCache: () => persisted,
    saveCache: async (rec) => { persisted = rec; },
    requestUrl: async () => ({ status: 200, json: { id: 'lk_edit', status: 'granted', expires_at: null } }),
  });
  await mgr.validateLicenseKey(TEST_KEY);
  assert.equal(mgr.getCachedState(null).valid, true);
  assert.equal(mgr.getCachedState(`${TEST_KEY}-DIFFERENT`).status, 'key_mismatch');
});
