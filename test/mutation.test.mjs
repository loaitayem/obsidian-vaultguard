import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SRC_DIR = path.resolve(__dirname, '..', 'src');
const nodeRequire = createRequire(import.meta.url);

/**
 * Real source-code mutation loader.
 * Reads the real module source from `src/`, applies a deterministic targeted mutation
 * (asserting the mutation actually modified the source code), and executes the mutated
 * CommonJS module in an isolated in-memory VM context.
 */
function loadMutatedModule(relPath, targetSnippet, mutatedSnippet) {
  const absPath = path.join(SRC_DIR, relPath);
  const originalSource = fs.readFileSync(absPath, 'utf8');
  assert.ok(
    originalSource.includes(targetSnippet),
    `Mutation target snippet not found in src/${relPath}: ${targetSnippet}`
  );
  const mutatedSource = originalSource.replace(targetSnippet, mutatedSnippet);
  assert.notEqual(mutatedSource, originalSource, `Mutation did not alter src/${relPath}`);

  const moduleDir = path.dirname(absPath);
  const mod = { exports: {} };
  const localRequire = (req) => {
    if (req.startsWith('.')) {
      return nodeRequire(path.resolve(moduleDir, req));
    }
    return nodeRequire(req);
  };

  const wrapped = `(function (module, exports, require) {\n${mutatedSource}\n})`;
  const script = new vm.Script(wrapped, { filename: `mutated:${relPath}` });
  const factory = script.runInNewContext({
    console,
    Date,
    Math,
    Number,
    String,
    Boolean,
    Array,
    Object,
    Map,
    Set,
    RegExp,
    Error,
    TypeError,
    JSON,
    decodeURIComponent,
    encodeURIComponent,
  });
  factory(mod, mod.exports, localRequire);
  return mod.exports;
}

const realParser = nodeRequire('../src/engine/parser.js');
const realAuditor = nodeRequire('../src/engine/auditor.js');
const realSchema = nodeRequire('../src/engine/schema.js');
const realRepair = nodeRequire('../src/engine/repair.js');
const realExporter = nodeRequire('../src/engine/exporter.js');
const realPolar = nodeRequire('../src/license/polar.js');

const TEST_ORG_ID = '123e4567-e89b-12d3-a456-426614174000';
const TEST_KEY = 'VGPRO-MUTANT-TEST-0001';

test('Mutation 1 (parser.js): disabling fenced code-block stripping is caught', () => {
  const md = 'Real [[Good]]\n```md\n[[CodeBlockFake]]\n```\n';
  const checkInvariant = (mod) => {
    const parsed = mod.parseNote('a.md', md);
    assert.equal(parsed.links.length, 1);
    assert.equal(parsed.links[0].target, 'Good');
  };

  assert.doesNotThrow(() => checkInvariant(realParser));

  const mutant = loadMutatedModule(
    'engine/parser.js',
    'inFence = true;',
    'inFence = false;'
  );
  assert.throws(() => checkInvariant(mutant));
});

test('Mutation 2 (parser.js): bypassing prototype-pollution frontmatter key guard is caught', () => {
  const md = '---\n__proto__: evil\ntitle: Safe\n---\nBody';
  const checkInvariant = (mod) => {
    const fm = mod.parseFrontmatter(md);
    assert.ok(fm.errors.some((e) => e.code === 'prototype-pollution-key'));
  };

  assert.doesNotThrow(() => checkInvariant(realParser));

  const mutant = loadMutatedModule(
    'engine/parser.js',
    'if (DANGEROUS_KEYS.has(key)) {',
    'if (false && DANGEROUS_KEYS.has(key)) {'
  );
  assert.throws(() => checkInvariant(mutant));
});

test('Mutation 3 (auditor.js): breaking orphan-note detection condition is caught', () => {
  const snapshot = {
    notes: [
      { path: 'Hub.md', content: '[[Child]]' },
      { path: 'Child.md', content: '[[Hub]]' },
      { path: 'Orphan.md', content: 'No inbound links' },
    ],
  };
  const checkInvariant = (mod) => {
    const report = mod.auditVault(snapshot);
    assert.equal(report.summary.orphanNotes, 1);
    assert.ok(report.findings.some((f) => f.type === 'orphan-note' && f.file === 'Orphan.md'));
  };

  assert.doesNotThrow(() => checkInvariant(realAuditor));

  const mutant = loadMutatedModule(
    'engine/auditor.js',
    'if ((inboundCounts.get(note.path) || 0) === 0) {',
    'if ((inboundCounts.get(note.path) || 0) < 0) {'
  );
  assert.throws(() => checkInvariant(mutant));
});

test('Mutation 4 (auditor.js): breaking missing heading anchor detection is caught', () => {
  const snapshot = {
    notes: [
      { path: 'A.md', content: '[[B#NonexistentHeading]]' },
      { path: 'B.md', content: '# Actual Heading\n[[A]]' },
    ],
  };
  const checkInvariant = (mod) => {
    const report = mod.auditVault(snapshot);
    assert.equal(report.summary.brokenAnchors, 1);
    assert.ok(report.findings.some((f) => f.type === 'broken-heading'));
  };

  assert.doesNotThrow(() => checkInvariant(realAuditor));

  const mutant = loadMutatedModule(
    'engine/auditor.js',
    'if (!foundHeading) {',
    'if (false && !foundHeading) {'
  );
  assert.throws(() => checkInvariant(mutant));
});

test('Mutation 5 (schema.js): breaking Gregorian leap-year date validation is caught', () => {
  const checkInvariant = (mod) => {
    assert.equal(mod.isValidIsoDate('2024-02-29'), true);
    assert.equal(mod.isValidIsoDate('2026-02-29'), false);
  };

  assert.doesNotThrow(() => checkInvariant(realSchema));

  const mutant = loadMutatedModule(
    'engine/schema.js',
    'const daysInMonth = [31, isLeap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];',
    'const daysInMonth = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];'
  );
  assert.throws(() => checkInvariant(mutant));
});

test('Mutation 6 (schema.js): disabling ReDoS nested-quantifier regex guard is caught', () => {
  const checkInvariant = (mod) => {
    assert.equal(mod.compileSafeRegex('(a+)+$').ok, false);
  };

  assert.doesNotThrow(() => checkInvariant(realSchema));

  const mutant = loadMutatedModule(
    'engine/schema.js',
    'NESTED_QUANTIFIER_RE.test(pattern) ||',
    'false ||'
  );
  assert.throws(() => checkInvariant(mutant));
});

test('Mutation 7 (repair.js): allowing ambiguous multi-candidate link rewrite is caught', () => {
  const files = {
    'Index.md': '[[old/Dup]]',
    'dir1/Dup.md': '[[Index]]',
    'dir2/Dup.md': '[[Index]]',
  };
  const notes = Object.entries(files).map(([p, content]) => ({ path: p, content }));
  const report = realAuditor.auditVault({ notes });

  const checkInvariant = (mod) => {
    const plan = mod.planBulkRepairs(report, files);
    assert.equal(plan.filePlans.length, 0);
    assert.equal(plan.skipped[0].reason, 'ambiguous-candidates');
  };

  assert.doesNotThrow(() => checkInvariant(realRepair));

  const mutant = loadMutatedModule(
    'engine/repair.js',
    'if (candidates.length !== 1) {',
    'if (candidates.length === 0) {'
  );
  assert.throws(() => checkInvariant(mutant));
});

test('Mutation 8 (repair.js): skipping rollback afterHash tamper guard is caught', () => {
  const files = {
    'Index.md': '[Doc](docs/Spec)',
    'docs/Spec.md': '[[Index]]',
  };
  const notes = Object.entries(files).map(([p, content]) => ({ path: p, content }));
  const report = realAuditor.auditVault({ notes });
  const plan = realRepair.planBulkRepairs(report, files);
  const applied = realRepair.applyRepairPlan(files, plan);
  const diverged = { ...applied.updatedFiles, 'Index.md': 'Changed externally' };

  const checkInvariant = (mod) => {
    const rb = mod.applyRollback(diverged, applied.rollbackManifest);
    assert.equal(rb.ok, false);
    assert.equal(rb.errors[0].reason, 'after-hash-mismatch');
  };

  assert.doesNotThrow(() => checkInvariant(realRepair));

  const mutant = loadMutatedModule(
    'engine/repair.js',
    'if (!force && currentHash !== entry.afterHash) {',
    'if (false && !force && currentHash !== entry.afterHash) {'
  );
  assert.throws(() => checkInvariant(mutant));
});

test('Mutation 9 (exporter.js): disabling CSV formula-injection neutralization is caught', () => {
  const checkInvariant = (mod) => {
    const out = mod.neutralizeCsvCell('=CMD|\' /C calc\'!A0');
    assert.ok(out.startsWith("'="), `Expected leading quote neutralization, got: ${out}`);
  };

  assert.doesNotThrow(() => checkInvariant(realExporter));

  const mutant = loadMutatedModule(
    'engine/exporter.js',
    'if (FORMULA_RAW_START_RE.test(str) || FORMULA_STRIPPED_START_RE.test(str)) {',
    'if (false) {'
  );
  assert.throws(() => checkInvariant(mutant));
});

test('Mutation 10 (polar.js): bypassing status !== granted check is caught', async () => {
  const checkInvariant = async (mod) => {
    const mgr = new mod.PolarLicenseManager({
      organizationId: TEST_ORG_ID,
      requestUrl: async () => ({ status: 200, json: { id: 'lk_1', status: 'revoked' } }),
    });
    const res = await mgr.validateLicenseKey(TEST_KEY);
    assert.equal(res.valid, false);
    assert.equal(res.tier, 'free');
  };

  await assert.doesNotReject(() => checkInvariant(realPolar));

  const mutant = loadMutatedModule(
    'license/polar.js',
    "if (apiStatus !== 'granted' || json.disabled === true) {",
    'if (false) {'
  );
  await assert.rejects(() => checkInvariant(mutant));
});

test('Mutation 11 (polar.js): failing to clear cache on HTTP 404 revocation is caught', async () => {
  const checkInvariant = async (mod) => {
    let persisted = null;
    let status = 200;
    const mgr = new mod.PolarLicenseManager({
      organizationId: TEST_ORG_ID,
      loadCache: () => persisted,
      saveCache: async (rec) => {
        persisted = rec;
      },
      requestUrl: async () =>
        status === 200
          ? { status: 200, json: { id: 'lk_2', status: 'granted', expires_at: null } }
          : { status: 404, json: { detail: 'Not found' } },
    });
    assert.equal((await mgr.validateLicenseKey(TEST_KEY)).valid, true);
    status = 404;
    await mgr.validateLicenseKey(TEST_KEY);
    assert.equal(mgr.getCachedState(TEST_KEY).valid, false);
  };

  await assert.doesNotReject(() => checkInvariant(realPolar));

  const mutant = loadMutatedModule(
    'license/polar.js',
    'if (statusCode === 404 || statusCode === 400 || statusCode === 403 || statusCode === 422) {\n      await this.clearLicense();',
    'if (statusCode === 404 || statusCode === 400 || statusCode === 403 || statusCode === 422) {'
  );
  await assert.rejects(() => checkInvariant(mutant));
});

test('Mutation 12 (polar.js): bypassing 30-day offline grace window expiry is caught', async () => {
  const checkInvariant = async (mod) => {
    let persisted = null;
    let now = Date.UTC(2026, 11, 1, 0, 0, 0);
    const mgr = new mod.PolarLicenseManager({
      organizationId: TEST_ORG_ID,
      nowFn: () => now,
      loadCache: () => persisted,
      saveCache: async (rec) => {
        persisted = rec;
      },
      requestUrl: async () => ({
        status: 200,
        json: { id: 'lk_3', status: 'granted', expires_at: null },
      }),
    });
    assert.equal((await mgr.validateLicenseKey(TEST_KEY)).valid, true);
    now += mod.OFFLINE_GRACE_MS + 60 * 1000;
    const state = mgr.getCachedState(TEST_KEY);
    assert.equal(state.valid, false);
    assert.equal(state.status, 'grace_expired');
  };

  await assert.doesNotReject(() => checkInvariant(realPolar));

  const mutant = loadMutatedModule(
    'license/polar.js',
    'if (now > record.graceUntil) {',
    'if (false && now > record.graceUntil) {'
  );
  await assert.rejects(() => checkInvariant(mutant));
});

test('Mutation 13 (schema.js): disabling quantified alternation ReDoS guard is caught', () => {
  const check = (mod) => assert.equal(mod.compileSafeRegex('^(a|aa)+$').ok, false);
  assert.doesNotThrow(() => check(realSchema));
  assert.throws(() => check(loadMutatedModule('engine/schema.js', 'QUANTIFIED_ALTERNATION_RE.test(pattern) ||', 'false ||')));
});

test('Mutation 14 (repair.js): disabling in-place empty YAML key replacement is caught', () => {
  const files = { 'a.md': '---\ntitle:\n---\nbody\n' };
  const schemas = [{ id: 's', match: {}, properties: { title: { type: 'string', default: 'Untitled' } } }];
  const report = realAuditor.auditVault({ notes: [{ path: 'a.md', content: files['a.md'] }] }, { schemas });
  const check = (mod) => assert.deepEqual(realParser.parseFrontmatter(mod.planBulkRepairs(report, files, { schemas }).filePlans[0].afterContent).errors, []);
  assert.doesNotThrow(() => check(realRepair));
  assert.throws(() => check(loadMutatedModule('engine/repair.js', 'const existingIdx = findExistingEmptyKeyLine(lines, 1, closeIdx, it.key);', 'const existingIdx = -1;')));
});
