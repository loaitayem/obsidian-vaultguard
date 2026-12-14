import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import vm from 'node:vm';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const SRC_DIR = path.join(ROOT_DIR, 'src');
const MAIN_JS = path.join(ROOT_DIR, 'main.js');

function listFilesRecursive(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...listFilesRecursive(full));
    } else {
      results.push(full);
    }
  }
  return results.sort();
}

function getAllSourceAndBundleFiles() {
  const srcFiles = listFilesRecursive(SRC_DIR).filter((f) => f.endsWith('.js'));
  if (fs.existsSync(MAIN_JS)) {
    srcFiles.push(MAIN_JS);
  }
  return srcFiles;
}

function folderSizeBytes(dir) {
  let total = 0;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      total += folderSizeBytes(full);
    } else {
      total += fs.statSync(full).size;
    }
  }
  return total;
}

test('1. manifest.json satisfies all Obsidian Community Directory schema rules', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'manifest.json'), 'utf8'));
  assert.equal(manifest.id, 'vaultguard-audit');
  assert.match(manifest.id, /^[a-z0-9-]+$/);
  assert.ok(!manifest.id.includes('obsidian'));
  assert.ok(!manifest.id.endsWith('plugin'));
  assert.equal(manifest.name, 'VaultGuard');
  assert.equal(manifest.version, '1.0.0');
  assert.equal(manifest.minAppVersion, '1.5.0');
  assert.equal(manifest.author, 'Fabroq');
  assert.equal(manifest.isDesktopOnly, false);
  assert.ok(manifest.description.length > 10 && manifest.description.length <= 250);
  assert.ok(manifest.description.endsWith('.'));
  assert.doesNotMatch(manifest.description, /[\u{1F300}-\u{1FAFF}]/u);
});

test('2. versions.json maps manifest.version to manifest.minAppVersion', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'manifest.json'), 'utf8'));
  const versions = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'versions.json'), 'utf8'));
  assert.equal(versions[manifest.version], manifest.minAppVersion);
});

test('3. LICENSE exists and contains standard MIT license text', () => {
  const license = fs.readFileSync(path.join(ROOT_DIR, 'LICENSE'), 'utf8');
  assert.match(license, /MIT License/);
  assert.match(license, /Permission is hereby granted, free of charge/);
});

test('4. package.json declares build & test scripts with zero external dependencies and zero node_modules', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf8'));
  assert.equal(pkg.name, 'vaultguard-audit');
  assert.equal(pkg.scripts.build, 'node scripts/build.mjs');
  assert.equal(pkg.scripts.test, 'node --test test/*.test.mjs');
  assert.equal(Object.keys(pkg.dependencies || {}).length, 0);
  assert.equal(Object.keys(pkg.devDependencies || {}).length, 0);
  assert.equal(fs.existsSync(path.join(ROOT_DIR, 'node_modules')), false);
});

test('5. README.md includes prominent Free vs Pro & Network Disclosure with Polar.sh endpoint', () => {
  const readme = fs.readFileSync(path.join(ROOT_DIR, 'README.md'), 'utf8');
  assert.match(readme, /## Free vs Pro & Network Disclosure/);
  assert.match(readme, /100% offline/i);
  assert.match(readme, /\$19/);
  assert.match(readme, /https:\/\/api\.polar\.sh\/v1\/customer-portal\/license-keys\/validate/);
  assert.match(readme, /organization_id/);
  assert.match(readme, /zero telemetry/i);
  assert.match(readme, /POLAR-SETUP\.md/);
  assert.equal(fs.existsSync(path.join(ROOT_DIR, 'POLAR-SETUP.md')), true);
});

test('6. zero DOM injection APIs (innerHTML, outerHTML, insertAdjacentHTML) in src/ and main.js', () => {
  const forbidden = /\b(innerHTML|outerHTML|insertAdjacentHTML)\b/;
  for (const file of getAllSourceAndBundleFiles()) {
    const content = fs.readFileSync(file, 'utf8');
    assert.doesNotMatch(content, forbidden, `Forbidden DOM API found in ${file}`);
  }
});

test('7. zero dynamic code execution (eval, new Function) in src/ and main.js', () => {
  const forbidden = /\b(eval\s*\(|new\s+Function\s*\()/;
  for (const file of getAllSourceAndBundleFiles()) {
    const content = fs.readFileSync(file, 'utf8');
    assert.doesNotMatch(content, forbidden, `Forbidden eval/Function found in ${file}`);
  }
});

test('8. zero var declarations in src/ and main.js', () => {
  const forbidden = /\bvar\s+[A-Za-z_$]/;
  for (const file of getAllSourceAndBundleFiles()) {
    const content = fs.readFileSync(file, 'utf8');
    assert.doesNotMatch(content, forbidden, `Forbidden var declaration found in ${file}`);
  }
});

test('9. zero global app. references in src/ and main.js (always this.app)', () => {
  // Match `app.` not preceded by `.` (like `this.app.`) or identifier char (like `myApp.`)
  const globalAppRe = /(?<![.\w$])app\./;
  for (const file of getAllSourceAndBundleFiles()) {
    const content = fs.readFileSync(file, 'utf8');
    assert.doesNotMatch(content, globalAppRe, `Global app. reference found in ${file}`);
  }
});

test('10. zero inline .style. assignments in src/ and main.js', () => {
  const inlineStyleRe = /\.style\.[A-Za-z]/;
  for (const file of getAllSourceAndBundleFiles()) {
    const content = fs.readFileSync(file, 'utf8');
    assert.doesNotMatch(content, inlineStyleRe, `Inline .style.* assignment found in ${file}`);
  }
});

test('11. zero Node-only built-in imports (fs, path, crypto, os, http, https, child_process, node:) in src/ and main.js', () => {
  const nodeRequireRe = /require\s*\(\s*['"](?:node:)?(?:fs|path|crypto|os|http|https|child_process|net|tls|stream|zlib)['"]\s*\)/;
  for (const file of getAllSourceAndBundleFiles()) {
    const content = fs.readFileSync(file, 'utf8');
    assert.doesNotMatch(content, nodeRequireRe, `Node built-in import found in ${file}`);
  }
});

test('12. built main.js requires ONLY "obsidian" as an external dependency', () => {
  assert.equal(fs.existsSync(MAIN_JS), true, 'main.js must be built');
  const content = fs.readFileSync(MAIN_JS, 'utf8');
  // Inspect top-level external require(...) calls outside the module wrapper's local require
  const externalMatches = [...content.matchAll(/return\s+require\((['"][^'"]+['"])\)/g)].map((m) => m[1]);
  assert.deepEqual(externalMatches, ['"obsidian"']);
});

test('13. command IDs in src/plugin.js never start with the plugin ID prefix', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'manifest.json'), 'utf8'));
  const pluginSrc = fs.readFileSync(path.join(SRC_DIR, 'plugin.js'), 'utf8');
  const commandIds = [...pluginSrc.matchAll(/addCommand\s*\(\s*\{[\s\S]*?id:\s*['"]([^'"]+)['"]/g)].map(
    (m) => m[1]
  );
  assert.ok(commandIds.length >= 5, `Expected >=5 commands, got ${commandIds.length}`);
  for (const id of commandIds) {
    assert.ok(!id.startsWith(manifest.id), `Command ID "${id}" must not start with plugin ID "${manifest.id}"`);
    assert.ok(!id.startsWith('vaultguard'), `Command ID "${id}" should not repeat plugin name`);
  }
  assert.deepEqual(commandIds, [
    'scan-vault',
    'scan-active-note',
    'open-audit-view',
    'export-report',
    'plan-bulk-repair',
  ]);
});

test('14. settings-tab.js uses Setting.setHeading() and zero h1/h2 element creation', () => {
  const settingsSrc = fs.readFileSync(path.join(SRC_DIR, 'ui', 'settings-tab.js'), 'utf8');
  assert.match(settingsSrc, /\.setHeading\(\)/);
  assert.doesNotMatch(settingsSrc, /createEl\s*\(\s*['"]h[12]['"]/);
});

test('15. UI and plugin use normalizePath() and Vault API with zero vault.adapter calls', () => {
  const uiFiles = [
    path.join(SRC_DIR, 'plugin.js'),
    path.join(SRC_DIR, 'ui', 'audit-view.js'),
    path.join(SRC_DIR, 'ui', 'settings-tab.js'),
  ];
  for (const file of uiFiles) {
    const content = fs.readFileSync(file, 'utf8');
    assert.doesNotMatch(content, /\.vault\.adapter\b/, `Direct vault.adapter call in ${file}`);
  }
  const pluginSrc = fs.readFileSync(path.join(SRC_DIR, 'plugin.js'), 'utf8');
  assert.match(pluginSrc, /normalizePath\s*\(/);
});

test('16. styles.css uses Obsidian CSS variables and vg- scoped class selectors', () => {
  const css = fs.readFileSync(path.join(ROOT_DIR, 'styles.css'), 'utf8');
  assert.match(css, /var\(--text-normal\)/);
  assert.match(css, /var\(--background-secondary\)/);
  assert.match(css, /var\(--text-error\)/);
  assert.match(css, /\.vg-container/);
});

test('17. two consecutive npm run build runs produce byte-identical main.js SHA-256 digests', () => {
  execFileSync(process.execPath, [path.join(ROOT_DIR, 'scripts', 'build.mjs')], { cwd: ROOT_DIR });
  const digest1 = crypto.createHash('sha256').update(fs.readFileSync(MAIN_JS)).digest('hex');

  execFileSync(process.execPath, [path.join(ROOT_DIR, 'scripts', 'build.mjs')], { cwd: ROOT_DIR });
  const digest2 = crypto.createHash('sha256').update(fs.readFileSync(MAIN_JS)).digest('hex');

  assert.equal(digest1, digest2);
  assert.match(digest1, /^[0-9a-f]{64}$/);
});

test('18. total plugin folder footprint is strictly under 350 KB', () => {
  const totalBytes = folderSizeBytes(ROOT_DIR);
  const totalKb = Math.ceil(totalBytes / 1024);
  assert.ok(totalKb < 350, `Expected folder < 350 KB, observed ${totalKb} KB (${totalBytes} bytes)`);
  const duOut = execFileSync('du', ['-sk', ROOT_DIR], { encoding: 'utf8' });
  const duKb = Number(duOut.trim().split(/\s+/)[0]);
  assert.ok(Number.isFinite(duKb) && duKb < 350, `Expected du -sk < 350 KB, observed ${duKb} KB`);
});

function bootBundle(opts = {}) {
  const state = { notices: [], requests: [], created: [], modified: [], folders: [], modal: null, settings: [] };
  class El {
    constructor(tag = 'div') { this.tag = tag; this.children = []; this.text = ''; this.listeners = {}; this.value = ''; }
    empty() { this.children = []; this.text = ''; }
    addClass() {}
    setAttribute() {}
    addEventListener(e, fn) { (this.listeners[e] ||= []).push(fn); }
    createEl(t, o = {}) { const e = new El(t); if (o.text !== undefined) e.text = o.text; if (o.value !== undefined) e.value = o.value; this.children.push(e); return e; }
    createDiv(o = {}) { return this.createEl('div', typeof o === 'string' ? {} : o); }
    all() { return [this, ...this.children.flatMap((c) => c.all())]; }
    textAll() { return this.all().map((e) => e.text).join('\n'); }
    async click() { for (const f of this.listeners.click || []) await f(); }
  }
  class TFile { constructor(p) { this.path = p; this.extension = p.split('.').pop(); this.basename = p.split('/').pop().replace(/\.[^.]+$/, ''); } }
  class Plugin {
    constructor(app, mf) { this.app = app; this.manifest = mf; this.commands = []; this.tabs = []; this._data = opts.data || null; }
    addCommand(c) { this.commands.push(c); }
    addRibbonIcon() {}
    registerView(t, fn) { this.app.workspace._creators[t] = fn; }
    addSettingTab(t) { this.tabs.push(t); }
    async loadData() { return this._data; }
    async saveData(d) { this._data = JSON.parse(JSON.stringify(d)); }
  }
  class ItemView { constructor(l) { this.leaf = l; this.app = l.app; this.contentEl = new El(); } }
  class Modal { constructor(a) { this.app = a; this.contentEl = new El(); } open() { state.modal = this; this.onOpen(); } close() {} }
  class PluginSettingTab { constructor(a, p) { this.app = a; this.plugin = p; this.containerEl = new El(); } }
  class Setting {
    constructor() { this.rec = { name: '', heading: false, buttons: [], dropdowns: [] }; state.settings.push(this.rec); }
    setName(n) { this.rec.name = n; return this; }
    setDesc() { return this; }
    setHeading() { this.rec.heading = true; return this; }
    addToggle(cb) { cb({ setValue() { return this; }, onChange() { return this; } }); return this; }
    addText(cb) { cb({ setPlaceholder() { return this; }, setValue() { return this; }, onChange() { return this; } }); return this; }
    addTextArea(cb) { cb({ setPlaceholder() { return this; }, setValue() { return this; }, onChange() { return this; } }); return this; }
    addDropdown(cb) { const d = { opts: {}, addOption(k, v) { this.opts[k] = v; return this; }, setValue() { return this; }, onChange(f) { this.f = f; return this; } }; cb(d); this.rec.dropdowns.push(d); return this; }
    addButton(cb) { const b = { label: '', setButtonText(l) { this.label = l; return this; }, setCta() { return this; }, onClick(f) { this.f = f; return this; } }; cb(b); this.rec.buttons.push(b); return this; }
  }
  class Notice { constructor(m) { state.notices.push(String(m)); } }
  const files = new Map(Object.entries(opts.files || {}));
  const normalizePath = (p) => String(p).replace(/[\\/]+/g, '/').replace(/^\/|\/$/g, '');
  const app = {
    vault: {
      getFiles: () => [...files.keys()].map((p) => new TFile(p)),
      cachedRead: async (f) => files.get(f.path),
      read: async (f) => files.get(f.path),
      getAbstractFileByPath: (p) => (files.has(p) ? new TFile(p) : state.folders.includes(p) ? { path: p } : null),
      createFolder: async (p) => { state.folders.push(p); },
      create: async (p, b) => { files.set(p, b); state.created.push(p); return new TFile(p); },
      process: async (f, fn) => { const nb = fn(files.get(f.path)); files.set(f.path, nb); state.modified.push(f.path); return nb; },
    },
    workspace: {
      _creators: {}, _leaves: [],
      getLeavesOfType(t) { return this._leaves.filter((l) => l.type === t); },
      getRightLeaf() { return { app, async setViewState(s) { this.type = s.type; this.view = app.workspace._creators[s.type](this); app.workspace._leaves.push(this); await this.view.onOpen(); } }; },
      revealLeaf() {},
      getActiveFile: () => (opts.active ? new TFile(opts.active) : null),
    },
  };
  const requestUrl = async (r) => { state.requests.push(r); return opts.requestUrl ? opts.requestUrl(r) : { status: 200, json: { status: 'granted', id: 'lic_1' } }; };
  let src = fs.readFileSync(MAIN_JS, 'utf8');
  if (opts.liveOrg) src = src.replace("'POLAR_ORG_ID_PLACEHOLDER'", "'123e4567-e89b-42d3-a456-426614174000'");
  const m = { exports: {} };
  vm.runInThisContext(`(function(exports,require,module){${src}\n})`)(m.exports, (id) => {
    if (id === 'obsidian') return { Plugin, ItemView, Modal, PluginSettingTab, Setting, Notice, TFile, normalizePath, requestUrl };
    throw new Error(id);
  }, m);
  const plugin = new m.exports(app, JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'manifest.json'), 'utf8')));
  return { plugin, state, files, app };
}

test('19. settings headings avoid settings/options and checkout button blocks placeholder URL (F-01, F-24)', async () => {
  const { plugin, state } = bootBundle();
  await plugin.onload();
  plugin.tabs[0].display();
  for (const r of state.settings.filter((s) => s.heading)) assert.doesNotMatch(r.name, /\b(settings|options)\b/i);
  const opened = [];
  globalThis.window = { open: (...a) => opened.push(a) };
  try { for (const r of state.settings) for (const b of r.buttons) if (/Get Pro/.test(b.label)) b.f(); } finally { delete globalThis.window; }
  assert.equal(opened.length, 0);
  assert.ok(state.notices.some((n) => /not configured/i.test(n)));
});

test('20. repair apply uses vault.process hash guard and in-product rollback restores notes (F-03, F-16)', async () => {
  const { plugin, state, files } = bootBundle({ files: { 'a.md': '[[note2]]\n', 'Sub/Note2.md': 'x\n' }, data: { licenseKey: 'VGPRO-AAAA-BBBB-CCCC' }, liveOrg: true });
  await plugin.onload();
  await plugin.activateOrVerifyLicense();
  await plugin.runPlanBulkRepair();
  const applyBtn = state.modal.contentEl.all().find((e) => /Apply repairs/.test(e.text));
  await applyBtn.click();
  assert.equal(files.get('a.md'), '[[Note2]]\n');
  const rb = await plugin.runRollbackFromManifest();
  assert.equal(rb.restoredCount, 1);
  assert.equal(files.get('a.md'), '[[note2]]\n');

  await plugin.runPlanBulkRepair();
  files.set('a.md', 'CONCURRENT USER EDIT\n');
  await state.modal.contentEl.all().find((e) => /Apply repairs/.test(e.text)).click();
  assert.equal(files.get('a.md'), 'CONCURRENT USER EDIT\n');
});

test('21. CSV/JSON exports work, exportFolder is excluded from scans, and trendSnapshots render in view (F-04, F-17)', async () => {
  const { plugin, state, app } = bootBundle({ files: { 'a.md': '[[Missing]]\n', 'b.md': '[[a]]\n' }, data: { licenseKey: 'VGPRO-AAAA-BBBB-CCCC' }, liveOrg: true });
  await plugin.onload();
  await plugin.activateOrVerifyLicense();
  const r1 = await plugin.runVaultScan();
  await plugin.runExportReport('markdown');
  await plugin.runExportReport('csv');
  await plugin.runExportReport('json');
  assert.ok(state.created.some((p) => p.endsWith('.csv')));
  assert.ok(state.created.some((p) => p.endsWith('.json')));
  const r2 = await plugin.runVaultScan();
  assert.equal(r2.summary.totalFindings, r1.summary.totalFindings);
  const view = app.workspace.getLeavesOfType('vaultguard-audit-view')[0].view;
  assert.match(view.contentEl.textAll(), /Recent score trend/);
});

test('22. Free single-note preview writes zero files and DEFAULT_SETTINGS arrays are isolated (F-17, N-29)', async () => {
  const a = bootBundle({ files: { 'a.md': '[[note2]]\n', 'Sub/Note2.md': 'x\n' }, active: 'a.md' });
  await a.plugin.onload();
  await a.plugin.runPlanBulkRepair();
  assert.ok(a.state.modal && a.state.modal.readOnlyFreePreview === true);
  assert.equal(a.state.created.length, 0);
  assert.equal(a.state.modified.length, 0);
  assert.equal(a.state.requests.length, 0);
  a.plugin.settings.ignorePatterns.push('x/**');
  const b = bootBundle();
  await b.plugin.onload();
  assert.deepEqual(b.plugin.settings.ignorePatterns, []);
});

test('23. typing in licenseKey keeps active Pro intact and near-expiry onload re-verifies once (F-21, F-22)', async () => {
  const { plugin, state } = bootBundle({ data: { licenseKey: 'VGPRO-AAAA-BBBB-CCCC' }, liveOrg: true });
  await plugin.onload();
  await plugin.activateOrVerifyLicense();
  plugin.settings.licenseKey = 'VGPRO-EDITED-UNSAVED';
  assert.equal(plugin.getLicenseState().valid, true);
  const before = state.requests.length;
  const realNow = Date.now;
  Date.now = () => realNow() + 29 * 86400000;
  try { await plugin.onload(); } finally { Date.now = realNow; }
  assert.equal(state.requests.length, before + 1);
});
