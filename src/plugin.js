'use strict';
// VaultGuard Obsidian Community Plugin entry point (Desktop + Mobile, zero external deps).

const { Plugin, Notice, TFile, normalizePath, requestUrl } = require('obsidian');
const { sha256Hex } = require('./engine/parser');
const { auditVault } = require('./engine/auditor');
const { parseSchemaRulesetsJson } = require('./engine/schema');
const { planBulkRepairs, applyRollback } = require('./engine/repair');
const { exportMarkdown, exportCsv, exportJson } = require('./engine/exporter');
const { PolarLicenseManager, checkFeatureAccess, isPlaceholderOrgId, AUTO_REVERIFY_WINDOW_MS } = require('./license/polar');
const { VIEW_TYPE_VAULTGUARD, RepairPreviewModal, VaultGuardView } = require('./ui/audit-view');
const { VaultGuardSettingTab } = require('./ui/settings-tab');

const DEFAULT_SETTINGS = {
  strictCase: true, ignorePatterns: [], exportFolder: 'VaultGuard-Reports', exportFormat: 'markdown',
  schemaRulesetsJson: '[]', licenseKey: '', activatedLicenseKey: '', licenseCache: null, trendSnapshots: [],
};

class VaultGuardPlugin extends Plugin {
  async onload() {
    await this.loadSettings();
    this.lastReport = null;
    this.licenseManager = new PolarLicenseManager({
      requestUrl,
      loadCache: () => this.settings.licenseCache,
      saveCache: async (record) => { this.settings.licenseCache = record; await this.saveSettings(); },
    });

    this.registerView(VIEW_TYPE_VAULTGUARD, (leaf) => new VaultGuardView(leaf, this));
    this.addRibbonIcon('shield-check', 'VaultGuard: scan vault', async () => { await this.runVaultScan(); });

    this.addCommand({ id: 'scan-vault', name: 'Scan vault', callback: async () => { await this.runVaultScan(); } });
    this.addCommand({ id: 'scan-active-note', name: 'Scan active note', callback: async () => { await this.runActiveNoteScan(); } });
    this.addCommand({ id: 'open-audit-view', name: 'Open audit view', callback: async () => { await this.activateAuditView(); } });
    this.addCommand({ id: 'export-report', name: 'Export report', callback: async () => { await this.runExportReport(this.settings.exportFormat || 'markdown'); } });
    this.addCommand({ id: 'plan-bulk-repair', name: 'Plan bulk repair', callback: async () => { await this.runPlanBulkRepair(); } });
    this.addSettingTab(new VaultGuardSettingTab(this.app, this));

    await this.maybeAutoReverifyNearExpiry();
  }

  onunload() { this.lastReport = null; }

  async loadSettings() {
    const loaded = (await this.loadData()) || {};
    this.settings = Object.assign({}, DEFAULT_SETTINGS, loaded, {
      ignorePatterns: Array.isArray(loaded.ignorePatterns) ? [...loaded.ignorePatterns] : [...DEFAULT_SETTINGS.ignorePatterns],
      trendSnapshots: Array.isArray(loaded.trendSnapshots) ? [...loaded.trendSnapshots] : [...DEFAULT_SETTINGS.trendSnapshots],
    });
    if (!['markdown', 'csv', 'json'].includes(this.settings.exportFormat)) this.settings.exportFormat = 'markdown';
    if (typeof this.settings.activatedLicenseKey !== 'string') this.settings.activatedLicenseKey = '';
  }

  async saveSettings() { await this.saveData(this.settings); }

  getLicenseState() {
    const expectedKey = this.settings && this.settings.activatedLicenseKey ? this.settings.activatedLicenseKey : null;
    return this.licenseManager ? this.licenseManager.getCachedState(expectedKey) : { valid: false, tier: 'free', status: 'unlicensed', offline: false };
  }

  async maybeAutoReverifyNearExpiry() {
    const st = this.getLicenseState();
    const keyToVerify = (this.settings.activatedLicenseKey || this.settings.licenseKey || '').trim();
    if (!st.valid || st.tier !== 'pro' || typeof st.graceUntil !== 'number' || !keyToVerify) return;
    if (isPlaceholderOrgId(this.licenseManager.organizationId)) return;
    const remaining = st.graceUntil - Date.now();
    if (remaining <= AUTO_REVERIFY_WINDOW_MS) {
      try { await this.activateOrVerifyLicense(keyToVerify); } catch { /* stay in offline grace */ }
    }
  }

  async activateOrVerifyLicense(keyOverride) {
    const targetKey = typeof keyOverride === 'string' ? keyOverride : this.settings.licenseKey;
    const r = await this.licenseManager.validateLicenseKey(targetKey);
    if (r && r.valid) {
      this.settings.activatedLicenseKey = String(targetKey || '').trim();
      await this.saveSettings();
    } else if (!this.settings.licenseCache) {
      this.settings.activatedLicenseKey = '';
      await this.saveSettings();
    }
    this.refreshAuditViews();
    return r;
  }

  async clearStoredLicense() {
    this.settings.licenseKey = '';
    this.settings.activatedLicenseKey = '';
    const r = await this.licenseManager.clearLicense();
    await this.saveSettings();
    this.refreshAuditViews();
    return r;
  }

  async activateAuditView() {
    const { workspace } = this.app;
    let leaf = workspace.getLeavesOfType(VIEW_TYPE_VAULTGUARD)[0] || workspace.getRightLeaf(false);
    if (leaf && !workspace.getLeavesOfType(VIEW_TYPE_VAULTGUARD).length) await leaf.setViewState({ type: VIEW_TYPE_VAULTGUARD, active: true });
    if (leaf) workspace.revealLeaf(leaf);
  }

  refreshAuditViews() {
    for (const leaf of this.app.workspace.getLeavesOfType(VIEW_TYPE_VAULTGUARD)) {
      if (leaf.view && typeof leaf.view.render === 'function') leaf.view.render();
    }
  }

  getExportFolderPath() {
    return normalizePath((this.settings && this.settings.exportFolder) || 'VaultGuard-Reports');
  }

  async collectVaultSnapshot(options = {}) {
    const freshRead = options.freshRead === true;
    const exportDir = this.getExportFolderPath();
    const notes = [], attachments = [], filesMap = Object.create(null);
    for (const file of this.app.vault.getFiles()) {
      const p = normalizePath(file.path);
      if (exportDir && (p === exportDir || p.startsWith(`${exportDir}/`))) continue;
      if (file.extension === 'md') {
        const content = freshRead && typeof this.app.vault.read === 'function'
          ? await this.app.vault.read(file)
          : await this.app.vault.cachedRead(file);
        notes.push({ path: p, content });
        filesMap[p] = content;
      } else {
        attachments.push({ path: p });
      }
    }
    return { notes, attachments, filesMap };
  }

  isBulkRepairUnlocked() {
    return checkFeatureAccess('bulk-repair', this.getLicenseState()).allowed;
  }

  getActiveSchemasIfPro() {
    if (!checkFeatureAccess('schema-validation', this.getLicenseState()).allowed) return [];
    const parsed = parseSchemaRulesetsJson(this.settings.schemaRulesetsJson);
    if (!parsed.ok) { new Notice(`Schema JSON error: ${parsed.error}`); return []; }
    return parsed.rulesets;
  }

  async runVaultScan() {
    const snap = await this.collectVaultSnapshot();
    const report = auditVault(snap, { ignorePatterns: this.settings.ignorePatterns, strictCase: this.settings.strictCase, schemas: this.getActiveSchemasIfPro() });
    this.lastReport = report;
    if (checkFeatureAccess('trend-snapshots', this.getLicenseState()).allowed) {
      this.settings.trendSnapshots = [...this.settings.trendSnapshots, { timestamp: new Date().toISOString(), score: report.summary.score, totalFindings: report.summary.totalFindings }].slice(-50);
      await this.saveSettings();
    }
    await this.activateAuditView();
    this.refreshAuditViews();
    new Notice(`VaultGuard scan complete: score ${report.summary.score}/100 (${report.summary.totalFindings} finding(s)).`);
    return report;
  }

  async runActiveNoteScan() {
    const active = this.app.workspace.getActiveFile();
    if (!(active instanceof TFile) || active.extension !== 'md') { new Notice('Open a Markdown note first.'); return null; }
    const full = auditVault(await this.collectVaultSnapshot(), { ignorePatterns: this.settings.ignorePatterns, strictCase: this.settings.strictCase, schemas: this.getActiveSchemasIfPro() });
    const p = normalizePath(active.path);
    const findings = full.findings.filter((f) => f.file === p);
    this.lastReport = { ...full, findings, summary: { ...full.summary, totalFindings: findings.length } };
    await this.activateAuditView();
    this.refreshAuditViews();
    new Notice(`VaultGuard "${active.basename}": ${findings.length} finding(s).`);
    return this.lastReport;
  }

  async copySummaryToClipboard() {
    if (!this.lastReport) { new Notice('Run a vault scan first.'); return; }
    const s = this.lastReport.summary;
    const text = `VaultGuard Score: ${s.score}/100 | Notes: ${s.totalNotes} | Broken links: ${s.brokenLinks} | Anchors: ${s.brokenAnchors} | Orphans: ${s.orphanNotes}/${s.orphanAttachments}`;
    if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) { await navigator.clipboard.writeText(text); new Notice('Summary copied to clipboard.'); }
    else new Notice(text);
  }

  async ensureExportFolder() {
    const folder = normalizePath(this.settings.exportFolder || 'VaultGuard-Reports');
    if (!this.app.vault.getAbstractFileByPath(folder)) await this.app.vault.createFolder(folder);
    return folder;
  }

  async runExportReport(format = 'markdown') {
    const access = checkFeatureAccess('export-report', this.getLicenseState());
    if (!access.allowed) { new Notice(access.reason); return null; }
    const report = this.lastReport || (await this.runVaultScan());
    const folder = await this.ensureExportFolder();
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const ext = format === 'csv' ? 'csv' : format === 'json' ? 'json' : 'md';
    const body = format === 'csv' ? exportCsv(report) : format === 'json' ? exportJson(report) : exportMarkdown(report);
    const filePath = normalizePath(`${folder}/vaultguard-report-${stamp}.${ext}`);
    await this.app.vault.create(filePath, body);
    new Notice(`Report exported to ${filePath}.`);
    return filePath;
  }

  async runPlanBulkRepair() {
    const proUnlocked = this.isBulkRepairUnlocked();
    if (!proUnlocked) {
      const active = this.app.workspace.getActiveFile();
      if (!(active instanceof TFile) || active.extension !== 'md') {
        new Notice('Open a Markdown note first to preview repairs (full vault bulk apply requires a VaultGuard Pro license key).');
        return null;
      }
      const snap = await this.collectVaultSnapshot({ freshRead: true });
      const activePath = normalizePath(active.path);
      const fullReport = auditVault(snap, { ignorePatterns: this.settings.ignorePatterns, strictCase: this.settings.strictCase, schemas: [] });
      const singleReport = {
        ...fullReport,
        findings: fullReport.findings.filter((f) => f.file === activePath),
        parsedNotes: fullReport.parsedNotes.filter((n) => n.path === activePath),
      };
      const singleFiles = Object.create(null);
      if (Object.prototype.hasOwnProperty.call(snap.filesMap, activePath)) singleFiles[activePath] = snap.filesMap[activePath];
      const plan = planBulkRepairs(singleReport, singleFiles, { schemas: [], timestamp: new Date().toISOString().replace(/[:.]/g, '-') });
      new RepairPreviewModal(this.app, plan, null, { readOnlyFreePreview: true }).open();
      return plan;
    }

    const snap = await this.collectVaultSnapshot({ freshRead: true });
    const schemas = this.getActiveSchemasIfPro();
    const report = auditVault(snap, { ignorePatterns: this.settings.ignorePatterns, strictCase: this.settings.strictCase, schemas });
    const plan = planBulkRepairs(report, snap.filesMap, { schemas, timestamp: new Date().toISOString().replace(/[:.]/g, '-') });

    new RepairPreviewModal(this.app, plan, async (confirmed) => {
      const folder = await this.ensureExportFolder();
      const rbPath = normalizePath(`${folder}/${confirmed.rollbackManifest.fileName}`);
      await this.app.vault.create(rbPath, `${JSON.stringify(confirmed.rollbackManifest, null, 2)}\n`);
      let count = 0;
      let skipped = 0;
      for (const fp of confirmed.filePlans) {
        const f = this.app.vault.getAbstractFileByPath(normalizePath(fp.path));
        if (!(f instanceof TFile)) { skipped += 1; continue; }
        let changed = false;
        await this.app.vault.process(f, (current) => {
          if (sha256Hex(current) === fp.beforeHash) {
            changed = true;
            return fp.afterContent;
          }
          return current;
        });
        if (changed) count += 1;
        else skipped += 1;
      }
      new Notice(
        skipped > 0
          ? `Updated ${count} note(s); skipped ${skipped} modified note(s). Rollback saved to ${rbPath}.`
          : `Updated ${count} note(s). Rollback saved to ${rbPath}.`
      );
      await this.runVaultScan();
    }).open();
    return plan;
  }

  async runRollbackFromManifest() {
    const folder = this.getExportFolderPath();
    const prefix = `${folder}/`;
    const candidates = this.app.vault
      .getFiles()
      .filter((f) => {
        const p = normalizePath(f.path);
        return p.startsWith(prefix) && /^vaultguard-rollback-.*\.json$/.test(p.slice(prefix.length));
      })
      .sort((a, b) => (a.path < b.path ? 1 : a.path > b.path ? -1 : 0));

    if (!candidates.length) {
      new Notice(`No rollback manifest found in ${folder}.`);
      return null;
    }

    const latest = candidates[0];
    let manifest;
    try {
      const raw = await this.app.vault.read(latest);
      manifest = JSON.parse(raw);
    } catch {
      new Notice(`Could not parse rollback manifest "${normalizePath(latest.path)}".`);
      return null;
    }

    const currentFiles = Object.create(null);
    const entryByPath = new Map();
    for (const entry of (Array.isArray(manifest && manifest.entries) ? manifest.entries : [])) {
      const norm = normalizePath(entry.path);
      entryByPath.set(norm, entry);
      const f = this.app.vault.getAbstractFileByPath(norm);
      if (f instanceof TFile) currentFiles[norm] = await this.app.vault.read(f);
    }

    const res = applyRollback(currentFiles, manifest);
    let restoredCount = 0;
    let skippedCount = res.errors.length;
    for (const restoredPath of res.restoredPaths) {
      const entry = entryByPath.get(restoredPath);
      const f = this.app.vault.getAbstractFileByPath(restoredPath);
      if (!(f instanceof TFile) || !entry) { skippedCount += 1; continue; }
      let didRestore = false;
      await this.app.vault.process(f, (current) => {
        if (sha256Hex(current) === entry.afterHash) {
          didRestore = true;
          return entry.beforeContent;
        }
        return current;
      });
      if (didRestore) restoredCount += 1;
      else skippedCount += 1;
    }

    new Notice(
      skippedCount > 0
        ? `Restored ${restoredCount} note(s) from ${normalizePath(latest.path)}; skipped ${skippedCount} changed or missing file(s).`
        : `Restored ${restoredCount} note(s) from ${normalizePath(latest.path)}.`
    );
    this.refreshAuditViews();
    return { ...res, restoredCount, skippedCount, manifestPath: normalizePath(latest.path) };
  }
}

module.exports = VaultGuardPlugin;
