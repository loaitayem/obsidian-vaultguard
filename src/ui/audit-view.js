'use strict';
// VaultGuard sidebar audit view (ItemView) and dry-run repair preview modal.

const { ItemView, Modal, Notice, TFile, normalizePath } = require('obsidian');
const VIEW_TYPE_VAULTGUARD = 'vaultguard-audit-view';

class RepairPreviewModal extends Modal {
  constructor(obsidianApp, plan, onConfirmApply, options = {}) {
    super(obsidianApp);
    this.plan = plan;
    this.onConfirmApply = onConfirmApply;
    this.readOnlyFreePreview = options.readOnlyFreePreview === true || typeof onConfirmApply !== 'function';
  }

  onOpen() {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.addClass('vg-container');
    contentEl.createEl('p', { cls: 'vg-title', text: this.readOnlyFreePreview ? 'Single-note dry-run repair preview' : 'Dry-run bulk repair preview' });
    contentEl.createEl('p', { cls: 'vg-finding-message', text: `Files: ${this.plan.filePlans.length} | Operations: ${this.plan.operations.length} | Skipped: ${this.plan.skipped.length}` });
    contentEl.createEl('p', {
      cls: 'vg-disclosure-note',
      text: this.readOnlyFreePreview
        ? 'Read-only preview for the active note. Applying repairs with rollback across the vault requires a VaultGuard Pro license key.'
        : `Rollback "${this.plan.rollbackManifest.fileName}" is saved before any note changes.`,
    });
    const diffBox = contentEl.createEl('pre', { cls: 'vg-code-preview', text: this.plan.unifiedDiff || 'No unambiguous edits available.' });
    diffBox.setAttribute('aria-label', 'Unified diff preview');

    const actions = contentEl.createDiv({ cls: 'vg-actions' });
    actions.createEl('button', { text: 'Cancel' }).addEventListener('click', () => this.close());
    if (!this.readOnlyFreePreview && this.plan.filePlans.length > 0) {
      const btn = actions.createEl('button', { cls: 'mod-cta', text: 'Apply repairs with rollback' });
      btn.addEventListener('click', async () => {
        btn.disabled = true;
        try { await this.onConfirmApply(this.plan); this.close(); }
        catch (err) { btn.disabled = false; new Notice(`Repair failed: ${err && err.message ? err.message : 'Unknown error'}`); }
      });
    }
  }

  onClose() { this.contentEl.empty(); }
}

class VaultGuardView extends ItemView {
  constructor(leaf, plugin) {
    super(leaf);
    this.plugin = plugin;
    this.severityFilter = 'all';
    this.typeFilter = 'all';
    this.searchQuery = '';
    this.exportFormat = (plugin.settings && plugin.settings.exportFormat) || 'markdown';
  }

  getViewType() { return VIEW_TYPE_VAULTGUARD; }
  getDisplayText() { return 'VaultGuard audit'; }
  getIcon() { return 'shield-check'; }
  async onOpen() { this.render(); }
  async onClose() { this.contentEl.empty(); }

  render() {
    const el = this.contentEl;
    el.empty();
    el.addClass('vg-container');
    const st = this.plugin.getLicenseState();
    const isPro = st.valid === true && st.tier === 'pro';
    const report = this.plugin.lastReport;

    const header = el.createDiv({ cls: 'vg-header' });
    const tg = header.createDiv({ cls: 'vg-title-group' });
    tg.createEl('span', { cls: 'vg-title', text: 'VaultGuard' });
    tg.createEl('span', { cls: isPro ? 'vg-tier-badge vg-tier-badge-pro' : 'vg-tier-badge', text: isPro ? 'Pro' : 'Free' });

    const actions = el.createDiv({ cls: 'vg-actions' });
    actions.createEl('button', { cls: 'mod-cta', text: 'Scan vault' }).addEventListener('click', async () => { await this.plugin.runVaultScan(); });
    actions.createEl('button', { text: 'Copy summary' }).addEventListener('click', async () => { await this.plugin.copySummaryToClipboard(); });
    const fmtSel = actions.createEl('select', { cls: 'dropdown vg-format-select' });
    fmtSel.setAttribute('aria-label', 'Export format');
    for (const [v, l] of [['markdown', 'Markdown'], ['csv', 'CSV'], ['json', 'JSON']]) {
      const opt = fmtSel.createEl('option', { value: v, text: l });
      if (this.exportFormat === v) opt.selected = true;
    }
    fmtSel.addEventListener('change', async () => {
      this.exportFormat = fmtSel.value;
      if (this.plugin.settings) {
        this.plugin.settings.exportFormat = this.exportFormat;
        await this.plugin.saveSettings();
      }
    });
    actions.createEl('button', { text: isPro ? 'Export report' : 'Export report (pro)' }).addEventListener('click', async () => { await this.plugin.runExportReport(this.exportFormat); });
    actions.createEl('button', { text: isPro ? 'Plan bulk repair' : 'Preview note repair' }).addEventListener('click', async () => { await this.plugin.runPlanBulkRepair(); });
    actions.createEl('button', { text: 'Restore from rollback' }).addEventListener('click', async () => { await this.plugin.runRollbackFromManifest(); });

    const snapshots = Array.isArray(this.plugin.settings && this.plugin.settings.trendSnapshots) ? this.plugin.settings.trendSnapshots : [];
    if (snapshots.length > 0) {
      const recent = snapshots.slice(-5).map((sn) => `${sn.score}/100`).join(' -> ');
      el.createDiv({ cls: 'vg-trend-bar', text: `Recent score trend (${snapshots.length}): ${recent}` });
    }

    if (!report) {
      el.createDiv({ cls: 'vg-empty-state', text: 'Run "Scan vault" to audit links, anchors, orphans, and YAML frontmatter.' });
      return;
    }

    const s = report.summary;
    const card = el.createDiv({ cls: 'vg-score-card' });
    card.createDiv({ cls: s.score >= 85 ? 'vg-score-value vg-score-good' : s.score >= 60 ? 'vg-score-value vg-score-warn' : 'vg-score-value vg-score-bad', text: `${s.score}/100` });
    const meta = card.createDiv({ cls: 'vg-score-meta' });
    meta.createEl('span', { text: 'Vault health score' });
    meta.createEl('span', { text: `${s.totalNotes} notes, ${s.totalAttachments} attachments, ${s.totalLinks} links` });

    const grid = el.createDiv({ cls: 'vg-stats-grid' });
    for (const [label, val] of [['Broken links', s.brokenLinks], ['Broken anchors', s.brokenAnchors], ['Orphan notes', s.orphanNotes], ['Orphan attachments', s.orphanAttachments], ['Duplicate titles', s.duplicateBasenames], ['Frontmatter issues', s.malformedFrontmatter + s.schemaViolations]]) {
      const tile = grid.createDiv({ cls: 'vg-stat-tile' });
      tile.createDiv({ cls: 'vg-stat-number', text: String(val) });
      tile.createDiv({ cls: 'vg-stat-label', text: label });
    }

    const filters = el.createDiv({ cls: 'vg-filters' });
    const sevSel = filters.createEl('select', { cls: 'dropdown vg-filter-select' });
    for (const [v, l] of [['all', 'All severities'], ['error', 'Errors'], ['warning', 'Warnings'], ['info', 'Info']]) {
      const o = sevSel.createEl('option', { value: v, text: l });
      if (this.severityFilter === v) o.selected = true;
    }
    sevSel.addEventListener('change', () => { this.severityFilter = sevSel.value; this.render(); });

    const typeSel = filters.createEl('select', { cls: 'dropdown vg-filter-select' });
    for (const [v, l] of [['all', 'All types'], ['broken-link', 'Broken links'], ['broken-heading', 'Broken headings'], ['broken-block', 'Broken blocks'], ['orphan-note', 'Orphan notes'], ['orphan-attachment', 'Orphan attachments'], ['duplicate-basename', 'Duplicates'], ['malformed-frontmatter', 'Malformed YAML'], ['schema-violation', 'Schema violations']]) {
      const o = typeSel.createEl('option', { value: v, text: l });
      if (this.typeFilter === v) o.selected = true;
    }
    typeSel.addEventListener('change', () => { this.typeFilter = typeSel.value; this.render(); });

    const search = filters.createEl('input', { type: 'search', cls: 'vg-filter-input', placeholder: 'Filter findings...' });
    search.value = this.searchQuery;
    const listEl = el.createDiv({ cls: 'vg-findings-list' });
    search.addEventListener('input', () => { this.searchQuery = search.value; this.renderFindingsList(listEl, report.findings); });
    this.renderFindingsList(listEl, report.findings);
  }

  renderFindingsList(listEl, allFindings) {
    listEl.empty();
    const q = this.searchQuery.trim().toLowerCase();
    const filtered = allFindings.filter((f) => (this.severityFilter === 'all' || f.severity === this.severityFilter) && (this.typeFilter === 'all' || f.type === this.typeFilter) && (!q || `${f.file} ${f.type} ${f.message}`.toLowerCase().includes(q)));
    if (!filtered.length) { listEl.createDiv({ cls: 'vg-empty-state', text: 'No matching findings.' }); return; }
    for (const f of filtered.slice(0, 200)) {
      const item = listEl.createDiv({ cls: 'vg-finding-item' });
      const top = item.createDiv({ cls: 'vg-finding-top' });
      top.createEl('span', { cls: 'vg-finding-file', text: `${f.file}:${f.line || 1}` });
      top.createEl('span', { cls: `vg-finding-severity vg-sev-${f.severity === 'error' ? 'error' : f.severity === 'warning' ? 'warning' : 'info'}`, text: f.severity });
      item.createDiv({ cls: 'vg-finding-message', text: f.message });
      item.addEventListener('click', async () => { await this.openFindingLocation(f); });
    }
  }

  async openFindingLocation(finding) {
    const targetPath = normalizePath(finding.file);
    const file = this.app.vault.getAbstractFileByPath(targetPath);
    if (!(file instanceof TFile)) { new Notice(`Could not open "${targetPath}".`); return; }
    await this.app.workspace.getLeaf(false).openFile(file, { eState: { line: Math.max(0, (finding.line || 1) - 1) } });
  }
}

module.exports = { VIEW_TYPE_VAULTGUARD, RepairPreviewModal, VaultGuardView };
