import {
  PRESETS,
  auditVault,
  exportJson,
  exportMarkdown,
  filterFindings,
  planSafeFix,
} from './vaultguard-engine.js';

const editor = document.getElementById('note-editor');
const tabs = document.getElementById('note-tabs');
const activePath = document.getElementById('active-path');
const scoreEl = document.getElementById('health-score');
const badgeError = document.getElementById('badge-error');
const badgeWarning = document.getElementById('badge-warning');
const badgeInfo = document.getElementById('badge-info');
const filterSeverity = document.getElementById('filter-severity');
const filterRule = document.getElementById('filter-rule');
const table = document.getElementById('findings-table');
const tbody = document.getElementById('findings-body');
const empty = document.getElementById('findings-empty');
const diffEl = document.getElementById('diff-preview');
const fixStatus = document.getElementById('fix-status');
const mdPreview = document.getElementById('md-preview');
const exportStatus = document.getElementById('export-status');
const dropZone = document.getElementById('drop-zone');
const fileInput = document.getElementById('file-input');

const NO_EDITS = 'No safe edits. Invalid values and missing notes stay as they are, and a --- line in the note body is not rewritten.';

let vault = clonePreset(PRESETS[0]);
let active = 0;

function clonePreset(preset) {
  return {
    id: preset.id,
    name: preset.name,
    notes: preset.notes.map((n) => ({ path: n.path, content: n.content })),
    attachments: (preset.attachments || []).map((a) => ({ path: a.path })),
  };
}

function cell(text, className) {
  const td = document.createElement('td');
  if (className) td.className = className;
  td.textContent = text;
  return td;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function currentReport() {
  vault.notes[active].content = editor.value;
  return auditVault(vault);
}

function fillRules(findings) {
  const current = filterRule.value;
  while (filterRule.options.length > 1) filterRule.remove(1);
  const ids = [...new Set(findings.map((f) => f.ruleId))].sort();
  for (const id of ids) {
    const option = document.createElement('option');
    option.value = id;
    option.textContent = id;
    filterRule.appendChild(option);
  }
  if ([...filterRule.options].some((o) => o.value === current)) filterRule.value = current;
}

function renderTabs() {
  clear(tabs);
  vault.notes.forEach((note, index) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = note.path.split('/').pop();
    button.setAttribute('role', 'tab');
    button.setAttribute('aria-selected', index === active ? 'true' : 'false');
    button.addEventListener('click', () => {
      vault.notes[active].content = editor.value;
      active = index;
      editor.value = vault.notes[active].content;
      render();
    });
    tabs.appendChild(button);
  });
}

function render() {
  const report = currentReport();
  const filtered = filterFindings(report.findings, {
    severity: filterSeverity.value,
    ruleId: filterRule.value,
  });
  scoreEl.textContent = `${report.summary.score} / 100`;
  badgeError.textContent = `${report.summary.errors} Errors`;
  badgeWarning.textContent = `${report.summary.warnings} Warnings`;
  badgeInfo.textContent = `${report.summary.info} Info`;
  activePath.textContent = vault.notes[active] ? vault.notes[active].path : '';
  fillRules(report.findings);
  clear(tbody);
  for (const finding of filtered) {
    const row = document.createElement('tr');
    row.appendChild(cell(finding.severity));
    row.appendChild(cell(finding.ruleId, 'rule'));
    row.appendChild(cell(finding.file));
    row.appendChild(cell(String(finding.line || 1)));
    row.appendChild(cell(finding.message));
    tbody.appendChild(row);
  }
  const none = filtered.length === 0;
  table.hidden = none;
  empty.hidden = !none;
  empty.textContent = report.findings.length === 0 ? 'No findings.' : 'No findings match this filter.';
  mdPreview.textContent = exportMarkdown(report);
  renderTabs();
}

function loadPreset(id) {
  const preset = PRESETS.find((item) => item.id === id) || PRESETS[0];
  vault = clonePreset(preset);
  active = 0;
  editor.value = vault.notes[0].content;
  diffEl.textContent = '';
  fixStatus.textContent = '';
  for (const button of document.querySelectorAll('[data-preset]')) {
    button.setAttribute('aria-pressed', button.getAttribute('data-preset') === preset.id ? 'true' : 'false');
  }
  render();
}

function addNote(path, content) {
  const clean = String(path || 'pasted.md').split(/[/\\]/).pop().replace(/^\.+/, '') || 'pasted.md';
  const name = clean.toLowerCase().endsWith('.md') ? clean : `${clean}.md`;
  const existing = vault.notes.findIndex((n) => n.path === name);
  if (existing >= 0) vault.notes[existing].content = content;
  else vault.notes.push({ path: name, content });
  active = existing >= 0 ? existing : vault.notes.length - 1;
  editor.value = vault.notes[active].content;
  render();
}

function readFiles(fileList) {
  const files = [...fileList].filter((file) => /\.md$/i.test(file.name) || file.type.startsWith('text/'));
  if (!files.length) {
    exportStatus.textContent = 'Choose a Markdown file.';
    return;
  }
  for (const file of files) {
    const reader = new FileReader();
    reader.onload = () => addNote(file.name, String(reader.result || ''));
    reader.onerror = () => { exportStatus.textContent = 'Could not read that file locally.'; };
    reader.readAsText(file);
  }
}

function download(name, text, type) {
  const blob = new Blob([text], { type });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = name;
  document.body.appendChild(link);
  link.click();
  link.remove();
  exportStatus.textContent = `Downloaded ${name}`;
}

for (const button of document.querySelectorAll('[data-preset]')) {
  button.addEventListener('click', () => loadPreset(button.getAttribute('data-preset')));
}
editor.addEventListener('input', () => render());
filterSeverity.addEventListener('change', () => render());
filterRule.addEventListener('change', () => render());

document.getElementById('btn-fix').addEventListener('click', () => {
  vault.notes[active].content = editor.value;
  const plan = planSafeFix(vault.notes, vault.attachments);
  if (plan.filePlans.length) {
    const replacements = new Map(plan.filePlans.map((planFile) => [planFile.path, planFile.afterContent]));
    vault.notes = vault.notes.map((note) => ({ path: note.path, content: replacements.get(note.path) || note.content }));
    editor.value = vault.notes[active].content;
  }
  diffEl.textContent = plan.unifiedDiff || NO_EDITS;
  fixStatus.textContent = plan.filePlans.length ? `Preview ready for ${plan.filePlans.length} note(s). The notes above already show the preview text.` : 'Nothing safe to change.';
  render();
});

document.getElementById('btn-download-md').addEventListener('click', () => {
  download('vaultguard-audit.md', exportMarkdown(currentReport()), 'text/markdown');
});
document.getElementById('btn-download-json').addEventListener('click', () => {
  download('vaultguard-audit.json', exportJson(currentReport()), 'application/json');
});

dropZone.addEventListener('dragover', (event) => {
  event.preventDefault();
  dropZone.classList.add('hot');
});
dropZone.addEventListener('dragleave', () => dropZone.classList.remove('hot'));
dropZone.addEventListener('drop', (event) => {
  event.preventDefault();
  dropZone.classList.remove('hot');
  if (event.dataTransfer) readFiles(event.dataTransfer.files);
});
fileInput.addEventListener('change', () => {
  readFiles(fileInput.files || []);
  fileInput.value = '';
});

loadPreset('messy');
globalThis.VG_READY = true;
