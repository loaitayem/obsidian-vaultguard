'use strict';
// VaultGuard Pro Audit Report Exporters: Markdown, RFC-4180 CSV (formula-safe), and JSON.

const FORMULA_RAW_START_RE = /^[\t\r=+\-@]/;
const FORMULA_STRIPPED_START_RE = /^[\uFEFF\u200B-\u200D\s]*[=+\-@]/;
const MULTILINE_FORMULA_RE = /(\r\n|\r|\n)([\uFEFF\u200B-\u200D\t ]*[=+\-@])/g;

function neutralizeCsvCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  str = str.replace(MULTILINE_FORMULA_RE, "$1'$2");
  if (FORMULA_RAW_START_RE.test(str) || FORMULA_STRIPPED_START_RE.test(str)) {
    str = `'${str}`;
  }
  return /[",\r\n]/.test(str) ? `"${str.replace(/"/g, '""')}"` : str;
}

function exportCsv(report) {
  const findings = Array.isArray(report && report.findings) ? report.findings : [];
  const rows = ['severity,type,file,line,target,message'];
  for (let i = 0; i < findings.length; i += 1) {
    const f = findings[i];
    rows.push([
      neutralizeCsvCell(f.severity || 'info'),
      neutralizeCsvCell(f.type || ''),
      neutralizeCsvCell(f.file || ''),
      neutralizeCsvCell(f.line !== undefined ? f.line : ''),
      neutralizeCsvCell(f.target || ''),
      neutralizeCsvCell(f.message || ''),
    ].join(','));
  }
  return `${rows.join('\r\n')}\r\n`;
}

function escapeMdCell(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/\|/g, '\\|')
    .replace(/\[\[/g, '\\[\\[')
    .replace(/\]\]/g, '\\]\\]')
    .replace(/\r?\n/g, ' ');
}

function exportMarkdown(report, options = {}) {
  const s = (report && report.summary) || {};
  const findings = Array.isArray(report && report.findings) ? report.findings : [];
  const lines = [
    `# ${options.title || 'VaultGuard Audit Report'}`,
    '',
    `- **Vault Health Score:** ${s.score !== undefined ? s.score : 100} / 100`,
    `- **Notes scanned:** ${s.totalNotes || 0}`,
    `- **Attachments scanned:** ${s.totalAttachments || 0}`,
    `- **Links checked:** ${s.totalLinks || 0}`,
    `- **Total findings:** ${s.totalFindings || findings.length}`,
    '',
    '## Summary',
    '',
    '| Metric | Count |',
    '| --- | ---: |',
    `| Broken links | ${s.brokenLinks || 0} |`,
    `| Broken heading/block anchors | ${s.brokenAnchors || 0} |`,
    `| Orphan notes | ${s.orphanNotes || 0} |`,
    `| Orphan attachments | ${s.orphanAttachments || 0} |`,
    `| Duplicate basenames | ${s.duplicateBasenames || 0} |`,
    `| Malformed frontmatter | ${s.malformedFrontmatter || 0} |`,
    `| Schema violations | ${s.schemaViolations || 0} |`,
    '',
    '## Findings',
    '',
  ];
  if (findings.length === 0) {
    lines.push('No issues found.');
  } else {
    lines.push('| Severity | Type | File | Line | Message |', '| --- | --- | --- | ---: | --- |');
    for (let i = 0; i < findings.length; i += 1) {
      const f = findings[i];
      lines.push(`| ${escapeMdCell(f.severity)} | ${escapeMdCell(f.type)} | ${escapeMdCell(f.file)} | ${f.line || 1} | ${escapeMdCell(f.message)} |`);
    }
  }
  return `${lines.join('\n')}\n`;
}

function exportJson(report) {
  const findings = Array.isArray(report && report.findings) ? report.findings : [];
  return `${JSON.stringify({
    version: (report && report.version) || '1.0.0',
    summary: (report && report.summary) || {},
    findings: findings.map((f) => ({
      severity: f.severity,
      type: f.type,
      file: f.file,
      line: f.line || 1,
      target: f.target || '',
      message: f.message || '',
    })),
  }, null, 2)}\n`;
}

module.exports = { neutralizeCsvCell, exportCsv, exportMarkdown, exportJson };
