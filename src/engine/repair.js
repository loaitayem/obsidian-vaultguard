'use strict';
// VaultGuard Pro Safe Dry-Run Bulk Repair Planner & Reversible Rollback Engine.

const { DANGEROUS_KEYS, sha256Hex, normalizeVaultPath, getNoteBasename } = require('./parser');
const { matchesRuleset } = require('./schema');

function computeRelativePath(sourceFilePath, targetFilePath) {
  const fromParts = normalizeVaultPath(sourceFilePath).split('/').slice(0, -1);
  const toParts = normalizeVaultPath(targetFilePath).split('/');
  let common = 0;
  while (common < fromParts.length && common < toParts.length - 1 && fromParts[common] === toParts[common]) common += 1;
  return [...Array(fromParts.length - common).fill('..'), ...toParts.slice(common)].join('/');
}

function buildReplacementLink(sourcePath, link, candidatePath) {
  const embed = link.isEmbed ? '!' : '';
  const anchor = link.anchorType === 'heading' && link.anchor ? `#${link.anchor}` : link.anchorType === 'block' && link.anchor ? `#^${link.anchor}` : '';
  if (link.kind === 'wikilink') {
    const isMd = candidatePath.toLowerCase().endsWith('.md');
    const next = link.target.includes('/') ? (isMd ? candidatePath.slice(0, -3) : candidatePath) : (isMd ? getNoteBasename(candidatePath) : candidatePath);
    const sep = link.raw && link.raw.includes('\\|') ? '\\|' : '|';
    return `${embed}[[${next}${anchor}${link.alias ? `${sep}${link.alias}` : ''}]]`;
  }
  const rel = computeRelativePath(sourcePath, candidatePath);
  const dest = `${rel}${anchor}`;
  const formattedDest = dest.includes(' ') ? `<${dest}>` : dest;
  const titlePart = link.title ? ` ${link.title}` : '';
  return `${embed}[${link.alias !== null ? link.alias : ''}](${formattedDest}${titlePart})`;
}

function splitPreservingEols(text) {
  const lines = [], eols = [];
  let start = 0;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '\r' || ch === '\n') {
      lines.push(text.slice(start, i));
      if (ch === '\r' && text[i + 1] === '\n') { eols.push('\r\n'); i += 1; } else eols.push(ch);
      start = i + 1;
    }
  }
  lines.push(text.slice(start));
  eols.push('');
  return { lines, eols };
}

function findExistingEmptyKeyLine(lines, startIdx, endIdx, key) {
  const esc = String(key).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`^(?:${esc}|"${esc}"|'${esc}')[ \\t]*:[ \\t]*(?:null|~)?[ \\t]*(?:#.*)?$`);
  for (let i = startIdx; i < endIdx; i += 1) if (re.test(lines[i])) return i;
  return -1;
}

function formatYamlDefaultValue(val) {
  if (val === null || val === undefined) return '""';
  if (typeof val === 'boolean' || typeof val === 'number') return String(val);
  if (Array.isArray(val)) return `[${val.map((v) => (typeof v === 'string' ? JSON.stringify(v) : String(v))).join(', ')}]`;
  const str = String(val);
  return (/^[A-Za-z0-9_./-]+$/.test(str) && !['true', 'false', 'null'].includes(str)) ? str : JSON.stringify(str);
}

function buildUnifiedDiff(filePath, beforeText, afterText) {
  if (beforeText === afterText) return '';
  const bLines = String(beforeText).replace(/\r\n/g, '\n').split('\n');
  const aLines = String(afterText).replace(/\r\n/g, '\n').split('\n');
  const maxLen = Math.max(bLines.length, aLines.length);
  const diffs = [];
  for (let i = 0; i < maxLen; i += 1) { if (bLines[i] !== aLines[i]) diffs.push(i); }
  if (!diffs.length) return '';

  const groups = [];
  let s = diffs[0], e = diffs[0];
  for (let i = 1; i < diffs.length; i += 1) {
    if (diffs[i] <= e + 3) e = diffs[i];
    else { groups.push([s, e]); s = diffs[i]; e = diffs[i]; }
  }
  groups.push([s, e]);

  const out = [`--- a/${filePath}`, `+++ b/${filePath}`];
  for (const [gs, ge] of groups) {
    const hs = Math.max(0, gs - 1), he = Math.min(maxLen - 1, ge + 1);
    let oc = 0, nc = 0;
    const body = [];
    for (let i = hs; i <= he; i += 1) {
      const ho = i < bLines.length, hn = i < aLines.length;
      if (ho && hn && bLines[i] === aLines[i]) { body.push(` ${bLines[i]}`); oc += 1; nc += 1; }
      else {
        if (ho) { body.push(`-${bLines[i]}`); oc += 1; }
        if (hn) { body.push(`+${aLines[i]}`); nc += 1; }
      }
    }
    out.push(`@@ -${hs + 1},${oc} +${hs + 1},${nc} @@`, ...body);
  }
  return out.join('\n');
}

function planBulkRepairs(auditReport, filesMap, options = {}) {
  const normFiles = Object.create(null);
  for (const k of Object.keys(filesMap || {}).sort()) normFiles[normalizeVaultPath(k)] = String(filesMap[k]);
  const timestamp = typeof options.timestamp === 'string' && options.timestamp.trim() ? options.timestamp.trim() : '20260101T000000Z';
  const rollbackFileName = `vaultguard-rollback-${timestamp.replace(/[^A-Za-z0-9_-]/g, '')}.json`;

  const editsByFile = new Map();
  const operations = [];
  const skipped = [];
  const repairable = new Set(['case-mismatch', 'missing-extension', 'moved-target']);
  const ensure = (fp) => { if (!editsByFile.has(fp)) editsByFile.set(fp, { links: [], fm: [] }); return editsByFile.get(fp); };

  for (const f of (Array.isArray(auditReport && auditReport.findings) ? auditReport.findings : [])) {
    if (f.type !== 'broken-link' || !f.link) continue;
    if (!repairable.has(f.detail)) { skipped.push({ file: f.file, line: f.line, reason: 'no-candidate', message: `Cannot auto-repair "${f.link.raw}".` }); continue; }
    const candidates = Array.isArray(f.candidates) ? f.candidates : [];
    if (candidates.length !== 1) {
      skipped.push({ file: f.file, line: f.line, reason: 'ambiguous-candidates', candidates: [...candidates], message: `Skipped ambiguous "${f.link.raw}".` });
      continue;
    }
    const replacement = buildReplacementLink(f.file, f.link, candidates[0]);
    if (replacement === f.link.raw) continue;
    ensure(f.file).links.push({ line: f.line, column: f.link.column, from: f.link.raw, to: replacement, detail: f.detail });
    operations.push({ kind: 'link-fix', detail: f.detail, file: f.file, line: f.line, from: f.link.raw, to: replacement });
  }

  const schemas = Array.isArray(options.schemas) ? options.schemas : [];
  if (schemas.length > 0) {
    for (const note of (Array.isArray(auditReport && auditReport.parsedNotes) ? auditReport.parsedNotes : [])) {
      if (note.frontmatter && note.frontmatter.errors && note.frontmatter.errors.length > 0) {
        skipped.push({ file: note.path, line: 1, reason: 'malformed-frontmatter', message: `Skipped "${note.path}" due to YAML errors.` });
        continue;
      }
      const seen = new Set();
      for (const ruleset of schemas) {
        if (!matchesRuleset(note, ruleset)) continue;
        const props = ruleset.properties && typeof ruleset.properties === 'object' ? ruleset.properties : {};
        for (const key of Object.keys(props).sort()) {
          if (DANGEROUS_KEYS.has(key) || seen.has(key)) continue;
          const spec = props[key];
          if (!spec || spec.default === undefined) continue;
          const existing = (note.frontmatter && note.frontmatter.data) || {};
          if (!Object.prototype.hasOwnProperty.call(existing, key) || existing[key] === null || existing[key] === undefined || existing[key] === '') {
            seen.add(key);
            ensure(note.path).fm.push({ key, value: spec.default });
            operations.push({ kind: 'frontmatter-default', file: note.path, line: 1, property: key, value: spec.default });
          }
        }
      }
    }
  }

  const filePlans = [];
  const rollbackEntries = [];
  for (const filePath of Array.from(editsByFile.keys()).sort()) {
    if (!Object.prototype.hasOwnProperty.call(normFiles, filePath)) continue;
    const before = normFiles[filePath];
    const defaultEol = before.includes('\r\n') ? '\r\n' : '\n';
    const { lines, eols } = splitPreservingEols(before);
    const spec = editsByFile.get(filePath);
    const sortedLinks = [...spec.links].sort((a, b) => (a.line !== b.line ? a.line - b.line : b.column - a.column));
    for (const rep of sortedLinks) {
      const idx = rep.line - 1;
      if (idx < 0 || idx >= lines.length) continue;
      const col = rep.column - 1;
      const lineText = lines[idx];
      if (lineText.slice(col, col + rep.from.length) === rep.from) lines[idx] = lineText.slice(0, col) + rep.to + lineText.slice(col + rep.from.length);
      else {
        const fb = lineText.indexOf(rep.from);
        if (fb !== -1) lines[idx] = lineText.slice(0, fb) + rep.to + lineText.slice(fb + rep.from.length);
      }
    }
    if (spec.fm.length > 0) {
      const hasBom = lines.length > 0 && lines[0].startsWith('\uFEFF');
      if (hasBom) lines[0] = lines[0].slice(1);
      if (lines.length > 0 && /^---[ \t]*$/.test(lines[0])) {
        const closeIdx = lines.findIndex((l, i) => i > 0 && /^(---|\.\.\.)[ \t]*$/.test(l));
        if (closeIdx !== -1) {
          const toInsert = [];
          for (const it of spec.fm) {
            const formatted = `${it.key}: ${formatYamlDefaultValue(it.value)}`;
            const existingIdx = findExistingEmptyKeyLine(lines, 1, closeIdx, it.key);
            if (existingIdx !== -1) lines[existingIdx] = formatted;
            else toInsert.push(formatted);
          }
          if (toInsert.length > 0) {
            lines.splice(closeIdx, 0, ...toInsert);
            eols.splice(closeIdx, 0, ...toInsert.map(() => defaultEol));
          }
        }
      } else {
        const fmLines = ['---', ...spec.fm.map((it) => `${it.key}: ${formatYamlDefaultValue(it.value)}`), '---', ''];
        lines.unshift(...fmLines);
        eols.unshift(...fmLines.map(() => defaultEol));
      }
    }
    let after = '';
    for (let i = 0; i < lines.length; i += 1) after += lines[i] + eols[i];
    if (after === before) continue;
    const beforeHash = sha256Hex(before), afterHash = sha256Hex(after);
    filePlans.push({ path: filePath, beforeHash, afterHash, afterContent: after, diff: buildUnifiedDiff(filePath, before, after), linkFixCount: spec.links.length, frontmatterDefaultCount: spec.fm.length });
    rollbackEntries.push({ path: filePath, beforeHash, afterHash, beforeContent: before });
  }

  return {
    dryRun: true,
    filePlans,
    operations,
    skipped,
    rollbackManifest: { version: '1.0.0', fileName: rollbackFileName, timestamp, entryCount: rollbackEntries.length, entries: rollbackEntries },
    unifiedDiff: filePlans.map((p) => p.diff).join('\n\n'),
  };
}

function applyRepairPlan(filesMap, plan) {
  const updated = Object.assign(Object.create(null), filesMap);
  const applied = [], rejected = [];
  for (const fp of (Array.isArray(plan && plan.filePlans) ? plan.filePlans : [])) {
    if (!Object.prototype.hasOwnProperty.call(updated, fp.path)) { rejected.push({ path: fp.path, reason: 'file-missing' }); continue; }
    if (sha256Hex(updated[fp.path]) !== fp.beforeHash) { rejected.push({ path: fp.path, reason: 'before-hash-mismatch' }); continue; }
    updated[fp.path] = fp.afterContent;
    applied.push(fp.path);
  }
  return { updatedFiles: updated, appliedCount: applied.length, rejectedCount: rejected.length, applied, rejected, rollbackManifest: plan.rollbackManifest };
}

function applyRollback(filesMap, rollbackManifest, options = {}) {
  const restored = Object.assign(Object.create(null), filesMap);
  const restoredPaths = [], errors = [];
  const force = options.force === true;
  for (const entry of (Array.isArray(rollbackManifest && rollbackManifest.entries) ? rollbackManifest.entries : [])) {
    if (!Object.prototype.hasOwnProperty.call(restored, entry.path)) { errors.push({ path: entry.path, reason: 'file-missing' }); continue; }
    const currentHash = sha256Hex(restored[entry.path]);
    if (!force && currentHash !== entry.afterHash) {
      errors.push({ path: entry.path, reason: 'after-hash-mismatch', message: `Refusing rollback for "${entry.path}": file changed.` });
      continue;
    }
    if (sha256Hex(entry.beforeContent) !== entry.beforeHash) {
      errors.push({ path: entry.path, reason: 'manifest-corrupt', message: `Rollback manifest for "${entry.path}" failed SHA-256 check.` });
      continue;
    }
    restored[entry.path] = entry.beforeContent;
    restoredPaths.push(entry.path);
  }
  return { ok: errors.length === 0, restoredFiles: restored, restoredCount: restoredPaths.length, restoredPaths, errors };
}

module.exports = { computeRelativePath, buildReplacementLink, buildUnifiedDiff, planBulkRepairs, applyRepairPlan, applyRollback };
