'use strict';
// VaultGuard pure zero-dep Vault Graph Auditor.

const {
  normalizeVaultPath,
  resolveRelativeVaultPath,
  getNoteBasename,
  getFilename,
  normalizeHeading,
  parseNote,
} = require('./parser');
const { validateSchemas } = require('./schema');

function matchesGlob(filePath, pattern) {
  const normPath = normalizeVaultPath(filePath);
  const normPattern = normalizeVaultPath(pattern);
  if (!normPattern) return false;
  if (normPath === normPattern || normPath.startsWith(`${normPattern}/`)) return true;

  let regexStr = '^';
  for (let i = 0; i < normPattern.length; i += 1) {
    const ch = normPattern[i];
    if (ch === '*') {
      if (normPattern[i + 1] === '*') {
        if (normPattern[i + 2] === '/') { regexStr += '(?:.*/)?'; i += 2; }
        else { regexStr += '.*'; i += 1; }
      } else {
        regexStr += '[^/]*';
      }
    } else if (ch === '?') regexStr += '[^/]';
    else if (/[.+^${}()|[\]\\]/.test(ch)) regexStr += `\\${ch}`;
    else regexStr += ch;
  }
  return new RegExp(`${regexStr}$`).test(normPath);
}

function isIgnored(filePath, ignorePatterns) {
  if (!Array.isArray(ignorePatterns) || ignorePatterns.length === 0) return false;
  for (let i = 0; i < ignorePatterns.length; i += 1) {
    const pat = String(ignorePatterns[i] || '').trim();
    if (pat && matchesGlob(filePath, pat)) return true;
  }
  return false;
}

function pushMapList(map, key, val) {
  const existing = map.get(key);
  if (existing) existing.push(val);
  else map.set(key, [val]);
}

function buildVaultIndex(parsedNotes, attachments) {
  const exactPaths = new Map();
  const lowerPaths = new Map();
  const notesByBaseExact = new Map();
  const notesByBaseLower = new Map();
  const filesByNameExact = new Map();
  const filesByNameLower = new Map();
  const notesByAliasExact = new Map();
  const notesByAliasLower = new Map();
  const notesByPath = new Map();

  for (let i = 0; i < parsedNotes.length; i += 1) {
    const note = parsedNotes[i];
    const p = note.path;
    notesByPath.set(p, note);
    exactPaths.set(p, { path: p, kind: 'note' });
    pushMapList(lowerPaths, p.toLowerCase(), p);
    pushMapList(notesByBaseExact, note.basename, p);
    pushMapList(notesByBaseLower, note.basename.toLowerCase(), p);
    pushMapList(filesByNameExact, note.filename, p);
    pushMapList(filesByNameLower, note.filename.toLowerCase(), p);
    for (let j = 0; j < note.aliases.length; j += 1) {
      pushMapList(notesByAliasExact, note.aliases[j], p);
      pushMapList(notesByAliasLower, note.aliases[j].toLowerCase(), p);
    }
  }

  for (let i = 0; i < attachments.length; i += 1) {
    const p = normalizeVaultPath(attachments[i].path);
    if (!p || exactPaths.has(p)) continue;
    const fname = getFilename(p);
    exactPaths.set(p, { path: p, kind: 'attachment' });
    pushMapList(lowerPaths, p.toLowerCase(), p);
    pushMapList(filesByNameExact, fname, p);
    pushMapList(filesByNameLower, fname.toLowerCase(), p);
  }

  return { exactPaths, lowerPaths, notesByBaseExact, notesByBaseLower, filesByNameExact, filesByNameLower, notesByAliasExact, notesByAliasLower, notesByPath };
}

function resolveLinkTarget(sourceNote, link, index, strictCase) {
  if (!link.target) return { resolved: true, targetPath: sourceNote.path };

  const rawTarget = link.target;
  const isRelative = rawTarget.startsWith('./') || rawTarget.startsWith('../');
  const hasSlash = rawTarget.includes('/');

  if (link.kind === 'markdown') {
    const candidatePath = resolveRelativeVaultPath(sourceNote.path, rawTarget);
    const rootCandidate = normalizeVaultPath(rawTarget);
    if (index.exactPaths.has(candidatePath)) return { resolved: true, targetPath: candidatePath };
    if (index.exactPaths.has(rootCandidate)) return { resolved: true, targetPath: rootCandidate };

    if (!candidatePath.toLowerCase().endsWith('.md')) {
      if (index.exactPaths.has(`${candidatePath}.md`)) return { resolved: false, detail: 'missing-extension', candidates: [`${candidatePath}.md`] };
      if (index.exactPaths.has(`${rootCandidate}.md`)) return { resolved: false, detail: 'missing-extension', candidates: [`${rootCandidate}.md`] };
    }

    const lowerMatch = index.lowerPaths.get(candidatePath.toLowerCase()) || index.lowerPaths.get(rootCandidate.toLowerCase());
    if (lowerMatch && lowerMatch.length > 0) {
      if (!strictCase && lowerMatch.length === 1) return { resolved: true, targetPath: lowerMatch[0] };
      return { resolved: false, detail: 'case-mismatch', candidates: [...lowerMatch] };
    }

    const moved = index.filesByNameLower.get(getFilename(rawTarget).toLowerCase()) || index.notesByBaseLower.get(getNoteBasename(rawTarget).toLowerCase());
    if (moved && moved.length > 0) return { resolved: false, detail: 'moved-target', candidates: [...moved] };
    return { resolved: false, detail: 'missing-target', candidates: [] };
  }

  if (isRelative || hasSlash) {
    const resolvedPath = isRelative ? resolveRelativeVaultPath(sourceNote.path, rawTarget) : normalizeVaultPath(rawTarget);
    const withMd = resolvedPath.toLowerCase().endsWith('.md') ? resolvedPath : `${resolvedPath}.md`;
    if (index.exactPaths.has(resolvedPath)) return { resolved: true, targetPath: resolvedPath };
    if (index.exactPaths.has(withMd)) return { resolved: true, targetPath: withMd };

    const lowerExact = index.lowerPaths.get(resolvedPath.toLowerCase()) || index.lowerPaths.get(withMd.toLowerCase());
    if (lowerExact && lowerExact.length > 0) {
      if (!strictCase && lowerExact.length === 1) return { resolved: true, targetPath: lowerExact[0] };
      return { resolved: false, detail: 'case-mismatch', candidates: [...lowerExact] };
    }

    const moved = index.filesByNameLower.get(getFilename(resolvedPath).toLowerCase()) || index.notesByBaseLower.get(getNoteBasename(resolvedPath).toLowerCase());
    if (moved && moved.length > 0) return { resolved: false, detail: 'moved-target', candidates: [...moved] };
    return { resolved: false, detail: 'missing-target', candidates: [] };
  }

  const byFileExact = index.filesByNameExact.get(rawTarget);
  if (byFileExact && byFileExact.length > 0) return { resolved: true, targetPath: byFileExact[0] };
  const byBaseExact = index.notesByBaseExact.get(rawTarget);
  if (byBaseExact && byBaseExact.length > 0) return { resolved: true, targetPath: byBaseExact[0] };
  const byAlias = index.notesByAliasExact.get(rawTarget) || index.notesByAliasLower.get(rawTarget.toLowerCase());
  if (byAlias && byAlias.length > 0) return { resolved: true, targetPath: byAlias[0] };

  const caseMatch = index.filesByNameLower.get(rawTarget.toLowerCase()) || index.notesByBaseLower.get(rawTarget.toLowerCase());
  if (caseMatch && caseMatch.length > 0) {
    if (!strictCase) return { resolved: true, targetPath: caseMatch[0] };
    return { resolved: false, detail: 'case-mismatch', candidates: [...caseMatch] };
  }
  return { resolved: false, detail: 'missing-target', candidates: [] };
}

function computeHealthScore(findings, totalFiles) {
  if (totalFiles === 0 && findings.length === 0) return 100;
  let errPen = 0, warnPen = 0, infoPen = 0;
  for (let i = 0; i < findings.length; i += 1) {
    const sev = findings[i].severity;
    if (sev === 'error') errPen += 5;
    else if (sev === 'warning') warnPen += 2;
    else infoPen += 0.5;
  }
  const deduction = Math.min(60, errPen) + Math.min(30, warnPen) + Math.min(10, Math.floor(infoPen));
  return Math.max(0, Math.min(100, Math.round(100 - deduction)));
}

function auditVault(snapshot, options = {}) {
  const rawNotes = Array.isArray(snapshot && snapshot.notes) ? snapshot.notes : [];
  const rawAttachments = Array.isArray(snapshot && snapshot.attachments) ? snapshot.attachments : [];
  const ignorePatterns = Array.isArray(options.ignorePatterns) ? options.ignorePatterns : [];
  const strictCase = options.strictCase !== false;

  const allNotes = rawNotes.map((n) => ({ path: normalizeVaultPath(n.path), content: String(n.content || '') })).filter((n) => n.path).sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const allAttachments = rawAttachments.map((a) => ({ path: normalizeVaultPath(a.path) })).filter((a) => a.path).sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const ignoredPaths = new Set([...allNotes, ...allAttachments].map((x) => x.path).filter((p) => isIgnored(p, ignorePatterns)));
  const allParsedNotes = allNotes.map((n) => parseNote(n.path, n.content));
  const index = buildVaultIndex(allParsedNotes, allAttachments);
  const parsedNotes = allParsedNotes.filter((n) => !ignoredPaths.has(n.path));
  const filteredAttachments = allAttachments.filter((a) => !ignoredPaths.has(a.path));
  const inboundCounts = new Map();
  const outboundEdges = new Map();
  for (const n of allParsedNotes) { inboundCounts.set(n.path, 0); outboundEdges.set(n.path, []); }
  for (const a of allAttachments) inboundCounts.set(a.path, 0);

  const findings = [];
  let totalLinks = 0;

  for (let i = 0; i < parsedNotes.length; i += 1) {
    const note = parsedNotes[i];
    for (let e = 0; e < note.frontmatter.errors.length; e += 1) {
      const err = note.frontmatter.errors[e];
      findings.push({ type: 'malformed-frontmatter', severity: 'error', file: note.path, line: err.line, target: err.code, message: err.message });
    }
    for (let k = 0; k < note.frontmatter.emptyKeys.length; k += 1) {
      const emp = note.frontmatter.emptyKeys[k];
      findings.push({ type: 'empty-frontmatter-property', severity: 'info', file: note.path, line: emp.line, target: emp.key, message: `Frontmatter property "${emp.key}" has an empty value.` });
    }

    for (let j = 0; j < note.links.length; j += 1) {
      const link = note.links[j];
      totalLinks += 1;
      const res = resolveLinkTarget(note, link, index, strictCase);
      if (!res.resolved) {
        const isCaseDiff = res.detail === 'case-mismatch' && res.candidates.length === 1;
        findings.push({
          type: 'broken-link',
          severity: isCaseDiff ? 'info' : 'error',
          file: note.path,
          line: link.line,
          column: link.column,
          target: link.target,
          detail: res.detail,
          candidates: res.candidates,
          link,
          message:
            res.detail === 'case-mismatch'
              ? `Case differs for link "${link.raw}": matches ${res.candidates.join(', ')}.`
              : res.detail === 'missing-extension'
              ? `Broken Markdown link "${link.raw}": missing .md extension (${res.candidates.join(', ')}).`
              : res.detail === 'moved-target'
              ? `Broken link "${link.raw}": file appears moved to ${res.candidates.join(', ')}.`
              : `Broken link "${link.raw}": target "${link.target}" does not exist in vault.`,
        });
        continue;
      }

      const targetPath = res.targetPath;
      outboundEdges.get(note.path).push(targetPath);
      if (targetPath !== note.path && inboundCounts.has(targetPath)) {
        inboundCounts.set(targetPath, inboundCounts.get(targetPath) + 1);
      }

      if (link.anchorType && index.notesByPath.has(targetPath)) {
        const targetNote = index.notesByPath.get(targetPath);
        if (link.anchorType === 'heading') {
          const segments = String(link.anchor || '').split('#').map((s) => normalizeHeading(s)).filter(Boolean);
          let foundHeading = false;
          if (segments.length <= 1) {
            const wanted = segments[0] || normalizeHeading(link.anchor);
            foundHeading = targetNote.headings.some((h) => h.normalized === wanted);
          } else {
            let pos = 0;
            for (let hIdx = 0; hIdx < targetNote.headings.length && pos < segments.length; hIdx += 1) {
              if (targetNote.headings[hIdx].normalized === segments[pos]) pos += 1;
            }
            foundHeading = pos === segments.length;
          }
          if (!foundHeading) {
            findings.push({ type: 'broken-heading', severity: 'warning', file: note.path, line: link.line, column: link.column, target: `${targetPath}#${link.anchor}`, message: `Broken heading anchor "#${link.anchor}" in "${targetPath}".` });
          }
        } else if (link.anchorType === 'block') {
          const wantedBlock = String(link.anchor || '').toLowerCase();
          if (!targetNote.blocks.some((b) => b.normalized === wantedBlock)) {
            findings.push({ type: 'broken-block', severity: 'warning', file: note.path, line: link.line, column: link.column, target: `${targetPath}#^${link.anchor}`, message: `Broken block reference "#^${link.anchor}" in "${targetPath}".` });
          }
        }
      }
    }
  }

  for (let i = 0; i < parsedNotes.length; i += 1) {
    const note = parsedNotes[i];
    if ((inboundCounts.get(note.path) || 0) === 0) {
      findings.push({ type: 'orphan-note', severity: 'warning', file: note.path, line: 1, target: note.path, message: `Orphan note "${note.path}" has 0 inbound links from other notes.` });
    }
  }

  for (let i = 0; i < filteredAttachments.length; i += 1) {
    const att = filteredAttachments[i];
    if ((inboundCounts.get(att.path) || 0) === 0) {
      findings.push({ type: 'orphan-attachment', severity: 'warning', file: att.path, line: 1, target: att.path, message: `Orphan attachment "${att.path}" is not referenced by any note.` });
    }
  }

  const dupEntries = Array.from(index.notesByBaseLower.entries()).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  for (let i = 0; i < dupEntries.length; i += 1) {
    const paths = dupEntries[i][1].filter((p) => !ignoredPaths.has(p));
    if (paths.length > 1) {
      for (let j = 0; j < paths.length; j += 1) {
        const base = getNoteBasename(paths[j]);
        findings.push({ type: 'duplicate-basename', severity: 'info', file: paths[j], line: 1, target: base, duplicates: [...paths], message: `Duplicate note title "${base}" shared by: ${paths.join(', ')}.` });
      }
    }
  }

  if (Array.isArray(options.schemas) && options.schemas.length > 0) {
    const schemaFindings = validateSchemas(parsedNotes, options.schemas);
    for (let i = 0; i < schemaFindings.length; i += 1) findings.push(schemaFindings[i]);
  }

  findings.sort((a, b) => {
    if (a.file !== b.file) return a.file < b.file ? -1 : 1;
    if ((a.line || 0) !== (b.line || 0)) return (a.line || 0) - (b.line || 0);
    if (a.type !== b.type) return a.type < b.type ? -1 : 1;
    return a.message < b.message ? -1 : a.message > b.message ? 1 : 0;
  });

  const counts = { brokenLinks: 0, brokenAnchors: 0, orphanNotes: 0, orphanAttachments: 0, duplicateBasenames: 0, malformedFrontmatter: 0, emptyProperties: 0, schemaViolations: 0, errors: 0, warnings: 0, info: 0 };
  for (let i = 0; i < findings.length; i += 1) {
    const f = findings[i];
    if (f.type === 'broken-link') counts.brokenLinks += 1;
    else if (f.type === 'broken-heading' || f.type === 'broken-block') counts.brokenAnchors += 1;
    else if (f.type === 'orphan-note') counts.orphanNotes += 1;
    else if (f.type === 'orphan-attachment') counts.orphanAttachments += 1;
    else if (f.type === 'duplicate-basename') counts.duplicateBasenames += 1;
    else if (f.type === 'malformed-frontmatter') counts.malformedFrontmatter += 1;
    else if (f.type === 'empty-frontmatter-property') counts.emptyProperties += 1;
    else if (f.type === 'schema-violation') counts.schemaViolations += 1;
    if (f.severity === 'error') counts.errors += 1;
    else if (f.severity === 'warning') counts.warnings += 1;
    else counts.info += 1;
  }

  return {
    version: '1.0.0',
    summary: {
      score: computeHealthScore(findings, parsedNotes.length + filteredAttachments.length),
      totalNotes: parsedNotes.length,
      totalAttachments: filteredAttachments.length,
      totalLinks,
      totalFindings: findings.length,
      ...counts,
    },
    findings,
    graph: { inboundCounts: Object.fromEntries(inboundCounts), outboundEdges: Object.fromEntries(outboundEdges) },
    parsedNotes,
  };
}

module.exports = { matchesGlob, buildVaultIndex, resolveLinkTarget, computeHealthScore, auditVault };
