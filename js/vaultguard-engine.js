// VaultGuard browser/Node auditor. Zero dependencies. First --- pair is frontmatter;
// a later --- line is a body horizontal rule and is never rewritten.

function createEngine() {
  const DANGEROUS = new Set(['__proto__', 'constructor', 'prototype']);
  const DATE_KEY = /^(date|created|updated|due|published|modified)$/i;

  function isValidIsoDate(value) {
    if (typeof value !== 'string') return false;
    const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value.trim());
    if (!match) return false;
    const year = Number(match[1]);
    const month = Number(match[2]);
    const day = Number(match[3]);
    if (month < 1 || month > 12 || day < 1) return false;
    const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
    const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    return day <= days[month - 1];
  }

  function normalizeDate(raw) {
    const s = String(raw).trim().replace(/^['"]|['"]$/g, '');
    const m = /^(\d{4})[/.](\d{2})[/.](\d{2})$/.exec(s);
    if (!m) return null;
    const iso = `${m[1]}-${m[2]}-${m[3]}`;
    return isValidIsoDate(iso) ? iso : null;
  }

  function normalizeVaultPath(raw) {
    if (typeof raw !== 'string') return '';
    const out = [];
    for (const seg of raw.replace(/\\/g, '/').split('/')) {
      if (!seg || seg === '.') continue;
      if (seg === '..') { if (out.length) out.pop(); continue; }
      out.push(seg);
    }
    return out.join('/');
  }

  function baseName(filePath) {
    const file = filePath.split('/').pop();
    return file.toLowerCase().endsWith('.md') ? file.slice(0, -3) : file;
  }

  function isFrontmatterClose(line) {
    return /^(---|\.\.\.)[ \t]*$/.test(line);
  }

  function findClose(lines) {
    let end = -1;
    for (let i = 1; i < lines.length; i += 1) {
      if (isFrontmatterClose(lines[i])) { end = i; break; }
    }
    return end;
  }

  function splitLines(text) {
    const lines = [];
    const eols = [];
    let start = 0;
    for (let i = 0; i < text.length; i += 1) {
      const ch = text[i];
      if (ch === '\r' || ch === '\n') {
        lines.push(text.slice(start, i));
        if (ch === '\r' && text[i + 1] === '\n') { eols.push('\r\n'); i += 1; }
        else eols.push(ch);
        start = i + 1;
      }
    }
    lines.push(text.slice(start));
    eols.push('');
    return { lines, eols };
  }

  function joinLines(lines, eols) {
    let out = '';
    for (let i = 0; i < lines.length; i += 1) out += lines[i] + eols[i];
    return out;
  }

  function stripComment(raw) {
    let inS = false;
    let inD = false;
    for (let i = 0; i < raw.length; i += 1) {
      const ch = raw[i];
      if (ch === "'" && !inD) inS = !inS;
      else if (ch === '"' && !inS && (i === 0 || raw[i - 1] !== '\\')) inD = !inD;
      else if (ch === '#' && !inS && !inD && (i === 0 || /\s/.test(raw[i - 1]))) return raw.slice(0, i).trimEnd();
    }
    return raw;
  }

  function parseScalar(raw, errors, lineNo) {
    const t = stripComment(String(raw)).trim();
    if (t === '' || t === 'null' || t === '~') return { value: null, empty: t === '' };
    if (t === 'true') return { value: true, empty: false };
    if (t === 'false') return { value: false, empty: false };
    if (t.startsWith('"')) {
      if (t.length < 2 || !t.endsWith('"')) {
        errors.push({ line: lineNo, code: 'unclosed-quote', message: 'Unclosed double-quoted YAML string.' });
        return { value: t.slice(1), empty: false };
      }
      return { value: t.slice(1, -1), empty: false };
    }
    if (t.startsWith("'")) {
      if (t.length < 2 || !t.endsWith("'")) {
        errors.push({ line: lineNo, code: 'unclosed-quote', message: 'Unclosed single-quoted YAML string.' });
        return { value: t.slice(1), empty: false };
      }
      return { value: t.slice(1, -1).replace(/''/g, "'"), empty: false };
    }
    if (t.startsWith('[')) {
      if (!t.endsWith(']')) {
        errors.push({ line: lineNo, code: 'unclosed-array', message: 'Unclosed inline YAML array (missing ]).' });
        return { value: [], empty: false };
      }
      const inner = t.slice(1, -1).trim();
      if (!inner) return { value: [], empty: false };
      const items = [];
      let cur = '';
      let inS = false;
      let inD = false;
      for (let i = 0; i < inner.length; i += 1) {
        const ch = inner[i];
        if (ch === "'" && !inD) { inS = !inS; cur += ch; }
        else if (ch === '"' && !inS) { inD = !inD; cur += ch; }
        else if (ch === ',' && !inS && !inD) { items.push(parseScalar(cur, errors, lineNo).value); cur = ''; }
        else cur += ch;
      }
      if (cur.trim()) items.push(parseScalar(cur, errors, lineNo).value);
      return { value: items, empty: false };
    }
    if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/.test(t)) return { value: Number(t), empty: false };
    return { value: t, empty: false };
  }

  function parseFrontmatter(markdown) {
    const clean = String(markdown || '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    const lines = clean.split('\n');
    const data = Object.create(null);
    const errors = [];
    const emptyKeys = [];
    const keyLines = Object.create(null);
    if (!lines.length || !/^---[ \t]*$/.test(lines[0].replace(/^\uFEFF/, ''))) {
      return { hasFrontmatter: false, data, errors, emptyKeys, keyLines, body: clean, bodyStartLine: 1 };
    }
    const end = findClose(lines);
    if (end === -1) {
      errors.push({ line: 1, code: 'unclosed-frontmatter', message: 'Unclosed YAML frontmatter block (missing closing ---).' });
      return { hasFrontmatter: true, data, errors, emptyKeys, keyLines, body: '', bodyStartLine: lines.length + 1 };
    }
    const seen = new Set();
    for (let i = 1; i < end; i += 1) {
      const line = lines[i];
      const lineNo = i + 1;
      if (/^\s*$/.test(line) || /^\s*#/.test(line)) continue;
      if (/^\t/.test(line)) {
        errors.push({ line: lineNo, code: 'tab-indentation', message: 'YAML indentation must use spaces, not tabs.' });
        continue;
      }
      const kv = /^([^:#\s][^:#]*?):\s*(.*)$/.exec(line);
      if (!kv) {
        errors.push({ line: lineNo, code: 'invalid-yaml-line', message: `Malformed YAML frontmatter line: "${line.trim()}".` });
        continue;
      }
      const key = kv[1].trim().replace(/^['"]|['"]$/g, '');
      if (DANGEROUS.has(key)) {
        errors.push({ line: lineNo, code: 'prototype-pollution-key', message: `Forbidden frontmatter key "${key}".` });
        continue;
      }
      if (seen.has(key)) {
        errors.push({ line: lineNo, code: 'duplicate-key', message: `Duplicate frontmatter key "${key}".` });
        continue;
      }
      seen.add(key);
      keyLines[key] = lineNo;
      const parsed = parseScalar(kv[2], errors, lineNo);
      data[key] = parsed.value;
      if (parsed.empty) emptyKeys.push({ key, line: lineNo });
    }
    return {
      hasFrontmatter: true,
      data,
      errors,
      emptyKeys,
      keyLines,
      body: lines.slice(end + 1).join('\n'),
      bodyStartLine: end + 2,
    };
  }

  function stripRegions(markdown) {
    const lines = String(markdown || '').split('\n');
    let fence = '';
    const blanked = lines.map((line) => {
      if (!fence) {
        const open = /^ {0,3}(`{3,}|~{3,})/.exec(line);
        if (open) { fence = open[1][0]; return ' '.repeat(line.length); }
        return line;
      }
      const closed = new RegExp(`^ {0,3}${fence}{3,}\\s*$`).test(line);
      const blank = ' '.repeat(line.length);
      if (closed) fence = '';
      return blank;
    }).join('\n');
    return blanked
      .replace(/<!--[\s\S]*?-->/g, (s) => s.replace(/[^\n]/g, ' '))
      .replace(/%%[\s\S]*?%%/g, (s) => s.replace(/[^\n]/g, ' '))
      .replace(/`+[^`\n]*`+/g, (s) => s.replace(/[^\n]/g, ' '));
  }

  function normalizeHeading(raw) {
    return String(raw || '').replace(/[`*_~[\]]/g, '').replace(/\s+/g, ' ').trim().toLowerCase();
  }

  function parseWiki(inner) {
    const pipe = /\\?\|/.exec(inner);
    const dest = (pipe ? inner.slice(0, pipe.index) : inner).trim();
    const alias = pipe ? inner.slice(pipe.index + pipe[0].length).trim() : null;
    const hash = dest.indexOf('#');
    if (hash === -1) return { target: dest, anchorType: null, anchor: null, alias };
    const target = dest.slice(0, hash).trim();
    const sub = dest.slice(hash + 1).trim();
    if (!sub) return { target, anchorType: null, anchor: null, alias };
    if (sub.startsWith('^')) return { target, anchorType: 'block', anchor: sub.slice(1).trim(), alias };
    return { target, anchorType: 'heading', anchor: sub, alias };
  }

  function extractBody(body, bodyStartLine) {
    const clean = stripRegions(body);
    const lines = clean.split('\n');
    const headings = [];
    const blocks = [];
    const links = [];
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      const lineNo = bodyStartLine + i;
      const heading = /^ {0,3}(#{1,6})[ \t]+(.+?)[ \t]*#*[ \t]*$/.exec(line);
      if (heading) headings.push({ text: heading[2].trim(), normalized: normalizeHeading(heading[2]), line: lineNo });
      const block = /(?:^|\s)\^([A-Za-z0-9-]+)\s*$/.exec(line);
      if (block) blocks.push({ id: block[1], normalized: block[1].toLowerCase(), line: lineNo });
      const re = /\[\[([^\[\]\n]+)\]\]/g;
      let m = re.exec(line);
      while (m) {
        if (m.index === 0 || line[m.index - 1] !== '\\') {
          const parsed = parseWiki(m[1]);
          const raw = m[0];
          links.push({ raw, column: m.index + 1, line: lineNo, ...parsed });
        }
        m = re.exec(line);
      }
    }
    return { headings, blocks, links };
  }

  function tagList(data) {
    const raw = data.tags !== undefined ? data.tags : data.tag;
    if (Array.isArray(raw)) return raw.filter((x) => x != null).map((x) => String(x));
    if (typeof raw === 'string') return raw.split(/[\s,]+/).filter(Boolean);
    return [];
  }

  function tagsNeedFix(list) {
    const seen = new Set();
    for (const tag of list) {
      const c = tag.trim().replace(/^#/, '').toLowerCase();
      if (!c || c !== tag.trim() || seen.has(c)) return true;
      seen.add(c);
    }
    return false;
  }

  function parseNote(filePath, content) {
    const path = normalizeVaultPath(filePath);
    const frontmatter = parseFrontmatter(content);
    const body = extractBody(frontmatter.body, frontmatter.bodyStartLine);
    return {
      path,
      base: baseName(path),
      content: String(content || ''),
      frontmatter,
      headings: body.headings,
      blocks: body.blocks,
      links: body.links,
      tags: tagList(frontmatter.data).map((t) => t.replace(/^#/, '').toLowerCase()),
    };
  }

  function buildIndex(notes, attachments) {
    const byPath = new Map();
    const byBase = new Map();
    const byBaseLower = new Map();
    const push = (map, key, val) => {
      const cur = map.get(key);
      if (cur) cur.push(val);
      else map.set(key, [val]);
    };
    for (const note of notes) {
      byPath.set(note.path, note);
      push(byBase, note.base, note.path);
      push(byBaseLower, note.base.toLowerCase(), note.path);
    }
    const atts = attachments.map((a) => normalizeVaultPath(a.path)).filter(Boolean);
    return { byPath, byBase, byBaseLower, atts };
  }

  function matchAttachment(target, atts) {
    for (const path of atts) {
      const file = path.split('/').pop();
      if (target === path || target === file) return path;
    }
    return '';
  }

  function resolveTarget(target, index) {
    if (!target) return { ok: true, path: '' };
    const exact = index.byBase.get(target);
    if (exact && exact.length) return { ok: true, path: exact[0] };
    const asMd = target.toLowerCase().endsWith('.md') ? target : `${target}.md`;
    if (index.byPath.has(target)) return { ok: true, path: target };
    if (index.byPath.has(asMd)) return { ok: true, path: asMd };
    const att = matchAttachment(target, index.atts);
    if (att) return { ok: true, path: att, attachment: true };
    const lower = index.byBaseLower.get(target.toLowerCase());
    if (lower && lower.length) return { ok: false, detail: 'case-mismatch', candidates: [...lower] };
    return { ok: false, detail: 'missing-target', candidates: [] };
  }

  function headingFoundIn(note, anchor) {
    const segments = String(anchor || '').split('#').map(normalizeHeading).filter(Boolean);
    let headingFound = false;
    if (segments.length <= 1) headingFound = note.headings.some((h) => h.normalized === (segments[0] || ''));
    else {
      let pos = 0;
      for (const h of note.headings) if (h.normalized === segments[pos]) pos += 1;
      headingFound = pos === segments.length;
    }
    return headingFound;
  }

  function healthScore(findings, totalFiles) {
    if (totalFiles === 0 && findings.length === 0) return 100;
    let err = 0;
    let warn = 0;
    let info = 0;
    for (const f of findings) {
      if (f.severity === 'error') err += 5;
      else if (f.severity === 'warning') warn += 2;
      else info += 0.5;
    }
    const deduction = Math.min(60, err) + Math.min(30, warn) + Math.min(10, Math.floor(info));
    return Math.max(0, Math.min(100, Math.round(100 - deduction)));
  }

  function auditVault(snapshot) {
    const rawNotes = Array.isArray(snapshot && snapshot.notes) ? snapshot.notes : [];
    const rawAtt = Array.isArray(snapshot && snapshot.attachments) ? snapshot.attachments : [];
    const notes = rawNotes
      .map((n) => parseNote(n.path, n.content))
      .filter((n) => n.path)
      .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    const index = buildIndex(notes, rawAtt);
    const inbound = new Map();
    for (const note of notes) inbound.set(note.path, 0);
    for (const att of index.atts) inbound.set(att, 0);
    const findings = [];
    const add = (row) => findings.push({ ruleId: row.ruleId || row.type, ...row });

    for (const note of notes) {
      for (const err of note.frontmatter.errors) {
        add({
          type: 'malformed-frontmatter',
          ruleId: err.code,
          severity: 'error',
          file: note.path,
          line: err.line,
          code: err.code,
          message: err.message,
        });
      }
      for (const emp of note.frontmatter.emptyKeys) {
        add({
          type: 'empty-frontmatter-property',
          ruleId: 'empty-frontmatter-property',
          severity: 'info',
          file: note.path,
          line: emp.line,
          target: emp.key,
          message: `Frontmatter property "${emp.key}" has an empty value.`,
        });
      }
      const list = tagList(note.frontmatter.data);
      if (list.length && tagsNeedFix(list)) {
        add({
          type: 'tag-form',
          ruleId: 'tag-form',
          severity: 'info',
          file: note.path,
          line: note.frontmatter.keyLines.tags || note.frontmatter.keyLines.tag || 2,
          message: `Tags in "${note.path}" are not canonical (lowercase, no leading #).`,
        });
      }
      for (const key of Object.keys(note.frontmatter.data)) {
        if (!DATE_KEY.test(key)) continue;
        const value = note.frontmatter.data[key];
        if (value == null || value === '') continue;
        const asString = typeof value === 'string' ? value : String(value);
        if (isValidIsoDate(asString)) continue;
        if (!isValidIsoDate(value)) {
          const norm = typeof value === 'string' ? normalizeDate(value) : null;
          if (norm) {
            add({
              type: 'schema-violation',
              ruleId: 'schema-violation',
              code: 'date-form',
              severity: 'info',
              file: note.path,
              line: note.frontmatter.keyLines[key] || 2,
              target: key,
              message: `Property "${key}" will be normalized to ${norm}.`,
            });
          } else {
            add({
              type: 'schema-violation',
              ruleId: 'schema-violation',
              code: 'invalid-date',
              severity: 'error',
              file: note.path,
              line: note.frontmatter.keyLines[key] || 2,
              target: key,
              message: `Property "${key}" expected "date".`,
            });
          }
        }
      }
      for (const link of note.links) {
        const resolved = resolveTarget(link.target, index);
        if (!resolved.ok) {
          const singleCase = resolved.detail === 'case-mismatch' && resolved.candidates.length === 1;
          add({
            type: 'broken-link',
            ruleId: 'broken-link',
            severity: singleCase ? 'info' : 'error',
            file: note.path,
            line: link.line,
            column: link.column,
            target: link.target,
            detail: resolved.detail,
            candidates: resolved.candidates,
            link,
            message: resolved.detail === 'case-mismatch'
              ? `Case differs for link "${link.raw}": matches ${resolved.candidates.join(', ')}.`
              : `Broken link "${link.raw}": target "${link.target}" does not exist in vault.`,
          });
          continue;
        }
        if (resolved.path && resolved.path !== note.path) inbound.set(resolved.path, (inbound.get(resolved.path) || 0) + 1);
        if (!resolved.attachment && resolved.path && link.anchorType === 'heading') {
          const targetNote = index.byPath.get(resolved.path);
          const headingFound = targetNote ? headingFoundIn(targetNote, link.anchor) : false;
          if (!headingFound) {
            add({
              type: 'broken-heading',
              ruleId: 'broken-heading',
              severity: 'warning',
              file: note.path,
              line: link.line,
              column: link.column,
              target: `${resolved.path}#${link.anchor}`,
              message: `Broken heading anchor "#${link.anchor}" in "${resolved.path}".`,
            });
          }
        } else if (!resolved.attachment && resolved.path && link.anchorType === 'block') {
          const targetNote = index.byPath.get(resolved.path);
          const wanted = String(link.anchor || '').toLowerCase();
          if (!targetNote || !targetNote.blocks.some((b) => b.normalized === wanted)) {
            add({
              type: 'broken-block',
              ruleId: 'broken-block',
              severity: 'warning',
              file: note.path,
              line: link.line,
              column: link.column,
              target: `${resolved.path}#^${link.anchor}`,
              message: `Broken block reference "#^${link.anchor}" in "${resolved.path}".`,
            });
          }
        }
      }
    }

    for (const note of notes) {
      if ((inbound.get(note.path) || 0) === 0) {
        add({
          type: 'orphan-note',
          ruleId: 'orphan-note',
          severity: 'warning',
          file: note.path,
          line: 1,
          target: note.path,
          message: `Orphan note "${note.path}" has 0 inbound links from other notes.`,
        });
      }
    }
    for (const att of index.atts) {
      if ((inbound.get(att) || 0) === 0) {
        add({
          type: 'orphan-attachment',
          ruleId: 'orphan-attachment',
          severity: 'warning',
          file: att,
          line: 1,
          target: att,
          message: `Orphan attachment "${att}" is not referenced by any note.`,
        });
      }
    }
    const groups = [...index.byBaseLower.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1));
    for (const [, paths] of groups) {
      if (paths.length < 2) continue;
      const base = baseName(paths[0]);
      for (const file of paths) {
        add({
          type: 'duplicate-basename',
          ruleId: 'duplicate-basename',
          severity: 'info',
          file,
          line: 1,
          target: base,
          message: `Duplicate note title "${base}" shared by: ${paths.join(', ')}.`,
        });
      }
    }

    findings.sort((a, b) => {
      if (a.file !== b.file) return a.file < b.file ? -1 : 1;
      if ((a.line || 0) !== (b.line || 0)) return (a.line || 0) - (b.line || 0);
      if (a.ruleId !== b.ruleId) return a.ruleId < b.ruleId ? -1 : 1;
      return a.message < b.message ? -1 : a.message > b.message ? 1 : 0;
    });

    const summary = {
      score: healthScore(findings, notes.length + index.atts.length),
      totalNotes: notes.length,
      totalAttachments: index.atts.length,
      totalFindings: findings.length,
      errors: 0,
      warnings: 0,
      info: 0,
      brokenLinks: 0,
      brokenAnchors: 0,
      orphanNotes: 0,
      orphanAttachments: 0,
      duplicateBasenames: 0,
      malformedFrontmatter: 0,
      emptyProperties: 0,
      schemaViolations: 0,
    };
    for (const f of findings) {
      if (f.severity === 'error') summary.errors += 1;
      else if (f.severity === 'warning') summary.warnings += 1;
      else summary.info += 1;
      if (f.type === 'broken-link') summary.brokenLinks += 1;
      else if (f.type === 'broken-heading' || f.type === 'broken-block') summary.brokenAnchors += 1;
      else if (f.type === 'orphan-note') summary.orphanNotes += 1;
      else if (f.type === 'orphan-attachment') summary.orphanAttachments += 1;
      else if (f.type === 'duplicate-basename') summary.duplicateBasenames += 1;
      else if (f.type === 'malformed-frontmatter') summary.malformedFrontmatter += 1;
      else if (f.type === 'empty-frontmatter-property') summary.emptyProperties += 1;
      else if (f.type === 'schema-violation') summary.schemaViolations += 1;
    }
    return { version: '1.0.0', summary, findings };
  }

  function filterFindings(findings, opts) {
    const sev = (opts && opts.severity) || 'all';
    const rule = (opts && opts.ruleId) || 'all';
    return (findings || []).filter((f) => (sev === 'all' || f.severity === sev) && (rule === 'all' || f.ruleId === rule));
  }

  function canonicalTagValue(raw) {
    const t = String(raw).trim();
    const flow = t.startsWith('[');
    if (flow && !t.endsWith(']')) return null;
    const inner = flow ? t.slice(1, -1) : t;
    const out = [];
    const seenTags = new Set();
    for (const part of inner.split(',')) {
      let p = part.trim();
      if (!p) continue;
      if ((p.startsWith('"') && p.endsWith('"')) || (p.startsWith("'") && p.endsWith("'"))) p = p.slice(1, -1);
      const c = p.trim().replace(/^#/, '').toLowerCase();
      if (!c || seenTags.has(c)) continue;
      seenTags.add(c);
      out.push(c);
    }
    return flow ? `[${out.join(', ')}]` : out.join(', ');
  }

  function retarget(raw, fromTarget, candidatePath) {
    if (!fromTarget) return null;
    const bang = raw.startsWith('!');
    const inner = raw.slice(bang ? 3 : 2, -2);
    if (!inner.startsWith(fromTarget)) return null;
    const rest = inner.slice(fromTarget.length);
    const file = candidatePath.split('/').pop();
    const base = file.toLowerCase().endsWith('.md') ? file.slice(0, -3) : file;
    const next = fromTarget.includes('/') ? candidatePath.replace(/\.md$/i, '') : base;
    return `${bang ? '!' : ''}[[${next}${rest}]]`;
  }

  function applyLinkFixes(original, findings, filePath) {
    const bom = original.startsWith('\uFEFF');
    const text = bom ? original.slice(1) : original;
    const { lines, eols } = splitLines(text);
    const reps = findings.filter((f) => f.file === filePath && f.detail === 'case-mismatch' && f.candidates && f.candidates.length === 1 && f.link);
    reps.sort((a, b) => (a.line - b.line) || (b.column - a.column));
    for (const rep of reps) {
      const idx = rep.line - 1;
      if (idx < 0 || idx >= lines.length) continue;
      const next = retarget(rep.link.raw, rep.link.target, rep.candidates[0]);
      if (!next || next === rep.link.raw) continue;
      const line = lines[idx];
      const col = (rep.column || 1) - 1;
      if (line.slice(col, col + rep.link.raw.length) === rep.link.raw) lines[idx] = line.slice(0, col) + next + line.slice(col + rep.link.raw.length);
      else {
        const at = line.indexOf(rep.link.raw);
        if (at !== -1) lines[idx] = line.slice(0, at) + next + line.slice(at + rep.link.raw.length);
      }
    }
    return (bom ? '\uFEFF' : '') + joinLines(lines, eols);
  }

  function applyFrontmatterFixes(original) {
    const bom = original.startsWith('\uFEFF');
    const text = bom ? original.slice(1) : original;
    const { lines, eols } = splitLines(text);
    if (!lines.length || !/^---[ \t]*$/.test(lines[0])) return original;
    const end = findClose(lines);
    if (end === -1) return original;
    const seenKeys = new Set();
    const drop = new Set();
    for (let i = 1; i < end; i += 1) {
      const line = lines[i];
      if (/^\s*$/.test(line) || /^\s*#/.test(line) || /^\t/.test(line)) continue;
      const kv = /^([^:#\s][^:#]*?):\s*(.*)$/.exec(line);
      if (!kv) continue;
      const key = kv[1].trim().replace(/^['"]|['"]$/g, '');
      if (DANGEROUS.has(key)) continue;
      if (seenKeys.has(key)) { drop.add(i); continue; }
      seenKeys.add(key);
      if (key === 'tags' || key === 'tag') {
        const next = canonicalTagValue(kv[2]);
        if (next != null && next !== kv[2].trim()) lines[i] = `${kv[1]}: ${next}`;
      } else if (DATE_KEY.test(key)) {
        const norm = normalizeDate(kv[2]);
        if (norm && norm !== kv[2].trim().replace(/^['"]|['"]$/g, '')) lines[i] = `${kv[1]}: ${norm}`;
      }
    }
    let out = '';
    for (let i = 0; i < lines.length; i += 1) if (!drop.has(i)) out += lines[i] + eols[i];
    return (bom ? '\uFEFF' : '') + out;
  }

  function lineOps(before, after) {
    let i = 0;
    let j = 0;
    while (i < before.length && j < after.length && before[i] === after[j]) { i += 1; j += 1; }
    let bi = before.length - 1;
    let aj = after.length - 1;
    while (bi >= i && aj >= j && before[bi] === after[aj]) { bi -= 1; aj -= 1; }
    const b = before.slice(i, bi + 1);
    const a = after.slice(j, aj + 1);
    const n = b.length;
    const m = a.length;
    const dp = Array.from({ length: n + 1 }, () => new Array(m + 1).fill(0));
    for (let x = n - 1; x >= 0; x -= 1) {
      for (let y = m - 1; y >= 0; y -= 1) dp[x][y] = b[x] === a[y] ? dp[x + 1][y + 1] + 1 : Math.max(dp[x + 1][y], dp[x][y + 1]);
    }
    const mid = [];
    let x = 0;
    let y = 0;
    while (x < n && y < m) {
      if (b[x] === a[y]) { mid.push([' ', b[x]]); x += 1; y += 1; }
      else if (dp[x + 1][y] >= dp[x][y + 1]) { mid.push(['-', b[x]]); x += 1; }
      else { mid.push(['+', a[y]]); y += 1; }
    }
    while (x < n) { mid.push(['-', b[x]]); x += 1; }
    while (y < m) { mid.push(['+', a[y]]); y += 1; }
    const ops = [];
    for (let k = 0; k < i; k += 1) ops.push([' ', before[k]]);
    ops.push(...mid);
    for (let k = bi + 1; k < before.length; k += 1) ops.push([' ', before[k]]);
    return ops;
  }

  function buildUnifiedDiff(filePath, beforeText, afterText) {
    if (beforeText === afterText) return '';
    const ops = lineOps(String(beforeText).replace(/\r\n/g, '\n').split('\n'), String(afterText).replace(/\r\n/g, '\n').split('\n'));
    const changed = [];
    for (let i = 0; i < ops.length; i += 1) if (ops[i][0] !== ' ') changed.push(i);
    if (!changed.length) return '';
    const groups = [];
    let s = changed[0];
    let e = changed[0];
    for (let i = 1; i < changed.length; i += 1) {
      if (changed[i] <= e + 3) e = changed[i];
      else { groups.push([s, e]); s = changed[i]; e = changed[i]; }
    }
    groups.push([s, e]);
    const out = [`--- a/${filePath}`, `+++ b/${filePath}`];
    for (const [gs, ge] of groups) {
      const hs = Math.max(0, gs - 1);
      const he = Math.min(ops.length - 1, ge + 1);
      let oc = 0;
      let nc = 0;
      const body = [];
      for (let i = hs; i <= he; i += 1) {
        body.push(`${ops[i][0]}${ops[i][1]}`);
        if (ops[i][0] !== '+') oc += 1;
        if (ops[i][0] !== '-') nc += 1;
      }
      const oldStart = ops.slice(0, hs).filter((op) => op[0] !== '+').length + 1;
      const newStart = ops.slice(0, hs).filter((op) => op[0] !== '-').length + 1;
      out.push(`@@ -${oldStart},${oc} +${newStart},${nc} @@`, ...body);
    }
    return out.join('\n');
  }

  function planSafeFix(notes, attachments) {
    const list = Array.isArray(notes) ? notes : [];
    const report = auditVault({ notes: list, attachments });
    const filePlans = [];
    for (const note of list) {
      const path = normalizeVaultPath(note.path);
      const before = String(note.content || '');
      const linked = applyLinkFixes(before, report.findings, path);
      const after = applyFrontmatterFixes(linked);
      if (after === before) continue;
      filePlans.push({ path, beforeContent: before, afterContent: after, diff: buildUnifiedDiff(path, before, after) });
    }
    filePlans.sort((a, b) => (a.path < b.path ? -1 : 1));
    return { dryRun: true, filePlans, unifiedDiff: filePlans.map((p) => p.diff).filter(Boolean).join('\n\n'), report };
  }

  function escapeMdCell(value) {
    return String(value == null ? '' : value).replace(/\|/g, '\\|').replace(/\[\[/g, '\\[\\[').replace(/\]\]/g, '\\]\\]').replace(/\r?\n/g, ' ');
  }

  function exportMarkdown(report) {
    const s = (report && report.summary) || {};
    const findings = Array.isArray(report && report.findings) ? report.findings : [];
    const lines = [
      '# VaultGuard Audit Report',
      '',
      `- **Vault health score:** ${s.score != null ? s.score : 100} / 100`,
      `- **Notes scanned:** ${s.totalNotes || 0}`,
      `- **Errors:** ${s.errors || 0}`,
      `- **Warnings:** ${s.warnings || 0}`,
      `- **Info:** ${s.info || 0}`,
      '',
      '## Findings',
      '',
    ];
    if (!findings.length) lines.push('No issues found.');
    else {
      lines.push('| Severity | Rule | File | Line | Message |', '| --- | --- | --- | ---: | --- |');
      for (const f of findings) {
        lines.push(`| ${escapeMdCell(f.severity)} | ${escapeMdCell(f.ruleId)} | ${escapeMdCell(f.file)} | ${f.line || 1} | ${escapeMdCell(f.message)} |`);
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
        ruleId: f.ruleId,
        type: f.type,
        code: f.code || '',
        file: f.file,
        line: f.line || 1,
        message: f.message || '',
      })),
    }, null, 2)}\n`;
  }

  function note(path, content) {
    return { path, content };
  }

  const messyDraft = [
    '---',
    'title: "Field Notes"',
    'title: "Duplicate Title"',
    'date: 2026/03/05',
    'updated: 2026-13-40',
    'tags: [PKM, "#pkm", research]',
    'status:',
    '---',
    '',
    '# Field Notes',
    '',
    'A thematic break follows.',
    '',
    '---',
    '',
    'BODY_RULE_KEEP',
    '',
    'See [[Source]] and [[Missing Source]].',
    'Ignore `[[NotALink]]`.',
    '',
  ].join('\n');

  const PRESETS = [
    {
      id: 'messy',
      name: 'Messy Research Vault',
      attachments: [],
      notes: [
        note('research/Draft.md', messyDraft),
        note('research/Source.md', ['---', 'title: Source', 'tags: [research]', '---', '', '# Source', '', 'Back to [[Draft]].', ''].join('\n')),
      ],
    },
    {
      id: 'team',
      name: 'Team Knowledge Base',
      attachments: [{ path: 'assets/logo.png' }],
      notes: [
        note('Home.md', ['---', 'title: Home', 'tags: [team]', '---', '', '# Home', '', 'Start with [[onboarding]] and [[Runbook#Deploy]].', 'Lost page [[Ghost Note]].', ''].join('\n')),
        note('Onboarding.md', ['---', 'title: Onboarding', 'tags: [team]', '---', '', '# Onboarding', '', 'Back to [[Home]].', ''].join('\n')),
        note('Runbook.md', ['---', 'title: Runbook', 'tags: [team]', '---', '', '# Start', '', 'Return to [[Home]] and [[Onboarding]].', '^start-block', ''].join('\n')),
        note('inbox/Scratch.md', ['---', 'title: Scratch', 'tags: [team]', '---', '', 'Nobody links here.', ''].join('\n')),
      ],
    },
    {
      id: 'clean',
      name: 'Clean Vault',
      attachments: [],
      notes: [
        note('Welcome.md', ['---', 'title: Welcome', 'date: 2026-01-15', 'tags: [home]', '---', '', '# Welcome', '', 'See [[Log]].', ''].join('\n')),
        note('Log.md', ['---', 'title: Log', 'date: 2026-02-01', 'tags: [home]', '---', '', '# Log', '', 'See [[Welcome]].', ''].join('\n')),
      ],
    },
  ];

  return {
    isValidIsoDate,
    normalizeDate,
    normalizeVaultPath,
    parseFrontmatter,
    parseNote,
    auditVault,
    filterFindings,
    planSafeFix,
    buildUnifiedDiff,
    escapeMdCell,
    exportMarkdown,
    exportJson,
    PRESETS,
  };
}

export const engine = createEngine();
export const {
  isValidIsoDate,
  normalizeDate,
  normalizeVaultPath,
  parseFrontmatter,
  parseNote,
  auditVault,
  filterFindings,
  planSafeFix,
  buildUnifiedDiff,
  escapeMdCell,
  exportMarkdown,
  exportJson,
  PRESETS,
} = engine;
globalThis.VaultGuardEngine = engine;
