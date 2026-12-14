'use strict';
/* VaultGuard v1.0.0 — Deterministic CommonJS Bundle (zero external dependencies) */
const __vgModules = Object.create(null);
const __vgCache = Object.create(null);
function __vgNormalizeModuleId(fromDir, request) {
  const parts = (fromDir ? fromDir + "/" + request : request).split("/");
  const out = [];
  for (let i = 0; i < parts.length; i += 1) {
    const seg = parts[i];
    if (!seg || seg === ".") continue;
    if (seg === "..") { if (out.length > 0) out.pop(); continue; }
    out.push(seg);
  }
  const normalized = out.join("/");
  return normalized.endsWith(".js") ? normalized : normalized + ".js";
}
function __vgRequireFrom(fromDir, request) {
  if (request === "obsidian") {
    return require("obsidian");
  }
  const resolved = __vgNormalizeModuleId(fromDir, request);
  if (!Object.prototype.hasOwnProperty.call(__vgModules, resolved)) throw new Error("Module not found: " + resolved);
  if (!Object.prototype.hasOwnProperty.call(__vgCache, resolved)) {
    const mod = { exports: {} };
    __vgCache[resolved] = mod;
    const slash = resolved.lastIndexOf("/");
    const nextDir = slash === -1 ? "" : resolved.slice(0, slash);
    __vgModules[resolved](mod, mod.exports, (req) => __vgRequireFrom(nextDir, req));
  }
  return __vgCache[resolved].exports;
}
// --- Module: src/engine/parser.js ---
__vgModules["engine/parser.js"] = function (module, exports, require) {
// VaultGuard pure zero-dep Markdown & YAML frontmatter parser (Desktop + Mobile).

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const EXTERNAL_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;

const SHA256_K = [
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
];

function utf8ToBytes(str) {
  const bytes = [];
  for (let i = 0; i < str.length; i += 1) {
    let code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
      const next = str.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        code = ((code - 0xd800) << 10) + (next - 0xdc00) + 0x10000;
        i += 1;
      }
    }
    if (code < 0x80) bytes.push(code);
    else if (code < 0x800) bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    else if (code < 0x10000) bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    else bytes.push(0xf0 | (code >> 18), 0x80 | ((code >> 12) & 0x3f), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
  }
  return bytes;
}

function sha256Hex(input) {
  const bytes = utf8ToBytes(String(input));
  const bitLen = bytes.length * 8;
  bytes.push(0x80);
  while ((bytes.length % 64) !== 56) bytes.push(0);
  const hi = Math.floor(bitLen / 0x100000000);
  const lo = bitLen >>> 0;
  bytes.push((hi >>> 24) & 0xff, (hi >>> 16) & 0xff, (hi >>> 8) & 0xff, hi & 0xff,
    (lo >>> 24) & 0xff, (lo >>> 16) & 0xff, (lo >>> 8) & 0xff, lo & 0xff);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Array(64);

  for (let off = 0; off < bytes.length; off += 64) {
    for (let i = 0; i < 16; i += 1) {
      const j = off + i * 4;
      w[i] = ((bytes[j] << 24) | (bytes[j + 1] << 16) | (bytes[j + 2] << 8) | bytes[j + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map((n) => (n >>> 0).toString(16).padStart(8, '0')).join('');
}

function normalizeVaultPath(rawPath) {
  if (typeof rawPath !== 'string') return '';
  const segments = rawPath.replace(/\\/g, '/').trim().split('/');
  const out = [];
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      if (out.length > 0) out.pop();
      continue;
    }
    out.push(seg);
  }
  return out.join('/');
}

function resolveRelativeVaultPath(sourceFilePath, relTarget) {
  const normSource = normalizeVaultPath(sourceFilePath);
  const slashIdx = normSource.lastIndexOf('/');
  const baseDir = slashIdx === -1 ? '' : normSource.slice(0, slashIdx);
  return normalizeVaultPath(baseDir ? `${baseDir}/${relTarget}` : relTarget);
}

function getNoteBasename(filePath) {
  const name = getFilename(filePath);
  return name.toLowerCase().endsWith('.md') ? name.slice(0, -3) : name;
}

function getFilename(filePath) {
  const norm = normalizeVaultPath(filePath);
  const slashIdx = norm.lastIndexOf('/');
  return slashIdx === -1 ? norm : norm.slice(slashIdx + 1);
}

function stripCodeRegions(markdown, options = {}) {
  const stripInlineCode = options.stripInlineCode !== false;
  const lines = String(markdown || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  const outLines = [];
  let inFence = false;
  let fenceChar = '';
  let fenceLen = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (!inFence) {
      const openMatch = /^[ ]*(`{3,}|~{3,})(.*)$/.exec(line);
      if (openMatch && (openMatch[1][0] !== '`' || !(openMatch[2] || '').includes('`'))) {
        inFence = true;
        fenceChar = openMatch[1][0];
        fenceLen = openMatch[1].length;
        outLines.push(' '.repeat(line.length));
        continue;
      }
      outLines.push(line);
    } else {
      outLines.push(' '.repeat(line.length));
      if (new RegExp(`^[ ]*${fenceChar}{${fenceLen},}[ \\t]*$`).test(line)) {
        inFence = false;
        fenceChar = '';
        fenceLen = 0;
      }
    }
  }

  const text = outLines.join('\n');
  const chars = text.split('');
  let i = 0;
  while (i < chars.length) {
    if (chars[i] === '<' && chars[i + 1] === '!' && chars[i + 2] === '-' && chars[i + 3] === '-') {
      const endIdx = text.indexOf('-->', i + 4);
      const stop = endIdx === -1 ? chars.length : endIdx + 3;
      for (let k = i; k < stop; k += 1) {
        if (chars[k] !== '\n') chars[k] = ' ';
      }
      i = stop;
      continue;
    }
    if (chars[i] === '%' && chars[i + 1] === '%' && (i === 0 || chars[i - 1] !== '\\')) {
      const endIdx = text.indexOf('%%', i + 2);
      const stop = endIdx === -1 ? chars.length : endIdx + 2;
      for (let k = i; k < stop; k += 1) {
        if (chars[k] !== '\n') chars[k] = ' ';
      }
      i = stop;
      continue;
    }
    if (stripInlineCode && chars[i] === '`' && (i === 0 || chars[i - 1] !== '\\')) {
      let tickLen = 1;
      while (i + tickLen < chars.length && chars[i + tickLen] === '`') tickLen += 1;
      let j = i + tickLen;
      let foundEnd = -1;
      while (j < chars.length) {
        if (chars[j] === '\n' && chars[j + 1] === '\n') break;
        if (chars[j] === '`') {
          let closeLen = 1;
          while (j + closeLen < chars.length && chars[j + closeLen] === '`') closeLen += 1;
          if (closeLen === tickLen) {
            foundEnd = j + closeLen;
            break;
          }
          j += closeLen;
          continue;
        }
        j += 1;
      }
      if (foundEnd !== -1) {
        for (let k = i; k < foundEnd; k += 1) {
          if (chars[k] !== '\n') chars[k] = ' ';
        }
        i = foundEnd;
        continue;
      }
      i += tickLen;
      continue;
    }
    i += 1;
  }
  return chars.join('');
}

function stripInlineComment(rawVal) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < rawVal.length; i += 1) {
    const ch = rawVal[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && (i === 0 || rawVal[i - 1] !== '\\')) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(rawVal[i - 1]))) {
      return rawVal.slice(0, i).trimEnd();
    }
  }
  return rawVal;
}

function parseYamlScalar(rawInput, lineNum, errors) {
  const trimmed = stripInlineComment(rawInput.trim()).trim();
  if (trimmed === '' || trimmed === 'null' || trimmed === '~') {
    return { value: null, isEmpty: trimmed === '' };
  }
  if (trimmed === 'true') return { value: true, isEmpty: false };
  if (trimmed === 'false') return { value: false, isEmpty: false };

  if (trimmed.startsWith('"')) {
    if (trimmed.length < 2 || !trimmed.endsWith('"') || (trimmed[trimmed.length - 2] === '\\' && !trimmed.endsWith('\\\\"'))) {
      errors.push({ line: lineNum, code: 'unclosed-quote', message: 'Unclosed double-quoted YAML string.' });
      return { value: trimmed.slice(1), isEmpty: false };
    }
    return {
      value: trimmed.slice(1, -1).replace(/\\n/g, '\n').replace(/\\t/g, '\t').replace(/\\"/g, '"').replace(/\\\\/g, '\\'),
      isEmpty: false,
    };
  }
  if (trimmed.startsWith("'")) {
    if (trimmed.length < 2 || !trimmed.endsWith("'")) {
      errors.push({ line: lineNum, code: 'unclosed-quote', message: 'Unclosed single-quoted YAML string.' });
      return { value: trimmed.slice(1), isEmpty: false };
    }
    return { value: trimmed.slice(1, -1).replace(/''/g, "'"), isEmpty: false };
  }
  if (trimmed.startsWith('[')) {
    if (!trimmed.endsWith(']')) {
      errors.push({ line: lineNum, code: 'unclosed-array', message: 'Unclosed inline YAML array (missing ]).' });
      return { value: [], isEmpty: false };
    }
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return { value: [], isEmpty: false };
    const items = [];
    let cur = '';
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < inner.length; i += 1) {
      const ch = inner[i];
      if (ch === "'" && !inDouble) { inSingle = !inSingle; cur += ch; }
      else if (ch === '"' && !inSingle && (i === 0 || inner[i - 1] !== '\\')) { inDouble = !inDouble; cur += ch; }
      else if (ch === ',' && !inSingle && !inDouble) { items.push(parseYamlScalar(cur, lineNum, errors).value); cur = ''; }
      else cur += ch;
    }
    if (cur.trim().length > 0) items.push(parseYamlScalar(cur, lineNum, errors).value);
    return { value: items, isEmpty: false };
  }
  if (trimmed.startsWith('{')) {
    if (!trimmed.endsWith('}')) {
      errors.push({ line: lineNum, code: 'unclosed-object', message: 'Unclosed inline YAML mapping (missing }).' });
      return { value: Object.create(null), isEmpty: false };
    }
    const inner = trimmed.slice(1, -1).trim();
    const obj = Object.create(null);
    if (!inner) return { value: obj, isEmpty: false };
    const entries = [];
    let cur = '';
    let inSingle = false;
    let inDouble = false;
    for (let i = 0; i < inner.length; i += 1) {
      const ch = inner[i];
      if (ch === "'" && !inDouble) { inSingle = !inSingle; cur += ch; }
      else if (ch === '"' && !inSingle && (i === 0 || inner[i - 1] !== '\\')) { inDouble = !inDouble; cur += ch; }
      else if (ch === ',' && !inSingle && !inDouble) { entries.push(cur); cur = ''; }
      else cur += ch;
    }
    if (cur.trim().length > 0) entries.push(cur);
    for (let i = 0; i < entries.length; i += 1) {
      const colon = entries[i].indexOf(':');
      if (colon === -1) continue;
      const k = entries[i].slice(0, colon).trim().replace(/^['"]|['"]$/g, '');
      if (DANGEROUS_KEYS.has(k)) {
        errors.push({ line: lineNum, code: 'prototype-pollution-key', message: `Forbidden frontmatter key "${k}".` });
        continue;
      }
      obj[k] = parseYamlScalar(entries[i].slice(colon + 1), lineNum, errors).value;
    }
    return { value: obj, isEmpty: false };
  }
  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/.test(trimmed)) return { value: Number(trimmed), isEmpty: false };
  return { value: trimmed, isEmpty: false };
}

function collectMultilineFlow(yamlLines, startIdx, firstPart, openCh, closeCh) {
  let combined = firstPart;
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  const scan = (chunk) => {
    for (let i = 0; i < chunk.length; i += 1) {
      const ch = chunk[i];
      if (ch === "'" && !inDouble) inSingle = !inSingle;
      else if (ch === '"' && !inSingle && (i === 0 || chunk[i - 1] !== '\\')) inDouble = !inDouble;
      else if (!inSingle && !inDouble) {
        if (ch === openCh) depth += 1;
        else if (ch === closeCh) depth -= 1;
      }
    }
  };
  scan(firstPart);
  if (depth <= 0) return { closed: true, endIdx: startIdx, text: combined };
  for (let next = startIdx + 1; next < yamlLines.length; next += 1) {
    const seg = stripInlineComment(yamlLines[next]).trim();
    combined = `${combined} ${seg}`;
    scan(seg);
    if (depth <= 0) return { closed: true, endIdx: next, text: combined };
  }
  return { closed: false, endIdx: startIdx, text: firstPart };
}

function activeEmptyKeyLine(yamlLines, key) {
  for (let i = 0; i < yamlLines.length; i += 1) {
    const t = yamlLines[i].trim();
    if (t.startsWith(`${key}:`) || t.startsWith(`"${key}":`) || t.startsWith(`'${key}':`)) return i + 2;
  }
  return 2;
}

function parseFrontmatter(markdown) {
  const cleanText = String(markdown || '').replace(/^\uFEFF/, '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const lines = cleanText.split('\n');
  const data = Object.create(null);
  const errors = [];
  const emptyKeys = [];

  if (lines.length === 0 || !/^---[ \t]*$/.test(lines[0])) {
    return { hasFrontmatter: false, raw: '', data, startLine: 0, endLine: 0, body: cleanText, bodyStartLine: 1, errors, emptyKeys };
  }

  let endIdx = -1;
  for (let i = 1; i < lines.length; i += 1) {
    if (/^(---|\.\.\.)[ \t]*$/.test(lines[i])) { endIdx = i; break; }
  }
  if (endIdx === -1) {
    errors.push({ line: 1, code: 'unclosed-frontmatter', message: 'Unclosed YAML frontmatter block (missing closing ---).' });
    return { hasFrontmatter: true, raw: cleanText, data, startLine: 1, endLine: lines.length, body: '', bodyStartLine: lines.length + 1, errors, emptyKeys };
  }

  const yamlLines = lines.slice(1, endIdx);
  let activeListKey = null;
  let activeEmptyKey = null;
  const seenKeys = new Set();

  for (let idx = 0; idx < yamlLines.length; idx += 1) {
    const line = yamlLines[idx];
    const lineNum = idx + 2;
    if (/^\s*$/.test(line) || /^\s*#/.test(line)) continue;
    if (/^\t/.test(line)) {
      errors.push({ line: lineNum, code: 'tab-indentation', message: 'YAML indentation must use spaces, not tabs.' });
      continue;
    }

    const listMatch = /^[ ]*-[ \t]+(.*)$/.exec(line);
    const bareListMatch = /^[ ]*-[ \t]*$/.exec(line);
    if (listMatch || bareListMatch) {
      if (!activeListKey) {
        errors.push({ line: lineNum, code: 'orphan-list-item', message: 'YAML list item has no parent key.' });
        continue;
      }
      if (!Array.isArray(data[activeListKey])) data[activeListKey] = [];
      if (activeEmptyKey === activeListKey) activeEmptyKey = null;
      data[activeListKey].push(parseYamlScalar(listMatch ? listMatch[1] : '', lineNum, errors).value);
      continue;
    }

    const indentedKv = /^[ ]{2,}([^:#]+):(.*)$/.exec(line);
    if (indentedKv && activeListKey) {
      const subKey = indentedKv[1].trim().replace(/^['"]|['"]$/g, '');
      if (DANGEROUS_KEYS.has(subKey)) {
        errors.push({ line: lineNum, code: 'prototype-pollution-key', message: `Forbidden frontmatter key "${subKey}".` });
        continue;
      }
      if (activeEmptyKey === activeListKey) activeEmptyKey = null;
      if (!data[activeListKey] || typeof data[activeListKey] !== 'object' || Array.isArray(data[activeListKey])) {
        data[activeListKey] = Object.create(null);
      }
      data[activeListKey][subKey] = parseYamlScalar(indentedKv[2], lineNum, errors).value;
      continue;
    }

    if (activeEmptyKey !== null) {
      emptyKeys.push({ key: activeEmptyKey, line: activeEmptyKeyLine(yamlLines, activeEmptyKey) });
      activeEmptyKey = null;
    }

    const kvMatch =
      /^("(?:[^"\\]|\\.)+"|'(?:[^']|'')+')\s*:(.*)$/.exec(line) ||
      /^([^\s:#\[\]{},&*!|>'"%@`-][^:#]*?)\s*:([ \t].*|[ \t]*)$/.exec(line);
    if (!kvMatch) {
      errors.push({ line: lineNum, code: 'invalid-yaml-line', message: `Malformed YAML frontmatter line: "${line.trim()}".` });
      activeListKey = null;
      continue;
    }

    const key = kvMatch[1].trim().replace(/^['"]|['"]$/g, '');
    if (DANGEROUS_KEYS.has(key)) {
      errors.push({ line: lineNum, code: 'prototype-pollution-key', message: `Forbidden frontmatter key "${key}".` });
      activeListKey = null;
      continue;
    }
    if (seenKeys.has(key)) {
      errors.push({ line: lineNum, code: 'duplicate-key', message: `Duplicate frontmatter key "${key}".` });
    }
    seenKeys.add(key);

    const rawTrim = stripInlineComment(kvMatch[2].trim()).trim();
    if (/^[|>][+-]?\d*$/.test(rawTrim)) {
      const style = rawTrim[0];
      const chomp = rawTrim.includes('-') ? '-' : rawTrim.includes('+') ? '+' : '';
      const blockLines = [];
      while (idx + 1 < yamlLines.length) {
        const nextLine = yamlLines[idx + 1];
        if (nextLine.trim() === '' || /^[ ]+/.test(nextLine)) {
          blockLines.push(nextLine);
          idx += 1;
        } else {
          break;
        }
      }
      let minIndent = Infinity;
      for (let b = 0; b < blockLines.length; b += 1) {
        if (blockLines[b].trim() !== '') {
          const m = /^[ ]+/.exec(blockLines[b]);
          const len = m ? m[0].length : 0;
          if (len < minIndent) minIndent = len;
        }
      }
      if (!Number.isFinite(minIndent)) minIndent = 0;
      const stripped = blockLines.map((l) => (l.length >= minIndent ? l.slice(minIndent) : ''));
      let joined = style === '>' ? stripped.join(' ').replace(/[ ]+/g, ' ').trim() : stripped.join('\n');
      if (chomp === '-') joined = joined.replace(/\n+$/, '');
      data[key] = joined;
      activeListKey = null;
      activeEmptyKey = null;
      continue;
    }

    if ((rawTrim.startsWith('[') && !rawTrim.endsWith(']')) || (rawTrim.startsWith('{') && !rawTrim.endsWith('}'))) {
      const openCh = rawTrim[0];
      const closeCh = openCh === '[' ? ']' : '}';
      const flow = collectMultilineFlow(yamlLines, idx, rawTrim, openCh, closeCh);
      if (flow.closed) {
        idx = flow.endIdx;
        data[key] = parseYamlScalar(flow.text, lineNum, errors).value;
        activeListKey = null;
        activeEmptyKey = null;
        continue;
      }
    }

    const parsed = parseYamlScalar(kvMatch[2], lineNum, errors);
    data[key] = parsed.value;
    activeListKey = parsed.isEmpty ? key : null;
    activeEmptyKey = parsed.isEmpty ? key : null;
  }

  if (activeEmptyKey !== null) {
    emptyKeys.push({ key: activeEmptyKey, line: activeEmptyKeyLine(yamlLines, activeEmptyKey) });
  }

  return {
    hasFrontmatter: true,
    raw: yamlLines.join('\n'),
    data,
    startLine: 1,
    endLine: endIdx + 1,
    body: lines.slice(endIdx + 1).join('\n'),
    bodyStartLine: endIdx + 2,
    errors,
    emptyKeys,
  };
}

function normalizeHeading(rawHeading) {
  return String(rawHeading || '')
    .replace(/\[\[([^\]|]+)\|([^\]]+)\]\]/g, '$2')
    .replace(/\[\[([^\]]+)\]\]/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/[`*_~]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
}

function extractHeadingsAndBlocks(cleanBody, bodyStartLine, blockBody = cleanBody) {
  const lines = String(cleanBody || '').split('\n');
  const blockLines = String(blockBody || '').split('\n');
  const headings = [];
  const blocks = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNum = bodyStartLine + i;
    const hMatch = /^[ ]{0,3}(#{1,6})[ \t]+(.+?)[ \t]*#*[ \t]*$/.exec(line);
    if (hMatch) {
      const text = hMatch[2].trim();
      headings.push({ level: hMatch[1].length, text, normalized: normalizeHeading(text), line: lineNum });
    }
    const bLine = i < blockLines.length ? blockLines[i] : '';
    const bMatch = /(?:^|\s)\^([A-Za-z0-9-]+)[ \t]*$/.exec(bLine);
    if (bMatch) {
      blocks.push({ id: bMatch[1], normalized: bMatch[1].toLowerCase(), line: lineNum });
    }
  }
  return { headings, blocks };
}

function splitTargetAndAnchor(rawDestination) {
  const hashIdx = rawDestination.indexOf('#');
  if (hashIdx === -1) return { target: rawDestination.trim(), anchorType: null, anchor: null };
  const target = rawDestination.slice(0, hashIdx).trim();
  const sub = rawDestination.slice(hashIdx + 1).trim();
  if (!sub) return { target, anchorType: null, anchor: null };
  if (sub.startsWith('^')) return { target, anchorType: 'block', anchor: sub.slice(1).trim() };
  return { target, anchorType: 'heading', anchor: sub };
}

function safeDecodeUri(value) {
  try { return decodeURIComponent(value); } catch { return value; }
}

function extractLinks(cleanBody, bodyStartLine) {
  const lines = String(cleanBody || '').split('\n');
  const links = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNum = bodyStartLine + i;

    const wikiRe = /(!?)\[\[([^\[\]\n]+)\]\]/g;
    let m = wikiRe.exec(line);
    while (m !== null) {
      if (m.index === 0 || line[m.index - 1] !== '\\') {
        const pipe = /\\?\|/.exec(m[2]);
        const dest = pipe ? m[2].slice(0, pipe.index) : m[2];
        const alias = pipe ? m[2].slice(pipe.index + pipe[0].length).trim() : null;
        const { target, anchorType, anchor } = splitTargetAndAnchor(dest);
        links.push({ kind: 'wikilink', isEmbed: m[1] === '!', raw: m[0], target, anchorType, anchor, alias, line: lineNum, column: m.index + 1 });
      }
      m = wikiRe.exec(line);
    }

    const mdRe = /(!?)\[([^\[\]\n]*)\]\(([^)\n]+)\)/g;
    let md = mdRe.exec(line);
    while (md !== null) {
      if ((md.index === 0 || (line[md.index - 1] !== '\\' && line[md.index - 1] !== '['))) {
        let rawDest = md[3].trim();
        let linkTitle = null;
        if (rawDest.startsWith('<')) {
          const closeAngle = rawDest.indexOf('>');
          if (closeAngle !== -1) {
            const trailing = rawDest.slice(closeAngle + 1).trim();
            if (/^(?:"[^"]*"|'[^']*')$/.test(trailing)) linkTitle = trailing;
            rawDest = rawDest.slice(1, closeAngle).trim();
          }
        } else {
          const titleSplit = /^(\S+)\s+((?:"[^"]*"|'[^']*'))$/.exec(rawDest);
          if (titleSplit) {
            rawDest = titleSplit[1];
            linkTitle = titleSplit[2];
          } else {
            const looseSplit = /^(\S+)\s+["']/.exec(rawDest);
            if (looseSplit) rawDest = looseSplit[1];
          }
        }
        if (rawDest && !EXTERNAL_SCHEME_RE.test(rawDest)) {
          const { target, anchorType, anchor } = splitTargetAndAnchor(safeDecodeUri(rawDest));
          links.push({ kind: 'markdown', isEmbed: md[1] === '!', raw: md[0], rawDestination: rawDest, title: linkTitle, target, anchorType, anchor, alias: md[2] || null, line: lineNum, column: md.index + 1 });
        }
      }
      md = mdRe.exec(line);
    }
  }
  return links;
}

function extractAliasesAndTags(frontmatterData, cleanBody) {
  const aliases = [];
  const rawAliases = frontmatterData.aliases !== undefined ? frontmatterData.aliases : frontmatterData.alias;
  const aliasItems = Array.isArray(rawAliases) ? rawAliases : typeof rawAliases === 'string' ? rawAliases.split(',') : [];
  for (let i = 0; i < aliasItems.length; i += 1) {
    if (aliasItems[i] !== null && aliasItems[i] !== undefined) {
      const val = String(aliasItems[i]).trim();
      if (val) aliases.push(val);
    }
  }

  const tagSet = new Set();
  const rawTags = frontmatterData.tags !== undefined ? frontmatterData.tags : frontmatterData.tag;
  const tagItems = Array.isArray(rawTags) ? rawTags : typeof rawTags === 'string' ? rawTags.split(/[\s,]+/) : [];
  for (let i = 0; i < tagItems.length; i += 1) {
    if (tagItems[i] !== null && tagItems[i] !== undefined) {
      const clean = String(tagItems[i]).trim().replace(/^#/, '');
      if (clean) tagSet.add(clean.toLowerCase());
    }
  }

  const tagRe = /(?:^|[\s(])#([A-Za-z][A-Za-z0-9/_-]*)/g;
  let tm = tagRe.exec(cleanBody);
  while (tm !== null) {
    tagSet.add(tm[1].toLowerCase());
    tm = tagRe.exec(cleanBody);
  }
  return { aliases, tags: Array.from(tagSet) };
}

function extractFrontmatterLinks(frontmatter) {
  if (!frontmatter || !frontmatter.hasFrontmatter || !frontmatter.data) return [];
  const rawLines = String(frontmatter.raw || '').split('\n');
  const findLine = (needle) => {
    for (let i = 0; i < rawLines.length; i += 1) {
      if (rawLines[i].includes(needle)) return i + 2;
    }
    return 2;
  };
  const out = [];
  const visit = (val) => {
    if (typeof val === 'string') {
      const wikiRe = /(!?)\[\[([^\[\]\n]+)\]\]/g;
      let m = wikiRe.exec(val);
      while (m !== null) {
        const pipe = /\\?\|/.exec(m[2]);
        const dest = pipe ? m[2].slice(0, pipe.index) : m[2];
        const alias = pipe ? m[2].slice(pipe.index + pipe[0].length).trim() : null;
        const { target, anchorType, anchor } = splitTargetAndAnchor(dest);
        out.push({ kind: 'wikilink', isEmbed: m[1] === '!', raw: m[0], target, anchorType, anchor, alias, line: findLine(m[0]), column: 1, fromFrontmatter: true });
        m = wikiRe.exec(val);
      }
    } else if (Array.isArray(val)) {
      for (let i = 0; i < val.length; i += 1) visit(val[i]);
    } else if (val && typeof val === 'object') {
      for (const k of Object.keys(val)) visit(val[k]);
    }
  };
  visit(frontmatter.data);
  return out;
}

function parseNote(filePath, content) {
  const normPath = normalizeVaultPath(filePath);
  const frontmatter = parseFrontmatter(content);
  const bodyNoFences = stripCodeRegions(frontmatter.body, { stripInlineCode: false });
  const cleanBody = stripCodeRegions(frontmatter.body, { stripInlineCode: true });
  const { headings, blocks } = extractHeadingsAndBlocks(bodyNoFences, frontmatter.bodyStartLine, cleanBody);
  const links = [...extractFrontmatterLinks(frontmatter), ...extractLinks(cleanBody, frontmatter.bodyStartLine)];
  const { aliases, tags } = extractAliasesAndTags(frontmatter.data, cleanBody);
  return { path: normPath, basename: getNoteBasename(normPath), filename: getFilename(normPath), frontmatter, headings, blocks, links, aliases, tags };
}

module.exports = {
  DANGEROUS_KEYS,
  sha256Hex,
  normalizeVaultPath,
  resolveRelativeVaultPath,
  getNoteBasename,
  getFilename,
  stripCodeRegions,
  parseFrontmatter,
  normalizeHeading,
  extractHeadingsAndBlocks,
  extractLinks,
  parseNote,
};
};
// --- Module: src/engine/schema.js ---
__vgModules["engine/schema.js"] = function (module, exports, require) {
// VaultGuard Pro Frontmatter Schema Ruleset Validator.

const { DANGEROUS_KEYS, normalizeVaultPath } = require('./parser');
const MAX_REGEX_PATTERN_LENGTH = 200;
const MAX_REGEX_INPUT_LENGTH = 1024;
const SUPPORTED_TYPES = new Set(['string', 'number', 'boolean', 'date', 'array']);
const NESTED_QUANTIFIER_RE = /\([^)]*[+*][^)]*\)[+*?{]/;
const QUANTIFIED_ALTERNATION_RE = /\((?:[^()]*\|)[^()]*\)[+*{]/;
const ADJACENT_QUANTIFIER_RE = /[+*?]\s*[+*?]/;
const BACKREFERENCE_RE = /\\[1-9]/;

function isValidIsoDate(value) {
  if (typeof value !== 'string') return false;
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value.trim());
  if (!match) return false;
  const year = Number(match[1]), month = Number(match[2]), day = Number(match[3]);
  if (month < 1 || month > 12 || day < 1) return false;
  const isLeap = (year % 4 === 0 && year % 100 !== 0) || (year % 400 === 0);
  const daysInMonth = [31, isLeap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return day <= daysInMonth[month - 1];
}

function compileSafeRegex(pattern) {
  if (typeof pattern !== 'string' || !pattern.length) return { ok: false, reason: 'Empty regex pattern.' };
  if (pattern.length > MAX_REGEX_PATTERN_LENGTH) return { ok: false, reason: `Regex exceeds ${MAX_REGEX_PATTERN_LENGTH} chars.` };
  if (
    NESTED_QUANTIFIER_RE.test(pattern) ||
    QUANTIFIED_ALTERNATION_RE.test(pattern) ||
    ADJACENT_QUANTIFIER_RE.test(pattern) ||
    BACKREFERENCE_RE.test(pattern)
  ) {
    return { ok: false, reason: 'Regex rejected by ReDoS guard.' };
  }
  try { return { ok: true, regex: new RegExp(pattern) }; }
  catch (err) { return { ok: false, reason: `Invalid regex: ${err.message}` }; }
}

function matchesRuleset(parsedNote, ruleset) {
  if (!ruleset || typeof ruleset !== 'object') return false;
  const match = ruleset.match || {};
  if (typeof match.folder === 'string' && match.folder.trim()) {
    const folder = normalizeVaultPath(match.folder);
    const notePath = normalizeVaultPath(parsedNote.path);
    const prefix = folder.endsWith('/') ? folder : `${folder}/`;
    if (!notePath.startsWith(prefix) && notePath !== folder) return false;
  }
  if (typeof match.tag === 'string' && match.tag.trim()) {
    const tag = match.tag.trim().replace(/^#/, '').toLowerCase();
    if (!(Array.isArray(parsedNote.tags) && parsedNote.tags.includes(tag))) return false;
  }
  return true;
}

function checkType(val, type) {
  if (type === 'string') return typeof val === 'string';
  if (type === 'number') return typeof val === 'number' && Number.isFinite(val);
  if (type === 'boolean') return typeof val === 'boolean';
  if (type === 'date') return isValidIsoDate(val);
  if (type === 'array') return Array.isArray(val);
  return false;
}

function addV(out, file, ruleId, property, message, severity = 'error') {
  out.push({ type: 'schema-violation', severity, file, line: 1, ruleId, property, message });
}

function validateNoteAgainstRuleset(parsedNote, ruleset) {
  const out = [];
  if (!matchesRuleset(parsedNote, ruleset)) return out;
  const ruleId = String(ruleset.id || ruleset.name || 'schema-rule');
  const data = (parsedNote.frontmatter && parsedNote.frontmatter.data) || Object.create(null);
  const reqKeys = Array.isArray(ruleset.required) ? ruleset.required : [];

  for (let i = 0; i < reqKeys.length; i += 1) {
    const key = String(reqKeys[i]);
    if (DANGEROUS_KEYS.has(key)) { addV(out, parsedNote.path, ruleId, key, `Forbidden key "${key}".`); continue; }
    if (!Object.prototype.hasOwnProperty.call(data, key) || data[key] === null || data[key] === undefined || data[key] === '') {
      addV(out, parsedNote.path, ruleId, key, `Missing required property "${key}" (${ruleId}).`);
    }
  }

  const props = ruleset.properties && typeof ruleset.properties === 'object' ? ruleset.properties : {};
  const propKeys = Object.keys(props);
  for (let i = 0; i < propKeys.length; i += 1) {
    const key = propKeys[i];
    if (DANGEROUS_KEYS.has(key)) { addV(out, parsedNote.path, ruleId, key, `Forbidden key "${key}".`); continue; }
    if (!Object.prototype.hasOwnProperty.call(data, key) || data[key] === null || data[key] === undefined) continue;
    const spec = props[key];
    if (!spec || typeof spec !== 'object') continue;
    const val = data[key];

    if (spec.type) {
      if (!SUPPORTED_TYPES.has(spec.type)) { addV(out, parsedNote.path, ruleId, key, `Unsupported type "${spec.type}".`, 'warning'); continue; }
      if (!checkType(val, spec.type)) { addV(out, parsedNote.path, ruleId, key, `Property "${key}" expected "${spec.type}".`); continue; }
    }
    if (Array.isArray(spec.enum) && !spec.enum.includes(val)) {
      addV(out, parsedNote.path, ruleId, key, `Property "${key}" not in enum [${spec.enum.join(', ')}].`);
    }
    if (typeof val === 'string') {
      if (typeof spec.minLength === 'number' && val.length < spec.minLength) addV(out, parsedNote.path, ruleId, key, `"${key}" shorter than ${spec.minLength}.`);
      if (typeof spec.maxLength === 'number' && val.length > spec.maxLength) addV(out, parsedNote.path, ruleId, key, `"${key}" longer than ${spec.maxLength}.`);
      if (typeof spec.pattern === 'string') {
        const c = compileSafeRegex(spec.pattern);
        if (!c.ok) addV(out, parsedNote.path, ruleId, key, `Unsafe regex for "${key}": ${c.reason}`);
        else if (val.length > MAX_REGEX_INPUT_LENGTH) addV(out, parsedNote.path, ruleId, key, `"${key}" exceeds max regex evaluation length (${MAX_REGEX_INPUT_LENGTH}).`);
        else if (!c.regex.test(val)) addV(out, parsedNote.path, ruleId, key, `"${key}" does not match /${spec.pattern}/.`);
      }
    }
    if (typeof val === 'number') {
      if (typeof spec.min === 'number' && val < spec.min) addV(out, parsedNote.path, ruleId, key, `"${key}" < min ${spec.min}.`);
      if (typeof spec.max === 'number' && val > spec.max) addV(out, parsedNote.path, ruleId, key, `"${key}" > max ${spec.max}.`);
    }
    if (Array.isArray(val)) {
      if (typeof spec.minItems === 'number' && val.length < spec.minItems) addV(out, parsedNote.path, ruleId, key, `"${key}" needs >= ${spec.minItems} items.`);
      if (spec.itemType && SUPPORTED_TYPES.has(spec.itemType)) {
        for (let idx = 0; idx < val.length; idx += 1) {
          if (!checkType(val[idx], spec.itemType)) addV(out, parsedNote.path, ruleId, key, `"${key}[${idx}]" expected "${spec.itemType}".`);
        }
      }
    }
  }

  if (ruleset.disallowUnknownKeys === true) {
    const allowed = new Set([...reqKeys, ...propKeys]);
    for (const k of Object.keys(data)) {
      if (!allowed.has(k)) addV(out, parsedNote.path, ruleId, k, `Unknown property "${k}" (${ruleId}).`, 'warning');
    }
  }
  return out;
}

function validateSchemas(parsedNotes, rulesets) {
  if (!Array.isArray(rulesets) || !rulesets.length) return [];
  const out = [];
  for (let i = 0; i < parsedNotes.length; i += 1) {
    for (let j = 0; j < rulesets.length; j += 1) out.push(...validateNoteAgainstRuleset(parsedNotes[i], rulesets[j]));
  }
  return out;
}

function parseSchemaRulesetsJson(jsonText) {
  if (!jsonText || !String(jsonText).trim()) return { ok: true, rulesets: [] };
  try {
    const parsed = JSON.parse(jsonText);
    return Array.isArray(parsed) ? { ok: true, rulesets: parsed } : { ok: false, error: 'Schema JSON must be an array.', rulesets: [] };
  } catch (err) {
    return { ok: false, error: `Invalid schema JSON: ${err.message}`, rulesets: [] };
  }
}

module.exports = { MAX_REGEX_PATTERN_LENGTH, MAX_REGEX_INPUT_LENGTH, isValidIsoDate, compileSafeRegex, matchesRuleset, validateNoteAgainstRuleset, validateSchemas, parseSchemaRulesetsJson };
};
// --- Module: src/engine/auditor.js ---
__vgModules["engine/auditor.js"] = function (module, exports, require) {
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
};
// --- Module: src/engine/repair.js ---
__vgModules["engine/repair.js"] = function (module, exports, require) {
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
};
// --- Module: src/engine/exporter.js ---
__vgModules["engine/exporter.js"] = function (module, exports, require) {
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
};
// --- Module: src/license/polar.js ---
__vgModules["license/polar.js"] = function (module, exports, require) {
// VaultGuard Polar.sh License Validator (30-Day Offline Grace Cache, zero telemetry).

const { sha256Hex } = require('../engine/parser');

const POLAR_VALIDATE_URL = 'https://api.polar.sh/v1/customer-portal/license-keys/validate';
const POLAR_ORG_ID = 'POLAR_ORG_ID_PLACEHOLDER';
const POLAR_CHECKOUT_URL = 'https://polar.sh/checkout/POLAR_CHECKOUT_PLACEHOLDER';
const OFFLINE_GRACE_MS = 30 * 24 * 60 * 60 * 1000;
const AUTO_REVERIFY_WINDOW_MS = 5 * 24 * 60 * 60 * 1000;
const MAX_BACKWARDS_SKEW_MS = 24 * 60 * 60 * 1000;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VALID_KEY_RE = /^[\x21-\x7E]{6,200}$/;
const FREE_FEATURES = Object.freeze(['scan-vault', 'scan-active-note', 'audit-view', 'copy-summary', 'single-note-preview']);
const PRO_FEATURES = Object.freeze(['schema-validation', 'bulk-repair', 'export-report', 'trend-snapshots', 'scope-presets']);

function isValidUuid(v) { return typeof v === 'string' && UUID_RE.test(v.trim()); }
function isPlaceholderOrgId(id) { return typeof id !== 'string' || !id.trim() || id.includes('PLACEHOLDER') || !isValidUuid(id); }
function redactLicenseKey(raw) { const k = String(raw || '').trim(); return k.length <= 8 ? '****' : `${k.slice(0, 4)}...${k.slice(-4)}`; }
function parseExpiresAt(raw) {
  if (raw === null || raw === undefined || raw === '') return { ok: true, ms: null };
  const ms = typeof raw === 'number' ? raw : Date.parse(String(raw));
  return Number.isFinite(ms) ? { ok: true, ms } : { ok: false, ms: NaN };
}

function computeCacheIntegrity(r) {
  return sha256Hex(`vaultguard-polar-cache-v1|${JSON.stringify({
    version: r.version, keyHash: r.keyHash, organizationId: r.organizationId,
    licenseId: r.licenseId || null, status: r.status, tier: r.tier,
    validatedAt: r.validatedAt, graceUntil: r.graceUntil, expiresAt: r.expiresAt,
  })}`);
}

function verifyCacheIntegrity(r) {
  if (!r || typeof r !== 'object' || typeof r.integrity !== 'string') return false;
  const exp = computeCacheIntegrity(r);
  if (r.integrity.length !== exp.length) return false;
  let diff = 0;
  for (let i = 0; i < exp.length; i += 1) diff |= r.integrity.charCodeAt(i) ^ exp.charCodeAt(i);
  return diff === 0;
}

function isLicenseActive(st, now = Date.now()) {
  if (!st || st.valid !== true || st.tier !== 'pro' || (st.status !== 'granted' && st.status !== 'offline_grace')) {
    return { active: false, reason: 'This feature requires a VaultGuard Pro license key.' };
  }
  if (st.expiresAt !== null && st.expiresAt !== undefined && (!Number.isFinite(st.expiresAt) || now >= st.expiresAt)) {
    return { active: false, reason: 'Your VaultGuard Pro license has expired.' };
  }
  if (typeof st.validatedAt === 'number' && now < st.validatedAt - MAX_BACKWARDS_SKEW_MS) {
    return { active: false, reason: 'System clock skew detected. Please re-verify your license key.' };
  }
  if (typeof st.graceUntil === 'number' && now > st.graceUntil) {
    return { active: false, reason: '30-day offline grace period expired. Please reconnect and re-verify.' };
  }
  return { active: true, reason: '' };
}

function checkFeatureAccess(feature, licenseState, now = Date.now()) {
  const active = isLicenseActive(licenseState, now);
  if (FREE_FEATURES.includes(feature)) {
    return { allowed: true, tier: active.active ? 'pro' : 'free', isProFeature: false, reason: 'Included in VaultGuard Free Core.' };
  }
  if (active.active) {
    return { allowed: true, tier: 'pro', isProFeature: PRO_FEATURES.includes(feature), reason: licenseState.status === 'offline_grace' ? 'Unlocked via 30-day offline grace cache.' : 'Unlocked via Polar.sh Pro license.' };
  }
  return { allowed: false, tier: 'free', isProFeature: true, reason: active.reason };
}

function fail(status, message, extra = {}) {
  return { valid: false, tier: 'free', status, offline: false, message, ...extra };
}

class PolarLicenseManager {
  constructor(opts = {}) {
    this.requestUrl = typeof opts.requestUrl === 'function' ? opts.requestUrl : null;
    this.organizationId = typeof opts.organizationId === 'string' ? opts.organizationId.trim() : POLAR_ORG_ID;
    this.validateUrl = opts.validateUrl || POLAR_VALIDATE_URL;
    this.checkoutUrl = opts.checkoutUrl || POLAR_CHECKOUT_URL;
    this.gracePeriodMs = typeof opts.gracePeriodMs === 'number' ? opts.gracePeriodMs : OFFLINE_GRACE_MS;
    this.nowFn = typeof opts.nowFn === 'function' ? opts.nowFn : () => Date.now();
    this._memoryCache = null;
    this._loadCacheFn = typeof opts.loadCache === 'function' ? opts.loadCache : null;
    this._saveCacheFn = typeof opts.saveCache === 'function' ? opts.saveCache : null;
  }

  _readCache() {
    const raw = this._loadCacheFn ? this._loadCacheFn() : this._memoryCache;
    return raw && typeof raw === 'object' && raw.organizationId === this.organizationId && verifyCacheIntegrity(raw) ? raw : null;
  }

  async _writeCache(record) {
    const sealed = { ...record, integrity: computeCacheIntegrity(record) };
    this._memoryCache = sealed;
    if (this._saveCacheFn) await this._saveCacheFn(sealed);
    return sealed;
  }

  async clearLicense() {
    this._memoryCache = null;
    if (this._saveCacheFn) await this._saveCacheFn(null);
    return fail('unlicensed', 'Pro license cleared. VaultGuard is running in Free Core mode.');
  }

  getCachedState(expectedKey = null) {
    const record = this._readCache();
    if (!record) return fail('unlicensed', 'Running in Free Core mode.');
    if (expectedKey !== null && expectedKey !== undefined && sha256Hex(String(expectedKey).trim()) !== record.keyHash) {
      return fail('key_mismatch', 'Entered key does not match cached license.');
    }
    if (record.status !== 'granted') return fail(record.status || 'revoked', 'Cached license is not granted.');
    const now = this.nowFn();
    if (record.expiresAt !== null && record.expiresAt !== undefined && (!Number.isFinite(record.expiresAt) || now >= record.expiresAt)) {
      return fail('expired', 'Pro license has expired.', { offline: true });
    }
    if (typeof record.validatedAt !== 'number' || now < record.validatedAt - MAX_BACKWARDS_SKEW_MS) {
      return fail('clock_skew', 'System clock skew detected. Reconnect to re-verify.', { offline: true });
    }
    if (now > record.graceUntil) {
      return fail('grace_expired', '30-day offline grace period expired. Reconnect to re-verify.', { offline: true });
    }
    return {
      valid: true, tier: 'pro', status: 'offline_grace', offline: true,
      licenseId: record.licenseId || null, redactedKey: record.redactedKey,
      validatedAt: record.validatedAt, graceUntil: record.graceUntil, expiresAt: record.expiresAt,
      message: 'Pro active via 30-day offline grace cache.',
    };
  }

  async validateLicenseKey(rawKey) {
    const trimmedKey = typeof rawKey === 'string' ? rawKey.trim() : '';
    if (!trimmedKey || !VALID_KEY_RE.test(trimmedKey)) return fail('invalid', 'License key format is invalid.');
    if (isPlaceholderOrgId(this.organizationId)) return fail('misconfigured', 'Polar organization ID is not configured yet. See POLAR-SETUP.md.');
    if (!this.requestUrl) return fail('misconfigured', 'Network adapter is unavailable.');

    let response;
    try {
      response = await this.requestUrl({
        url: this.validateUrl, method: 'POST', contentType: 'application/json',
        body: JSON.stringify({ key: trimmedKey, organization_id: this.organizationId }), throw: false,
      });
    } catch (err) {
      const cached = this.getCachedState(trimmedKey);
      if (cached.valid) return { ...cached, networkError: err && err.message ? err.message : 'Network error' };
      if (['grace_expired', 'expired', 'clock_skew'].includes(cached.status)) return cached;
      return fail('network_error', 'Could not reach Polar.sh to validate license key.', { offline: true });
    }

    const statusCode = response && typeof response.status === 'number' ? response.status : 0;
    let json = null;
    if (response) {
      try {
        const parsedJson = response.json;
        if (parsedJson && typeof parsedJson === 'object') json = parsedJson;
      } catch {
        json = null;
      }
      if (!json && typeof response.text === 'string' && response.text.trim()) {
        try { json = JSON.parse(response.text); } catch { json = null; }
      }
    }

    if (statusCode === 404 || statusCode === 400 || statusCode === 403 || statusCode === 422) {
      await this.clearLicense();
      const detail = json && typeof json.detail === 'string' ? json.detail : statusCode === 404 ? 'License key not found.' : 'License key invalid or revoked.';
      return fail(statusCode === 404 ? 'not_found' : 'revoked', detail, { httpStatus: statusCode });
    }
    if (statusCode >= 500) {
      const cached = this.getCachedState(trimmedKey);
      if (cached.valid || ['grace_expired', 'expired', 'clock_skew'].includes(cached.status)) return { ...cached, httpStatus: statusCode };
      return fail('server_error', `Polar.sh temporarily unavailable (HTTP ${statusCode}).`, { offline: true, httpStatus: statusCode });
    }
    if (statusCode !== 200 || !json || typeof json !== 'object') {
      return fail('error', `Unexpected Polar.sh response (HTTP ${statusCode}).`, { httpStatus: statusCode });
    }

    const apiStatus = String(json.status || '').toLowerCase();
    if (apiStatus !== 'granted' || json.disabled === true) {
      await this.clearLicense();
      return fail(apiStatus || 'revoked', `License key status is "${apiStatus || 'disabled'}".`);
    }

    const now = this.nowFn();
    const exp = parseExpiresAt(json.expires_at);
    if (!exp.ok) { await this.clearLicense(); return fail('invalid_expiry', 'Unparseable license expiration timestamp.'); }
    if (exp.ms !== null && now >= exp.ms) { await this.clearLicense(); return fail('expired', 'License key has expired.'); }

    const rec = {
      version: 1, keyHash: sha256Hex(trimmedKey), redactedKey: redactLicenseKey(trimmedKey),
      organizationId: this.organizationId, licenseId: json.id || null, status: 'granted', tier: 'pro',
      validatedAt: now, graceUntil: now + this.gracePeriodMs, expiresAt: exp.ms,
    };
    await this._writeCache(rec);
    return {
      valid: true, tier: 'pro', status: 'granted', offline: false,
      licenseId: rec.licenseId, redactedKey: rec.redactedKey,
      validatedAt: rec.validatedAt, graceUntil: rec.graceUntil, expiresAt: rec.expiresAt,
      message: 'VaultGuard Pro license activated.',
    };
  }
}

module.exports = {
  POLAR_VALIDATE_URL, POLAR_ORG_ID, POLAR_CHECKOUT_URL, OFFLINE_GRACE_MS, AUTO_REVERIFY_WINDOW_MS, MAX_BACKWARDS_SKEW_MS,
  FREE_FEATURES, PRO_FEATURES, isValidUuid, isPlaceholderOrgId, redactLicenseKey,
  computeCacheIntegrity, verifyCacheIntegrity, isLicenseActive, checkFeatureAccess, PolarLicenseManager,
};
};
// --- Module: src/ui/audit-view.js ---
__vgModules["ui/audit-view.js"] = function (module, exports, require) {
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
};
// --- Module: src/ui/settings-tab.js ---
__vgModules["ui/settings-tab.js"] = function (module, exports, require) {
// VaultGuard settings tab (PluginSettingTab). Uses Setting.setHeading() and sentence case.

const { PluginSettingTab, Setting, Notice } = require('obsidian');
const { parseSchemaRulesetsJson } = require('../engine/schema');
const { POLAR_CHECKOUT_URL, POLAR_VALIDATE_URL } = require('../license/polar');

class VaultGuardSettingTab extends PluginSettingTab {
  constructor(obsidianApp, plugin) {
    super(obsidianApp, plugin);
    this.plugin = plugin;
  }

  display() {
    const { containerEl } = this;
    containerEl.empty();

    new Setting(containerEl).setName('Scanning').setHeading();
    new Setting(containerEl)
      .setName('Strict case matching')
      .setDesc('Report links whose letter casing differs from the target file path as info findings.')
      .addToggle((t) => {
        t.setValue(this.plugin.settings.strictCase);
        t.onChange(async (v) => { this.plugin.settings.strictCase = v; await this.plugin.saveSettings(); });
      });

    new Setting(containerEl)
      .setName('Ignore patterns')
      .setDesc('One glob per line (for example: templates/**).')
      .addTextArea((t) => {
        t.setPlaceholder('templates/**\narchive/**');
        t.setValue(this.plugin.settings.ignorePatterns.join('\n'));
        t.onChange(async (v) => {
          this.plugin.settings.ignorePatterns = v.split('\n').map((l) => l.trim()).filter(Boolean);
          await this.plugin.saveSettings();
        });
      });

    new Setting(containerEl)
      .setName('Export folder')
      .setDesc('Vault folder for exported Pro reports and rollback manifests (always excluded from vault scans).')
      .addText((t) => {
        t.setPlaceholder('VaultGuard-Reports');
        t.setValue(this.plugin.settings.exportFolder);
        t.onChange(async (v) => { this.plugin.settings.exportFolder = v.trim() || 'VaultGuard-Reports'; await this.plugin.saveSettings(); });
      });

    const formatSetting = new Setting(containerEl)
      .setName('Export format')
      .setDesc('Default format used by the export report command (Markdown, CSV, or JSON).');
    if (typeof formatSetting.addDropdown === 'function') {
      formatSetting.addDropdown((d) => {
        d.addOption('markdown', 'Markdown (.md)');
        d.addOption('csv', 'CSV (.csv)');
        d.addOption('json', 'JSON (.json)');
        d.setValue(this.plugin.settings.exportFormat || 'markdown');
        d.onChange(async (v) => { this.plugin.settings.exportFormat = v; await this.plugin.saveSettings(); });
      });
    } else {
      formatSetting
        .addButton((b) => b.setButtonText('Markdown').onClick(async () => { this.plugin.settings.exportFormat = 'markdown'; await this.plugin.saveSettings(); }))
        .addButton((b) => b.setButtonText('CSV').onClick(async () => { this.plugin.settings.exportFormat = 'csv'; await this.plugin.saveSettings(); }))
        .addButton((b) => b.setButtonText('JSON').onClick(async () => { this.plugin.settings.exportFormat = 'json'; await this.plugin.saveSettings(); }));
    }

    new Setting(containerEl).setName('Frontmatter schemas').setHeading();
    new Setting(containerEl)
      .setName('Schema rulesets JSON')
      .setDesc('Per-folder or per-tag required keys, types, enums, regex patterns, and defaults.')
      .addTextArea((t) => {
        t.setPlaceholder('[{"id":"blog","match":{"folder":"blog/"},"required":["title","date"]}]');
        t.setValue(this.plugin.settings.schemaRulesetsJson);
        t.onChange(async (v) => { this.plugin.settings.schemaRulesetsJson = v; await this.plugin.saveSettings(); });
      })
      .addButton((b) => {
        b.setButtonText('Validate JSON').onClick(() => {
          const c = parseSchemaRulesetsJson(this.plugin.settings.schemaRulesetsJson);
          new Notice(c.ok ? `Valid schema JSON (${c.rulesets.length} ruleset(s)).` : c.error);
        });
      });

    new Setting(containerEl).setName('Pro license').setHeading();
    const st = this.plugin.getLicenseState();
    new Setting(containerEl)
      .setName('Current tier')
      .setDesc(st.valid && st.tier === 'pro' ? `Active Pro (${st.status === 'offline_grace' ? '30-day offline grace' : 'verified'}).` : 'Free Core (100% offline). Optional $19 lifetime Pro unlocks schemas, bulk repairs, and exports.')
      .addButton((b) => {
        b.setButtonText('Get Pro license').onClick(() => {
          if (!POLAR_CHECKOUT_URL || POLAR_CHECKOUT_URL.includes('PLACEHOLDER')) {
            new Notice('Pro checkout link is not configured yet. See POLAR-SETUP.md.');
            return;
          }
          if (typeof window !== 'undefined' && typeof window.open === 'function') window.open(POLAR_CHECKOUT_URL, '_blank', 'noopener,noreferrer');
        });
      });

    new Setting(containerEl)
      .setName('Polar.sh license key')
      .setDesc('Optional lifetime Pro license key. Free Core never makes network calls.')
      .addText((t) => {
        t.setPlaceholder('VGPRO-XXXX-XXXX-XXXX');
        t.setValue(this.plugin.settings.licenseKey);
        t.onChange(async (v) => { this.plugin.settings.licenseKey = v.trim(); await this.plugin.saveSettings(); });
      });

    new Setting(containerEl)
      .setName('License actions')
      .setDesc('Sends only key and organization_id to Polar.sh.')
      .addButton((b) => b.setButtonText('Activate license').setCta().onClick(async () => {
        try { const r = await this.plugin.activateOrVerifyLicense(); new Notice(r.message); }
        catch (err) { new Notice(`License activation failed: ${err && err.message ? err.message : 'Unknown error'}`); }
        this.display();
      }))
      .addButton((b) => b.setButtonText('Re-verify license').onClick(async () => {
        try { const r = await this.plugin.activateOrVerifyLicense(); new Notice(r.message); }
        catch (err) { new Notice(`License verification failed: ${err && err.message ? err.message : 'Unknown error'}`); }
        this.display();
      }))
      .addButton((b) => b.setButtonText('Clear license').onClick(async () => {
        try { const r = await this.plugin.clearStoredLicense(); new Notice(r.message); }
        catch (err) { new Notice(`Could not clear license: ${err && err.message ? err.message : 'Unknown error'}`); }
        this.display();
      }));

    containerEl.createDiv({
      cls: 'vg-disclosure-note',
      text: `Network disclosure: Free Core is 100% offline. Activation posts only {"key","organization_id"} to ${POLAR_VALIDATE_URL}. Active Pro caches also attempt one background re-verification on plugin load within 5 days of the 30-day offline grace expiry. Zero vault data or telemetry sent.`,
    });
  }
}

module.exports = { VaultGuardSettingTab };
};
// --- Module: src/plugin.js ---
__vgModules["plugin.js"] = function (module, exports, require) {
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
};
const __vgEntry = __vgRequireFrom("", "plugin.js");
module.exports = __vgEntry && __vgEntry.default ? __vgEntry.default : __vgEntry;
