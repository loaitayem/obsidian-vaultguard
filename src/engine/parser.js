'use strict';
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
