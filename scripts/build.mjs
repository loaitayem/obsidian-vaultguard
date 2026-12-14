#!/usr/bin/env node
// VaultGuard deterministic zero-dependency CommonJS bundler.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SRC_DIR = path.join(ROOT_DIR, 'src');
const OUT_FILE = path.join(ROOT_DIR, 'main.js');

const MODULE_ORDER = [
  'engine/parser.js',
  'engine/schema.js',
  'engine/auditor.js',
  'engine/repair.js',
  'engine/exporter.js',
  'license/polar.js',
  'ui/audit-view.js',
  'ui/settings-tab.js',
  'plugin.js',
];

function buildBundle() {
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'manifest.json'), 'utf8'));
  const chunks = [
    "'use strict';",
    `/* VaultGuard v${manifest.version} — Deterministic CommonJS Bundle (zero external dependencies) */`,
    'const __vgModules = Object.create(null);',
    'const __vgCache = Object.create(null);',
    'function __vgNormalizeModuleId(fromDir, request) {',
    '  const parts = (fromDir ? fromDir + "/" + request : request).split("/");',
    '  const out = [];',
    '  for (let i = 0; i < parts.length; i += 1) {',
    '    const seg = parts[i];',
    '    if (!seg || seg === ".") continue;',
    '    if (seg === "..") { if (out.length > 0) out.pop(); continue; }',
    '    out.push(seg);',
    '  }',
    '  const normalized = out.join("/");',
    '  return normalized.endsWith(".js") ? normalized : normalized + ".js";',
    '}',
    'function __vgRequireFrom(fromDir, request) {',
    '  if (request === "obsidian") {',
    '    return require("obsidian");',
    '  }',
    '  const resolved = __vgNormalizeModuleId(fromDir, request);',
    '  if (!Object.prototype.hasOwnProperty.call(__vgModules, resolved)) throw new Error("Module not found: " + resolved);',
    '  if (!Object.prototype.hasOwnProperty.call(__vgCache, resolved)) {',
    '    const mod = { exports: {} };',
    '    __vgCache[resolved] = mod;',
    '    const slash = resolved.lastIndexOf("/");',
    '    const nextDir = slash === -1 ? "" : resolved.slice(0, slash);',
    '    __vgModules[resolved](mod, mod.exports, (req) => __vgRequireFrom(nextDir, req));',
    '  }',
    '  return __vgCache[resolved].exports;',
    '}',
  ];

  for (const relPath of MODULE_ORDER) {
    const absPath = path.join(SRC_DIR, relPath);
    if (!fs.existsSync(absPath)) throw new Error(`Missing source module: src/${relPath}`);
    const body = fs
      .readFileSync(absPath, 'utf8')
      .replace(/\r\n/g, '\n')
      .replace(/\r/g, '\n')
      .trimEnd()
      .replace(/^['"]use strict['"];\n+/, '');
    chunks.push(`// --- Module: src/${relPath} ---`);
    chunks.push(`__vgModules[${JSON.stringify(relPath)}] = function (module, exports, require) {`);
    chunks.push(body);
    chunks.push('};');
  }

  chunks.push('const __vgEntry = __vgRequireFrom("", "plugin.js");');
  chunks.push('module.exports = __vgEntry && __vgEntry.default ? __vgEntry.default : __vgEntry;');

  const output = `${chunks.join('\n')}\n`;
  fs.writeFileSync(OUT_FILE, output, 'utf8');
  execFileSync(process.execPath, ['--check', OUT_FILE], { stdio: 'inherit' });

  const digest = crypto.createHash('sha256').update(output, 'utf8').digest('hex');
  process.stdout.write(`Built main.js (${Buffer.byteLength(output, 'utf8')} bytes) sha256:${digest}\n`);
}

buildBundle();
