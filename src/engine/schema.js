'use strict';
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
