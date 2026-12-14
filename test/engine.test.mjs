import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const {
  sha256Hex,
  normalizeVaultPath,
  stripCodeRegions,
  parseFrontmatter,
  parseNote,
} = require('../src/engine/parser.js');
const { auditVault } = require('../src/engine/auditor.js');
const { isValidIsoDate, compileSafeRegex, validateSchemas } = require('../src/engine/schema.js');
const { planBulkRepairs, applyRepairPlan, applyRollback } = require('../src/engine/repair.js');
const { neutralizeCsvCell, exportCsv, exportMarkdown, exportJson } = require('../src/engine/exporter.js');

// --- Parser & Code-Block Stripping Tests ---

test('1. pure-JS sha256Hex matches Node crypto SHA-256 on ASCII and UTF-8', () => {
  for (const sample of ['', 'VaultGuard v1.0.0', 'Unicode: 日本語 & 🚀 notes', 'a'.repeat(500)]) {
    const expected = crypto.createHash('sha256').update(sample, 'utf8').digest('hex');
    assert.equal(sha256Hex(sample), expected);
  }
});

test('2. normalizeVaultPath normalizes slashes, dots, and parent traversal', () => {
  assert.equal(normalizeVaultPath('./notes\\sub//Alpha.md'), 'notes/sub/Alpha.md');
  assert.equal(normalizeVaultPath('/projects/2026/../Plan.md'), 'projects/Plan.md');
  assert.equal(normalizeVaultPath('../../../root.md'), 'root.md');
});

test('3. stripCodeRegions removes backtick and tilde fenced code blocks while preserving line numbers', () => {
  const md = [
    'Line 1 [[RealLink]]',
    '```markdown',
    '[[FakeInBackticks]]',
    '[fake](./missing.md)',
    '```',
    'Line 6 [[SecondReal]]',
    '~~~js',
    'const x = "[[FakeInTildes]]";',
    '~~~',
    'Line 10 [[ThirdReal]]',
  ].join('\n');

  const note = parseNote('test.md', md);
  assert.equal(note.links.length, 3);
  assert.deepEqual(
    note.links.map((l) => [l.target, l.line]),
    [
      ['RealLink', 1],
      ['SecondReal', 6],
      ['ThirdReal', 10],
    ]
  );
});

test('4. stripCodeRegions removes single and multi-backtick inline code and HTML comments', () => {
  const md = [
    'Use `[[InlineFake]]` and ``[[DoubleTickFake]]`` here.',
    '<!-- [[CommentFake]] -->',
    'Actual link: [[LiveNote]]',
  ].join('\n');

  const note = parseNote('inline.md', md);
  assert.equal(note.links.length, 1);
  assert.equal(note.links[0].target, 'LiveNote');
  assert.equal(note.links[0].line, 3);
});

test('5. extractLinks parses wikilinks, embeds, headings, block IDs, and table-escaped aliases', () => {
  const md = [
    'See [[Target#Section One|My Alias]] and ![[diagram.png]]',
    'Block ref: [[Target#^blk-42]]',
    '| Col | [[Target\\|Table Alias]] |',
    'Escaped: \\[[NotALink]]',
  ].join('\n');

  const note = parseNote('doc.md', md);
  assert.equal(note.links.length, 4);
  assert.equal(note.links[0].target, 'Target');
  assert.equal(note.links[0].anchorType, 'heading');
  assert.equal(note.links[0].anchor, 'Section One');
  assert.equal(note.links[0].alias, 'My Alias');
  assert.equal(note.links[1].isEmbed, true);
  assert.equal(note.links[1].target, 'diagram.png');
  assert.equal(note.links[2].anchorType, 'block');
  assert.equal(note.links[2].anchor, 'blk-42');
  assert.equal(note.links[3].target, 'Target');
  assert.equal(note.links[3].alias, 'Table Alias');
});

test('6. extractLinks parses relative Markdown links, URL-encoded spaces, and ignores external URLs', () => {
  const md = [
    '[External](https://example.com/page)',
    '[Mail](mailto:test@example.com)',
    '[Local](./My%20Note.md#Intro)',
    '[Angle](<../Other Folder/Spec.md> "Title")',
    '![Pic](../assets/hero.png)',
  ].join('\n');

  const note = parseNote('folder/index.md', md);
  assert.equal(note.links.length, 3);
  assert.equal(note.links[0].target, './My Note.md');
  assert.equal(note.links[0].anchorType, 'heading');
  assert.equal(note.links[0].anchor, 'Intro');
  assert.equal(note.links[1].target, '../Other Folder/Spec.md');
  assert.equal(note.links[2].isEmbed, true);
  assert.equal(note.links[2].target, '../assets/hero.png');
});

test('7. parseFrontmatter parses scalars, arrays, aliases, tags, and detects empty properties', () => {
  const md = [
    '---',
    'title: "Architecture Spec"',
    'views: 42',
    'published: true',
    'emptyField:',
    'aliases:',
    '  - ArchSpec',
    '  - System Design',
    'tags: [engineering, "#pkm"]',
    '---',
    '# Heading',
  ].join('\n');

  const fm = parseFrontmatter(md);
  assert.equal(fm.hasFrontmatter, true);
  assert.equal(fm.errors.length, 0);
  assert.equal(fm.data.title, 'Architecture Spec');
  assert.equal(fm.data.views, 42);
  assert.equal(fm.data.published, true);
  assert.deepEqual(fm.data.aliases, ['ArchSpec', 'System Design']);
  assert.deepEqual(fm.data.tags, ['engineering', '#pkm']);
  assert.equal(fm.emptyKeys.length, 1);
  assert.equal(fm.emptyKeys[0].key, 'emptyField');
});

test('8. parseFrontmatter flags unclosed delimiter, bad YAML line, duplicate key, and prototype pollution', () => {
  const unclosed = parseFrontmatter('---\ntitle: Broken\nNo end marker');
  assert.ok(unclosed.errors.some((e) => e.code === 'unclosed-frontmatter'));

  const badYaml = parseFrontmatter([
    '---',
    'title: First',
    'title: Second',
    '__proto__: polluted',
    'not a valid line',
    'badQuote: "unterminated',
    '---',
    'Body',
  ].join('\n'));

  const codes = new Set(badYaml.errors.map((e) => e.code));
  assert.ok(codes.has('duplicate-key'));
  assert.ok(codes.has('prototype-pollution-key'));
  assert.ok(codes.has('invalid-yaml-line'));
  assert.ok(codes.has('unclosed-quote'));
  assert.equal(Object.prototype.hasOwnProperty.call(badYaml.data, '__proto__'), false);
});

test('9. extractHeadingsAndBlocks indexes headings and block IDs with accurate file line numbers', () => {
  const md = [
    '---',
    'title: Test',
    '---',
    '# Main **Title**',
    'Some paragraph ^intro-block',
    '## Sub Section',
  ].join('\n');

  const note = parseNote('n.md', md);
  assert.equal(note.headings.length, 2);
  assert.equal(note.headings[0].normalized, 'main title');
  assert.equal(note.headings[0].line, 4);
  assert.equal(note.headings[1].line, 6);
  assert.equal(note.blocks.length, 1);
  assert.equal(note.blocks[0].id, 'intro-block');
  assert.equal(note.blocks[0].line, 5);
});

// --- Auditor Graph & Health Score Tests ---

test('10. auditor resolves shortest-path, relative-path, alias, and self-anchor links cleanly', () => {
  const report = auditVault({
    notes: [
      {
        path: 'Home.md',
        content: '# Welcome\nSee [[Project Plan]], [Doc](./docs/Guide.md#Setup), [[AliasTarget]], and [[#Welcome]].\n![[logo.png]]',
      },
      {
        path: 'projects/Project Plan.md',
        content: 'Back to [[Home]].',
      },
      {
        path: 'docs/Guide.md',
        content: '---\naliases: [AliasTarget]\n---\n## Setup\nBack to [[Home]].',
      },
    ],
    attachments: [{ path: 'assets/logo.png' }],
  });

  assert.equal(report.summary.brokenLinks, 0);
  assert.equal(report.summary.brokenAnchors, 0);
  assert.equal(report.summary.orphanNotes, 0);
  assert.equal(report.summary.orphanAttachments, 0);
  assert.equal(report.summary.score, 100);
});

test('11. auditor detects broken targets, broken headings, and broken block references', () => {
  const report = auditVault({
    notes: [
      {
        path: 'A.md',
        content: '[[MissingNote]]\n[[B#Wrong Heading]]\n[[B#^missing-block]]\n[[B#Real Heading]]\n[[B#^real-block]]',
      },
      {
        path: 'B.md',
        content: '# Real Heading\nText ^real-block\nLink back [[A]]',
      },
    ],
  });

  assert.equal(report.summary.brokenLinks, 1);
  assert.equal(report.summary.brokenAnchors, 2);
  assert.ok(report.findings.some((f) => f.type === 'broken-heading'));
  assert.ok(report.findings.some((f) => f.type === 'broken-block'));
});

test('12. auditor detects orphan notes and orphan attachments accurately (ignoring self-links)', () => {
  const report = auditVault({
    notes: [
      { path: 'Hub.md', content: '[[Linked]]\n![[used.png]]' },
      { path: 'Linked.md', content: '[[Hub]]' },
      { path: 'Lonely.md', content: 'Only self link [[Lonely]]' },
    ],
    attachments: [{ path: 'used.png' }, { path: 'unused.pdf' }],
  });

  const orphanNotes = report.findings.filter((f) => f.type === 'orphan-note').map((f) => f.file);
  const orphanAtts = report.findings.filter((f) => f.type === 'orphan-attachment').map((f) => f.file);
  assert.deepEqual(orphanNotes, ['Lonely.md']);
  assert.deepEqual(orphanAtts, ['unused.pdf']);
});

test('13. auditor detects duplicate basenames across folders', () => {
  const report = auditVault({
    notes: [
      { path: 'a/Summary.md', content: '[[b/Summary]]' },
      { path: 'b/Summary.md', content: '[[a/Summary]]' },
    ],
  });

  assert.equal(report.summary.duplicateBasenames, 2);
  assert.ok(report.findings.every((f) => f.type === 'duplicate-basename'));
});

test('14. auditor respects ignorePatterns globs and computes deterministic 0-100 score', () => {
  const snapshot = {
    notes: [
      { path: 'Home.md', content: '[[Other]]' },
      { path: 'Other.md', content: '[[Home]]' },
      { path: 'templates/Daily.md', content: '[[UnresolvedTemplateLink]]' },
    ],
  };

  const r1 = auditVault(snapshot, { ignorePatterns: ['templates/**'] });
  const r2 = auditVault(snapshot, { ignorePatterns: ['templates/**'] });
  assert.equal(r1.summary.totalNotes, 2);
  assert.equal(r1.summary.brokenLinks, 0);
  assert.equal(r1.summary.score, 100);
  assert.deepEqual(r1.summary, r2.summary);
});

test('15. auditor clamps health score to [0, 100] even with many findings', () => {
  const brokenLines = Array.from({ length: 40 }, (_, i) => `[[Missing${i}]]`).join('\n');
  const report = auditVault({ notes: [{ path: 'Broken.md', content: brokenLines }] });
  assert.ok(report.summary.score >= 0 && report.summary.score <= 100);
  assert.ok(report.summary.score < 50);
});

// --- Pro Frontmatter Schema Validator Tests ---

test('16. isValidIsoDate enforces strict Gregorian calendar including leap years', () => {
  assert.equal(isValidIsoDate('2024-02-29'), true); // leap year
  assert.equal(isValidIsoDate('2000-02-29'), true); // divisible by 400
  assert.equal(isValidIsoDate('2026-02-29'), false); // non-leap year
  assert.equal(isValidIsoDate('1900-02-29'), false); // century non-leap
  assert.equal(isValidIsoDate('2026-04-31'), false); // April has 30 days
  assert.equal(isValidIsoDate('2026-13-01'), false); // month 13
  assert.equal(isValidIsoDate('2026-00-10'), false); // month 0
  assert.equal(isValidIsoDate('2026/01/01'), false);
});

test('17. schema validator enforces folder/tag matching, required keys, types, enums, and arrays', () => {
  const noteOk = parseNote(
    'blog/good.md',
    '---\ntitle: "Valid Post"\ndate: 2026-12-14\nstatus: published\nviews: 10\nfeatured: true\ntags: [post, tech]\n---\nBody'
  );
  const noteBad = parseNote(
    'blog/bad.md',
    '---\ntitle: "Hi"\ndate: 2026-02-29\nstatus: unknown\nviews: -5\nfeatured: "yes"\ntags: [post]\n---\nBody'
  );
  const noteUnmatched = parseNote('notes/other.md', 'No frontmatter at all');

  const rulesets = [
    {
      id: 'blog-schema',
      match: { folder: 'blog/', tag: 'post' },
      required: ['title', 'date', 'status', 'author'],
      properties: {
        title: { type: 'string', minLength: 3 },
        date: { type: 'date' },
        status: { type: 'string', enum: ['draft', 'published'] },
        views: { type: 'number', min: 0 },
        featured: { type: 'boolean' },
        tags: { type: 'array', itemType: 'string', minItems: 2 },
      },
    },
  ];

  const okFindings = validateSchemas([noteOk, noteUnmatched], rulesets);
  assert.equal(okFindings.length, 1); // only missing author on noteOk; noteUnmatched ignored
  assert.equal(okFindings[0].property, 'author');

  const badFindings = validateSchemas([noteBad], rulesets);
  const badProps = new Set(badFindings.map((f) => f.property));
  assert.ok(badProps.has('author'));
  assert.ok(badProps.has('title'));
  assert.ok(badProps.has('date'));
  assert.ok(badProps.has('status'));
  assert.ok(badProps.has('views'));
  assert.ok(badProps.has('featured'));
  assert.ok(badProps.has('tags'));
});

test('18. compileSafeRegex blocks ReDoS nested quantifiers, backreferences, and overly long patterns', () => {
  assert.equal(compileSafeRegex('^[a-z0-9-]+$').ok, true);
  assert.equal(compileSafeRegex('(a+)+$').ok, false);
  assert.equal(compileSafeRegex('([a-zA-Z]+)*$').ok, false);
  assert.equal(compileSafeRegex('(a)\\1+').ok, false);
  assert.equal(compileSafeRegex('a'.repeat(250)).ok, false);
});

test('19. schema validator rejects prototype-pollution keys in rulesets and overlong regex input', () => {
  const note = parseNote('docs/a.md', `---\nslug: "${'a'.repeat(1200)}"\n---\nBody`);
  const ruleset = {
    id: 'sec-test',
    match: { folder: 'docs/' },
    required: ['constructor'],
    properties: {
      prototype: { type: 'string' },
      slug: { type: 'string', pattern: '^[a-z]+$' },
    },
  };

  const findings = validateSchemas([note], [ruleset]);
  assert.ok(findings.some((f) => f.property === 'constructor' && /forbidden/i.test(f.message)));
  assert.ok(findings.some((f) => f.property === 'prototype' && /forbidden/i.test(f.message)));
  assert.ok(findings.some((f) => f.property === 'slug' && /max regex evaluation length/i.test(f.message)));
});

// --- Pro Dry-Run Bulk Repair & Rollback Tests ---

test('20. repair planner proposes unambiguous case-mismatch, missing .md, and moved-file link fixes', () => {
  const files = {
    'Index.md': [
      'Case mismatch: [[project plan#Goals|Plan]]',
      'Missing ext: [Guide](docs/Guide)',
      'Moved file: [[archive/Spec]]',
      'Truly missing: [[DoesNotExist]]',
    ].join('\n'),
    'projects/Project Plan.md': '# Goals\nBack [[Index]]',
    'docs/Guide.md': 'Back [[Index]]',
    'specs/Spec.md': 'Back [[Index]]',
  };

  const notes = Object.entries(files).map(([path, content]) => ({ path, content }));
  const report = auditVault({ notes });
  const plan = planBulkRepairs(report, files, { timestamp: '20261214T120000Z' });

  assert.equal(plan.dryRun, true);
  assert.equal(plan.filePlans.length, 1);
  assert.equal(plan.operations.length, 3);
  assert.equal(plan.skipped.length, 1);
  assert.equal(plan.rollbackManifest.fileName, 'vaultguard-rollback-20261214T120000Z.json');

  const updatedText = plan.filePlans[0].afterContent;
  assert.ok(updatedText.includes('[[Project Plan#Goals|Plan]]'));
  assert.ok(updatedText.includes('[Guide](docs/Guide.md)'));
  assert.ok(updatedText.includes('[[specs/Spec]]'));
  assert.ok(updatedText.includes('[[DoesNotExist]]'));
  assert.ok(plan.unifiedDiff.includes('--- a/Index.md'));
  assert.ok(plan.unifiedDiff.includes('+++ b/Index.md'));
});

test('21. repair planner skips ambiguous multi-candidate broken links safely', () => {
  const files = {
    'Index.md': 'Ambiguous moved link: [[old/Notes]]',
    'folderA/Notes.md': '[[Index]]',
    'folderB/Notes.md': '[[Index]]',
  };
  const notes = Object.entries(files).map(([path, content]) => ({ path, content }));
  const report = auditVault({ notes });
  const plan = planBulkRepairs(report, files);

  assert.equal(plan.filePlans.length, 0);
  assert.equal(plan.skipped.length, 1);
  assert.equal(plan.skipped[0].reason, 'ambiguous-candidates');
});

test('22. repair planner backfills missing frontmatter defaults and skips malformed frontmatter notes', () => {
  const files = {
    'blog/plain.md': '# Plain Post\nBody text.',
    'blog/existing.md': '---\ntitle: Existing\n---\nBody',
    'blog/broken.md': '---\ntitle: "unclosed\n---\nBody',
  };
  const schemas = [
    {
      id: 'blog',
      match: { folder: 'blog/' },
      properties: {
        status: { type: 'string', default: 'draft' },
        featured: { type: 'boolean', default: false },
      },
    },
  ];
  const notes = Object.entries(files).map(([path, content]) => ({ path, content }));
  const report = auditVault({ notes }, { schemas });
  const plan = planBulkRepairs(report, files, { schemas });

  assert.equal(plan.filePlans.length, 2);
  const plainPlan = plan.filePlans.find((p) => p.path === 'blog/plain.md');
  const existingPlan = plan.filePlans.find((p) => p.path === 'blog/existing.md');
  assert.ok(plainPlan.afterContent.startsWith('---\nfeatured: false\nstatus: draft\n---\n'));
  assert.ok(existingPlan.afterContent.includes('title: Existing\nfeatured: false\nstatus: draft\n---'));
  assert.ok(plan.skipped.some((s) => s.file === 'blog/broken.md' && s.reason === 'malformed-frontmatter'));
});

test('23. applyRepairPlan and applyRollback perform byte-exact reversible round-trip', () => {
  const files = {
    'Index.md': 'Fix [Doc](docs/Spec)\n',
    'docs/Spec.md': 'Back [[Index]]\n',
  };
  const notes = Object.entries(files).map(([path, content]) => ({ path, content }));
  const report = auditVault({ notes });
  const plan = planBulkRepairs(report, files, { timestamp: '20261214T130000Z' });

  const applied = applyRepairPlan(files, plan);
  assert.equal(applied.appliedCount, 1);
  assert.equal(applied.updatedFiles['Index.md'], 'Fix [Doc](docs/Spec.md)\n');

  // Re-audit confirms broken link is now fixed
  const postAudit = auditVault({
    notes: Object.entries(applied.updatedFiles).map(([path, content]) => ({ path, content })),
  });
  assert.equal(postAudit.summary.brokenLinks, 0);

  // Rollback restores byte-exact original content
  const rolledBack = applyRollback(applied.updatedFiles, applied.rollbackManifest);
  assert.equal(rolledBack.ok, true);
  assert.equal(rolledBack.restoredCount, 1);
  assert.equal(rolledBack.restoredFiles['Index.md'], files['Index.md']);
});

test('24. applyRollback refuses rollback if file diverged or manifest hash was tampered', () => {
  const files = {
    'Index.md': 'Fix [Doc](docs/Spec)\n',
    'docs/Spec.md': 'Back [[Index]]\n',
  };
  const notes = Object.entries(files).map(([path, content]) => ({ path, content }));
  const report = auditVault({ notes });
  const plan = planBulkRepairs(report, files);
  const applied = applyRepairPlan(files, plan);

  // Diverged file
  const modifiedAfter = { ...applied.updatedFiles, 'Index.md': 'User edited manually\n' };
  const divRes = applyRollback(modifiedAfter, applied.rollbackManifest);
  assert.equal(divRes.ok, false);
  assert.equal(divRes.errors[0].reason, 'after-hash-mismatch');

  // Corrupt manifest
  const corruptManifest = structuredClone(applied.rollbackManifest);
  corruptManifest.entries[0].beforeContent = 'Tampered content';
  const corruptRes = applyRollback(applied.updatedFiles, corruptManifest);
  assert.equal(corruptRes.ok, false);
  assert.equal(corruptRes.errors[0].reason, 'manifest-corrupt');
});

// --- Pro Exporter & CSV Formula-Injection Neutralization Tests ---

test('25. neutralizeCsvCell blocks direct =, +, -, @, tab, and CR formula payloads', () => {
  assert.equal(neutralizeCsvCell('=CMD|\' /C calc\'!A0'), `"'=CMD|' /C calc'!A0"`.replace(/"/g, '') === '' ? '' : "'=CMD|' /C calc'!A0");
  assert.ok(neutralizeCsvCell('=1+1').startsWith("'="));
  assert.ok(neutralizeCsvCell('+1+1').startsWith("'+"));
  assert.ok(neutralizeCsvCell('-1+1').startsWith("'-"));
  assert.ok(neutralizeCsvCell('@SUM(A1:A2)').startsWith("'@"));
  assert.ok(neutralizeCsvCell('\t=1+1').startsWith("'\t"));
  assert.equal(neutralizeCsvCell('\r=1+1'), "\"'\r'=1+1\"");
});

test('26. neutralizeCsvCell blocks formula payloads hidden after whitespace, BOM, zero-width, and newlines', () => {
  assert.ok(neutralizeCsvCell('   =HYPERLINK("http://evil")').startsWith(`"'   =`));
  assert.ok(neutralizeCsvCell('\uFEFF=1+1').startsWith("'\uFEFF="));
  assert.ok(neutralizeCsvCell('\u200B+CMD()').startsWith("'\u200B+"));
  const multiline = neutralizeCsvCell('safe line\n=EVIL()');
  assert.ok(multiline.includes("\n'=EVIL()"));
  assert.ok(multiline.startsWith('"') && multiline.endsWith('"'));
});

test('27. exportCsv outputs valid RFC-4180 CRLF CSV with neutralized formula cells', () => {
  const report = {
    summary: { score: 80 },
    findings: [
      {
        severity: 'error',
        type: 'broken-link',
        file: '=evil.md',
        line: 4,
        target: '+SUM(1,2)',
        message: 'Broken "quoted", link\n-exec()',
      },
    ],
  };
  const csv = exportCsv(report);
  const lines = csv.trimEnd().split('\r\n');
  assert.equal(lines[0], 'severity,type,file,line,target,message');
  assert.ok(csv.includes("'=evil.md"));
  assert.ok(csv.includes(`"'+SUM(1,2)"`));
  assert.ok(csv.includes('""quoted""'));
  assert.ok(csv.includes("\n'-exec()"));
});

test('28. exportMarkdown produces structured health report and escapes table pipes', () => {
  const report = auditVault({
    notes: [
      { path: 'Home.md', content: '[[Missing|Alias]]' },
    ],
  });
  const md = exportMarkdown(report);
  assert.ok(md.includes('# VaultGuard Audit Report'));
  assert.ok(md.includes('Vault Health Score:'));
  assert.ok(md.includes('\\|Alias'));
});

test('29. exportJson produces clean deterministic JSON without AST bloat', () => {
  const report = auditVault({
    notes: [{ path: 'A.md', content: '[[Missing]]' }],
  });
  const jsonText = exportJson(report);
  const parsed = JSON.parse(jsonText);
  assert.equal(parsed.version, '1.0.0');
  assert.equal(parsed.summary.brokenLinks, 1);
  assert.equal(parsed.parsedNotes, undefined);
  assert.equal(parsed.findings.length, 2); // broken-link + orphan-note
});

test('30. auditor handles empty vault cleanly with score 100 and zero findings', () => {
  const report = auditVault({ notes: [], attachments: [] });
  assert.equal(report.summary.score, 100);
  assert.equal(report.summary.totalNotes, 0);
  assert.equal(report.findings.length, 0);
});

test('31. parseFrontmatter accepts valid Obsidian YAML keys with spaces and Unicode (F-06)', () => {
  const fm = parseFrontmatter('---\nDue date: 2026-12-14\n标题: 你好\nالاسم: Vault\n---\n');
  assert.deepEqual(fm.errors, []);
  assert.equal(fm.data['Due date'], '2026-12-14');
  assert.equal(fm.data['标题'], '你好');
  assert.equal(fm.data['الاسم'], 'Vault');
});

test('32. parseFrontmatter accepts block scalars and multi-line flow sequences/mappings (F-07)', () => {
  const fm = parseFrontmatter('---\ndescription: |\n  line 1\n  line 2\nsummary: >-\n  folded text\ntags: [a,\n  b]\nmeta: {k: 1,\n  v: 2}\n---\n');
  assert.deepEqual(fm.errors, []);
  assert.equal(fm.data.description, 'line 1\nline 2');
  assert.equal(fm.data.summary, 'folded text');
  assert.deepEqual(fm.data.tags, ['a', 'b']);
  assert.equal(fm.data.meta.v, 2);
});

test('33. ignorePatterns hides findings for ignored files while keeping them resolvable as targets (F-08)', () => {
  const r = auditVault({ notes: [{ path: 'a.md', content: '[[Template A]]\n' }, { path: 'templates/Template A.md', content: '[[BrokenInTemplate]]\n' }] }, { ignorePatterns: ['templates/**'] });
  assert.equal(r.summary.brokenLinks, 0);
  assert.equal(r.summary.totalNotes, 1);
});

test('34. nested heading links and headings with inline code resolve cleanly (F-09, F-25)', () => {
  const r = auditVault({ notes: [{ path: 'T.md', content: '# Parent\n## Child\n## Use `npm run build` now\n' }, { path: 'S.md', content: '[[T#Parent#Child]] [[T#Use npm run build now]]\n' }] });
  assert.equal(r.summary.brokenAnchors, 0);
});

test('35. wikilinks in frontmatter properties count as inbound links (F-10)', () => {
  const r = auditVault({ notes: [{ path: 'a.md', content: '---\nrelated: "[[b]]"\n---\nbody\n' }, { path: 'b.md', content: 'text\n' }] });
  assert.deepEqual(r.findings.filter((f) => f.type === 'orphan-note').map((f) => f.file), ['a.md']);
});

test('36. repair preserves CRLF, handles BOM frontmatter, and replaces empty YAML keys in place (F-11, F-12, F-13)', () => {
  const crlfFiles = { 'a.md': 'one\r\n[[note2]]\r\nthree\r\n', 'Sub/Note2.md': 'x\n' };
  const crlfPlan = planBulkRepairs(auditVault({ notes: Object.entries(crlfFiles).map(([path, content]) => ({ path, content })) }), crlfFiles, {});
  assert.ok(!/(^|[^\r])\n/.test(crlfPlan.filePlans[0].afterContent));

  const bomFiles = { 'a.md': '\uFEFF---\ntitle:\nother: 1\n---\nbody\n' };
  const schemas = [{ id: 's', match: {}, properties: { title: { type: 'string', default: 'Untitled' }, status: { type: 'string', default: 'draft' } } }];
  const bomPlan = planBulkRepairs(auditVault({ notes: [{ path: 'a.md', content: bomFiles['a.md'] }] }, { schemas }), bomFiles, { schemas });
  const after = bomPlan.filePlans[0].afterContent;
  assert.equal((after.match(/^---$/gm) || []).length, 2);
  assert.deepEqual(parseFrontmatter(after).errors, []);
  assert.equal(parseFrontmatter(after).data.title, 'Untitled');
  assert.equal(parseFrontmatter(after).data.status, 'draft');
});

test('37. repair keeps table escaped pipe, wraps spaced anchors, and preserves link titles (F-14, F-15, N-28)', () => {
  const files = {
    'a.md': '| [[note2\\|Shown]] |\n[x](note2.md#My%20Heading "My Title")\n',
    'Sub/Note2.md': '# My Heading\n',
  };
  const plan = planBulkRepairs(auditVault({ notes: Object.entries(files).map(([path, content]) => ({ path, content })) }), files, {});
  const out = plan.filePlans[0].afterContent;
  assert.match(out, /\[\[Note2\\\|Shown\]\]/);
  assert.match(out, /\[x\]\(<Sub\/Note2\.md#My Heading> "My Title"\)/);
});

test('38. stripCodeRegions strips Obsidian %%comments%% and 4-space indented fences (N-28)', () => {
  const md = '[[Live]]\n%% [[InComment]] %%\n- item\n    ```js\n    [[InNestedFence]]\n    ```\n';
  assert.deepEqual(parseNote('c.md', md).links.map((l) => l.target), ['Live']);
});

test('39. compileSafeRegex blocks quantified alternation backtracking (F-18)', () => {
  assert.equal(compileSafeRegex('^(a|aa)+$').ok, false);
  assert.equal(compileSafeRegex('^(foo|bar)*$').ok, false);
});

test('40. single-candidate case mismatch is info severity and Markdown export escapes wikilinks (F-04, F-05)', () => {
  const r = auditVault({ notes: [{ path: 'a.md', content: '[[note]] [[Missing]]\n' }, { path: 'Note.md', content: 'x\n' }] });
  const caseFinding = r.findings.find((f) => f.detail === 'case-mismatch');
  assert.equal(caseFinding.severity, 'info');
  const md = exportMarkdown(r);
  assert.ok(md.includes('\\[\\[Missing\\]\\]'));
});
