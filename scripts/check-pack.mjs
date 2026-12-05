// Checks the file list of `npm pack --dry-run --json`: only the built code, the agent
// skill and the stock files ship. Tests, sources, docs, scripts and anything that looks
// like a secret or a fixture must not.
//   npm pack --dry-run --json > pack.json && node scripts/check-pack.mjs pack.json
import fs from 'node:fs';

const [file] = process.argv.slice(2);
const pack = JSON.parse(fs.readFileSync(file, 'utf8'));
const files = (Array.isArray(pack) ? pack[0] : pack).files.map((f) => f.path);
const allowed = [/^dist\/.+\.(js|d\.ts)$/, /^skill\/keyless-agent\/SKILL\.md$/, /^(package\.json|README\.md|LICENSE|NOTICE|CHANGELOG\.md)$/];
const bad = files.filter((f) => !allowed.some((re) => re.test(f)));
const missing = ['LICENSE', 'NOTICE', 'package.json', 'dist/cli.js', 'dist/index.js', 'dist/index.d.ts', 'skill/keyless-agent/SKILL.md'].filter((f) => !files.includes(f));
const cli = fs.existsSync('dist/cli.js') ? fs.readFileSync('dist/cli.js', 'utf8') : '';
if (bad.length) console.error(`files that should not ship:\n  ${bad.join('\n  ')}`);
if (missing.length) console.error(`files that must ship and do not:\n  ${missing.join('\n  ')}`);
if (cli && !cli.startsWith('#!/usr/bin/env node\n')) console.error('dist/cli.js does not start with the node shebang');
if (bad.length || missing.length || (cli && !cli.startsWith('#!/usr/bin/env node\n'))) process.exit(1);
console.log(`npm pack: ${files.length} files, all expected`);
