// The files other tools read to install keyless-agent from this repository: the Claude Code
// plugin and marketplace manifests, and the pre-commit framework's hook list. None of them
// ships in the npm package, so nothing else would notice when one drifts from package.json.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const root = path.join(import.meta.dirname, '..');
const json = (rel: string) => JSON.parse(fs.readFileSync(path.join(root, rel), 'utf8'));

test('Claude Code plugin: version follows package.json, and the skill folder it names exists', () => {
  const pkg = json('package.json');
  const plugin = json('.claude-plugin/plugin.json');
  const market = json('.claude-plugin/marketplace.json');
  // Claude Code keeps users on the plugin's version until it changes, so a release that
  // left it behind would never reach plugin users.
  assert.equal(plugin.version, pkg.version);
  assert.equal(plugin.name, pkg.name);
  // The install id is <entry name>@<marketplace>; the skill prefix is the manifest name.
  // Docs: keep the two names the same, or installs by the manifest name fail.
  assert.deepEqual(market.plugins.map((p: { name: string }) => p.name), [plugin.name]);
  assert.equal(market.plugins[0].source, './');
  for (const dir of plugin.skills) {
    assert.ok(fs.existsSync(path.join(root, dir, pkg.name, 'SKILL.md')), `${dir}/${pkg.name}/SKILL.md`);
  }
});

test('pre-commit hook list: runs the precommit command once per commit, without file names', () => {
  const text = fs.readFileSync(path.join(root, '.pre-commit-hooks.yaml'), 'utf8');
  // `keyless-agent precommit` reads the staged files from the index itself; file names
  // passed by pre-commit would be ignored, and a commit with no matching file must still run.
  // The npx pin must be the package version, or a user's pre-commit `rev` would run another
  // release's code (or a version that was never published).
  const pkg = json('package.json');
  for (const line of ['- id: keyless-agent', `entry: npx --yes ${pkg.name}@${pkg.version} precommit`, 'language: system', 'pass_filenames: false', 'always_run: true']) {
    assert.ok(text.split('\n').some((l) => l.trim() === line), line);
  }
});
