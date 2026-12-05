import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { Vault, vaultFile } from '../src/vault/store.ts';
import { canonicalJson, deriveKeys, hmac, loadMasterKey } from '../src/vault/crypto.ts';
import { hostMatches, parseHostPattern } from '../src/vault/hosts.ts';
import { makePlaceholder, PLACEHOLDER_RE } from '../src/vault/placeholder.ts';
import { fakeOpenAiKey, tempDir } from './helpers.ts';

function freshVault(): { home: string; vault: Vault } {
  const home = path.join(tempDir('vault'), 'home');
  delete process.env.KEYLESS_AGENT_MASTER_KEY;
  return { home, vault: Vault.init(home) };
}

test('values are encrypted at rest and come back intact', () => {
  const { home, vault } = freshVault();
  const value = fakeOpenAiKey();
  vault.setSecret({ name: 'OPENAI_API_KEY', value, hosts: ['api.openai.com'] });
  const raw = fs.readFileSync(vaultFile(home), 'utf8');
  assert.ok(!raw.includes(value), 'the value is not in the vault file');
  assert.equal(Vault.open(home).openSecrets()[0]?.value, value);
  assert.equal(fs.statSync(vaultFile(home)).mode & 0o777, 0o600);
  assert.equal(fs.statSync(path.join(home, 'master.key')).mode & 0o777, 0o600);
  assert.equal(fs.statSync(home).mode & 0o777, 0o700);
});

test('editing the hosts in the file is refused (MAC), and so is a forged MAC (AAD binds the scope)', () => {
  const { home, vault } = freshVault();
  vault.setSecret({ name: 'K', value: fakeOpenAiKey(), hosts: ['api.example.com'] });
  const file = vaultFile(home);
  const data = JSON.parse(fs.readFileSync(file, 'utf8'));
  data.secrets[0].hosts = ['evil.example.net'];
  fs.writeFileSync(file, JSON.stringify(data));
  assert.throws(() => Vault.open(home), /integrity check/);
  // Even with a valid MAC (someone holding the key), the value no longer decrypts under the widened scope.
  const keys = deriveKeys(loadMasterKey(home));
  delete data.mac;
  data.mac = hmac(keys.mac, canonicalJson({ format: data.format, secrets: data.secrets, agents: data.agents }));
  fs.writeFileSync(file, JSON.stringify(data));
  assert.throws(() => Vault.open(home).openSecrets(), /failed to decrypt/);
});

test('rotation keeps the placeholder; names and hosts are validated', () => {
  const { vault } = freshVault();
  const a = vault.setSecret({ name: 'GH_TOKEN', value: 'first-value-abcdef1234', hosts: ['api.github.com'] });
  assert.throws(() => vault.setSecret({ name: 'GH_TOKEN', value: 'x'.repeat(20), hosts: ['api.github.com'] }), /--replace/);
  const b = vault.setSecret({ name: 'GH_TOKEN', value: 'second-value-abcdef1234', hosts: ['api.github.com'], replace: true });
  assert.equal(a.placeholder, b.placeholder);
  assert.throws(() => vault.setSecret({ name: 'lower', value: 'v'.repeat(20), hosts: ['a.com'] }), /secret name/);
  assert.throws(() => vault.setSecret({ name: 'X', value: 'v'.repeat(20), hosts: ['*'] }), /not a valid host|too broad/);
  assert.throws(() => vault.setSecret({ name: 'X', value: 'v'.repeat(20), hosts: ['https://a.com/x'] }), /not a URL/);
  assert.throws(() => vault.setSecret({ name: 'X', value: 'v'.repeat(20), hosts: [] }), /--host/);
});

test('agents only see the secrets they are allowed', () => {
  const { vault } = freshVault();
  vault.setSecret({ name: 'A', value: 'value-a-123456789', hosts: ['a.com'] });
  vault.setSecret({ name: 'B', value: 'value-b-123456789', hosts: ['b.com'] });
  vault.setAgent('codex', ['B']);
  assert.deepEqual(vault.allowedFor('codex'), ['B']);
  assert.deepEqual(vault.allowedFor('default'), ['A', 'B']);
  assert.throws(() => vault.allowedFor('nobody'), /no agent/);
});

test('a key file readable by others is refused', () => {
  const { home } = freshVault();
  fs.chmodSync(path.join(home, 'master.key'), 0o644);
  assert.throws(() => Vault.open(home), /readable by other users/);
});

test('host patterns: exact, wildcard, port, IP', () => {
  const exact = parseHostPattern('API.Example.com');
  assert.ok(hostMatches(exact, 'api.example.com', 443));
  assert.ok(!hostMatches(exact, 'api.example.com', 8443));
  assert.ok(!hostMatches(exact, 'evil-api.example.com', 443));
  const wild = parseHostPattern('*.example.com');
  assert.ok(hostMatches(wild, 'a.b.example.com', 443));
  assert.ok(!hostMatches(wild, 'example.com', 443));
  assert.ok(!hostMatches(wild, 'badexample.com', 443));
  assert.ok(hostMatches(parseHostPattern('localhost:8443'), 'localhost', 8443));
  assert.ok(hostMatches(parseHostPattern('10.0.0.5'), '10.0.0.5', 443));
  assert.throws(() => parseHostPattern('*.com'));
  assert.throws(() => parseHostPattern('a.*.com'));
});

test('placeholders keep the public prefix and are recognisable', () => {
  const ph = makePlaceholder('OPENAI_API_KEY', fakeOpenAiKey());
  assert.match(ph, /^sk-proj-keyless_openai_api_key_[a-z2-7]{20}$/);
  assert.ok(new RegExp(PLACEHOLDER_RE.source).test(ph));
  assert.match(makePlaceholder('X', 'no-known-prefix-value'), /^keyless_x_/);
});

test('a wildcard over a public suffix or shared hosting domain is refused; one over your own domain is kept', () => {
  for (const h of ['*.co.uk', '*.supabase.co', '*.github.io', '*.vercel.app', '*.amazonaws.com', '*.com']) assert.throws(() => parseHostPattern(h), /public suffix|too broad/, h);
  assert.equal(parseHostPattern('*.example.com').wildcard, true);
  assert.equal(parseHostPattern('*.myproject.supabase.co').wildcard, true);
});
