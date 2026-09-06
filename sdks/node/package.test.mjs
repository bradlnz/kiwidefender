import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {readFileSync} from 'node:fs';
import {Defender, DeniedError} from '@kiwidefender/node';
import * as legacy from './index.mjs';
const require = createRequire(import.meta.url);
const cjs = require('@kiwidefender/node');

test('ESM, CommonJS and existing source imports share class identities', () => {
  assert.equal(cjs.Defender, Defender);
  assert.equal(cjs.DeniedError, DeniedError);
  assert.equal(legacy.Defender, Defender);
  assert(new Defender('test') instanceof cjs.Defender);
  const result = new Defender('test').decide({});
  const error = new DeniedError(result);
  assert(error instanceof cjs.DeniedError);
});
test('package exposes only supported public entry points', async () => {
  for (const name of ['policy-json.cjs', 'index.cjs', 'package.json', 'test.mjs']) {
    assert.throws(() => require('@kiwidefender/node/' + name), {code: 'ERR_PACKAGE_PATH_NOT_EXPORTED'});
    await assert.rejects(import('@kiwidefender/node/' + name), {code: 'ERR_PACKAGE_PATH_NOT_EXPORTED'});
  }
});
test('installation cannot publish or run lifecycle hooks', () => {
  const p = JSON.parse(readFileSync(new URL('./package.json', import.meta.url)));
  assert.equal(p.private, true);
  assert.equal(p.publishConfig.access, 'restricted');
  assert.equal(p.publishConfig.tag, 'preview');
  assert.equal(p.license, 'UNLICENSED');
  for (const key of ['dependencies', 'optionalDependencies', 'peerDependencies']) {
    assert.equal(Object.keys(p[key] || {}).length, 0);
  }
  for (const name of ['preinstall','install','postinstall','prepare','prepack','postpack','prepublishOnly']) {
    assert.equal(p.scripts[name], undefined);
  }
});
test('loading package without a policy cannot run a protected callback', () => {
  let calls = 0;
  for (const SDK of [Defender, cjs.Defender]) {
    const e = new SDK('test-app');
    assert.throws(() => e.guard({}, () => calls++), error =>
      error instanceof DeniedError && error.decision.reason === 'policy_unavailable');
  }
  assert.equal(calls, 0);
});
