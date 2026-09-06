#!/usr/bin/env node
/** Validate the actual npm archive in a clean consumer, outside this repository.
 * Default is offline. Optional test tooling is provisioned separately by CI.
 * Never publishes a package or reads application/provider credentials.
 */
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {basename, dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const source = join(root, 'sdks/node');
const output = resolve(process.env.KIWIDEFENDER_NPM_OUTPUT || join(root, 'dist/npm'));
const tools = process.env.KIWIDEFENDER_NPM_TEST_TOOLS;
const compiler = process.env.KIWIDEFENDER_TSC || 'tsc';
const expected = ['LICENSE','README.md','index.cjs','index.d.cts','index.d.mts','index.mjs','package.json','policy-json.cjs'].sort();
const sha256 = file => createHash('sha256').update(readFileSync(file)).digest('hex');
const temp = mkdtempSync(join(tmpdir(), 'kiwidefender-npm-'));
const evidence = {};
function run(command, args, cwd, key) {
  const stdout = execFileSync(command, args, {
    cwd, encoding: 'utf8', timeout: 90_000, maxBuffer: 8 * 1024 * 1024,
    env: {...process.env, NO_COLOR:'1', npm_config_update_notifier:'false'}
  });
  if (key) evidence[key] = stdout;
  return stdout;
}
try {
  const staging = join(temp, 'package');
  cpSync(source, staging, {recursive:true, filter:path => !path.split(/[\\/]/).includes('node_modules')});
  // Harmless canaries verify that an accidental extra file cannot enter the archive.
  writeFileSync(join(staging,'.env'), 'DO_NOT_PACKAGE=inert-packaging-canary\n');
  writeFileSync(join(staging,'internal-notes.json'), '{"fixture":"never-package"}\n');
  writeFileSync(join(staging,'old-package.tgz'), 'inert-packaging-canary');
  const manifest = JSON.parse(readFileSync(join(staging,'package.json')));
  assert.equal(manifest.name, '@kiwidefender/node');
  assert.equal(manifest.private, true, 'publication protection was removed');
  assert.equal(manifest.publishConfig.access, 'restricted');
  assert.equal(manifest.license, 'UNLICENSED');
  for (const field of ['dependencies','optionalDependencies','peerDependencies']) {
    assert.deepEqual(Object.keys(manifest[field] || {}), [], `${field} must remain empty in this package`);
  }
  for (const hook of ['preinstall','install','postinstall','prepare','prepack','postpack']) {
    assert.equal(manifest.scripts?.[hook], undefined, `unexpected lifecycle hook ${hook}`);
  }
  const archives = [];
  let metadata;
  for (const attempt of ['one','two']) {
    const dest = join(temp,attempt); mkdirSync(dest);
    const packed = JSON.parse(run('npm',['pack','--json','--ignore-scripts','--offline','--pack-destination',dest],staging));
    assert.equal(packed.length,1);
    const info = packed[0];
    assert.deepEqual(info.files.map(file=>file.path).sort(), expected, 'unexpected packed content');
    assert.equal(info.name, manifest.name); assert.equal(info.version, manifest.version);
    assert.equal(info.bundled?.length || 0,0);
    assert(info.unpackedSize < 128 * 1024, 'package grew beyond its reviewed size budget');
    assert.equal(basename(info.filename), info.filename);
    metadata = info; archives.push(join(dest,info.filename));
  }
  assert.equal(sha256(archives[0]), sha256(archives[1]), 'npm pack is not reproducible');
  const app = join(temp,'consumer'); mkdirSync(app);
  writeFileSync(join(app,'package.json'), JSON.stringify({name:'private-package-smoke',private:true,type:'module'}));
  run('npm',['install','--offline','--ignore-scripts','--no-audit','--no-fund','--package-lock=false','--save-exact',archives[0]],app,'install.txt');
  const installed = join(app,'node_modules/@kiwidefender/node');
  // npm pack/install must not transform source, add unreviewed files or omit imports.
  for (const file of expected) assert.equal(sha256(join(installed,file)),sha256(join(source,file)), `installed bytes differ: ${file}`);
  for (const name of ['conformance.json','policy-json.json']) copyFileSync(join(root,'testdata/protection',name),join(app,name));
  for (const name of ['consumer.test.mjs','consumer-types.mts','consumer-types.cts']) copyFileSync(join(source,'integration',name),join(app,name));
  run(process.execPath,['--test','consumer.test.mjs'],app,'installed-tests.tap');
  const typeArgs = ['--strict','--noEmit','--target','ES2022','--module','NodeNext','--moduleResolution','NodeNext','--lib','ES2022','consumer-types.mts','consumer-types.cts'];
  const compilerVersion = run(compiler,['--version'],app).trim();
  run(compiler,typeArgs,app,'types.txt');
  run(compiler,typeArgs.map(value => value === 'NodeNext' ? 'Node16' : value),app,'types-node16.txt');
  let express = 'not_run';
  if (tools) {
    // Tools exist only in this isolated CI consumer, never in the SDK tarball.
    const modules = join(resolve(tools),'node_modules');
    for (const entry of ['express','@types']) {
      assert(existsSync(join(modules,entry)), `missing test dependency ${entry}`);
      symlinkSync(join(modules,entry),join(app,'node_modules',entry),'dir');
    }
    for (const name of ['express.test.mjs','express-types.mts']) copyFileSync(join(source,'integration',name),join(app,name));
    run(process.execPath,['--test','express.test.mjs'],app,'express-tests.tap');
    run(compiler,[...typeArgs,'express-types.mts'],app,'express-types.txt');
    express = JSON.parse(readFileSync(join(modules,'express/package.json'))).version;
    if (existsSync(join(tools,'package-lock.json'))) evidence['test-tools-lock.json'] = readFileSync(join(tools,'package-lock.json'),'utf8');
  }
  mkdirSync(output,{recursive:true});
  const artifact = join(output,metadata.filename);
  copyFileSync(archives[0],artifact);
  const digest = sha256(artifact);
  writeFileSync(join(output,'SHA256SUMS'),`${digest}  ${metadata.filename}\n`);
  writeFileSync(join(output,'npm-pack.json'),JSON.stringify(metadata,null,2)+'\n');
  const report = {
    name:manifest.name,version:manifest.version,node:process.version,
    npm:run('npm',['--version'],app).trim(),typescript:compilerVersion,
    express,registryPublished:false,private:true,installHooks:false,runtimeDependencies:0,
    archive:metadata.filename,sha256:digest,bytes:metadata.size,unpackedBytes:metadata.unpackedSize,
    files:expected,reproducible:true,offlineInstall:true,installedBytesVerified:true,
    installedConformance:'passed',typeChecks:'passed',
    expressTests:tools?'passed':'not_run',
    fileSHA256:Object.fromEntries(expected.map(file=>[file,sha256(join(source,file))]))
  };
  writeFileSync(join(output,'validation.json'),JSON.stringify(report,null,2)+'\n');
  for (const [name,body] of Object.entries(evidence)) writeFileSync(join(output,name),body);
  console.log(JSON.stringify(report,null,2));
} finally {
  rmSync(temp,{recursive:true,force:true});
}
