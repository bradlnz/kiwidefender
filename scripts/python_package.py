#!/usr/bin/env python3
"""Build, audit, and clean-install the private Python wheel. Never publishes."""
import email
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import venv
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SDK = ROOT / 'sdks/python'
OUT = Path(sys.argv[1]).resolve() if len(sys.argv)>1 else ROOT / 'dist/python-sdk'
FILES = ['pyproject.toml','MANIFEST.in','README.md','LICENSE',
         'src/kiwidefender/__init__.py','src/kiwidefender/_policy.py',
         'src/kiwidefender/core.py','src/kiwidefender/middleware.py','src/kiwidefender/py.typed']
OUT.mkdir(parents=True,exist_ok=True)
ENV={**os.environ, 'SOURCE_DATE_EPOCH':'1788652800','PYTHONNOUSERSITE':'1'}
ENV.pop('PYTHONPATH',None)


def run(command, cwd, name):
    result=subprocess.run(command,cwd=cwd,env=ENV,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=120)
    (OUT/name).write_text(result.stdout)
    if result.returncode:
        print(result.stdout);raise RuntimeError(f'{name} failed')


with tempfile.TemporaryDirectory(prefix='kdf-python-package-') as temp:
    tmp=Path(temp);source=tmp/'source';source.mkdir()
    for name in FILES:
        path=source/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes((SDK/name).read_bytes());os.utime(path,(1788652800,1788652800))
    # Unlisted canaries must never make it into the wheel/source distribution.
    (source/'.env').write_text('PACKAGING_CANARY_NOT_A_SECRET')
    (source/'tests').mkdir();(source/'tests/private.token').write_text('PACKAGING_CANARY_NOT_A_SECRET')
    run([sys.executable,'-c','from setuptools import build_meta; build_meta.build_sdist("dist")'],source,'build-source.log')
    sdist=next((source/'dist').glob('*.tar.gz'));shutil.copy2(sdist,OUT/sdist.name)
    with tarfile.open(sdist) as archive:
        for member in archive.getmembers():
            path=Path(member.name)
            if path.is_absolute() or '..' in path.parts or (not member.isdir() and not member.isfile()):raise AssertionError('unsafe sdist entry')
            if member.isfile() and b'PACKAGING_CANARY' in archive.extractfile(member).read():raise AssertionError('canary leaked')
        archive.extractall(tmp/'unpacked',filter='data')
    rebuilt=next((tmp/'unpacked').iterdir())
    for name in FILES:assert (rebuilt/name).read_bytes()==(SDK/name).read_bytes(),name
    run([sys.executable,'-c','from setuptools import build_meta; build_meta.build_wheel("dist")'],rebuilt,'build-wheel.log')
    wheel=next((rebuilt/'dist').glob('*.whl'));shutil.copy2(wheel,OUT/wheel.name)
    run([sys.executable,'-c','from setuptools import build_meta; build_meta.build_wheel("dist2")'],rebuilt,'rebuild-wheel.log')
    assert wheel.read_bytes()==next((rebuilt/'dist2').glob('*.whl')).read_bytes(),'wheel not reproducible'
    with zipfile.ZipFile(wheel) as archive:
        names=archive.namelist()
        expected={name.removeprefix('src/') for name in FILES if name.startswith('src/')}
        assert {n for n in names if n.startswith('kiwidefender/')}==expected
        for name in expected:assert archive.read(name)==(SDK/'src'/name).read_bytes(),name
        for name in names:
            assert name in expected or (name.startswith('kiwidefender-0.1.0a1.dist-info/') and Path(name).name in {'METADATA','WHEEL','RECORD','top_level.txt','LICENSE'}),name
            assert b'PACKAGING_CANARY' not in archive.read(name)
        metadata=email.message_from_bytes(archive.read('kiwidefender-0.1.0a1.dist-info/METADATA'))
        assert metadata['Name']=='kiwidefender' and metadata['Version']=='0.1.0a1'
        assert not metadata.get_all('Requires-Dist')
        assert 'Private :: Do Not Upload' in metadata.get_all('Classifier')
    envdir=tmp/'consumer';venv.EnvBuilder(with_pip=True).create(envdir)
    py=envdir/('Scripts/python.exe' if os.name=='nt' else 'bin/python')
    run([str(py),'-m','pip','--disable-pip-version-check','install','--no-index','--no-deps',str(wheel)],tmp,'install.log')
    tests=tmp/'tests';shutil.copytree(SDK/'tests',tests)
    ENV['KIWIDEFENDER_FIXTURES']=str(ROOT/'testdata/protection')
    run([str(py),'-I','-m','unittest','discover','-s',str(tests),'-v'],tmp,'installed-tests.log')
    run([str(py),'-I','-c','import kiwidefender,sys; from pathlib import Path; assert Path(kiwidefender.__file__).is_relative_to(Path(sys.prefix)); print(kiwidefender.__version__)'],tmp,'consumer.log')
    (OUT/'manifest.json').write_text(json.dumps({'wheel':wheel.name,'sdist':sdist.name,'wheel_files':names,'runtime_dependencies':[],'source_files':{n:hashlib.sha256((SDK/n).read_bytes()).hexdigest() for n in FILES}},indent=2)+'\n')
files=sorted([*OUT.glob('*.whl'),*OUT.glob('*.tar.gz')])
(OUT/'SHA256SUMS').write_text(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n' for p in files))
print('PASS: private sdist, reproducible wheel, byte audit, offline clean install and installed-package regressions')
