"""Signed read-only live source baseline observations, never release permission."""
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import subprocess
import time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .development import _directory, _git
from .release_attestations import canonical
from .reasoning import _no_duplicate_keys

VERSION='live-software-baseline-v1'
SERVICE='chosenbbh-staging-api-1'
FIELDS={'version','service','container_id','image','source_manifest',
        'source_manifest_sha256','issued_at','expires_at'}
FIXED={'requirements-backend.txt','LICENSE.md'}


def runtime_path(name):
    return type(name) is str and (name in FIXED or
        re.fullmatch(r'chosenbbh/[a-z_][a-z_0-9]*\.py',name) is not None)


def validate_manifest(value):
    if (type(value) is not dict or set(value)!={'format','revision','files'}
            or type(value['format']) is not int or value['format']!=1
            or type(value['revision']) is not str or not re.fullmatch('[0-9a-f]{40}',value['revision'])
            or type(value['files']) is not dict or not 3<=len(value['files'])<=1024
            or not FIXED.issubset(value['files']) or 'chosenbbh/server.py' not in value['files']
            or any(not runtime_path(name) or type(digest) is not str
                or not re.fullmatch('[0-9a-f]{64}',digest) for name,digest in value['files'].items())):
        raise ValueError('Exact committed backend source manifest required')
    return value


def _command(*args):
    executable=Path('/usr/bin/docker')
    if platform.system()!='Linux' or os.geteuid()!=0 or executable.resolve()!=executable:
        raise ValueError('Protected root-side Docker observer required')
    for path in (executable,*executable.parents):
        info=path.stat()
        if info.st_uid!=0 or info.st_mode&0o022:
            raise ValueError('Protected Docker tooling required')
    if not stat.S_ISREG(executable.stat().st_mode):raise ValueError('Regular Docker executable required')
    socket=Path('/run/docker.sock');info=socket.stat()
    if socket.resolve()!=socket or info.st_uid!=0 or not stat.S_ISSOCK(info.st_mode):
        raise ValueError('Root-owned local Docker socket required')
    result=subprocess.run([str(executable),'--host=unix:///run/docker.sock',*args],
        env={'PATH':'/usr/bin:/bin'},capture_output=True,timeout=30)
    if result.returncode or len(result.stdout)>1048576:
        raise ValueError('Live baseline observation unavailable')
    return result.stdout


def _inspect():
    template='{"id":{{json .Id}},"image":{{json .Image}},"running":{{json .State.Running}},"readonly":{{json .HostConfig.ReadonlyRootfs}},"mounts":{{json .Mounts}}}'
    value=json.loads(_command('inspect','--format',template,SERVICE),object_pairs_hook=_no_duplicate_keys)
    if (type(value) is not dict or set(value)!={'id','image','running','readonly','mounts'}
            or type(value['id']) is not str or not re.fullmatch('[0-9a-f]{64}',value['id'])
            or type(value['image']) is not str or not re.fullmatch('sha256:[0-9a-f]{64}',value['image'])
            or value['running'] is not True or value['readonly'] is not True
            or type(value['mounts']) is not list):
        raise ValueError('Running immutable source container required')
    for mount in value['mounts']:
        destination=PurePosixPath(mount['Destination'])
        if not destination.is_absolute() or destination==PurePosixPath('/app') or (
                PurePosixPath('/app') in destination.parents or destination in PurePosixPath('/app').parents):
            raise ValueError('Mounted application source cannot establish a baseline')
    return value


PROBE='''import hashlib,json
from pathlib import Path
root=Path('/app');path=root/'release-manifest.json'
assert path.resolve()==path and path.is_file()
raw=path.read_bytes();assert len(raw)<=131072
def unique(pairs):
 result={}
 for key,value in pairs:
  assert key not in result
  result[key]=value
 return result
manifest=json.loads(raw,object_pairs_hook=unique)
assert type(manifest['files']) is dict and len(manifest['files'])<=1024
package=root/'chosenbbh';assert package.resolve()==package and package.is_dir()
expected={Path(name).name for name in manifest['files'] if name.startswith('chosenbbh/')}
assert {p.name for p in package.iterdir()}==expected
total=0
for name,digest in manifest['files'].items():
 assert type(name) is str and not Path(name).is_absolute() and '..' not in Path(name).parts
 p=root/name;assert p.resolve()==p and p.is_file()
 data=p.read_bytes();total+=len(data)
 assert len(data)<=8388608 and total<=67108864
 assert hashlib.sha256(data).hexdigest()==digest
print(json.dumps(manifest,sort_keys=True,separators=(',',':')))
'''


def observe(image,signing_key):
    if type(image) is not str or not re.fullmatch('sha256:[0-9a-f]{64}',image):
        raise ValueError('Exact expected live image required')
    before=_inspect()
    if before['image']!=image:raise ValueError('Live image differs from operator pin')
    manifest=validate_manifest(json.loads(_command('exec',before['id'],'python','-I','-B','-c',PROBE),
        object_pairs_hook=_no_duplicate_keys))
    after=_inspect()
    if after!=before:raise ValueError('Live container changed during baseline observation')
    now=int(time.time())
    payload={'version':VERSION,'service':SERVICE,'container_id':before['id'],
        'image':image,'source_manifest':manifest,
        'source_manifest_sha256':hashlib.sha256(canonical(manifest)).hexdigest(),
        'issued_at':now,'expires_at':now+300}
    document={'payload':payload,'signature':base64.b64encode(signing_key.sign(canonical(payload))).decode()}
    if len(canonical(document))>65536:raise ValueError('Bounded signed baseline document required')
    return document


def verify(document,public_key,*,image,revision,now):
    raw=canonical(document)
    if len(raw)>65536:raise ValueError('Bounded signed baseline document required')
    document=json.loads(raw)
    if type(document) is not dict or set(document)!={'payload','signature'}:
        raise ValueError('Exact signed baseline observation required')
    p=document['payload']
    if (type(p) is not dict or set(p)!=FIELDS or p['version']!=VERSION or p['service']!=SERVICE
            or p['image']!=image or type(image) is not str or not re.fullmatch('sha256:[0-9a-f]{64}',image)
            or type(p['container_id']) is not str or not re.fullmatch('[0-9a-f]{64}',p['container_id'])
            or type(now) is not int or type(p['issued_at']) is not int or type(p['expires_at']) is not int
            or not 0<=p['issued_at']<=now<p['expires_at']<=p['issued_at']+300):
        raise ValueError('Current exact live baseline identity required')
    manifest=validate_manifest(p['source_manifest'])
    if manifest['revision']!=revision or p['source_manifest_sha256']!=hashlib.sha256(canonical(manifest)).hexdigest():
        raise ValueError('Live baseline source commitment differs')
    try:
        if type(public_key) is not bytes or len(public_key)!=32 or type(document['signature']) is not str:raise ValueError()
        signature=base64.b64decode(document['signature'],validate=True)
        if len(signature)!=64 or base64.b64encode(signature).decode()!=document['signature']:raise ValueError()
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature,canonical(p))
    except (ValueError,InvalidSignature):
        raise ValueError('Independent baseline signature unavailable') from None
    return manifest


def verify_git_baseline(document,public_key,repository,*,image,revision,now):
    document=json.loads(canonical(document))
    manifest=verify(document,public_key,image=image,revision=revision,now=now)
    repository=_directory(repository)
    if Path(_git(repository,'rev-parse','--show-toplevel').decode().strip())!=repository:
        raise ValueError('Exact baseline repository root required')
    raw=_git(repository,'ls-tree','-rlz','--full-tree',revision)
    if len(raw)>1000000:raise ValueError('Bounded baseline Git inventory required')
    actual={};total=0
    for entry in raw.rstrip(b'\0').split(b'\0'):
        metadata,name=entry.split(b'\t',1);name=name.decode('utf-8')
        if not runtime_path(name):continue
        mode,kind,identity,size=metadata.split()
        if name in actual:raise ValueError('Repeated committed runtime source path')
        if mode!=b'100644' or kind!=b'blob' or not size.isdigit() or int(size)>8388608:
            raise ValueError('Regular committed runtime source required')
        content=_git(repository,'cat-file','blob',identity.decode('ascii'));total+=len(content)
        if len(content)!=int(size) or total>67108864:raise ValueError('Bounded source bytes required')
        actual[name]=hashlib.sha256(content).hexdigest()
    if actual!=manifest['files']:raise ValueError('Production runtime differs from declared Git baseline')
    return {'live_baseline_matches_git':True,'image':image,'revision':revision,
        'runtime_files_verified':len(actual),'observation_expires_at':document['payload']['expires_at'],
        'baseline_evidence_sha256':hashlib.sha256(canonical(document)).hexdigest(),
        'deployment_authorized':False}
