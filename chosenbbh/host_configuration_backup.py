"""Encrypted explicit host configuration export; no installation/service activation."""
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path,PurePosixPath
import re
import stat
import secrets
import time
from contextlib import contextmanager
from .backup_envelope import seal,unseal,authenticated_expiry,MAX_BYTES,MAX_HEADER,MAGIC

PREFIX=b'CHOSENBBH-HOST-CONFIG\x00\x01'
MAX_FILE=2*1024*1024
MAX_TOTAL=32*1024*1024
ARCHIVE_NAME=re.compile(r'[0-9a-f]{32}\.host\.cbbh')
TRANSFER_LIST='chosenbbh-host-configuration-list-v1'
TRANSFER_READ='chosenbbh-host-configuration-read-v1 '
TRANSFER_BOUND=MAX_BYTES+MAX_HEADER+len(MAGIC)+20


def _directory(path):
    path=Path(path)
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError('Absolute canonical directory required')
    descriptor=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=descriptor)
            os.close(descriptor);descriptor=child
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _write_archive(path,data):
    path=Path(path)
    directory=_directory(path.parent)
    created=False
    try:
        info=os.fstat(directory)
        if info.st_uid!=os.getuid() or info.st_mode&0o7077:
            raise ValueError('Owned private archive output directory required')
        descriptor=os.open(path.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,
            0o600,dir_fd=directory)
        created=True
        with os.fdopen(descriptor,'wb') as stream:
            os.fchmod(stream.fileno(),0o600)
            stream.write(data);stream.flush();os.fsync(stream.fileno())
        os.fsync(directory)
    except BaseException:
        if created:os.unlink(path.name,dir_fd=directory)
        raise
    finally:os.close(directory)


def _name(name):
    if (type(name) is not str or not 1<=len(name)<=512 or
            not re.fullmatch(r'[A-Za-z0-9_./-]+',name) or name!=str(PurePosixPath(name))
            or PurePosixPath(name).is_absolute() or any(p in ('.','..') for p in name.split('/'))):
        raise ValueError('Canonical relative configuration name required')
    return name


def _read_details(path,allowed_uids,forbidden,maximum=MAX_FILE):
    path=Path(path)
    if not path.is_absolute():raise ValueError('Absolute reviewed source required')
    parent=_directory(path.parent)
    descriptor=None
    try:
        descriptor=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        info=os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in allowed_uids
                or info.st_mode&0o7022 or not 1<=info.st_size<=maximum
                or (info.st_dev,info.st_ino) in forbidden):
            raise ValueError('Owned protected reviewed configuration file required')
        with os.fdopen(descriptor,'rb',closefd=False) as stream:data=stream.read(maximum+1)
        after=os.fstat(descriptor)
        if (len(data)!=info.st_size or len(data)>maximum or
                (info.st_size,info.st_mtime_ns,info.st_ctime_ns,info.st_mode,info.st_uid,info.st_gid)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns,after.st_mode,after.st_uid,after.st_gid)):
            raise ValueError('Configuration changed during bounded read')
        return data,stat.S_IMODE(info.st_mode),info.st_uid,info.st_gid
    finally:
        if descriptor is not None:os.close(descriptor)
        os.close(parent)


def _read(path,allowed_uids,forbidden,maximum=MAX_FILE):
    """Compatibility projection; ownership-aware consumers use the pinned details."""
    data,mode,uid,_gid=_read_details(path,allowed_uids,forbidden,maximum)
    return data,mode,uid


def export_configuration(sources,destination,key,*,expires_at,allowed_uids=None,forbidden_sources=()):
    """Explicit operator map only. Encryption-key files belong in separate escrow."""
    if type(key) is not bytes or len(key)!=32:
        raise ValueError('Separate AES256 recovery key required')
    if type(sources) is not dict or not 1<=len(sources)<=128:
        raise ValueError('Bounded reviewed configuration map required')
    owners={os.getuid()} if allowed_uids is None else set(allowed_uids)
    if not owners or any(type(v) is not int or v<0 for v in owners):
        raise ValueError('Reviewed source owners required')
    forbidden=set()
    for path in forbidden_sources:
        info=os.stat(path,follow_symlinks=False)
        forbidden.add((info.st_dev,info.st_ino))
    names=sorted(_name(name) for name in sources)
    if any(name.startswith(other+'/') for name in names for other in names if name!=other):
        raise ValueError('Configuration file/directory overlap unavailable')
    rows=[];total=0
    for name,path in sorted(sources.items()):
        _name(name);data,mode,uid,gid=_read_details(path,owners,forbidden);total+=len(data)
        if total>MAX_TOTAL or key in data:
            raise ValueError('Configuration bound or separate-key escrow violated')
        rows.append({'name':name,'mode':mode,'uid':uid,'gid':gid,'sha256':hashlib.sha256(data).hexdigest(),
            'content':base64.b64encode(data).decode('ascii')})
    payload=PREFIX+json.dumps({'version':2,'files':rows},sort_keys=True,separators=(',',':')).encode()
    envelope=seal(payload,key,expires_at=expires_at)
    _write_archive(destination,envelope)
    return {'encrypted_configuration_created':True,'configuration_format_version':2,'file_count':len(rows),'plaintext_bytes':total,
        'archive_sha256':hashlib.sha256(envelope).hexdigest(),'expires_at':expires_at,'services_started':False}


def _unique(pairs):
    value={}
    for key,item in pairs:
        if key in value:raise ValueError('Duplicate configuration field')
        value[key]=item
    return value


def decode_configuration(envelope,key,*,now=None):
    payload=unseal(envelope,key,now=now)
    if not payload.startswith(PREFIX):raise ValueError('Configuration archive purpose differs')
    value=json.loads(payload[len(PREFIX):],object_pairs_hook=_unique)
    if (type(value) is not dict or set(value)!={'version','files'} or type(value['version']) is not int
            or value['version'] not in (1,2) or type(value['files']) is not list or not 1<=len(value['files'])<=128):
        raise ValueError('Exact bounded host configuration archive required')
    result=[];seen=set();total=0
    for row in value['files']:
        keys={'name','mode','uid','sha256','content'} | ({'gid'} if value['version']==2 else set())
        if type(row) is not dict or set(row)!=keys:
            raise ValueError('Exact configuration entry required')
        name=_name(row['name'])
        gid=row.get('gid')
        if value['version']==2 and (type(gid) is not int or not 0<=gid<=2**32-2):
            raise ValueError('Bounded numeric configuration group required')
        if (name in seen or type(row['mode']) is not int or not 0<=row['mode']<=0o777
                or row['mode']&0o022 or type(row['uid']) is not int or row['uid']<0
                or type(row['content']) is not str or len(row['content'])>4*((MAX_FILE+2)//3)):
            raise ValueError('Protected unique configuration metadata required')
        seen.add(name);data=base64.b64decode(row['content'],validate=True);total+=len(data)
        if not 1<=len(data)<=MAX_FILE or total>MAX_TOTAL or hashlib.sha256(data).hexdigest()!=row['sha256']:
            raise ValueError('Configuration contents differ')
        result.append({**{k:row[k] for k in ('name','mode','uid','sha256')},'gid':gid,'data':data})
    if any(name.startswith(other+'/') for name in seen for other in seen if name!=other):
        raise ValueError('Configuration file/directory overlap unavailable')
    return result


def inspect_configuration(envelope,key,*,now=None):
    """Return metadata only; decoded credentials are never part of inspection output."""
    return [{k:v for k,v in row.items() if k!='data'} for row in decode_configuration(envelope,key,now=now)]


def prune_configuration(directory,key,*,now=None):
    """Delete only authenticated expired configuration archives in a private dir.

    Unknown, tampered, foreign-purpose and changed files stay for operator review.
    This does not erase staged plaintext or copies in other destinations.
    """
    if type(key) is not bytes or len(key)!=32:raise ValueError('Recovery key required')
    now=int(time.time()) if now is None else now
    if type(now) is not int or not 0<=now<=2**53:raise ValueError('Bounded cleanup clock required')
    descriptor=_directory(directory)
    try:
        info=os.fstat(descriptor)
        if info.st_uid!=os.getuid() or info.st_mode&0o7077:
            raise ValueError('Owned private archive directory required')
        names=[name for name in os.listdir(descriptor) if ARCHIVE_NAME.fullmatch(name)]
        if len(names)>48:raise ValueError('Archive count exceeds cleanup bound')
        deleted=retained=rejected=0
        for name in sorted(names):
            source=None
            try:
                source=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=descriptor)
                before=os.fstat(source)
                bound=MAX_BYTES+MAX_HEADER+len(MAGIC)+20
                if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.getuid()
                        or before.st_mode&0o7077 or not 1<=before.st_size<=bound):
                    raise ValueError('Private bounded archive required')
                with os.fdopen(source,'rb',closefd=False) as stream:envelope=stream.read(bound+1)
                expiry=authenticated_expiry(envelope,key)
                # Validate purpose and structure even when the normal deadline passed.
                # This only enables deletion; it never returns expired plaintext.
                decode_configuration(envelope,key,now=expiry-1)
                current=os.stat(name,dir_fd=descriptor,follow_symlinks=False)
                fields=lambda value:(value.st_dev,value.st_ino,value.st_size,value.st_mtime_ns,value.st_ctime_ns)
                if len(envelope)!=before.st_size or fields(before)!=fields(current):
                    raise ValueError('Archive changed during authentication')
                if expiry<=now:
                    os.unlink(name,dir_fd=descriptor);deleted+=1
                else:retained+=1
            except (OSError,ValueError,TypeError):
                rejected+=1
            finally:
                if source is not None:os.close(source)
        os.fsync(descriptor)
        return {'expired_archives_removed':deleted,'unexpired_archives_retained':retained,
            'archives_rejected':rejected,'services_started':False}
    finally:os.close(descriptor)


def _remove_tree(directory):
    for name in os.listdir(directory):
        info=os.stat(name,dir_fd=directory,follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=directory)
            try:_remove_tree(child)
            finally:os.close(child)
            os.rmdir(name,dir_fd=directory)
        else:os.unlink(name,dir_fd=directory)


@contextmanager
def staged_configuration(envelope,key,parent,*,now=None):
    """Temporary private plaintext inspection. Never install or start services.

    Original ownership/modes are metadata only: staging uses current UID/0600.
    The operator must keep the parent stable and must not move staged files.
    Context exit removes plaintext; abrupt host/process death needs maintenance.
    """
    rows=decode_configuration(envelope,key,now=now)
    path=Path(parent)
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError('Absolute private staging parent required')
    descriptor=_directory(path)
    stage=None;name=None;created=False
    try:
        info=os.fstat(descriptor)
        if info.st_uid!=os.getuid() or info.st_mode&0o7077:
            raise ValueError('Owned private staging parent required')
        name='configuration-review-'+secrets.token_hex(16)
        os.mkdir(name,0o700,dir_fd=descriptor)
        created=True
        stage=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=descriptor)
        os.fchmod(stage,0o700)
        for row in rows:
            current=os.dup(stage)
            try:
                parts=row['name'].split('/')
                for part in parts[:-1]:
                    try:os.mkdir(part,0o700,dir_fd=current)
                    except FileExistsError:pass
                    child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=current)
                    os.close(current);current=child
                target=os.open(parts[-1],os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=current)
                with os.fdopen(target,'wb') as stream:
                    os.fchmod(stream.fileno(),0o600)
                    stream.write(row['data']);stream.flush();os.fsync(stream.fileno())
            finally:os.close(current)
        yield {'directory':str(path/name),'file_count':len(rows),'services_started':False,
            'original_metadata':[{k:v for k,v in row.items() if k!='data'} for row in rows]}
    finally:
        try:
            if stage is not None:
                try:_remove_tree(stage)
                finally:os.close(stage)
            if created:os.rmdir(name,dir_fd=descriptor)
        finally:os.close(descriptor)


def _private_input(path,maximum=2*1024*1024):
    data,mode,_=_read(path,{os.getuid()},set(),maximum)
    if mode & 0o077:
        raise ValueError('Owned private input required')
    return data


@contextmanager
def _cycle_lock(path):
    directory=_directory(path)
    lock=None
    try:
        info=os.fstat(directory)
        if info.st_uid!=os.getuid() or info.st_mode&0o7077:
            raise ValueError('Owned private cycle directory required')
        lock=os.open('.cycle.lock',os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600,dir_fd=directory)
        info=os.fstat(lock)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid()
                or info.st_mode&0o7077 or info.st_nlink!=1):
            raise ValueError('Private exclusive cycle lock required')
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield lock
    finally:
        if lock is not None:os.close(lock)
        os.close(directory)
