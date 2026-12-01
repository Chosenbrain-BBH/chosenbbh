"""Explicit configuration-only capture for the existing research engine.

Grant objects are trusted operator inputs, not HTTP authorization or durable
consent. Durable registration/admission must independently verify their owner,
policy and expiry. Captured bytes are transient and never persistence output.
"""
from dataclasses import dataclass
from datetime import datetime,timezone
from pathlib import Path
import hashlib,os,stat
from .policy import PolicyDenied
from .host_configuration_backup import _directory
from .compose_configuration_review import validate_paths,review,MAX_BYTES


@dataclass(frozen=True)
class ConfigurationGrant:
    owner_id: str
    program_id: str
    root: Path
    paths: tuple
    policy_reference: str
    expires_at: datetime
    approved: bool = False
    max_bytes: int = MAX_BYTES

    def require(self,owner_id,program_id):
        self.require_metadata(owner_id,program_id)
        if self.root.is_symlink() or not self.root.is_dir():
            raise PolicyDenied('Explicit current configuration-file approval required')

    def require_metadata(self,owner_id,program_id):
        if (self.approved is not True or (self.owner_id,self.program_id)!=(owner_id,program_id)
                or type(self.owner_id) is not str or not 1<=len(self.owner_id)<=100
                or type(self.program_id) is not str or not 1<=len(self.program_id)<=200
                or type(self.policy_reference) is not str or not 1<=len(self.policy_reference.strip())<=2000
                or not isinstance(self.root,Path) or not self.root.is_absolute()
                or '..' in self.root.parts
                or not isinstance(self.expires_at,datetime) or self.expires_at.tzinfo is None
                or datetime.now(timezone.utc)>=self.expires_at
                or type(self.max_bytes) is not int or not 1<=self.max_bytes<=MAX_BYTES):
            raise PolicyDenied('Explicit current configuration-file approval required')
        try:validate_paths(self.paths)
        except (ValueError,TypeError):raise PolicyDenied('Exact supported configuration paths required') from None


def _metadata(info):
    return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,
        info.st_size,info.st_mtime_ns,info.st_ctime_ns)


def _open_relative(root,relative):
    current=os.dup(root)
    try:
        parts=relative.split('/')
        for index,part in enumerate(parts):
            flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
            if index<len(parts)-1:flags|=os.O_DIRECTORY
            child=os.open(part,flags,dir_fd=current);os.close(current);current=child
        return current
    except BaseException:
        os.close(current);raise


def capture(grant,owner_id,program_id,*,cancellation_check=None):
    if type(grant) is not ConfigurationGrant:
        raise PolicyDenied('Source/dependency grants cannot authorize configuration capture')
    grant.require(owner_id,program_id)
    root=None;captured={};metadata={};total=0
    try:
        if cancellation_check:cancellation_check()
        root=_directory(grant.root);identity=_metadata(os.fstat(root))[:2]
        for path in validate_paths(grant.paths):
            if cancellation_check:cancellation_check()
            descriptor=_open_relative(root,path)
            with os.fdopen(descriptor,'rb') as stream:
                before=os.fstat(stream.fileno())
                if not stat.S_ISREG(before.st_mode) or not 1<=before.st_size<=grant.max_bytes-total:
                    raise PolicyDenied('Configuration file type/aggregate byte bound rejected')
                data=stream.read(grant.max_bytes-total+1)
                if len(data)!=before.st_size or _metadata(before)!=_metadata(os.fstat(stream.fileno())):
                    raise PolicyDenied('Configuration file changed during capture')
                captured[path]=data;metadata[path]=_metadata(before);total+=len(data)
        current=_directory(grant.root)
        try:
            if _metadata(os.fstat(current))[:2]!=identity:
                raise PolicyDenied('Reviewed configuration root was replaced')
            for path,expected in metadata.items():
                if cancellation_check:cancellation_check()
                descriptor=_open_relative(current,path)
                try:
                    if _metadata(os.fstat(descriptor))!=expected:
                        raise PolicyDenied('Configuration file changed before capture completed')
                finally:os.close(descriptor)
        finally:os.close(current)
        grant.require(owner_id,program_id)
        if cancellation_check:cancellation_check()
        final_root=_directory(grant.root)
        try:
            if _metadata(os.fstat(final_root))[:2]!=identity:
                raise PolicyDenied('Reviewed configuration root was replaced')
        finally:os.close(final_root)
        return captured
    except OSError:
        raise PolicyDenied('Reviewed configuration path unavailable or redirected') from None
    finally:
        if root is not None:os.close(root)


def review_configuration(grant,owner_id,program_id,*,cancellation_check=None):
    sources=capture(grant,owner_id,program_id,cancellation_check=cancellation_check)
    files=[review(data,path,cancellation_check=cancellation_check) for path,data in sources.items()]
    grant.require(owner_id,program_id)
    if cancellation_check:cancellation_check()
    return {'profile':'approved-compose-configuration-review-v1','owner_id':owner_id,'program_id':program_id,
        'policy_reference':grant.policy_reference,'asset_kind':'local_configuration',
        'asset_id':hashlib.sha256(str(grant.root).encode()).hexdigest(),
        'source_manifest':{path:hashlib.sha256(data).hexdigest() for path,data in sources.items()},
        'files':files,'findings':[finding for file in files for finding in file['findings']],
        'raw_configuration_retained':False,'runtime_validation_performed':False,
        'report_eligible':False,'automatic_execution_authorized':False}
