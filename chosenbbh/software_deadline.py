"""Independent host deadline guard; no database, candidate source or credentials.

This trusted script runs separately from the operator and can only remove one
exact previously created container. It never dispatches work or deletes volumes.
"""
import json
import math
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess  # nosec B404 -- fixed local Docker argv
import sys
import time
import uuid


def validate(executable, identifier, container, image, deadline):
    path = Path(executable)
    socket = Path('/run/user')/str(os.getuid())/'docker.sock'
    if (not path.is_absolute() or path.resolve()!=path or not path.is_file()
            or not os.access(path,os.X_OK)
            or str(uuid.UUID(identifier))!=identifier
            or re.fullmatch(r'[0-9a-f]{64}',container) is None
            or re.fullmatch(r'sha256:[0-9a-f]{64}',image) is None
            or not math.isfinite(deadline) or not -5<=deadline-time.monotonic()<=120):
        raise ValueError('Exact local deadline binding required')
    info=socket.stat()
    if socket.resolve()!=socket or info.st_uid!=os.getuid() or not stat.S_ISSOCK(info.st_mode):
        raise ValueError('Owned rootless Docker socket required')
    return '--host=unix://'+str(socket)


def expire(executable, host, identifier, container, image):
    """Remove only the exact inspected ID; return false when Docker is unavailable."""
    def command(*args):
        return subprocess.run([executable,host,*args],capture_output=True,timeout=30)  # nosec B603
    # Listing distinguishes confirmed absence from an unavailable daemon.
    listed=command('ps','-a','--no-trunc','--filter','id='+container,'--format','{{.ID}}')
    if listed.returncode:return False
    ids=listed.stdout.decode('ascii').splitlines()
    if not ids:return True
    if ids!=[container]:raise ValueError('Deadline container identity differs')
    inspected=command('inspect',container)
    if inspected.returncode:return False
    info=json.loads(inspected.stdout)[0]
    expected={'chosenbbh.offline_attempt':identifier,
        'chosenbbh.offline_profile':'offline-rootless-python-v1'}
    if (info['Id']!=container or info['Image']!=image
            or info['Name']!='/chosenbbh-offline-tests-'+identifier.replace('-','')
            or any((info['Config'].get('Labels') or {}).get(k)!=v for k,v in expected.items())):
        raise ValueError('Deadline container ownership differs')
    return command('rm','--force',container).returncode==0


def supervise(executable, identifier, container, image, deadline):
    host=validate(executable,identifier,container,image,deadline)
    print('ready',flush=True)
    while True:
        remaining=deadline-time.monotonic()
        if remaining<=0:break
        time.sleep(min(.1,remaining))
    while True:
        try:
            if expire(executable,host,identifier,container,image):return
        except (OSError,subprocess.TimeoutExpired):
            pass
        # Survive daemon unavailability without inspecting a database or
        # inventing successful cleanup. No new container can be started here.
        time.sleep(5)


def guard_command(identifier, container, arguments, environment):
    """A fixed user unit keeps the trusted guard outside the worker cgroup."""
    backend=os.environ.get('CHOSENBBH_DEADLINE_BACKEND','process')
    if backend=='process':return arguments,environment,None
    if backend!='systemd-user':raise ValueError('Known deadline backend required')
    for executable in ('/usr/bin/systemd-run','/usr/bin/systemctl','/usr/bin/env'):
        path=Path(executable)
        canonical=path.resolve()
        info=canonical.stat()
        # Ubuntu may provide env through a root-owned alternatives symlink.
        # Validate both path ancestries and the resolved executable instead of
        # accepting a writable link/target or rejecting a protected system tool.
        if (not stat.S_ISREG(info.st_mode) or not os.access(path,os.X_OK)
                or path.lstat().st_uid!=0):
            raise ValueError('Protected system service tooling required')
        for item in (canonical,*canonical.parents,*path.parents):
            metadata=item.stat()
            if metadata.st_uid!=0 or metadata.st_mode&0o022:
                raise ValueError('Protected system service tooling required')
    runtime='/run/user/'+str(os.getuid())
    unit='chosenbbh-offline-deadline-'+identifier.replace('-','')+'-'+container[:12]+'.service'
    client={'PATH':'/usr/bin:/bin','XDG_RUNTIME_DIR':runtime,
        'DBUS_SESSION_BUS_ADDRESS':'unix:path='+runtime+'/bus'}
    # Clear manager environment too: the guard receives no database credentials.
    clean=['/usr/bin/env','-i',*(key+'='+value for key,value in environment.items())]
    command=['/usr/bin/systemd-run','--user','--quiet','--pipe','--wait','--collect',
        '--unit='+unit,'--service-type=exec','--property=NoNewPrivileges=yes',
        '--property=UMask=0077','--property=MemoryMax=128M','--property=TasksMax=32',
        '--property=CPUQuota=25%','--property=RestrictAddressFamilies=AF_UNIX',
        '--property=TimeoutStopSec=10','--property=KillMode=control-group',
        '--property=Restart=no','--',*clean,*arguments]
    return command,client,unit


class DeadlineGuard:
    def __init__(self, executable, identifier, container, image, deadline):
        validate(executable,identifier,container,image,deadline)
        self.deadline=deadline
        # Isolated Python and fixed trusted script, never a candidate entry point.
        env={'PATH':'/usr/bin:/bin'}
        if 'LD_LIBRARY_PATH' in os.environ:env['LD_LIBRARY_PATH']=os.environ['LD_LIBRARY_PATH']
        arguments=[sys.executable,'-I','-B',str(Path(__file__).resolve()),
            executable,identifier,container,image,str(deadline)]
        arguments,env,self.unit=guard_command(identifier,container,arguments,env)
        self.client_environment=env
        self.process=subprocess.Popen(arguments,stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True,env=env)  # nosec B603
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(self.process.stdout,selectors.EVENT_READ)
                if not selector.select(5) or self.process.stdout.readline()!=b'ready\n':
                    raise RuntimeError('Independent deadline guard unavailable')
            if self.process.poll() is not None or time.monotonic()>=deadline:
                raise RuntimeError('Offline deadline elapsed before dispatch')
        except BaseException:
            self.cancel()
            raise
        finally:self.process.stdout.close()

    def check(self):
        """An early guard exit loses protection; a live operator must stop work."""
        if self.process.poll() is not None and time.monotonic()<self.deadline:
            raise RuntimeError('Independent deadline guard lost before expiry')

    def cancel(self):
        """Caller cancels only before dispatch or after confirmed resource cleanup."""
        if self.unit is not None:
            stopped=subprocess.run(['/usr/bin/systemctl','--user','stop',self.unit],
                env=self.client_environment,stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)  # nosec B603
            if stopped.returncode:
                # Collection may have already removed an expired/finished unit.
                if self.process.poll() is None:
                    raise RuntimeError('Independent deadline service stop unconfirmed')
        if self.process.poll() is None:self.process.terminate()
        try:self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill();self.process.wait(timeout=5)


if __name__=='__main__':
    try:
        if len(sys.argv)!=6:raise ValueError('Exact deadline arguments required')
        supervise(*sys.argv[1:5],float(sys.argv[5]))
    except Exception:
        # No exception text, Docker response, paths or container identity output.
        raise SystemExit(1) from None
