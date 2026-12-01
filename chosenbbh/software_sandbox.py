"""Operator-side offline test runner; callers must supply live execution authority.

No API invokes this primitive. Candidate process results are untrusted observations,
not release gates, production approval, or evidence of improved software quality.
"""
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import selectors
import stat
import subprocess  # nosec B404 -- fixed Docker argv; no shell
import time
import uuid
from .software_execution_lock import canonical_attempt
from .software_deadline import DeadlineGuard

ENVIRONMENT = {'PATH', 'LANG', 'GPG_KEY', 'PYTHON_VERSION', 'PYTHON_SHA256',
               'PYTHONDONTWRITEBYTECODE', 'PYTHONUNBUFFERED'}
MAX_OUTPUT = 1048576
FIXED_ENVIRONMENT = {'PSYCOPG_IMPL': 'python'}


def snapshot(files, modules):
    if not isinstance(files, dict) or not 1 <= len(files) <= 1000:
        raise ValueError('Bounded source snapshot required')
    total = 0
    normalized = {}
    for name, content in files.items():
        if (not isinstance(name, str) or not 1 <= len(name) <= 500 or not name.isascii()
                or not re.fullmatch(r'[A-Za-z0-9_.\-/]+', name)
                or str(PurePosixPath(name)) != name
                or any(part in {'', '.', '..', '.git'} or part.startswith('-') for part in name.split('/'))
                or not isinstance(content, bytes) or len(content) > 1000000):
            raise ValueError('Canonical regular source files required')
        total += len(content)
        normalized[name] = hashlib.sha256(content).hexdigest()
    if total > 20000000:
        raise ValueError('Snapshot exceeds test allowance')
    if (not isinstance(modules, tuple) or not 1 <= len(modules) <= 16
            or any(not isinstance(item, str) for item in modules)
            or len(set(modules)) != len(modules)):
        raise ValueError('Exact bounded test modules required')
    for module in modules:
        if (not isinstance(module, str) or not re.fullmatch(r'tests\.test_[A-Za-z0-9_]+', module)
                or module.replace('.', '/')+'.py' not in files):
            raise ValueError('Selected test module is absent from snapshot')
    return hashlib.sha256(json.dumps(normalized, sort_keys=True).encode()).hexdigest()


class OfflineTests:
    def __init__(self, executable, image, *, timeout_seconds=30):
        path = Path(executable)
        if (not path.is_absolute() or path.resolve() != path or not path.is_file()
                or not os.access(path, os.X_OK) or platform.system() != 'Linux'
                or not isinstance(image, str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', image)
                or type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 120):
            raise ValueError('Explicit Linux Docker identity and pinned local image required')
        socket_path = Path('/run/user')/str(os.getuid())/'docker.sock'
        info = socket_path.stat()
        if (socket_path.resolve() != socket_path or info.st_uid != os.getuid()
                or not stat.S_ISSOCK(info.st_mode)):
            raise ValueError('Owned local rootless Docker socket required')
        self.host = '--host=unix://'+str(socket_path)
        self.executable, self.image, self.timeout = str(path), image, timeout_seconds

    def command(self, *arguments, check=True, input=None):
        # All command arguments are fixed/profile-validated. No shell or credentials.
        return subprocess.run([self.executable, self.host, *arguments], capture_output=True,
            timeout=30, check=check, input=input)  # nosec B603

    def verify(self):
        info = json.loads(self.command('info', '--format', '{{json .}}').stdout)
        options = info.get('SecurityOptions', [])
        if (not isinstance(options, list)
                or not any(item.startswith('name=rootless') for item in options)
                or 'name=seccomp,profile=builtin' not in options
                or info.get('CgroupVersion') != '2'
                or any(info.get(key) is not True for key in
                    ('MemoryLimit', 'SwapLimit', 'PidsLimit', 'CpuCfsQuota'))):
            raise ValueError('Rootless offline Docker daemon required')
        info = json.loads(self.command('image', 'inspect', self.image).stdout)
        if len(info) != 1 or info[0]['Id'] != self.image or info[0]['Os'] != 'linux':
            raise ValueError('Exact local Linux image required')
        config = info[0]['Config']
        if (config.get('User') != '10001:10001' or config.get('Entrypoint') != ['python'] or config.get('Volumes')
                or config.get('WorkingDir') != '/app'
                or any(item.split('=', 1)[0] not in ENVIRONMENT
                    and item not in {key+'='+value for key,value in FIXED_ENVIRONMENT.items()}
                    for item in config.get('Env', []))):
            raise ValueError('Reviewed image identity/environment required')

    def run(self, files, modules, *, checkpoint, resource_id=None):
        if isinstance(files, dict): files = dict(files)
        commitment = snapshot(files, modules)
        if not callable(checkpoint):
            raise ValueError('Live execution authority callback required')
        checkpoint()
        self.verify()
        identifier = canonical_attempt(str(uuid.uuid4()) if resource_id is None else resource_id)
        if any(self._resources(identifier)):
            raise ValueError('Offline attempt resources already exist; execution replay forbidden')
        name = 'chosenbbh-offline-tests-'+identifier.replace('-', '')
        volume = name+'-source'
        created, volume_created, process, guard = False, False, None, None
        output, count, reason, status = hashlib.sha256(), 0, None, None
        started = time.monotonic()
        labels = ['--label=chosenbbh.offline_attempt='+identifier,
            '--label=chosenbbh.offline_profile=offline-rootless-python-v1']
        limits = [*labels, '--network=none', '--read-only', '--cap-drop=ALL',
            '--security-opt=no-new-privileges', '--pids-limit=64', '--memory=256m',
            '--memory-swap=256m', '--cpus=.5', '--ulimit=nofile=256:256',
            '--ulimit=core=0:0', '--log-driver=none', '--no-healthcheck', '--pull=never',
            '--tmpfs=/tmp:size=32m,mode=1777', '--entrypoint=/usr/local/bin/python']
        try:
            # Private source travels over stdin into an owned namespace volume.
            # No host source directory is made readable to other host accounts.
            volume_created = True
            self.command('volume', 'create', *labels, volume)
            mount = '--mount=type=volume,src='+volume+',dst=/candidate,volume-nocopy'
            self.command('run', '--rm', '--name', name+'-init', *limits,
                '--user=0:0', mount, self.image, '-I', '-B', '-c',
                'import os;os.chmod("/candidate",0o777)')
            checkpoint()
            seed = ('import sys,json,base64;from pathlib import Path;'
                'root=Path("/candidate/source");root.mkdir(mode=0o700);'
                'files=json.load(sys.stdin);'
                '\nfor name,data in files.items():\n'
                ' p=root/name;p.parent.mkdir(parents=True,exist_ok=True,mode=0o700);'
                'p.write_bytes(base64.b64decode(data,validate=True));p.chmod(0o400)\n')
            self.command('run', '--rm', '--interactive', '--name', name+'-seed',
                *limits, '--user=10001:10001', mount, self.image, '-I', '-B', '-c', seed,
                input=json.dumps({path:base64.b64encode(data).decode() for path,data in files.items()}).encode())
            checkpoint()
            runner = ('import sys,unittest;sys.path.insert(0,"/candidate/source");'
                'suite=unittest.defaultTestLoader.loadTestsFromNames(sys.argv[1:]);'
                'result=unittest.TextTestRunner(verbosity=1).run(suite);'
                'raise SystemExit(0 if result.wasSuccessful() else 1)')
            created = True
            self.command('create', '--name', name, *limits, '--user=10001:10001',
                '--workdir=/candidate/source', mount+',readonly', self.image,
                '-I', '-B', '-c', runner, *modules)
            container=self.command('inspect','--format','{{.Id}}',name).stdout.decode('ascii').strip()
            guard=DeadlineGuard(self.executable,identifier,container,self.image,started+self.timeout)
            checkpoint()
            guard.check()
            if time.monotonic()-started>=self.timeout:
                raise RuntimeError('Offline deadline elapsed before dispatch')
            process = subprocess.Popen([self.executable, self.host, 'start', '--attach', name],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)  # nosec B603
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while selector.get_map():
                    guard.check()
                    checkpoint()
                    guard.check()
                    if time.monotonic()-started > self.timeout:
                        reason = 'timeout'; break
                    for key, _ in selector.select(.1):
                        chunk = os.read(key.fileobj.fileno(), 65536)
                        if not chunk:
                            selector.unregister(key.fileobj); continue
                        count += len(chunk)
                        if count > MAX_OUTPUT:
                            reason = 'output_limit'; break
                        output.update(chunk)
                    if reason: break
            guard.check()
            if reason is None and time.monotonic()-started>=self.timeout:reason='timeout'
            if reason is None:
                process.wait(timeout=5)
                state = json.loads(self.command('inspect', '--format', '{{json .State}}', name).stdout)
                status = state['ExitCode']
                reason = 'out_of_memory' if state['OOMKilled'] else 'exited'
            checkpoint()
            return {'version':'software-offline-tests-v1', 'snapshot_sha256':commitment,
                'image':self.image, 'modules':list(modules), 'reason':reason,
                'exit_code':status, 'output_sha256':output.hexdigest(),
                'output_bytes_observed':count, 'elapsed_ms':int((time.monotonic()-started)*1000),
                'candidate_process_output_trusted':False, 'release_gates_satisfied':[],
                'production_change_authorized':False}
        finally:
            cleanup_failed = False
            # Close the attach transport before removing a flooding process. An
            # undrained client pipe must not block Docker's container shutdown.
            if process is not None:
                process.stdout.close()
                if process.poll() is None: process.kill()
                try: process.wait(timeout=5)
                except subprocess.TimeoutExpired: cleanup_failed = True
            def remove(*arguments, required=False):
                nonlocal cleanup_failed
                try:
                    result = self.command(*arguments, check=False)
                    if required and result.returncode: cleanup_failed = True
                except (OSError, subprocess.TimeoutExpired):
                    cleanup_failed = True
            # The independent guard may already have removed the main container.
            # Final exact inventory, rather than rm's absent-resource exit code,
            # establishes whether cleanup actually completed.
            if created: remove('rm', '--force', name)
            if volume_created:
                for helper in (name+'-init', name+'-seed'):
                    remove('rm', '--force', helper)
                remove('volume', 'rm', volume, required=True)
            if created or volume_created:
                try:
                    if any(self._resources(identifier)):cleanup_failed=True
                except (OSError,subprocess.SubprocessError,ValueError,KeyError):
                    cleanup_failed=True
            if not cleanup_failed and guard is not None:guard.cancel()
            if cleanup_failed:
                raise RuntimeError('Offline test cleanup could not be confirmed')

    def _resources(self, identifier):
        identifier = canonical_attempt(identifier)
        name = 'chosenbbh-offline-tests-'+identifier.replace('-', '')
        allowed = {name, name+'-init', name+'-seed'}
        expected = {'chosenbbh.offline_attempt':identifier,
            'chosenbbh.offline_profile':'offline-rootless-python-v1'}
        ids = self.command('ps', '-a', '--no-trunc', '--filter',
            'name=^/'+name+'($|-init$|-seed$)', '--format', '{{.ID}}').stdout.decode().splitlines()
        containers = []
        for item in ids:
            if not re.fullmatch(r'[0-9a-f]{64}', item):
                raise ValueError('Unexpected offline container identity')
            info = json.loads(self.command('inspect', item).stdout)[0]
            if (info['Id'] != item or info['Name'].lstrip('/') not in allowed
                    or info['Image'] != self.image
                    or any((info['Config'].get('Labels') or {}).get(key) != value for key,value in expected.items())):
                raise ValueError('Offline recovery container ownership differs')
            containers.append(item)
        volume = name+'-source'
        volumes = self.command('volume', 'ls', '--filter', 'name=^'+volume+'$',
            '--format', '{{.Name}}').stdout.decode().splitlines()
        if volumes:
            if volumes != [volume]: raise ValueError('Unexpected offline source volume')
            info = json.loads(self.command('volume', 'inspect', volume).stdout)[0]
            if (info['Name'] != volume or info.get('Driver') != 'local'
                    or info.get('Options') or any((info.get('Labels') or {}).get(key) != value for key,value in expected.items())):
                raise ValueError('Offline recovery volume ownership differs')
        return containers, volumes

    def recover(self, identifier):
        """Caller must hold the attempt lock and fence durable authority first."""
        self.verify()
        containers, volumes = self._resources(identifier)
        # Validate every resource before removing anything. Remove containers by
        # exact inspected ID so a name replacement cannot redirect deletion.
        failed = False
        for arguments in [('rm', '--force', item) for item in containers]+[('volume','rm',item) for item in volumes]:
            try:
                if self.command(*arguments, check=False).returncode: failed = True
            except (OSError, subprocess.TimeoutExpired):
                failed = True
        remaining = self._resources(identifier)
        if failed or any(remaining):
            raise RuntimeError('Offline interrupted-resource cleanup could not be confirmed')
        return {'owned_containers_removed':len(containers), 'owned_volumes_removed':len(volumes)}
