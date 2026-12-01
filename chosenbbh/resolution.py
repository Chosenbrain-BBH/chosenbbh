"""Cancellable system DNS in an isolated, bounded-lifetime interpreter."""
import ipaddress
import json
import subprocess
import sys
import time

from .policy import PolicyDenied, require_public_addresses


class ResolutionFailed(RuntimeError):
    pass


# Fixed stdlib-only program. Host/port arrive as data, never code or shell text.
# Output is at most 32 numeric addresses; resolver exception strings are discarded.
_RESOLVER = '''import ipaddress, json, socket, sys
try:
    host, port = json.load(sys.stdin)
    answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    addresses = list(dict.fromkeys(str(ipaddress.ip_address(item[4][0])) for item in answers))
    if not 1 <= len(addresses) <= 32:
        raise ValueError()
    print(json.dumps(addresses))
except Exception:
    sys.exit(1)
'''


def resolve_public_addresses(host, port, *, timeout=5, cancellation_check):
    """Never leave a resolver child running after return, timeout or cancellation.

    Resolve all answers once; the caller connects numerically to this result.
    No account credentials or inherited environment are supplied to the child.
    """
    if (not isinstance(host, str) or not 1 <= len(host) <= 253
            or any(ord(c) <= 32 or ord(c) >= 127 for c in host)
            or not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535
            or not isinstance(timeout, (int, float)) or not 0 < timeout <= 5
            or not callable(cancellation_check)):
        raise PolicyDenied('Invalid bounded resolver configuration')
    cancellation_check()
    try:
        literal = str(ipaddress.ip_address(host))
    except ValueError:
        literal = None
    if literal is not None:
        return require_public_addresses([literal])
    process = None
    deadline = time.monotonic() + timeout
    try:
        process = subprocess.Popen([sys.executable, '-I', '-S', '-c', _RESOLVER],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env={})
        payload = json.dumps([host, port]).encode()
        while True:
            cancellation_check()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ResolutionFailed('Research DNS deadline exceeded')
            try:
                output, _ = process.communicate(input=payload, timeout=min(.1, remaining))
                break
            except subprocess.TimeoutExpired:
                # communicate retains the input/output state across polling calls.
                payload = None
        cancellation_check()
        if time.monotonic() >= deadline:
            raise ResolutionFailed('Research DNS deadline exceeded')
        if process.returncode != 0 or len(output) > 4096:
            raise ResolutionFailed('Research DNS lookup failed')
        try:
            addresses = json.loads(output)
            if (not isinstance(addresses, list) or not 1 <= len(addresses) <= 32
                    or any(not isinstance(address, str) for address in addresses)):
                raise ValueError()
            normalized = [str(ipaddress.ip_address(address)) for address in addresses]
        except (ValueError, TypeError, UnicodeError):
            raise ResolutionFailed('Research DNS returned invalid addresses') from None
        return require_public_addresses(normalized)
    except OSError:
        raise ResolutionFailed('Research DNS process failed') from None
    finally:
        if process is not None:
            if process.poll() is None:
                process.kill()
            process.wait()
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None:
                    stream.close()
