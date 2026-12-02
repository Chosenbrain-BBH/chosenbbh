"""Killable, same-process-independent HTTP GET with one wall-clock deadline."""

from __future__ import annotations

import http.client
import multiprocessing
import sys
import time
from urllib.error import HTTPError
from urllib.request import Request, build_opener, HTTPRedirectHandler, ProxyHandler


MAX_BODY_BYTES = 65_536
MAX_HEADER_BYTES = 65_536
MAX_HEADER_LINE_BYTES = 4_096
MAX_RESPONSE_HEADERS = 32


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def _request_child(sender, url, user_agent):
    try:
        # This process performs one request, so tightening the stdlib parser is
        # isolated from the API process. Bound work before headers are copied
        # into a dictionary and sent through multiprocessing IPC.
        http.client._MAXLINE = MAX_HEADER_LINE_BYTES
        http.client._MAXHEADERS = MAX_RESPONSE_HEADERS

        def headers(response):
            pairs = list(response.headers.items())
            total = sum(len(name.encode("utf-8", "replace"))
                        + len(value.encode("utf-8", "replace")) + 4
                        for name, value in pairs)
            if len(pairs) > MAX_RESPONSE_HEADERS or total > MAX_HEADER_BYTES:
                raise OSError("Owned web response headers exceeded their limit")
            return dict(pairs)

        opener = build_opener(ProxyHandler({}), _NoRedirect())
        request = Request(url, headers={"User-Agent": user_agent})
        try:
            with opener.open(request, timeout=2) as response:
                payload = (response.status, headers(response),
                           response.read(MAX_BODY_BYTES + 1))
        except HTTPError as error:
            payload = (error.code, headers(error),
                       error.read(MAX_BODY_BYTES + 1))
        sender.send(("ok", payload))
    except BaseException as error:
        try:
            sender.send(("error", type(error).__name__))
        except (BrokenPipeError, EOFError, OSError):
            pass
    finally:
        sender.close()


def request(url, *, user_agent, deadline_seconds=5,
            authorization_check=None):
    if (not isinstance(url, str) or not url
            or not isinstance(user_agent, str) or not user_agent
            or not isinstance(deadline_seconds, (int, float))
            or not 0.1 <= deadline_seconds <= 10):
        raise ValueError("Bounded HTTP request configuration required")
    if authorization_check is not None and not authorization_check():
        raise PermissionError("Target authorization was revoked or the run ended")
    method = "spawn" if sys.platform in {"darwin", "win32"} else "fork"
    try:
        context = multiprocessing.get_context(method)
    except ValueError:
        context = multiprocessing.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    process = context.Process(target=_request_child,
                              args=(sender, url, user_agent), daemon=True)
    process.start()
    sender.close()
    deadline = time.monotonic() + deadline_seconds
    try:
        result = None
        while result is None:
            if authorization_check is not None and not authorization_check():
                process.terminate()
                process.join(1)
                raise PermissionError(
                    "Target authorization was revoked or the run ended")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                process.terminate()
                process.join(1)
                raise TimeoutError("Owned web request deadline exceeded")
            if receiver.poll(min(0.05, remaining)):
                try:
                    result = receiver.recv()
                except EOFError:
                    process.join(1)
                    raise OSError("Owned web request process failed") from None
                process.join(1)
                continue
            if not process.is_alive():
                if receiver.poll():
                    result = receiver.recv()
                    continue
                raise OSError("Owned web request process failed")
        state, payload = result
        if state != "ok":
            raise OSError("Owned web request failed: " + str(payload))
        status, headers, body = payload
        if len(body) > MAX_BODY_BYTES:
            body = body[:MAX_BODY_BYTES]
        return status, headers, body
    finally:
        if process.is_alive():
            process.terminate()
            process.join(1)
        receiver.close()
