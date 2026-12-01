"""ASGI request-body limits applied before framework body parsing."""

from starlette.responses import JSONResponse


class RequestBodyTooLarge(ValueError):
    pass


class RequestBodyLimitMiddleware:
    def __init__(self, app, *, max_body_bytes: int):
        if type(max_body_bytes) is not int or not 1024 <= max_body_bytes <= 16 * 1024 * 1024:
            raise ValueError("Request body limit must be between 1 KiB and 16 MiB")
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        lengths = [value for name, value in scope.get("headers", [])
                   if name.lower() == b"content-length"]
        if lengths:
            try:
                values = {int(value) for value in lengths}
            except (TypeError, ValueError):
                await JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)(
                    scope, receive, send)
                return
            if len(values) != 1 or next(iter(values)) < 0:
                await JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)(
                    scope, receive, send)
                return
            if next(iter(values)) > self.max_body_bytes:
                await JSONResponse({"detail": "Request body too large"}, status_code=413)(
                    scope, receive, send)
                return

        received = 0
        response_started = False

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message.get("type") == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body_bytes:
                    raise RequestBodyTooLarge
            return message

        async def tracked_send(message):
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracked_send)
        except RequestBodyTooLarge:
            if response_started:
                raise
            await JSONResponse({"detail": "Request body too large"}, status_code=413)(
                scope, receive, send)
