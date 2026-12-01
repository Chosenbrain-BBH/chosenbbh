"""Offline, redacted lead detection in already captured public JavaScript.

This is a deliberately narrow AST recognizer, not a vulnerability verifier. It
does not fetch pages, execute JavaScript, test credentials, or create a report
eligible for submission. In particular, source-visible passwords are never
returned or hashed individually: a static comparison says nothing about
whether an account or protected server resource can actually be accessed.
"""

from __future__ import annotations

import hashlib
from html.parser import HTMLParser
import ipaddress
import re
from urllib.parse import urlsplit

PROFILE = "owned-client-side-auth-v1"
ORIGIN = "https://cnbank.netlify.app"
MAX_SOURCE_BYTES = 64 * 1024
MAX_NODES = 20_000
MAX_USER_ROWS = 64
MAX_HTML_BYTES = 64 * 1024
MAX_HTML_TAGS = 1024
MAX_INLINE_SCRIPTS = 16
MAX_DECLARATIONS_PER_HANDLER = 128
MAX_GUARDS_PER_HANDLER = 128
_PATH = re.compile(r"/[A-Za-z0-9._~/-]{0,255}\Z")
_RELATIVE_PATH = re.compile(r"[A-Za-z0-9._~-][A-Za-z0-9._~/-]{0,254}\Z")
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


class ClientSideAuthHeld(ValueError):
    """Invalid or excessive source cannot produce an admissible static lead."""


def _valid_origin(origin: object) -> bool:
    if type(origin) is not str or not 1 <= len(origin) <= 261:
        return False
    try:
        parsed = urlsplit(origin)
        hostname = parsed.hostname
        if hostname is None:
            return False
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            pass
        else:
            return False
        return (parsed.scheme == "https" and hostname is not None
                and 1 <= len(hostname) <= 253
                and parsed.netloc == hostname and parsed.port is None
                and parsed.username is None and parsed.password is None
                and not parsed.path and not parsed.query and not parsed.fragment
                and parsed.geturl() == origin
                and len(hostname.split(".")) >= 2
                and all(_DNS_LABEL.fullmatch(label) is not None
                        for label in hostname.split(".")))
    except ValueError:
        return False


def _valid_context(document_path: str, origin: str) -> bool:
    return (_valid_origin(origin) and type(document_path) is str
            and _PATH.fullmatch(document_path) is not None
            and "//" not in document_path
            and not any(part in {".", ".."} for part in document_path.split("/")))


def _children(node):
    return node.named_children


def _walk(node):
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(_children(current)))


def _text(source: bytes, node) -> str:
    return source[node.start_byte:node.end_byte].decode("utf-8")


def _identifier(source: bytes, node) -> str | None:
    if node is not None and node.type in {"identifier", "property_identifier"}:
        return _text(source, node)
    return None


def _string(source: bytes, node) -> str | None:
    """Accept only plain, unescaped JS string literals for control metadata."""
    if node is None or node.type != "string":
        return None
    raw = _text(source, node)
    if (len(raw) < 2 or raw[0] not in "\"'" or raw[-1] != raw[0]
            or "\\" in raw or "\n" in raw or "\r" in raw):
        return None
    return raw[1:-1]


def _member_chain(source: bytes, node) -> tuple[str, ...] | None:
    parts: list[str] = []
    while node is not None and node.type == "member_expression":
        prop = _identifier(source, node.child_by_field_name("property"))
        if prop is None or len(parts) >= 8:
            return None
        parts.append(prop)
        node = node.child_by_field_name("object")
    root = _identifier(source, node)
    return (root, *reversed(parts)) if root is not None else None


def _arguments(node) -> list:
    if node is None or node.type != "call_expression":
        return []
    args = node.child_by_field_name("arguments")
    return list(_children(args)) if args is not None else []


def _array_record_count(source: bytes, array) -> int:
    if array is None or array.type != "array":
        return 0
    records = _children(array)
    if not 1 <= len(records) <= MAX_USER_ROWS:
        return 0
    for record in records:
        if record.type != "object":
            return 0
        keys = set()
        for pair in _children(record):
            if pair.type != "pair":
                continue
            key_node = pair.child_by_field_name("key")
            key = _identifier(source, key_node) or _string(source, key_node)
            value = pair.child_by_field_name("value")
            if key in {"username", "password"} and value is not None:
                # Only the AST shape is inspected. Credential values are not
                # decoded, logged, returned, or hashed separately.
                if value.type != "string" or value.end_byte - value.start_byte <= 2:
                    return 0
                keys.add(key)
        if keys != {"username", "password"}:
            return 0
    return len(records)


def _parameter(source: bytes, callback) -> str | None:
    if callback is None or callback.type not in {"arrow_function", "function_expression"}:
        return None
    direct = callback.child_by_field_name("parameter")
    if direct is not None:
        return _identifier(source, direct)
    params = callback.child_by_field_name("parameters")
    if params is None:
        return None
    values = [part for part in _children(params) if part.type == "identifier"]
    return _identifier(source, values[0]) if len(values) == 1 else None


def _comparison_property(source: bytes, node, parameter: str) -> str | None:
    for _ in range(4):
        if node.type != "parenthesized_expression":
            break
        children = _children(node)
        if len(children) != 1:
            return None
        node = children[0]
    if node.type != "binary_expression":
        return None
    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")
    if left is None or right is None:
        return None
    if source[left.end_byte:right.start_byte].strip() != b"===":
        return None
    for field, other in ((left, right), (right, left)):
        chain = _member_chain(source, field)
        if (chain is not None and len(chain) == 2 and chain[0] == parameter
                and chain[1] in {"username", "password"}
                and other.type in {"identifier", "member_expression"}
                and _member_chain(source, other) != chain):
            return chain[1]
    return None


def _login_find(source: bytes, node, arrays: dict[str, int]) -> tuple[str, int] | None:
    if node.type != "call_expression":
        return None
    chain = _member_chain(source, node.child_by_field_name("function"))
    if chain is None or len(chain) != 2 or chain[1] != "find" or chain[0] not in arrays:
        return None
    args = _arguments(node)
    if len(args) != 1:
        return None
    parameter = _parameter(source, args[0])
    if parameter is None:
        return None
    body = args[0].child_by_field_name("body")
    if body is None:
        return None
    # Require username and password checks in the same logical AND, rather
    # than two unrelated comparisons somewhere in the callback.
    for expression in _walk(body):
        if expression.type != "binary_expression":
            continue
        left = expression.child_by_field_name("left")
        right = expression.child_by_field_name("right")
        if (left is not None and right is not None
                and source[left.end_byte:right.start_byte].strip() == b"&&"
                and {_comparison_property(source, left, parameter),
                     _comparison_property(source, right, parameter)}
                == {"username", "password"}):
            return chain[0], arrays[chain[0]]
    return None


def _redirect_path(source: bytes, value, document_path: str,
                   origin: str) -> str | None:
    target = _string(source, value)
    if target is None or not target or any(ch in target for ch in "?#%\\"):
        return None
    if target.startswith("https://"):
        try:
            parsed = urlsplit(target)
        except ValueError:
            return None
        if (parsed.scheme != "https" or f"{parsed.scheme}://{parsed.netloc}" != origin
                or parsed.query or parsed.fragment or parsed.geturl() != target):
            return None
        path = parsed.path
    elif target.startswith("/"):
        path = target
    elif _RELATIVE_PATH.fullmatch(target):
        base = document_path.rsplit("/", 1)[0]
        path = f"{base}/{target}" if base else f"/{target}"
    else:
        return None
    if (_PATH.fullmatch(path) is None or "//" in path
            or any(part in {".", ".."} for part in path.split("/"))):
        return None
    return path


def _redirects(source: bytes, guarded, document_path: str,
               origin: str) -> list[str | None]:
    found: list[str | None] = []
    for node in _walk(guarded):
        if node.type == "assignment_expression":
            lhs = _member_chain(source, node.child_by_field_name("left"))
            if lhs in {("location", "href"), ("window", "location", "href"),
                       ("window", "location")}:
                found.append(_redirect_path(
                    source, node.child_by_field_name("right"), document_path,
                    origin))
        elif node.type == "call_expression":
            fn = _member_chain(source, node.child_by_field_name("function"))
            if fn in {("location", "assign"), ("location", "replace"),
                      ("window", "location", "assign"),
                      ("window", "location", "replace")}:
                args = _arguments(node)
                found.append(_redirect_path(source, args[0], document_path,
                                            origin)
                             if len(args) == 1 else None)
    return found


def _writes_session(source: bytes, guarded) -> bool:
    for node in _walk(guarded):
        if node.type != "call_expression":
            continue
        fn = _member_chain(source, node.child_by_field_name("function"))
        if fn not in {("localStorage", "setItem"),
                      ("window", "localStorage", "setItem")}:
            continue
        args = _arguments(node)
        if len(args) == 2 and _string(source, args[0]) is not None:
            return True
    return False


def _direct_expression(statement):
    if statement.type != "expression_statement":
        return None
    children = _children(statement)
    return children[0] if len(children) == 1 else None


def _direct_session_write(source: bytes, statement) -> bool:
    expression = _direct_expression(statement)
    if expression is None or expression.type != "call_expression":
        return False
    fn = _member_chain(source, expression.child_by_field_name("function"))
    if fn not in {("localStorage", "setItem"),
                  ("window", "localStorage", "setItem")}:
        return False
    args = _arguments(expression)
    return len(args) == 2 and _string(source, args[0]) is not None


def _direct_redirect(source: bytes, statement,
                     document_path: str, origin: str) -> tuple[bool, str | None]:
    expression = _direct_expression(statement)
    if expression is None:
        return False, None
    if expression.type == "assignment_expression":
        lhs = _member_chain(source, expression.child_by_field_name("left"))
        if lhs in {("location", "href"), ("window", "location", "href"),
                   ("window", "location")}:
            return True, _redirect_path(source,
                expression.child_by_field_name("right"), document_path, origin)
    if expression.type == "call_expression":
        fn = _member_chain(source, expression.child_by_field_name("function"))
        if fn in {("location", "assign"), ("location", "replace"),
                  ("window", "location", "assign"),
                  ("window", "location", "replace")}:
            args = _arguments(expression)
            return True, (_redirect_path(source, args[0], document_path, origin)
                          if len(args) == 1 else None)
    return False, None


def _find_bound_guard(source: bytes, callback, arrays: dict[str, int],
                      document_path: str, origin: str,
                      diagnostics: dict[str, int]) -> list[tuple[int, list[str | None]]]:
    matches: list[tuple[int, list[str | None]]] = []
    scoped = list(_walk(callback))
    declarations = [node for node in scoped if node.type == "variable_declarator"]
    guards = [node for node in scoped if node.type == "if_statement"]
    if (len(declarations) > MAX_DECLARATIONS_PER_HANDLER
            or len(guards) > MAX_GUARDS_PER_HANDLER):
        raise ClientSideAuthHeld("Submit handler AST bound exceeded")
    for declaration in declarations:
        name = _identifier(source, declaration.child_by_field_name("name"))
        value = declaration.child_by_field_name("value")
        if name is None or value is None:
            continue
        found = _login_find(source, value, arrays)
        if found is None:
            continue
        for guard in guards:
            condition = guard.child_by_field_name("condition")
            if (condition is None or condition.type != "parenthesized_expression"
                    or len(_children(condition)) != 1
                    or _identifier(source, _children(condition)[0]) != name):
                continue
            consequence = guard.child_by_field_name("consequence")
            if consequence is not None and _writes_session(source, consequence):
                matches.append((found[1], _redirects(source, consequence,
                                                     document_path, origin)))
    matches.extend(_early_return_success_paths(source, callback, arrays,
                                               document_path, origin, diagnostics))
    return matches


def _early_return_success_paths(source: bytes, callback, arrays: dict[str, int],
                                document_path: str, origin: str,
                                diagnostics: dict[str, int]) -> list[tuple[int, list[str | None]]]:
    """Recognize `if (!found) { ...; return; }` then linear success code.

    A top-level denial guard must immediately follow the find declaration.
    This avoids attributing a session write in another branch or nested
    callback to the credential comparison.
    """
    body = callback.child_by_field_name("body")
    if body is None or body.type != "statement_block":
        return []
    # Tree-Sitter exposes comments as named children. They are inert between
    # the denial guard and linear success statements, not a control-flow break.
    statements = [item for item in _children(body) if item.type != "comment"]
    matches: list[tuple[int, list[str | None]]] = []
    for index, statement in enumerate(statements[:-2]):
        if statement.type not in {"lexical_declaration", "variable_declaration"}:
            continue
        declarations = [item for item in _children(statement)
                        if item.type == "variable_declarator"]
        if len(declarations) != 1:
            continue
        declaration = declarations[0]
        name = _identifier(source, declaration.child_by_field_name("name"))
        value = declaration.child_by_field_name("value")
        if name is None or value is None:
            continue
        found = _login_find(source, value, arrays)
        if found is None:
            continue
        diagnostics["top_level_bound_find_declarations"] += 1
        guard = statements[index + 1]
        if guard.type != "if_statement" or guard.child_by_field_name("alternative"):
            continue
        condition = guard.child_by_field_name("condition")
        if condition is None or condition.type != "parenthesized_expression":
            continue
        parts = _children(condition)
        if len(parts) != 1 or parts[0].type != "unary_expression":
            continue
        argument = parts[0].child_by_field_name("argument")
        if (argument is None or _identifier(source, argument) != name
                or source[parts[0].start_byte:argument.start_byte].strip() != b"!"):
            continue
        consequence = guard.child_by_field_name("consequence")
        if consequence is None or consequence.type != "statement_block":
            continue
        denial_statements = [item for item in _children(consequence)
                             if item.type != "comment"]
        if not denial_statements or denial_statements[-1].type != "return_statement":
            continue
        diagnostics["terminal_denial_guards"] += 1
        continuation = statements[index + 2:]
        if any(item.type not in {"expression_statement", "lexical_declaration",
                                 "variable_declaration"} for item in continuation):
            continue
        # Another assignment to the match variable changes the meaning of
        # the guard; do not classify a later session write in that case.
        if any(node.type == "assignment_expression"
               and _identifier(source, node.child_by_field_name("left")) == name
               for statement_after in continuation for node in _walk(statement_after)):
            continue
        storage_positions = [offset for offset, item in enumerate(continuation)
                             if _direct_session_write(source, item)]
        redirect_rows = []
        for offset, item in enumerate(continuation):
            is_redirect, path = _direct_redirect(source, item, document_path,
                                                 origin)
            if is_redirect:
                redirect_rows.append((offset, path))
        diagnostics["storage_writes_after_guard"] += len(storage_positions)
        diagnostics["redirects_after_guard"] += len(redirect_rows)
        if (not 1 <= len(storage_positions) <= 4 or len(redirect_rows) != 1
                or max(storage_positions) >= redirect_rows[0][0]):
            continue
        matches.append((found[1], [redirect_rows[0][1]]))
    return matches


def detect_client_side_auth(source: bytes, *, document_path: str = "/",
                            origin: str = ORIGIN) -> dict:
    """Return a redacted static lead for a narrow client-side login pattern.

    ``document_path`` is the HTML page on which this JavaScript executes, not
    the external script URL; relative navigation resolves against that page.
    The result always remains unverified and never authorizes a live request.
    """
    if (type(source) is not bytes or not 1 <= len(source) <= MAX_SOURCE_BYTES
            or b"\x00" in source or not _valid_context(document_path, origin)):
        raise ClientSideAuthHeld("Bounded exact-origin JavaScript required")
    try:
        source.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ClientSideAuthHeld("UTF-8 JavaScript required") from exc
    try:
        from tree_sitter import Language, Parser
        import tree_sitter_javascript
    except ImportError as exc:
        raise ClientSideAuthHeld("Pinned JavaScript parser unavailable") from exc
    parser = Parser(Language(tree_sitter_javascript.language()))
    root = parser.parse(source).root_node
    nodes = list(_walk(root))
    if len(nodes) > MAX_NODES or root.has_error:
        raise ClientSideAuthHeld("Complete bounded JavaScript AST required")
    arrays: dict[str, int] = {}
    diagnostics = {
        "array_syntax_declarations": 0,
        "eligible_user_arrays": 0,
        "submit_listeners": 0,
        "find_syntax_in_submit": 0,
        "bound_comparison_finds_in_submit": 0,
        "top_level_bound_find_declarations": 0,
        "terminal_denial_guards": 0,
        "storage_writes_after_guard": 0,
        "redirects_after_guard": 0,
    }
    for node in nodes:
        if node.type == "variable_declarator":
            name = _identifier(source, node.child_by_field_name("name"))
            value = node.child_by_field_name("value")
            if value is not None and value.type == "array":
                diagnostics["array_syntax_declarations"] += 1
            count = _array_record_count(source, value)
            if name is not None and count:
                if name in arrays:
                    raise ClientSideAuthHeld("Ambiguous login dataset declaration")
                arrays[name] = count
    diagnostics["eligible_user_arrays"] = len(arrays)
    candidates: list[tuple[int, list[str | None]]] = []
    for node in nodes:
        if node.type != "call_expression":
            continue
        function = node.child_by_field_name("function")
        if (function is None or function.type != "member_expression"
                or _identifier(source, function.child_by_field_name("property"))
                   != "addEventListener"):
            continue
        args = _arguments(node)
        if len(args) != 2 or _string(source, args[0]) != "submit":
            continue
        if args[1].type not in {"arrow_function", "function_expression"}:
            continue
        diagnostics["submit_listeners"] += 1
        for child in _walk(args[1]):
            if child.type != "call_expression":
                continue
            chain = _member_chain(source, child.child_by_field_name("function"))
            if chain is None or len(chain) != 2 or chain[1] != "find":
                continue
            diagnostics["find_syntax_in_submit"] += 1
            if _login_find(source, child, arrays) is not None:
                diagnostics["bound_comparison_finds_in_submit"] += 1
        candidates.extend(_find_bound_guard(source, args[1], arrays,
                                            document_path, origin, diagnostics))
    resolved = (len(candidates) == 1 and len(candidates[0][1]) == 1
                and candidates[0][1][0] is not None)
    return {
        "profile": PROFILE,
        "source_sha256": hashlib.sha256(source).hexdigest(),
        "node_count": len(nodes),
        "candidate_count": len(candidates),
        "shape_diagnostics": diagnostics,
        "status": ("suspected_client_side_auth" if resolved else
                   "inconclusive_redirect" if candidates else "no_pattern"),
        "credential_record_count": candidates[0][0] if resolved else 0,
        "dashboard_path": candidates[0][1][0] if resolved else None,
        "verification": "unverified_static_pattern",
        "verified_bug": False,
        "report_eligible": False,
        "submission_authorized": False,
        "live_target_scanned": False,
    }


class _ExecutableInlineScripts(HTMLParser):
    """Extract only bounded inline executable scripts from supplied HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.tag_count = 0
        self.inline: list[bytes] = []
        self._active: str | None = None
        self._parts: list[str] = []
        self._bytes = 0

    def handle_startendtag(self, tag, attrs):
        if tag == "script":
            raise ClientSideAuthHeld("Ambiguous script markup")
        self.handle_starttag(tag, attrs)

    def handle_starttag(self, tag, attrs):
        self.tag_count += 1
        if self.tag_count > MAX_HTML_TAGS:
            raise ClientSideAuthHeld("HTML tag bound exceeded")
        if tag != "script":
            return
        if self._active is not None:
            raise ClientSideAuthHeld("Ambiguous nested script markup")
        keys = [name for name, _ in attrs]
        if len(keys) != len(set(keys)):
            raise ClientSideAuthHeld("Ambiguous script attributes")
        attributes = dict(attrs)
        if "src" in attributes:
            self._active = "external"
        else:
            kind = attributes.get("type", "")
            if type(kind) is not str:
                raise ClientSideAuthHeld("Ambiguous script type")
            kind = kind.lower().strip().split(";", 1)[0].strip()
            self._active = ("inline" if kind in {"", "module", "text/javascript",
                                                  "application/javascript"}
                            else "data")
        self._parts = []
        self._bytes = 0

    def handle_data(self, data):
        if self._active != "inline":
            return
        self._bytes += len(data.encode("utf-8"))
        if self._bytes > MAX_SOURCE_BYTES:
            raise ClientSideAuthHeld("Inline script byte bound exceeded")
        self._parts.append(data)

    def handle_entityref(self, name):
        if self._active == "inline":
            raise ClientSideAuthHeld("Ambiguous inline script reference")

    def handle_charref(self, name):
        if self._active == "inline":
            raise ClientSideAuthHeld("Ambiguous inline script reference")

    def handle_endtag(self, tag):
        if tag != "script":
            return
        if self._active is None:
            raise ClientSideAuthHeld("Unmatched script close")
        if self._active == "inline":
            script = "".join(self._parts).encode("utf-8")
            if script.strip():
                if len(self.inline) >= MAX_INLINE_SCRIPTS:
                    raise ClientSideAuthHeld("Inline script count bound exceeded")
                self.inline.append(script)
        self._active = None
        self._parts = []
        self._bytes = 0


def detect_client_side_auth_html(html: bytes, *, document_path: str = "/",
                                 origin: str = ORIGIN) -> dict:
    """Analyze inline JS in supplied HTML without fetching external assets."""
    if (type(html) is not bytes or not 1 <= len(html) <= MAX_HTML_BYTES
            or b"\x00" in html or not _valid_context(document_path, origin)):
        raise ClientSideAuthHeld("Bounded HTML body required")
    parser = _ExecutableInlineScripts()
    try:
        parser.feed(html.decode("utf-8"))
        parser.close()
    except UnicodeDecodeError as exc:
        raise ClientSideAuthHeld("UTF-8 HTML body required") from exc
    if parser._active is not None or parser.rawdata:
        raise ClientSideAuthHeld("Incomplete script markup")
    reports = [detect_client_side_auth(script, document_path=document_path,
                                       origin=origin) for script in parser.inline]
    candidates = [report for report in reports if report["candidate_count"]]
    diagnostic_keys = (
        "array_syntax_declarations", "eligible_user_arrays", "submit_listeners",
        "find_syntax_in_submit", "bound_comparison_finds_in_submit",
        "top_level_bound_find_declarations", "terminal_denial_guards",
        "storage_writes_after_guard", "redirects_after_guard",
    )
    diagnostics = {key: sum(report["shape_diagnostics"][key] for report in reports)
                   for key in diagnostic_keys}
    resolved = (len(candidates) == 1 and
                candidates[0]["status"] == "suspected_client_side_auth")
    return {
        "profile": PROFILE,
        "html_sha256": hashlib.sha256(html).hexdigest(),
        "inline_script_count": len(reports),
        "candidate_count": sum(row["candidate_count"] for row in reports),
        "shape_diagnostics": diagnostics,
        "status": ("suspected_client_side_auth" if resolved else
                   "inconclusive_redirect" if candidates else "no_pattern"),
        "credential_record_count": (candidates[0]["credential_record_count"]
                                    if resolved else 0),
        "dashboard_path": candidates[0]["dashboard_path"] if resolved else None,
        "verification": "unverified_static_pattern",
        "verified_bug": False,
        "report_eligible": False,
        "submission_authorized": False,
        "live_target_scanned": False,
    }
