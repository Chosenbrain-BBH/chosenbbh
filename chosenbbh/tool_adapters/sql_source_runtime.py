"""Offline, bounded AST and lexical review of pinned local SQL source files.

SQLGlot parses SQL files into bounded syntax trees. A small fixed lexical rule
set recognizes dynamic-SQL *review prompts* after removing comments and string
contents; neither parsing nor a prompt proves SQL injection. This adapter does
not execute SQL, trace application input, validate impact, or contact a
database or target. Every observation remains suspected and redacted. Parser
rejections report partial coverage; lexical errors fail the run closed.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Callable

import sqlglot
from sqlglot import Dialect, ErrorLevel, exp
from sqlglot.tokens import TokenType

from .code_binary import manifest_sha256
from .general_semgrep_runtime import (
    GeneralSemgrepFailed, _capture, _manifest, source_manifest_digest,
)


PROFILE = "fixed_sql_ast_review_v2"
VERSION = "2"
SQLGLOT_VERSION = "30.24.0"
MAX_SQL_FILES = 50
MAX_SQL_FILE_BYTES = 200_000
MAX_SQL_BYTES = 1_000_000
MAX_TOKENS = 30_000
MAX_CANDIDATES = 100
MAX_RESULT_BYTES = 150_000
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_DIALECTS = frozenset({"undetermined", "postgresql", "mysql", "sqlite",
                       "tsql", "oracle"})
_SQLGLOT_DIALECTS = {"undetermined": None, "postgresql": "postgres",
                     "mysql": "mysql", "sqlite": "sqlite",
                     "tsql": "tsql", "oracle": "oracle"}
MAX_SQL_STATEMENTS = 10_000
_PRIVATE_SQL_TOKENS = frozenset({
    TokenType.PARAMETER, TokenType.SESSION_PARAMETER, TokenType.STRING,
    TokenType.NUMBER, TokenType.IDENTIFIER, TokenType.VAR,
    TokenType.BIT_STRING, TokenType.HEX_STRING, TokenType.BYTE_STRING,
    TokenType.NATIONAL_RAW_STRING, TokenType.NATIONAL_STRING,
    TokenType.RAW_STRING, TokenType.HEREDOC_STRING,
    TokenType.UNICODE_STRING, TokenType.PLACEHOLDER,
    TokenType.INTRODUCER, TokenType.COMMAND, TokenType.UNKNOWN,
    TokenType.HIVE_TOKEN_STREAM, TokenType.SENTINEL,
})
_DOLLAR = re.compile(r"\$[A-Za-z_][A-Za-z_0-9]{0,31}\$|\$\$")
_RULES = (
    ("sql.dynamic.execute_immediate", "EXECUTE IMMEDIATE"),
    ("sql.dynamic.sp_executesql", "SP_EXECUTESQL"),
    ("sql.dynamic.prepare_from", "PREPARE name FROM"),
    ("sql.dynamic.execute", "EXECUTE or EXEC outside grants"),
)
RULE_SHA256 = hashlib.sha256(json.dumps(_RULES, separators=(",", ":"),
    ensure_ascii=True).encode("utf-8")).hexdigest()


class SQLSourceFailed(RuntimeError):
    """Pinned local SQL review failed; ``files`` contains no source text."""

    def __init__(self, reason: str, files: list[dict] | None = None):
        super().__init__(reason)
        self.files = files or []


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _tokens(text: str, *, dialect: str,
            cancellation_check: Callable[[], object] | None) -> tuple[list[tuple[str, str, int]], int]:
    """Tokenize bounded source while treating comments and literals as opaque."""
    result = []
    pos, line, length, dollar_quote_count = 0, 1, len(text), 0

    def advance(end: int) -> None:
        nonlocal pos, line
        line += text.count("\n", pos, end)
        pos = end
        if line > 100_000:
            raise SQLSourceFailed("SQL lexical line limit exceeded")

    while pos < length:
        if cancellation_check is not None and pos % 1024 == 0:
            cancellation_check()
        character = text[pos]
        if character.isspace():
            advance(pos + 1)
            continue
        if text.startswith("--", pos) or character == "#" and dialect == "mysql":
            end = text.find("\n", pos)
            advance(length if end < 0 else end)
            continue
        if text.startswith("/*", pos):
            depth = 1
            end = pos + 2
            while end < length and depth:
                if text.startswith("/*", end):
                    depth += 1
                    if depth > 16:
                        raise SQLSourceFailed("SQL comment nesting exceeds bound")
                    end += 2
                elif text.startswith("*/", end):
                    depth -= 1
                    end += 2
                else:
                    end += 1
            if depth:
                raise SQLSourceFailed("SQL comment is unterminated")
            advance(end)
            continue
        if character == "$":
            opener = _DOLLAR.match(text, pos)
            if opener is not None:
                tag = opener.group()
                end = text.find(tag, opener.end())
                if end < 0:
                    raise SQLSourceFailed("SQL dollar-quoted string is unterminated")
                dollar_quote_count += 1
                advance(end + len(tag))
                continue
        if character in {"'", '"', "`", "["}:
            first_line = line
            closing = "]" if character == "[" else character
            end = pos + 1
            while end < length:
                if text[end] == closing:
                    if end + 1 < length and text[end + 1] == closing:
                        end += 2
                        continue
                    end += 1
                    break
                if (character == "'" and text[end] == "\\"
                        and end + 1 < length):
                    end += 2
                else:
                    end += 1
            else:
                raise SQLSourceFailed("SQL quoted value is unterminated")
            result.append(("literal" if character == "'" else "identifier_quoted",
                           "", first_line))
            advance(end)
        elif character.isascii() and (character.isalpha() or character == "_"):
            end = pos + 1
            while end < length and text[end].isascii() and (
                    text[end].isalnum() or text[end] == "_"):
                end += 1
            result.append(("word", text[pos:end].upper(), line))
            advance(end)
        else:
            result.append(("symbol", character, line))
            advance(pos + 1)
        if len(result) > MAX_TOKENS or line > 100_000:
            raise SQLSourceFailed("SQL lexical token or line limit exceeded")
    return result, dollar_quote_count


def _candidates(tokens: list[tuple[str, str, int]], path: str,
                source_sha256: str) -> list[dict]:
    observations = []
    seen = set()
    for index, (kind, word, line) in enumerate(tokens):
        if kind != "word":
            continue
        previous = tokens[index - 1][1] if index else None
        following = tokens[index + 1][1] if index + 1 < len(tokens) else None
        rule_id = None
        if word == "EXECUTE" and following == "IMMEDIATE":
            rule_id = "sql.dynamic.execute_immediate"
        elif word == "SP_EXECUTESQL":
            rule_id = "sql.dynamic.sp_executesql"
        elif word == "PREPARE" and any(
                token == "FROM" for token_kind, token, _ in tokens[index + 1:index + 9]
                if token_kind == "word"):
            rule_id = "sql.dynamic.prepare_from"
        elif word in {"EXEC", "EXECUTE"} and following != "IMMEDIATE" and previous not in {
                "GRANT", "REVOKE", "DENY"} and following != "ON":
            rule_id = "sql.dynamic.execute"
        if rule_id is None or (rule_id, line) in seen:
            continue
        seen.add((rule_id, line))
        if len(observations) >= MAX_CANDIDATES:
            raise SQLSourceFailed("SQL review candidate limit exceeded")
        evidence = _sha256(json.dumps({
            "path": path, "source_sha256": source_sha256,
            "line": line, "rule_id": rule_id,
        }, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        observations.append({"observation_id": evidence, "evidence_sha256": evidence,
                             "rule_id": rule_id, "component": path, "line": line,
                             "source_sha256": source_sha256,
                             "status": "suspected", "validated": False})
    return observations


def _parse(text: str, tokens: list[tuple[str, str, int]], *, dialect: str,
           cancellation_check: Callable[[], object] | None
           ) -> tuple[int, int]:
    """Parse bounded SQL and count opaque vendor commands without execution."""
    if sqlglot.__version__ != SQLGLOT_VERSION:
        raise SQLSourceFailed("Pinned SQL parser version unavailable")
    if cancellation_check is not None:
        cancellation_check()
    try:
        # SQLGlot includes source excerpts in some unsupported-syntax log
        # messages. Parse a structure-preserving token stream with every
        # identifier, literal, parameter, and free-form command redacted so
        # parser diagnostics cannot disclose repository contents.
        dialect_impl = Dialect.get_or_raise(_SQLGLOT_DIALECTS[dialect])
        parser_tokens = dialect_impl.tokenize(text)
        if len(parser_tokens) > MAX_TOKENS:
            raise SQLSourceFailed("SQL parser token limit exceeded")
        safe_tokens = []
        for token in parser_tokens:
            if cancellation_check is not None and token.start % 1024 == 0:
                cancellation_check()
            if token.token_type in _PRIVATE_SQL_TOKENS:
                safe_tokens.append("0" if token.token_type == TokenType.NUMBER
                                   else "''" if token.token_type in {
                                       TokenType.STRING, TokenType.BIT_STRING,
                                       TokenType.HEX_STRING, TokenType.BYTE_STRING,
                                       TokenType.NATIONAL_RAW_STRING,
                                       TokenType.NATIONAL_STRING,
                                       TokenType.RAW_STRING,
                                       TokenType.HEREDOC_STRING,
                                       TokenType.UNICODE_STRING}
                                   else "?" if token.token_type in {
                                       TokenType.PARAMETER,
                                       TokenType.SESSION_PARAMETER,
                                       TokenType.PLACEHOLDER}
                                   else "safe_identifier")
            else:
                safe_tokens.append(token.text)
        safe_text = " ".join(safe_tokens)
        if cancellation_check is not None:
            cancellation_check()
        statements = sqlglot.parse(safe_text,
            read=_SQLGLOT_DIALECTS[dialect], error_level=ErrorLevel.RAISE)
    except SQLSourceFailed:
        raise
    except Exception:
        # Unsupported procedural syntax and malformed statements are not
        # treated as parsed. The lexical tokenizer has already excluded
        # comments and string bodies, so count only visible statement
        # separators and mark the file opaque to AST coverage.
        count = 0
        has_content = False
        for kind, value, _line in tokens:
            if kind == "symbol" and value == ";":
                count += int(has_content)
                has_content = False
            else:
                has_content = True
        count += int(has_content)
        return count, count
    concrete = [statement for statement in statements if statement is not None]
    if len(concrete) > MAX_SQL_STATEMENTS:
        raise SQLSourceFailed("SQL statement count exceeds bound")
    # SQLGlot keeps unsupported vendor grammar as Command nodes. Count those
    # and report partial AST coverage; the lexical rules still run, but the
    # receipt will not claim those statements were structurally read.
    opaque = sum(isinstance(statement, exp.Command) for statement in concrete)
    return len(concrete), opaque


def run_sql_source_review(
    root: Path, *, expected_source_sha256: str, dialect: str = "undetermined",
    cancellation_check: Callable[[], object] | None = None,
) -> dict:
    """Parse and review only local ``.sql`` files from the exact bounded tree.

    ``dialect`` is a caller declaration, not an inferred or validated parser
    mode. No SQL database, target, network request, or external process is
    used. Returned candidates are review prompts only.
    """
    if (type(expected_source_sha256) is not str
            or _HEX.fullmatch(expected_source_sha256) is None
            or type(dialect) is not str or dialect not in _DIALECTS
            or cancellation_check is not None and not callable(cancellation_check)):
        raise SQLSourceFailed("Exact source identity and declared dialect required")
    if sqlglot.__version__ != SQLGLOT_VERSION:
        raise SQLSourceFailed("Pinned SQL parser version unavailable")
    if cancellation_check is not None:
        cancellation_check()
    try:
        captured = _capture(root, cancellation_check)
    except GeneralSemgrepFailed as exc:
        raise SQLSourceFailed("Bounded local SQL source capture failed") from exc
    source_manifest = _manifest(captured)
    source_sha256 = manifest_sha256(source_manifest)
    if source_sha256 != expected_source_sha256:
        raise SQLSourceFailed("SQL source differs from pinned manifest")
    selected = sorted(path for path in captured if path.lower().endswith(".sql"))
    if len(selected) > MAX_SQL_FILES or sum(
            len(captured[path]) for path in selected) > MAX_SQL_BYTES:
        raise SQLSourceFailed("Bounded local SQL file set required")
    files = []
    observations = []
    opaque_statements = 0
    try:
        for path in selected:
            if cancellation_check is not None:
                cancellation_check()
            data = captured[path]
            if len(data) > MAX_SQL_FILE_BYTES or b"\x00" in data:
                raise SQLSourceFailed("SQL source is nontext or exceeds review limit")
            try:
                text = data.decode("utf-8")
            except UnicodeError as exc:
                raise SQLSourceFailed("SQL source is not UTF-8 text") from exc
            tokens, dollar_quote_count = _tokens(
                text, dialect=dialect, cancellation_check=cancellation_check)
            statement_count, opaque_statement_count = _parse(
                text, tokens, dialect=dialect,
                cancellation_check=cancellation_check)
            findings = _candidates(tokens, path, source_manifest[path])
            observations.extend(findings)
            opaque_statements += opaque_statement_count
            if opaque_statements > MAX_SQL_STATEMENTS:
                raise SQLSourceFailed("SQL opaque statement count exceeds bound")
            if len(observations) > MAX_CANDIDATES:
                raise SQLSourceFailed("SQL review candidate limit exceeded")
            files.append({"path": path, "sha256": source_manifest[path],
                          "dialect": dialect,
                          "dialect_status": "undetermined" if dialect == "undetermined"
                                            else "caller_declared_unverified",
                          "parse_status": ("partial" if opaque_statement_count
                                            else "parsed"),
                          "coverage_status": ("partial_ast_plus_lexical_rules"
                              if opaque_statement_count else
                              "parsed_ast_plus_lexical_rules"),
                          "statement_count": statement_count,
                          "opaque_statement_count": opaque_statement_count,
                          "token_count": len(tokens),
                          "opaque_dollar_quoted_regions": dollar_quote_count,
                          "candidate_count": len(findings)})
        if source_manifest_digest(root) != source_sha256:
            raise SQLSourceFailed("Local SQL source changed during review")
    except GeneralSemgrepFailed as exc:
        raise SQLSourceFailed("Local SQL source changed during review", [
            {"path": path, "sha256": source_manifest[path],
             "parse_status": "failed", "coverage_status": "failed"}
            for path in selected]) from exc
    except SQLSourceFailed as exc:
        exc.files = [{"path": path, "sha256": source_manifest[path],
                      "parse_status": "failed", "coverage_status": "failed"}
                     for path in selected]
        raise
    parse_status = ("not_applicable" if not files else
                    "partial" if opaque_statements else "parsed")
    coverage_kind = ("no_sql_files" if not files else
        "bounded_partial_ast_and_lexical_review" if opaque_statements else
        "bounded_ast_and_lexical_review")
    receipt = {"profile": PROFILE, "tool": "sql_lexical_review",
               "tool_version": VERSION, "fixed_rule_sha256": RULE_SHA256,
               "parser": "sqlglot", "parser_version": SQLGLOT_VERSION,
               "source_manifest": source_manifest,
               "source_manifest_sha256": source_sha256,
               "source_sha256": source_sha256,
               "scanned_paths": selected, "files": files,
               "dialect": dialect,
               "dialect_status": "undetermined" if dialect == "undetermined"
                                 else "caller_declared_unverified",
               "parse_status": parse_status,
               "coverage_kind": coverage_kind,
               "opaque_statement_count": opaque_statements,
               "observations": observations,
               "suspected_count": len(observations),
               "scanner_execution_performed": True,
               "validation_performed": False, "report_eligible": False,
               "submission_authorized": False, "live_target_scanned": False}
    receipt["report_sha256"] = _sha256(json.dumps(receipt, sort_keys=True,
        separators=(",", ":"), ensure_ascii=True).encode("utf-8"))
    if len(json.dumps(receipt, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("utf-8")) > MAX_RESULT_BYTES:
        raise SQLSourceFailed("SQL review receipt exceeds byte limit")
    return receipt
