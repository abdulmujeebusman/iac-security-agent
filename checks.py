"""Explainable security checks for Terraform source files.

Architecture notes:
- Structural misconfiguration checks run on the ``python-hcl2`` syntax tree so
  comments, braces inside quoted strings, heredocs, multi-line lists,
  ``jsonencode(...)`` expressions, and nested quotes inside ``${...}``
  interpolations are parsed with exact 1-based line numbers.
- Inline JSON policy strings and heredocs are parsed as JSON with line tracking;
  if template expressions (e.g. ``${...}``) make an inline policy invalid JSON,
  a comment-stripped text fallback analyses it so templated policies are never
  skipped silently.
- Secret checks run on the *original* raw text so credentials committed in
  comments or heredocs are still caught. Secret evidence is always redacted.
"""

from __future__ import annotations

import json.decoder as _jd
import re
import sys
from dataclasses import asdict, dataclass
from typing import Any, Callable, Iterator

import hcl2
from hcl2 import SerializationOptions
from hcl2.rules.abstract import LarkRule
from hcl2.rules.base import AttributeRule, BlockRule, ExprTermRule
from hcl2.rules.containers import ObjectElemRule, ObjectRule, TupleRule
from hcl2.rules.functions import FunctionCallRule
from hcl2.rules.indexing import GetAttrExprTermRule, IndexExprTermRule
from hcl2.rules.literal_rules import IdentifierRule, LiteralValueRule
from hcl2.rules.strings import (
    HeredocTemplateRule,
    InterpolationRule,
    StringPartRule,
    StringRule,
)
from lark.exceptions import LarkError

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

MAX_EVIDENCE_CHARS = 180
REDACTED = "<redacted>"
MAX_VAR_DEPTH = 16
DEFAULT_OVERRIDE_NOTE = " (via variable default; may be overridden by tfvars)"

_PLAIN_STR_OPTS = SerializationOptions(preserve_heredocs=False, strip_string_quotes=True)
_UNRESOLVED = object()


@dataclass(frozen=True)
class _EvalItem:
    value: Any
    line: int
    via_default: bool = False


def _title_with_default(title: str, via_default: bool) -> str:
    return f"{title}{DEFAULT_OVERRIDE_NOTE}" if via_default else title


class TerraformParseError(ValueError):
    """Raised when Terraform HCL cannot be parsed; carries raw-text secret findings."""

    def __init__(
        self,
        message: str,
        *,
        line: int = 1,
        column: int | None = None,
        findings: list[dict] | None = None,
    ) -> None:
        super().__init__(message)
        self.line = line
        self.column = column
        self.findings = findings if findings is not None else []


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    line: int
    evidence: str
    resource: str | None = None
    resource_type: str | None = None
    resource_name: str | None = None
    target_resource: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------------------
# Text helpers (kept for raw-text secret scanning and templated policy fallback)
# ---------------------------------------------------------------------------

_HEREDOC_START = re.compile(r"<<-?\s*([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n")


def strip_comments(text: str) -> str:
    """Blank out HCL comments (``#``, ``//``, ``/* */``) preserving positions.

    Every removed character is replaced by a space (newlines are kept), so line
    numbers and character offsets in the result match the original text.
    Comment markers inside quoted strings and heredocs are left alone.
    """
    out = list(text)
    i, n = 0, len(text)

    def blank(start: int, end: int) -> None:
        for k in range(start, end):
            if out[k] not in "\r\n":
                out[k] = " "

    while i < n:
        ch = text[i]

        if ch == '"':
            i += 1
            while i < n and text[i] != '"' and text[i] != "\n":
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue

        if ch == "<" and text.startswith("<<", i):
            heredoc = _HEREDOC_START.match(text, i)
            if heredoc:
                marker = heredoc.group(1)
                end = re.compile(rf"^[ \t]*{re.escape(marker)}[ \t]*$", re.MULTILINE)
                closing = end.search(text, heredoc.end())
                i = closing.end() if closing else n
                continue

        if ch == "#" or text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end == -1 else end
            blank(i, end)
            i = end
            continue

        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end == -1 else end + 2
            blank(i, end)
            i = end
            continue

        i += 1

    return "".join(out)


def _line_number(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def _clean(value: str) -> str:
    """Remove control characters so evidence can't smuggle terminal escapes."""
    return "".join(c if c.isprintable() else " " for c in value)


def _evidence(text: str, line: int) -> str:
    lines = text.splitlines()
    if not 0 < line <= len(lines):
        return ""
    return _clean(lines[line - 1].strip())[:MAX_EVIDENCE_CHARS]


def _redacted_evidence(text: str, line: int) -> str:
    lines = text.splitlines()
    if not 0 < line <= len(lines):
        return ""
    value = lines[line - 1].strip()
    value = re.sub(r'"[^"]*"', f'"{REDACTED}"', value)
    value = re.sub(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", REDACTED, value)
    if re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", value):
        value = f"-----BEGIN PRIVATE KEY----- {REDACTED}"
    return _clean(value)[:MAX_EVIDENCE_CHARS]


def _matches(pattern: str, text: str, flags: int = re.IGNORECASE) -> list[tuple[int, str]]:
    return [(_line_number(text, m.start()), m.group(0)) for m in re.finditer(pattern, text, flags)]


# ---------------------------------------------------------------------------
# HCL2 AST helpers
# ---------------------------------------------------------------------------

def _walk_ast(
    node: LarkRule,
    ancestors: tuple[LarkRule, ...] = (),
    *,
    skip_variables: bool = False,
) -> Iterator[tuple[LarkRule, tuple[LarkRule, ...]]]:
    """Yield ``(rule_node, ancestors)`` in pre-order across the HCL2 IR tree."""
    if skip_variables and isinstance(node, BlockRule) and _block_parts(node)[0] == "variable":
        return
    yield node, ancestors
    next_ancestors = ancestors + (node,)
    for child in getattr(node, "children", ()) or ():
        if isinstance(child, LarkRule):
            yield from _walk_ast(child, next_ancestors, skip_variables=skip_variables)


def _block_parts(block: BlockRule) -> tuple[str, list[str]]:
    labels = [str(lbl.serialize(_PLAIN_STR_OPTS)) for lbl in block.labels]
    if not labels:
        return "", []
    return labels[0].lower(), labels[1:]


def _key_name(node: AttributeRule | ObjectElemRule) -> str:
    if isinstance(node, AttributeRule):
        return str(node.identifier.serialize(_PLAIN_STR_OPTS))
    raw = str(node.key.serialize(_PLAIN_STR_OPTS))
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        return raw[1:-1]
    return raw


def _unwrap_expr(node: Any) -> Any:
    while isinstance(node, ExprTermRule):
        non_none = [c for c in node.children if c is not None]
        if len(non_none) != 1:
            return node
        node = non_none[0]
    return node


def _has_interpolation(string_rule: StringRule) -> bool:
    for node, _ in _walk_ast(string_rule):
        if isinstance(node, InterpolationRule):
            return True
    return False


def _string_value(node: Any) -> tuple[str, int, bool] | None:
    """Return ``(text, line, has_interpolation)`` if ``node`` is a string literal."""
    inner = _unwrap_expr(node)
    if isinstance(inner, StringRule):
        return (
            str(inner.serialize(_PLAIN_STR_OPTS)),
            inner.meta.line,
            _has_interpolation(inner),
        )
    return None


def _is_bool_literal(expr: Any, expected: bool) -> tuple[bool, int]:
    inner = _unwrap_expr(expr)
    if isinstance(inner, LiteralValueRule) and inner.serialize() is expected:
        return True, inner.meta.line
    return False, 0


def _block_direct_attr(block: BlockRule, name: str) -> AttributeRule | None:
    target = name.lower()
    for child in block.body.children:
        if isinstance(child, AttributeRule) and _key_name(child).lower() == target:
            return child
    return None


def _collect_var_defaults(tree: LarkRule) -> dict[str, Any]:
    """Map variable names to their ``default`` AST expressions."""
    defaults: dict[str, Any] = {}
    for child in tree.body.children:
        if not isinstance(child, BlockRule):
            continue
        kind, labels = _block_parts(child)
        if kind != "variable" or not labels:
            continue
        default_attr = _block_direct_attr(child, "default")
        if default_attr is not None:
            defaults[labels[0]] = default_attr.expression
    return defaults


def _reanchor_eval(item: _EvalItem, line: int, via_default: bool) -> _EvalItem:
    use_default = item.via_default or via_default
    val = item.value
    if isinstance(val, list):
        val = [
            _reanchor_eval(el, line, use_default) if isinstance(el, _EvalItem) else el
            for el in val
        ]
    elif isinstance(val, dict):
        val = {
            k: (_reanchor_eval(v, line, use_default) if isinstance(v, _EvalItem) else v)
            for k, v in val.items()
        }
    return _EvalItem(val, line, use_default)


def _node_line(node: Any, fallback: int = 1) -> int:
    meta = getattr(node, "meta", None)
    if meta is not None and not getattr(meta, "empty", True):
        return meta.line
    return fallback


def _eval_expr(
    node: Any,
    var_defaults: dict[str, Any],
    visiting: frozenset[str] = frozenset(),
    depth: int = 0,
) -> _EvalItem | object:
    """Evaluate literals and ``var.*`` defaults with cycle and depth protection."""
    if depth > MAX_VAR_DEPTH:
        return _UNRESOLVED

    outer_line = _node_line(node)
    inner = _unwrap_expr(node)
    line = _node_line(inner, outer_line)

    if isinstance(inner, LiteralValueRule):
        return _EvalItem(inner.serialize(), line, False)

    if isinstance(inner, StringRule):
        chunks: list[str] = []
        used_default = False
        for child in inner.children:
            if not isinstance(child, StringPartRule):
                continue
            content = child.content
            if isinstance(content, InterpolationRule):
                sub = _eval_expr(content.expression, var_defaults, visiting, depth + 1)
                if not isinstance(sub, _EvalItem) or not isinstance(
                    sub.value, (str, int, float, bool)
                ):
                    return _UNRESOLVED
                if isinstance(sub.value, bool):
                    chunks.append("true" if sub.value else "false")
                else:
                    chunks.append(str(sub.value))
                used_default = used_default or sub.via_default
            elif isinstance(content, LarkRule):
                return _UNRESOLVED
            else:
                txt = str(child.serialize(_PLAIN_STR_OPTS))
                if txt.startswith("$${"):
                    txt = "${" + txt[3:]
                elif txt.startswith("%%{"):
                    txt = "%{" + txt[3:]
                chunks.append(txt)
        return _EvalItem("".join(chunks), line, used_default)

    if isinstance(inner, TupleRule):
        elems = [
            _eval_expr(elem, var_defaults, visiting, depth + 1)
            for elem in inner.elements
        ]
        return _EvalItem(elems, line, False)

    if isinstance(inner, ObjectRule):
        mapping: dict[str, Any] = {}
        for child in inner.children:
            if isinstance(child, ObjectElemRule):
                mapping[_key_name(child)] = _eval_expr(
                    child.expression, var_defaults, visiting, depth + 1
                )
        return _EvalItem(mapping, line, False)

    if isinstance(inner, GetAttrExprTermRule):
        base = _unwrap_expr(inner.expr_term)
        attr_name = str(inner.get_attr.serialize(_PLAIN_STR_OPTS)).lstrip(".")
        if isinstance(base, IdentifierRule) and str(base.serialize(_PLAIN_STR_OPTS)) == "var":
            if attr_name in visiting or attr_name not in var_defaults:
                return _UNRESOLVED
            resolved = _eval_expr(
                var_defaults[attr_name],
                var_defaults,
                visiting | {attr_name},
                depth + 1,
            )
            if not isinstance(resolved, _EvalItem):
                return _UNRESOLVED
            return _reanchor_eval(resolved, line, via_default=True)

        base_eval = _eval_expr(inner.expr_term, var_defaults, visiting, depth + 1)
        if (
            isinstance(base_eval, _EvalItem)
            and isinstance(base_eval.value, dict)
            and attr_name in base_eval.value
        ):
            target = base_eval.value[attr_name]
            if isinstance(target, _EvalItem):
                return _reanchor_eval(target, line, via_default=base_eval.via_default)
        return _UNRESOLVED

    if isinstance(inner, IndexExprTermRule):
        base_eval = _eval_expr(inner.children[0], var_defaults, visiting, depth + 1)
        idx_eval = _eval_expr(
            inner.children[1].index_expression, var_defaults, visiting, depth + 1
        )
        if not isinstance(base_eval, _EvalItem) or not isinstance(idx_eval, _EvalItem):
            return _UNRESOLVED
        used_default = base_eval.via_default or idx_eval.via_default
        if (
            isinstance(base_eval.value, dict)
            and isinstance(idx_eval.value, str)
            and idx_eval.value in base_eval.value
        ):
            target = base_eval.value[idx_eval.value]
            if isinstance(target, _EvalItem):
                return _reanchor_eval(target, line, via_default=used_default)
        elif (
            isinstance(base_eval.value, list)
            and isinstance(idx_eval.value, int)
            and not isinstance(idx_eval.value, bool)
            and 0 <= idx_eval.value < len(base_eval.value)
        ):
            target = base_eval.value[idx_eval.value]
            if isinstance(target, _EvalItem):
                return _reanchor_eval(target, line, via_default=used_default)
        return _UNRESOLVED

    return _UNRESOLVED


def _resolved_string(
    expr: Any, var_defaults: dict[str, Any]
) -> tuple[str, int, bool] | None:
    res = _eval_expr(expr, var_defaults)
    if isinstance(res, _EvalItem) and isinstance(res.value, str):
        return res.value, res.line, res.via_default
    return None


def _resolved_string_list(
    expr: Any, var_defaults: dict[str, Any]
) -> list[tuple[str, int, bool]]:
    res = _eval_expr(expr, var_defaults)
    if not isinstance(res, _EvalItem):
        return []
    if isinstance(res.value, str):
        return [(res.value, res.line, res.via_default)]
    if isinstance(res.value, list):
        return [
            (el.value, el.line, el.via_default or res.via_default)
            for el in res.value
            if isinstance(el, _EvalItem) and isinstance(el.value, str)
        ]
    return []


def _resolved_bool(
    expr: Any, expected: bool, var_defaults: dict[str, Any]
) -> tuple[bool, int, bool]:
    res = _eval_expr(expr, var_defaults)
    if isinstance(res, _EvalItem) and res.value is expected:
        return True, res.line, res.via_default
    return False, 0, False


def _expr_is_incomplete(res: Any) -> bool:
    if res is _UNRESOLVED:
        return True
    if isinstance(res, _EvalItem) and isinstance(res.value, list):
        return any(el is _UNRESOLVED for el in res.value)
    return False


def _strings_from_eval(res: Any) -> list[tuple[str, int, bool]]:
    if not isinstance(res, _EvalItem):
        return []
    if isinstance(res.value, str):
        return [(res.value, res.line, res.via_default)]
    if isinstance(res.value, list):
        return [
            (el.value, el.line, el.via_default or res.via_default)
            for el in res.value
            if isinstance(el, _EvalItem) and isinstance(el.value, str)
        ]
    return []


def _fallback_string_literals(expr: Any) -> list[tuple[str, int]]:
    """Collect static string literals inside an unevaluated HCL expression."""
    found: list[tuple[str, int]] = []
    if not isinstance(expr, LarkRule):
        return found
    for sub, _ in _walk_ast(expr):
        if isinstance(sub, StringRule) and not _has_interpolation(sub):
            found.append((str(sub.serialize(_PLAIN_STR_OPTS)), sub.meta.line))
    return found


def _warn_unevaluated(
    line: int, attr_name: str, warned: set[tuple[int, str]]
) -> None:
    key = (line, attr_name)
    if key in warned:
        return
    warned.add(key)
    print(
        f"Warning: line {line}: attribute '{attr_name}' could not be statically evaluated.",
        file=sys.stderr,
    )


_S3_BUCKET_REF_SERIALIZED = re.compile(
    r'^"?\$\{\s*aws_s3_bucket\.([A-Za-z0-9_-]+)\.(?:id|bucket)\s*\}"?$',
    re.IGNORECASE,
)


def _extract_s3_bucket_ref(expr: Any) -> str | None:
    serialized = str(expr.serialize()).strip()
    match = _S3_BUCKET_REF_SERIALIZED.match(serialized)
    return match.group(1) if match else None


def _resource_context_from_tree(
    tree: LarkRule, line: int
) -> tuple[str | None, str | None, str | None]:
    """Return the innermost ``resource``/``data``/``variable`` block containing ``line``."""
    best: tuple[str | None, str | None, str | None] = (None, None, None)
    for node, _ in _walk_ast(tree):
        if not isinstance(node, BlockRule) or node.meta.empty:
            continue
        if not (node.meta.line <= line <= node.meta.end_line):
            continue
        kind, labels = _block_parts(node)
        if kind in {"resource", "data"} and len(labels) >= 2:
            prefix = "data." if kind == "data" else ""
            best = (f"{prefix}{labels[0]}.{labels[1]}", labels[0], labels[1])
        elif kind == "variable" and len(labels) >= 1:
            best = (f"variable.{labels[0]}", "variable", labels[0])
    return best


# ---------------------------------------------------------------------------
# Line-preserving JSON parser & text fallback for inline IAM policy strings
# ---------------------------------------------------------------------------

def _parse_json_with_lines(raw_json: str, base_line: int) -> tuple[str, Any, int]:
    """Parse RFC 8259 JSON into ``(kind, value, line)`` tuples."""
    ws = _jd.WHITESPACE.match
    n = len(raw_json)

    def line_at(idx: int) -> int:
        return base_line + raw_json.count("\n", 0, idx)

    def parse_at(idx: int) -> tuple[tuple[str, Any, int], int]:
        idx = ws(raw_json, idx).end()
        if idx >= n:
            raise ValueError("unexpected end of JSON")
        ch = raw_json[idx]
        line = line_at(idx)

        if ch == '"':
            val, end = _jd.scanstring(raw_json, idx + 1)
            return ("str", val, line), end

        if ch == "{":
            items: list[tuple[str, tuple[str, Any, int], int]] = []
            idx = ws(raw_json, idx + 1).end()
            if idx < n and raw_json[idx] == "}":
                return ("obj", items, line), idx + 1
            while True:
                idx = ws(raw_json, idx).end()
                if idx >= n or raw_json[idx] != '"':
                    raise ValueError("expected JSON object key")
                key_line = line_at(idx)
                key, idx = _jd.scanstring(raw_json, idx + 1)
                idx = ws(raw_json, idx).end()
                if idx >= n or raw_json[idx] != ":":
                    raise ValueError("expected ':'")
                val_node, idx = parse_at(idx + 1)
                items.append((key, val_node, key_line))
                idx = ws(raw_json, idx).end()
                if idx < n and raw_json[idx] == "}":
                    return ("obj", items, line), idx + 1
                if idx >= n or raw_json[idx] != ",":
                    raise ValueError("expected ',' or '}'")
                idx += 1

        if ch == "[":
            arr: list[tuple[str, Any, int]] = []
            idx = ws(raw_json, idx + 1).end()
            if idx < n and raw_json[idx] == "]":
                return ("arr", arr, line), idx + 1
            while True:
                elem, idx = parse_at(idx)
                arr.append(elem)
                idx = ws(raw_json, idx).end()
                if idx < n and raw_json[idx] == "]":
                    return ("arr", arr, line), idx + 1
                if idx >= n or raw_json[idx] != ",":
                    raise ValueError("expected ',' or ']'")
                idx += 1

        for literal, value in (("true", True), ("false", False), ("null", None)):
            if raw_json.startswith(literal, idx):
                return ("lit", value, line), idx + len(literal)

        num_match = _jd.NUMBER_RE.match(raw_json, idx)
        if not num_match:
            raise ValueError("invalid JSON token")
        return ("num", num_match.group(0), line), num_match.end()

    root, end_idx = parse_at(0)
    if ws(raw_json, end_idx).end() != n:
        raise ValueError("trailing data after JSON value")
    return root


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

_PUBLIC_ACLS = {"public-read", "public-read-write", "authenticated-read"}
_PUBLIC_GRANT_URI = re.compile(
    r"acs\.amazonaws\.com/groups/global/(?:AllUsers|AuthenticatedUsers)",
    re.IGNORECASE,
)
_PUBLIC_ACCESS_BLOCK_ATTRS = {
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
}


def check_public_s3(
    tree: LarkRule, raw_text: str, var_defaults: dict[str, Any] | None = None
) -> list[Finding]:
    var_defaults = var_defaults or {}
    findings: list[Finding] = []
    seen_acl_lines: set[int] = set()
    warned: set[tuple[int, str]] = set()

    def add_public_acl(line: int, via_default: bool = False) -> None:
        if line in seen_acl_lines:
            return
        seen_acl_lines.add(line)
        findings.append(
            Finding(
                "S3_PUBLIC_ACL",
                "HIGH",
                _title_with_default("S3 bucket may be publicly accessible", via_default),
                line,
                _evidence(raw_text, line),
            )
        )

    for node, ancestors in _walk_ast(tree, skip_variables=True):
        if isinstance(node, (AttributeRule, ObjectElemRule)):
            key = _key_name(node).lower()
            if key == "acl":
                res = _eval_expr(node.expression, var_defaults)
                if isinstance(res, _EvalItem) and isinstance(res.value, str):
                    if res.value.lower() in _PUBLIC_ACLS:
                        add_public_acl(res.line, res.via_default)
                elif res is _UNRESOLVED:
                    emitted = False
                    for lit_val, lit_line in _fallback_string_literals(node.expression):
                        if lit_val.lower() in _PUBLIC_ACLS:
                            add_public_acl(lit_line)
                            emitted = True
                    if not emitted:
                        _warn_unevaluated(_node_line(node), _key_name(node), warned)
            elif key in _PUBLIC_ACCESS_BLOCK_ATTRS:
                res = _eval_expr(node.expression, var_defaults)
                if res is _UNRESOLVED:
                    _warn_unevaluated(_node_line(node), _key_name(node), warned)
                    continue
                if isinstance(res, _EvalItem) and res.value is False:
                    line, via_default = res.line, res.via_default
                    target_resource = None
                    for anc in reversed(ancestors):
                        if isinstance(anc, BlockRule):
                            kind, labels = _block_parts(anc)
                            if (
                                kind == "resource"
                                and labels
                                and labels[0].lower() == "aws_s3_bucket_public_access_block"
                            ):
                                bucket_attr = _block_direct_attr(anc, "bucket")
                                ref = _extract_s3_bucket_ref(bucket_attr.expression) if bucket_attr else None
                                if ref:
                                    target_resource = f"aws_s3_bucket.{ref}"
                                break
                    findings.append(
                        Finding(
                            "S3_PUBLIC_ACCESS_BLOCK_DISABLED",
                            "HIGH",
                            _title_with_default(
                                "S3 public-access protection is disabled", via_default
                            ),
                            line,
                            _evidence(raw_text, line),
                            target_resource=target_resource,
                        )
                    )
            else:
                sval = _resolved_string(node.expression, var_defaults)
                if sval and _PUBLIC_GRANT_URI.search(sval[0]):
                    add_public_acl(sval[1], sval[2])

        elif isinstance(node, StringRule):
            text_val = str(node.serialize(_PLAIN_STR_OPTS))
            if _PUBLIC_GRANT_URI.search(text_val):
                add_public_acl(node.meta.line)

        elif isinstance(node, HeredocTemplateRule):
            body = str(node.serialize(_PLAIN_STR_OPTS))
            base_line = node.meta.line + 1
            for match in _PUBLIC_GRANT_URI.finditer(body):
                add_public_acl(base_line + body.count("\n", 0, match.start()))

    return findings


_CIDR_ATTRS = {
    "cidr_blocks",
    "ipv6_cidr_blocks",
    "cidr_block",
    "ipv6_cidr_block",
    "cidr_ipv4",
    "cidr_ipv6",
}


def _is_ingress_context(
    ancestors: tuple[LarkRule, ...],
    var_defaults: dict[str, Any],
    warned: set[tuple[int, str]] | None = None,
) -> tuple[bool, bool]:
    """Decide whether a CIDR attribute controls inbound traffic; return ``(is_ingress, via_default)``."""
    for anc in reversed(ancestors):
        if isinstance(anc, (AttributeRule, ObjectElemRule)):
            key = _key_name(anc).lower()
            if key == "ingress":
                return True, False
            if key in {"egress", "route"}:
                return False, False
            continue

        if not isinstance(anc, BlockRule):
            continue

        kind, labels = _block_parts(anc)
        if kind == "content":
            continue
        if kind == "dynamic" and labels:
            kind = labels[0].lower()

        if kind == "ingress":
            return True, False
        if kind in {"egress", "route"}:
            return False, False

        if kind == "resource" and len(labels) >= 2:
            rtype = labels[0].lower()
            if rtype == "aws_vpc_security_group_ingress_rule":
                return True, False
            if rtype == "aws_security_group_rule":
                type_attr = _block_direct_attr(anc, "type")
                if type_attr:
                    res = _eval_expr(type_attr.expression, var_defaults)
                    if res is _UNRESOLVED and warned is not None:
                        _warn_unevaluated(_node_line(type_attr), _key_name(type_attr), warned)
                    if isinstance(res, _EvalItem) and isinstance(res.value, str) and res.value.lower() == "ingress":
                        return True, res.via_default
                return False, False
            if rtype == "aws_network_acl_rule":
                egress_attr = _block_direct_attr(anc, "egress")
                if egress_attr:
                    res = _eval_expr(egress_attr.expression, var_defaults)
                    if res is _UNRESOLVED and warned is not None:
                        _warn_unevaluated(_node_line(egress_attr), _key_name(egress_attr), warned)
                    if isinstance(res, _EvalItem):
                        if res.value is True:
                            return False, False
                        if res.value is False:
                            return True, res.via_default
                return True, False
            return False, False

    return False, False


def check_open_ingress(
    tree: LarkRule, raw_text: str, var_defaults: dict[str, Any] | None = None
) -> list[Finding]:
    var_defaults = var_defaults or {}
    findings: list[Finding] = []
    warned: set[tuple[int, str]] = set()

    for node, ancestors in _walk_ast(tree, skip_variables=True):
        if not isinstance(node, (AttributeRule, ObjectElemRule)):
            continue
        if _key_name(node).lower() not in _CIDR_ATTRS:
            continue
        is_ingress, ctx_via_default = _is_ingress_context(ancestors, var_defaults, warned)
        if not is_ingress:
            continue

        res = _eval_expr(node.expression, var_defaults)
        seen_pairs: set[tuple[int, str]] = set()
        emitted = False

        for val, line, via_default in _strings_from_eval(res):
            if val not in {"0.0.0.0/0", "::/0"}:
                continue
            seen_pairs.add((line, val))
            emitted = True
            base_title = (
                "Network ingress is open to the entire IPv6 internet"
                if val == "::/0"
                else "Network ingress is open to the entire IPv4 internet"
            )
            title = _title_with_default(base_title, via_default or ctx_via_default)
            findings.append(Finding("OPEN_INGRESS", "HIGH", title, line, _evidence(raw_text, line)))

        if _expr_is_incomplete(res):
            for lit_val, lit_line in _fallback_string_literals(node.expression):
                if lit_val not in {"0.0.0.0/0", "::/0"} or (lit_line, lit_val) in seen_pairs:
                    continue
                seen_pairs.add((lit_line, lit_val))
                emitted = True
                base_title = (
                    "Network ingress is open to the entire IPv6 internet"
                    if lit_val == "::/0"
                    else "Network ingress is open to the entire IPv4 internet"
                )
                title = _title_with_default(base_title, ctx_via_default)
                findings.append(Finding("OPEN_INGRESS", "HIGH", title, lit_line, _evidence(raw_text, lit_line)))
            if not emitted:
                _warn_unevaluated(_node_line(node), _key_name(node), warned)

    return findings


_IAM_ACTION_WILDCARD_VALUE = re.compile(r"^(?:\*(?::\*)?|[A-Za-z][A-Za-z0-9-]*:\*)$")

# Fallback regexes used only when an inline policy string/heredoc is not valid JSON
# (for example, when Terraform template expressions like `${...}` are spliced in).
_FALLBACK_IAM_ATTRIBUTE = re.compile(
    r'"?\b(actions?|resources?)"?\s*[=:]\s*(\[[^\]]*\]|"[^"\n]*")',
    re.IGNORECASE,
)
_FALLBACK_ACTION_WILDCARD = re.compile(r'"(?:\*(?::\*)?|[A-Za-z][A-Za-z0-9-]*:\*)"')
_FALLBACK_RESOURCE_WILDCARD = re.compile(r'"\*"')
_FALLBACK_DENY_EFFECT = re.compile(r'"?\beffect"?\s*[=:]\s*"deny"', re.IGNORECASE)


def _container_is_deny(
    ancestors: tuple[LarkRule, ...], var_defaults: dict[str, Any]
) -> bool:
    """True when the innermost enclosing HCL block or object sets ``effect = "Deny"``."""
    for anc in reversed(ancestors):
        if isinstance(anc, BlockRule):
            effect_attr = _block_direct_attr(anc, "effect")
            sval = _resolved_string(effect_attr.expression, var_defaults) if effect_attr else None
            return bool(sval and sval[0].lower() == "deny")
        if isinstance(anc, ObjectRule):
            for child in anc.children:
                if isinstance(child, ObjectElemRule) and _key_name(child).lower() == "effect":
                    sval = _resolved_string(child.expression, var_defaults)
                    return bool(sval and sval[0].lower() == "deny")
            return False
    return False


def _scan_json_iam_node(
    node: tuple[str, Any, int],
    raw_text: str,
    seen: set[int],
    findings: list[Finding],
) -> None:
    kind, val, _ = node
    if kind == "arr":
        for item in val:
            _scan_json_iam_node(item, raw_text, seen, findings)
        return
    if kind != "obj":
        return

    is_deny = any(
        k.lower() == "effect" and v[0] == "str" and v[1].lower() == "deny"
        for k, v, _ in val
    )

    for key, child, _ in val:
        lower_key = key.lower()
        if lower_key in {"action", "actions", "resource", "resources"}:
            if is_deny:
                continue
            is_action = lower_key.startswith("action")
            candidates: list[tuple[str, int]] = []
            if child[0] == "str":
                candidates.append((child[1], child[2]))
            elif child[0] == "arr":
                candidates.extend((el[1], el[2]) for el in child[1] if el[0] == "str")

            for s_val, line in candidates:
                matched = (
                    bool(_IAM_ACTION_WILDCARD_VALUE.match(s_val))
                    if is_action
                    else s_val == "*"
                )
                if matched and line not in seen:
                    seen.add(line)
                    findings.append(
                        Finding(
                            "IAM_WILDCARD",
                            "HIGH",
                            "IAM policy grants a wildcard action or resource",
                            line,
                            _evidence(raw_text, line),
                        )
                    )
        else:
            _scan_json_iam_node(child, raw_text, seen, findings)


def _fallback_text_block_end(text: str, open_brace: int) -> int:
    depth = 0
    i, n = open_brace, len(text)
    while i < n:
        if text[i] == '"':
            i += 1
            while i < n and text[i] != '"' and text[i] != "\n":
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _fallback_is_deny_in_text(body: str, position: int) -> bool:
    """Locate innermost ``{ ... }`` around ``position`` in a templated policy string."""
    spans: list[tuple[int, int]] = []
    stack: list[int] = []
    i, n = 0, len(body)
    while i < n:
        if body[i] == '"':
            i += 1
            while i < n and body[i] != '"' and body[i] != "\n":
                i += 2 if body[i] == "\\" else 1
            i += 1
            continue
        if body.startswith("${", i) or body.startswith("%{", i):
            end = _fallback_text_block_end(body, i + 1)
            i = end
            continue
        if body[i] == "{":
            stack.append(i)
        elif body[i] == "}" and stack:
            spans.append((stack.pop(), i + 1))
        i += 1
    while stack:
        spans.append((stack.pop(), n))

    enclosing = [(s, e) for s, e in spans if s < position < e]
    if not enclosing:
        return False
    open_b, close_e = max(enclosing, key=lambda pair: pair[0])
    inner = body[open_b + 1 : close_e - 1]

    # Strip child `{ ... }` blocks before checking `Effect = "Deny"`.
    parts: list[str] = []
    depth = 0
    j = 0
    while j < len(inner):
        if inner[j] == '"':
            end_q = j + 1
            while end_q < len(inner) and inner[end_q] != '"' and inner[end_q] != "\n":
                end_q += 2 if inner[end_q] == "\\" else 1
            if depth == 0:
                parts.append(inner[j : end_q + 1])
            j = end_q + 1
            continue
        if inner[j] == "{":
            depth += 1
        elif inner[j] == "}" and depth > 0:
            depth -= 1
        elif depth == 0:
            parts.append(inner[j])
        j += 1

    return bool(_FALLBACK_DENY_EFFECT.search("".join(parts)))


def _scan_templated_policy_fallback(
    body: str,
    base_line: int,
    raw_text: str,
    seen: set[int],
    findings: list[Finding],
) -> None:
    stripped = strip_comments(body)
    for match in _FALLBACK_IAM_ATTRIBUTE.finditer(stripped):
        is_action = match.group(1).lower().startswith("action")
        pattern = _FALLBACK_ACTION_WILDCARD if is_action else _FALLBACK_RESOURCE_WILDCARD
        wildcards = list(pattern.finditer(match.group(2)))
        if not wildcards or _fallback_is_deny_in_text(stripped, match.start()):
            continue
        for wildcard in wildcards:
            offset = match.start(2) + wildcard.start()
            line = base_line + stripped.count("\n", 0, offset)
            if line in seen:
                continue
            seen.add(line)
            findings.append(
                Finding(
                    "IAM_WILDCARD",
                    "HIGH",
                    "IAM policy grants a wildcard action or resource",
                    line,
                    _evidence(raw_text, line),
                )
            )


def _analyse_inline_policy_text(
    policy_text: str,
    base_line: int,
    raw_text: str,
    seen: set[int],
    findings: list[Finding],
    *,
    always_fallback: bool = False,
) -> None:
    trimmed = policy_text.lstrip()
    if not trimmed.startswith(("{", "[")):
        if always_fallback:
            _scan_templated_policy_fallback(policy_text, base_line, raw_text, seen, findings)
        return
    try:
        json_tree = _parse_json_with_lines(policy_text, base_line)
    except Exception:
        # Never skip a templated/non-JSON inline policy silently.
        _scan_templated_policy_fallback(policy_text, base_line, raw_text, seen, findings)
        return
    _scan_json_iam_node(json_tree, raw_text, seen, findings)


_POLICY_ATTR_NAMES = {"policy", "assume_role_policy"}
_POLICY_DOC_REF = re.compile(
    r'^"?\$\{\s*data\.aws_iam_policy_document\.([A-Za-z0-9_-]+)\.json\s*\}"?$',
    re.IGNORECASE,
)


def check_wildcard_iam(
    tree: LarkRule, raw_text: str, var_defaults: dict[str, Any] | None = None
) -> list[Finding]:
    var_defaults = var_defaults or {}
    findings: list[Finding] = []
    seen: set[int] = set()
    warned: set[tuple[int, str]] = set()

    defined_policy_docs: set[str] = set()
    for child in tree.body.children:
        if isinstance(child, BlockRule):
            kind, labels = _block_parts(child)
            if (
                kind == "data"
                and len(labels) >= 2
                and labels[0].lower() == "aws_iam_policy_document"
            ):
                defined_policy_docs.add(labels[1])

    for node, ancestors in _walk_ast(tree, skip_variables=True):
        if isinstance(node, (AttributeRule, ObjectElemRule)):
            key = _key_name(node).lower()
            if key in {"action", "actions", "resource", "resources"}:
                if _container_is_deny(ancestors, var_defaults):
                    continue
                is_action = key.startswith("action")
                res = _eval_expr(node.expression, var_defaults)
                emitted = False
                for val, line, via_default in _strings_from_eval(res):
                    matched = (
                        bool(_IAM_ACTION_WILDCARD_VALUE.match(val))
                        if is_action
                        else val == "*"
                    )
                    if matched:
                        emitted = True
                        if line not in seen:
                            seen.add(line)
                            findings.append(
                                Finding(
                                    "IAM_WILDCARD",
                                    "HIGH",
                                    _title_with_default(
                                        "IAM policy grants a wildcard action or resource",
                                        via_default,
                                    ),
                                    line,
                                    _evidence(raw_text, line),
                                )
                            )
                if _expr_is_incomplete(res):
                    for lit_val, lit_line in _fallback_string_literals(node.expression):
                        matched = (
                            bool(_IAM_ACTION_WILDCARD_VALUE.match(lit_val))
                            if is_action
                            else lit_val == "*"
                        )
                        if matched:
                            emitted = True
                            if lit_line not in seen:
                                seen.add(lit_line)
                                findings.append(
                                    Finding(
                                        "IAM_WILDCARD",
                                        "HIGH",
                                        "IAM policy grants a wildcard action or resource",
                                        lit_line,
                                        _evidence(raw_text, lit_line),
                                    )
                                )
                    if not emitted:
                        _warn_unevaluated(_node_line(node), _key_name(node), warned)
            elif key in _POLICY_ATTR_NAMES:
                inner_expr = _unwrap_expr(node.expression)
                if isinstance(inner_expr, FunctionCallRule):
                    fn_name = str(inner_expr.children[0].serialize(_PLAIN_STR_OPTS))
                    if fn_name.lower() != "jsonencode":
                        print(
                            f"Warning: line {node.meta.line}: policy expression "
                            f"'{fn_name}(...)' cannot be statically analysed.",
                            file=sys.stderr,
                        )
                elif not isinstance(inner_expr, (StringRule, HeredocTemplateRule, ObjectRule)):
                    sval = _resolved_string(node.expression, var_defaults)
                    if sval and sval[2]:
                        before = len(findings)
                        _analyse_inline_policy_text(
                            sval[0], sval[1], raw_text, seen, findings
                        )
                        for added in findings[before:]:
                            added.line = sval[1]
                            added.evidence = _evidence(raw_text, sval[1])
                            added.title = _title_with_default(added.title, True)
                    else:
                        doc_match = _POLICY_DOC_REF.match(
                            str(node.expression.serialize()).strip()
                        )
                        if not (doc_match and doc_match.group(1) in defined_policy_docs):
                            _warn_unevaluated(_node_line(node), _key_name(node), warned)

        elif isinstance(node, HeredocTemplateRule):
            body = str(node.serialize(_PLAIN_STR_OPTS))
            _analyse_inline_policy_text(
                body, node.meta.line + 1, raw_text, seen, findings, always_fallback=True
            )

        elif isinstance(node, StringRule):
            body = str(node.serialize(_PLAIN_STR_OPTS))
            _analyse_inline_policy_text(body, node.meta.line, raw_text, seen, findings)

    return findings


def check_unencrypted_storage(
    tree: LarkRule, raw_text: str, var_defaults: dict[str, Any] | None = None
) -> list[Finding]:
    var_defaults = var_defaults or {}
    findings: list[Finding] = []
    warned: set[tuple[int, str]] = set()
    for node, _ in _walk_ast(tree, skip_variables=True):
        if not isinstance(node, (AttributeRule, ObjectElemRule)):
            continue
        if _key_name(node).lower() not in {"encrypted", "storage_encrypted"}:
            continue
        res = _eval_expr(node.expression, var_defaults)
        if res is _UNRESOLVED:
            _warn_unevaluated(_node_line(node), _key_name(node), warned)
            continue
        if isinstance(res, _EvalItem) and res.value is False:
            findings.append(
                Finding(
                    "UNENCRYPTED_STORAGE",
                    "HIGH",
                    _title_with_default(
                        "Storage encryption is explicitly disabled", res.via_default
                    ),
                    res.line,
                    _evidence(raw_text, res.line),
                )
            )
    return findings


_SENSITIVE_NAME = r"(?:password|passwd|secret|api[_-]?key|token|private[_-]?key|access[_-]?key|secret[_-]?key)"
_LITERAL_SECRET = re.compile(
    rf'\b[A-Za-z0-9_]*{_SENSITIVE_NAME}\s*=\s*"([^"\n]*)"',
    re.IGNORECASE,
)


def _looks_literal(value: str, min_length: int = 8) -> bool:
    """True for a hard-coded value; False for interpolations or short/empty values."""
    return len(value) >= min_length and "${" not in value


def check_hardcoded_secrets(text: str, tree: LarkRule | None = None) -> list[Finding]:
    """Detect credentials. Runs on the original raw text; evidence is redacted."""
    findings: list[Finding] = []
    seen: set[int] = set()

    def add(line: int, title: str) -> None:
        if line in seen:
            return
        seen.add(line)
        findings.append(
            Finding("HARDCODED_SECRET", "CRITICAL", title, line, _redacted_evidence(text, line))
        )

    for line, _ in _matches(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", text, 0):
        add(line, "An AWS access key ID appears hardcoded in Terraform")

    for line, _ in _matches(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", text, 0):
        add(line, "A private key appears hardcoded in Terraform")

    for match in _LITERAL_SECRET.finditer(text):
        if _looks_literal(match.group(1)):
            add(
                _line_number(text, match.start()),
                "A credential-like value appears hardcoded in Terraform",
            )

    # A sensitive variable (by name or `sensitive = true`) with a literal
    # default instead of being supplied from a secret store / TF_VAR_*.
    if tree is not None:
        for child in tree.body.children:
            if not isinstance(child, BlockRule):
                continue
            kind, labels = _block_parts(child)
            if kind != "variable" or not labels:
                continue
            var_name = labels[0]
            name_is_sensitive = bool(re.search(_SENSITIVE_NAME, var_name, re.IGNORECASE))
            sens_attr = _block_direct_attr(child, "sensitive")
            marked_sensitive = bool(
                sens_attr and _is_bool_literal(sens_attr.expression, True)[0]
            )
            if not (name_is_sensitive or marked_sensitive):
                continue

            default_attr = _block_direct_attr(child, "default")
            sval = _string_value(default_attr.expression) if default_attr else None
            if (
                sval
                and not sval[2]
                and _looks_literal(sval[0], 1 if marked_sensitive else 8)
            ):
                add(
                    sval[1],
                    "A sensitive Terraform variable has a literal default value",
                )
    else:
        stripped = strip_comments(text)
        var_header = re.compile(
            r'^[ \t]*variable\s+"([^"]+)"\s*\{', re.IGNORECASE | re.MULTILINE
        )
        for match in var_header.finditer(stripped):
            open_brace = match.end() - 1
            close_end = _fallback_text_block_end(stripped, open_brace)
            body = stripped[open_brace + 1 : close_end - 1]
            name_is_sensitive = bool(
                re.search(_SENSITIVE_NAME, match.group(1), re.IGNORECASE)
            )
            marked_sensitive = bool(
                re.search(r"\bsensitive\s*=\s*true\b", body, re.IGNORECASE)
            )
            if not (name_is_sensitive or marked_sensitive):
                continue
            default = re.search(r'\bdefault\s*=\s*"([^"\n]*)"', body, re.IGNORECASE)
            if default and _looks_literal(
                default.group(1), 1 if marked_sensitive else 8
            ):
                add(
                    _line_number(stripped, match.end() + default.start()),
                    "A sensitive Terraform variable has a literal default value",
                )

    return findings


def check_missing_logging(
    tree: LarkRule, raw_text: str, var_defaults: dict[str, Any] | None = None
) -> list[Finding]:
    var_defaults = var_defaults or {}
    findings: list[Finding] = []

    configured_buckets: set[str] = set()
    configured_bucket_names: set[str] = set()
    configured_bucket_exprs: set[str] = set()

    for child in tree.body.children:
        if not isinstance(child, BlockRule):
            continue
        kind, labels = _block_parts(child)
        if kind != "resource" or len(labels) < 2 or labels[0].lower() != "aws_s3_bucket_logging":
            continue
        bucket_attr = _block_direct_attr(child, "bucket")
        if not bucket_attr:
            continue
        ref_name = _extract_s3_bucket_ref(bucket_attr.expression)
        if ref_name:
            configured_buckets.add(ref_name)
            continue
        resolved = _resolved_string(bucket_attr.expression, var_defaults)
        if resolved and resolved[0]:
            configured_bucket_names.add(resolved[0])
        expr_key = str(bucket_attr.expression.serialize()).strip()
        if expr_key and expr_key not in {'""', "''"}:
            configured_bucket_exprs.add(expr_key)

    for child in tree.body.children:
        if not isinstance(child, BlockRule):
            continue
        kind, labels = _block_parts(child)
        if kind != "resource" or len(labels) < 2 or labels[0].lower() != "aws_s3_bucket":
            continue
        bucket_name = labels[1]
        has_inline_logging = any(
            isinstance(sub, BlockRule) and _block_parts(sub)[0] == "logging"
            for sub in child.body.children
        )
        bucket_attr = _block_direct_attr(child, "bucket")
        resolved = (
            _resolved_string(bucket_attr.expression, var_defaults)
            if bucket_attr
            else None
        )
        resolved_bucket_name = resolved[0] if resolved and resolved[0] else None
        bucket_expr_key = str(bucket_attr.expression.serialize()).strip() if bucket_attr else None

        if (
            has_inline_logging
            or bucket_name in configured_buckets
            or (resolved_bucket_name and resolved_bucket_name in configured_bucket_names)
            or (bucket_expr_key and bucket_expr_key in configured_bucket_exprs)
        ):
            continue

        line = child.meta.line
        findings.append(
            Finding(
                "S3_LOGGING_MISSING",
                "MEDIUM",
                "S3 bucket has no access-logging configuration",
                line,
                _evidence(raw_text, line),
            )
        )

    return findings


AST_CHECKS: tuple[Callable[[LarkRule, str, dict[str, Any]], list[Finding]], ...] = (
    check_public_s3,
    check_open_ingress,
    check_wildcard_iam,
    check_unencrypted_storage,
    check_missing_logging,
)


def _resource_context_fallback(
    raw_text: str, line: int
) -> tuple[str | None, str | None, str | None]:
    """Best-effort resource context on unparseable HCL using closed top-level blocks."""
    stripped = strip_comments(raw_text)
    header_re = re.compile(
        r'^[ \t]*(resource|data|variable)\s+"([^"]+)"(?:\s+"([^"]+)")?\s*\{',
        re.IGNORECASE | re.MULTILINE,
    )
    best: tuple[str | None, str | None, str | None] = (None, None, None)
    for match in header_re.finditer(stripped):
        open_brace = match.end() - 1
        close_end = _fallback_text_block_end(stripped, open_brace)
        if close_end > len(stripped) or stripped[close_end - 1] != "}":
            continue
        start_line = _line_number(stripped, match.start())
        end_line = _line_number(stripped, close_end - 1)
        if not (start_line <= line <= end_line):
            continue
        kind = match.group(1).lower()
        first, second = match.group(2), match.group(3)
        if kind in {"resource", "data"} and second:
            prefix = "data." if kind == "data" else ""
            best = (f"{prefix}{first}.{second}", first, second)
        elif kind == "variable":
            best = (f"variable.{first}", "variable", first)
    return best


def run_checks(terraform_text: str) -> list[dict]:
    """Run all checks and return JSON-friendly finding dictionaries."""
    try:
        tree = hcl2.parses(terraform_text)
    except (LarkError, RuntimeError) as exc:
        max_line = max(len(terraform_text.splitlines()), 1)
        raw_line = getattr(exc, "line", None)
        err_line = min(max(int(raw_line), 1), max_line) if raw_line is not None else 1
        raw_col = getattr(exc, "column", None)
        err_col = int(raw_col) if raw_col is not None else None

        secret_findings = check_hardcoded_secrets(terraform_text, tree=None)
        secret_findings.sort(
            key=lambda item: (item.line, SEVERITY_RANK.get(item.severity, 99), item.rule_id)
        )
        for finding in secret_findings:
            (
                finding.resource,
                finding.resource_type,
                finding.resource_name,
            ) = _resource_context_fallback(terraform_text, finding.line)

        raise TerraformParseError(
            f"invalid Terraform HCL syntax at line {err_line}",
            line=err_line,
            column=err_col,
            findings=[finding.to_dict() for finding in secret_findings],
        ) from exc

    var_defaults = _collect_var_defaults(tree)
    findings: list[Finding] = []

    for check in AST_CHECKS:
        findings.extend(check(tree, terraform_text, var_defaults))
    findings.extend(check_hardcoded_secrets(terraform_text, tree))

    findings.sort(
        key=lambda item: (item.line, SEVERITY_RANK.get(item.severity, 99), item.rule_id)
    )

    for finding in findings:
        (
            finding.resource,
            finding.resource_type,
            finding.resource_name,
        ) = _resource_context_from_tree(tree, finding.line)

    return [finding.to_dict() for finding in findings]
