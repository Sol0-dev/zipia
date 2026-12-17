"""Payload encoding / transformation engine for Zipia.

Dependency-free, defensive helpers for filter/WAF-evasion payload work:

* URL percent-encoding at depth 1x/2x/3x with all / non-alphanumeric / key /
  custom character scopes and partial selection (first N, index list,
  predicate, deterministic ratio), ``+``-for-space and hex case control.
* Unicode escapes (``\\uXXXX``, ``\\u{...}``, ``%uXXXX``, ``\\UXXXXXXXX``),
  UTF-16 code units and HTML numeric entities (decimal/hex, leading zeros,
  astral characters).
* Surrogate pairs / CESU-8 / UTF-16 bytes including explicit lone-surrogate
  error policies.
* Latin-1 / cp1252 / UTF-8 / UTF-16 str<->bytes conversion with all common
  Python error policies, plus byte-level representations (raw, hex, ``\\xNN``,
  base64, percent bytes).
* Composable encoding chains with a small pipeline-spec parser, per-step
  metadata/lineage and best-effort round-trip reporting.
* Deterministic payload-variant generation used by Zipia's exploration /
  feedback mutation loops.

All low-level encoders raise :class:`EncodingError` on invalid parameters or
``strict`` policy failures.  Decoders/chains and the integration generators
never crash the caller: they return explicit errors or safe fallbacks.
"""
from __future__ import annotations

import base64 as _base64
import binascii
import codecs
import html as _html
import math
import re
import struct
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

ENCODING_ERROR_POLICIES = (
    "strict",
    "replace",
    "ignore",
    "backslashreplace",
    "xmlcharrefreplace",
    "surrogateescape",
)

URL_LEVELS = (1, 2, 3)
URL_SCOPES = ("all", "non_alnum", "key", "custom", "ascii", "non_ascii")
UNICODE_SCOPES = ("non_ascii", "all", "ascii", "key", "custom", "non_bmp")
UNICODE_STYLES = ("u4", "u_braced", "percent_u", "u8")
ASTRAL_MODES = ("surrogate_pair", "braced", "u8", "raw")
LATIN1_ENCODINGS = (
    "latin-1",
    "latin1",
    "iso-8859-1",
    "cp1252",
    "utf-8",
    "utf-16",
    "utf-16-le",
    "utf-16-be",
)

#: Characters considered "sensitive" for partial/key-scoped encoding.
KEY_CHARS: Set[str] = set(
    "'\"`<>(){}[];|&=$/\\?#%!*+,:@^~. _-\t"
)

_HTML_NAMED = {
    "amp": "&",
    "quot": '"',
    "apos": "'",
    "lt": "<",
    "gt": ">",
    "nbsp": "\u00a0",
}

_UNICODE_TOKEN_RE = re.compile(
    r"\\u\{(?P<braced>[0-9a-fA-F]{1,8})\}"
    r"|\\u(?P<u4>[0-9a-fA-F]{4})"
    r"|\\U(?P<u8>[0-9a-fA-F]{8})"
    r"|%u(?P<percent>[0-9a-fA-F]{4})"
    r"|\\x(?P<x2>[0-9a-fA-F]{2})"
)
_HTML_ENTITY_RE = re.compile(
    r"&#(?:[xX](?P<hex>[0-9a-fA-F]+)|(?P<dec>[0-9]+));?"
    r"|&(?P<named>[A-Za-z][A-Za-z0-9]{1,10});"
)


class EncodingError(ValueError):
    """Structured encoding/decoding failure."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "encoding_error",
        operation: str = "",
        detail: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.operation = operation
        self.detail = dict(detail or {})

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "operation": self.operation,
            "message": str(self),
            "detail": self.detail,
        }


@dataclass
class EncodingResult:
    """Result wrapper used by safe decoders, chains and mutation builders."""

    ok: bool
    value: Any = None
    error: Optional[str] = None
    error_code: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __bool__(self) -> bool:  # truthy on success
        return bool(self.ok)

    @property
    def text(self) -> str:
        if isinstance(self.value, bytes):
            return decode_bytes(self.value, "utf-8", "surrogateescape")
        return "" if self.value is None else str(self.value)

    @property
    def data(self) -> bytes:
        if isinstance(self.value, bytes):
            return self.value
        return encode_text("" if self.value is None else str(self.value), "utf-8", "surrogateescape")

    def to_dict(self, include_value: bool = True) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "ok": self.ok,
            "error": self.error,
            "error_code": self.error_code,
            "metadata": self.metadata,
        }
        if include_value:
            out["value"] = self.value
        return out


# ---------------------------------------------------------------------------
# Validation / coercion helpers
# ---------------------------------------------------------------------------
def _validate_errors(errors: str, operation: str = "") -> str:
    err = str(errors or "strict").strip().lower()
    if err not in ENCODING_ERROR_POLICIES:
        raise EncodingError(
            f"unsupported error policy {errors!r}; expected one of {ENCODING_ERROR_POLICIES}",
            code="invalid_error_policy",
            operation=operation,
            detail={"errors": errors},
        )
    return err


def normalize_encoding_name(encoding: str) -> str:
    """Resolve a codec alias to its canonical Python codec name."""
    name = str(encoding or "latin-1").strip().lower().replace("_", "-")
    aliases = {
        "latin1": "latin-1",
        "latin": "latin-1",
        "iso8859-1": "iso8859-1",
        "utf8": "utf-8",
        "utf16": "utf-16",
        "utf16le": "utf-16-le",
        "utf16be": "utf-16-be",
        "windows-1252": "cp1252",
    }
    name = aliases.get(name, name)
    try:
        return codecs.lookup(name).name
    except LookupError as exc:
        raise EncodingError(
            f"unknown text encoding {encoding!r}",
            code="unknown_encoding",
            operation="normalize_encoding",
            detail={"encoding": encoding},
        ) from exc


def _coerce_text(value: Any, *, errors: str = "strict", encoding: str = "utf-8", operation: str = "") -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return decode_bytes(bytes(value), encoding=encoding, errors=errors)
    if value is None:
        return ""
    if isinstance(value, (int, float, bool)):
        return str(value)
    try:
        return str(value)
    except Exception as exc:  # pragma: no cover - pathological __str__
        raise EncodingError(
            f"cannot coerce {type(value).__name__} to text",
            code="invalid_input",
            operation=operation,
        ) from exc


def _coerce_bytes(value: Any, *, encoding: str = "latin-1", errors: str = "strict", operation: str = "") -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return encode_text(value, encoding=encoding, errors=errors)
    if value is None:
        return b""
    try:
        return encode_text(str(value), encoding=encoding, errors=errors)
    except Exception as exc:
        raise EncodingError(
            f"cannot coerce {type(value).__name__} to bytes",
            code="invalid_input",
            operation=operation,
        ) from exc


def _validate_choice(value: Any, choices: Sequence[str], name: str, operation: str) -> str:
    text = str(value or "").strip().lower()
    if text not in choices:
        raise EncodingError(
            f"invalid {name} {value!r}; expected one of {tuple(choices)}",
            code=f"invalid_{name}",
            operation=operation,
            detail={name: value},
        )
    return text


def _validate_level(level: Any, operation: str) -> int:
    try:
        lvl = int(level)
    except (TypeError, ValueError) as exc:
        raise EncodingError(
            f"URL encoding level must be an integer in {URL_LEVELS}, got {level!r}",
            code="invalid_level",
            operation=operation,
        ) from exc
    if lvl not in URL_LEVELS:
        raise EncodingError(
            f"URL encoding level must be one of {URL_LEVELS}, got {lvl}",
            code="invalid_level",
            operation=operation,
        )
    return lvl


def _hex_case(hex_case: Any) -> str:
    value = str(hex_case or "upper").strip().lower()
    if value in ("upper", "uppercase", "up"):
        return "X"
    if value in ("lower", "lowercase", "low"):
        return "x"
    raise EncodingError(
        f"invalid hex_case {hex_case!r}; expected 'upper' or 'lower'",
        code="invalid_hex_case",
        operation="hex_case",
    )


def _parse_hex_bytes(raw: bytes, upper: bool) -> str:
    fmt = f"{'%02X' if upper else '%02x'}"
    return "".join(fmt % b for b in raw)


def _char_selected(
    ch: str,
    index: int,
    *,
    scope: str,
    chars_set: Optional[Set[str]],
    safe_set: Optional[Set[str]],
) -> bool:
    if safe_set and ch in safe_set:
        return False
    if scope == "all":
        ok = True
    elif scope == "non_alnum":
        ok = not (ch.isascii() and ch.isalnum())
    elif scope == "key":
        ok = ch in KEY_CHARS
    elif scope == "custom":
        ok = chars_set is not None and ch in chars_set
    elif scope == "ascii":
        ok = ord(ch) < 0x80
    elif scope == "non_ascii":
        ok = ord(ch) > 0x7F
    elif scope == "non_bmp":
        ok = ord(ch) > 0xFFFF
    else:
        raise EncodingError(
            f"invalid scope {scope!r}",
            code="invalid_scope",
            operation="char_selected",
            detail={"scope": scope},
        )
    if chars_set is not None and scope != "custom":
        ok = ok and ch in chars_set
    return ok


def _parse_indices(indices: Any) -> Optional[Set[int]]:
    if indices is None:
        return None
    if isinstance(indices, int):
        return {indices}
    if isinstance(indices, str):
        out: Set[int] = set()
        for tok in re.split(r"[\s,]+", indices.strip()):
            if not tok:
                continue
            try:
                out.add(int(tok))
            except ValueError:
                continue
        return out
    if isinstance(indices, (list, tuple, set, frozenset, range)):
        out = set()
        for item in indices:
            try:
                out.add(int(item))
            except (TypeError, ValueError):
                continue
        return out
    return None


def _select_positions(
    text: str,
    *,
    scope: str,
    chars: Optional[Any] = None,
    indices: Any = None,
    first: Optional[int] = None,
    ratio: Optional[float] = None,
    predicate: Optional[Callable[..., Any]] = None,
    safe: Optional[Any] = None,
    operation: str = "select",
) -> List[int]:
    chars_set: Optional[Set[str]] = None
    if chars is not None:
        if isinstance(chars, str):
            chars_set = set(chars)
        else:
            try:
                chars_set = {str(c) for c in chars}
            except TypeError:
                chars_set = {str(chars)}
    safe_set: Optional[Set[str]] = None
    if safe:
        safe_set = set(safe) if not isinstance(safe, str) else set(safe)
    if scope not in URL_SCOPES and scope not in UNICODE_SCOPES:
        raise EncodingError(
            f"invalid scope {scope!r}",
            code="invalid_scope",
            operation=operation,
            detail={"scope": scope},
        )
    if scope == "custom" and chars_set is None:
        raise EncodingError(
            "scope='custom' requires explicit chars",
            code="invalid_scope",
            operation=operation,
        )
    index_filter = _parse_indices(indices)
    positions: List[int] = []
    for idx, ch in enumerate(text):
        if index_filter is not None and idx not in index_filter:
            continue
        if not _char_selected(ch, idx, scope=scope, chars_set=chars_set, safe_set=safe_set):
            continue
        if predicate is not None:
            try:
                try:
                    keep = predicate(ch, idx)
                except TypeError:
                    keep = predicate(ch)
            except Exception:
                keep = False
            if not keep:
                continue
        positions.append(idx)
    if first is not None:
        try:
            n = max(0, int(first))
        except (TypeError, ValueError):
            raise EncodingError(
                f"first must be a non-negative integer, got {first!r}",
                code="invalid_first",
                operation=operation,
            )
        positions = positions[:n]
    if ratio is not None:
        try:
            r = float(ratio)
        except (TypeError, ValueError) as exc:
            raise EncodingError(
                f"ratio must be a number between 0 and 1, got {ratio!r}",
                code="invalid_ratio",
                operation=operation,
            ) from exc
        if r < 0 or r > 1 or math.isnan(r):
            raise EncodingError(
                f"ratio must be between 0 and 1, got {ratio!r}",
                code="invalid_ratio",
                operation=operation,
            )
        n = len(positions)
        if n and r > 0:
            count = min(n, max(1, int(math.ceil(n * r))))
            if count >= n:
                pass
            else:
                positions = [positions[(k * n) // count] for k in range(count)]
        else:
            positions = []
    return positions


# ---------------------------------------------------------------------------
# 1. URL percent-encoding (1x / 2x / 3x, full / partial / mixed)
# ---------------------------------------------------------------------------
def _percent_token(raw_byte: int, level: int, hex_fmt: str) -> str:
    """Nested percent-encoding for one byte at depth ``level``.

    level=1: %27, level=2: %2527, level=3: %252527
    """
    return "%" + ("25" * (level - 1)) + (hex_fmt % raw_byte)


def url_encode(
    value: Any,
    *,
    level: int = 1,
    scope: str = "all",
    chars: Optional[Any] = None,
    indices: Any = None,
    first: Optional[int] = None,
    ratio: Optional[float] = None,
    predicate: Optional[Callable[..., Any]] = None,
    space_as_plus: bool = False,
    hex_case: str = "upper",
    safe: Optional[Any] = None,
    errors: str = "surrogateescape",
) -> str:
    """Percent-encode a string (or bytes) with optional partial selection.

    ``level`` nests percent-encoding: ``'`` -> ``%27`` -> ``%2527`` ->
    ``%252527``.  Selection filters (scope/chars/indices/first/ratio/predicate)
    operate on the original input so unselected characters stay untouched.
    """
    op = "url_encode"
    lvl = _validate_level(level, op)
    scope_name = _validate_choice(scope, URL_SCOPES, "scope", op)
    errors_name = _validate_errors(errors, op)
    text = _coerce_text(value, errors=errors_name, operation=op)
    hex_char = _hex_case(hex_case)
    fmt = f"%02{hex_char}"
    selected = set(
        _select_positions(
            text,
            scope=scope_name,
            chars=chars,
            indices=indices,
            first=first,
            ratio=ratio,
            predicate=predicate,
            safe=safe,
            operation=op,
        )
    )
    out: List[str] = []
    for idx, ch in enumerate(text):
        if idx not in selected:
            out.append(ch)
            continue
        if space_as_plus and ch == " ":
            if lvl == 1:
                out.append("+")
            else:
                out.append("%" + ("25" * (lvl - 2)) + "2B")
            continue
        try:
            raw = ch.encode("utf-8", "surrogatepass")
        except UnicodeEncodeError:
            # Should be unreachable with surrogatepass; safe fallback.
            raw = b"?"
        for b in raw:
            out.append(_percent_token(b, lvl, fmt))
    return "".join(out)


def _percent_decode_once_bytes(data: bytes, plus_as_space: bool) -> bytes:
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        if b == 0x2B and plus_as_space:
            out.append(0x20)
            i += 1
            continue
        if b == 0x25 and i + 2 < n:
            h1, h2 = data[i + 1], data[i + 2]
            try:
                val = int(bytes([h1, h2]).decode("ascii"), 16)
                out.append(val)
                i += 3
                continue
            except (ValueError, UnicodeDecodeError):
                pass
        out.append(b)
        i += 1
    return bytes(out)


def url_decode(
    value: Any,
    *,
    level: int = 1,
    plus_as_space: bool = True,
    encoding: str = "utf-8",
    errors: str = "strict",
) -> str:
    """Decode percent-encoded text, peeking through ``level`` nested layers.

    Malformed ``%`` sequences are preserved literally instead of crashing.
    """
    op = "url_decode"
    lvl = _validate_level(level, op)
    errors_name = _validate_errors(errors, op)
    if isinstance(value, str):
        raw = value.encode("utf-8", "surrogatepass")
    elif isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
    else:
        raw = _coerce_text(value, errors=errors_name, operation=op).encode("utf-8", "surrogatepass")
    for _ in range(lvl):
        raw = _percent_decode_once_bytes(raw, plus_as_space)
    return decode_bytes(raw, encoding=encoding, errors=errors_name)


# ---------------------------------------------------------------------------
# 2. Unicode escapes, UTF-16 units and HTML numeric entities
# ---------------------------------------------------------------------------
def _surrogate_pair_for(cp: int) -> Tuple[int, int]:
    if cp < 0x10000 or cp > 0x10FFFF:
        raise EncodingError(
            f"codepoint U+{cp:X} is not a valid supplementary character",
            code="invalid_codepoint",
            operation="surrogate_pair_for",
            detail={"codepoint": cp},
        )
    v = cp - 0x10000
    return (0xD800 + (v >> 10), 0xDC00 + (v & 0x3FF))


def combine_surrogates(high: int, low: int) -> str:
    """Combine a UTF-16 high/low surrogate pair into one character."""
    if not (0xD800 <= high <= 0xDBFF and 0xDC00 <= low <= 0xDFFF):
        raise EncodingError(
            f"invalid surrogate pair U+{high:04X} U+{low:04X}",
            code="invalid_surrogate_pair",
            operation="combine_surrogates",
            detail={"high": high, "low": low},
        )
    cp = 0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)
    return chr(cp)


def surrogate_pair_for_codepoint(codepoint: int) -> Tuple[int, int]:
    """Public helper returning the high/low surrogate pair for an astral codepoint."""
    return _surrogate_pair_for(int(codepoint))


def _fmt_hex(value: int, width: int, case_char: str) -> str:
    return format(value, f"0{width}{'X' if case_char == 'X' else 'x'}")


def _unicode_escape_cp(
    cp: int,
    *,
    style: str,
    hex_case: str,
    astral: Optional[str],
) -> str:
    case_char = "X" if str(hex_case).upper().startswith("U") or hex_case == "X" else "x"
    if cp > 0xFFFF:
        mode = astral or ("braced" if style == "u_braced" else ("u8" if style == "u8" else "surrogate_pair"))
        if mode == "raw":
            return chr(cp)
        if mode == "braced":
            return f"\\u{{{_fmt_hex(cp, 0, case_char)}}}"
        if mode == "u8":
            return f"\\U{_fmt_hex(cp, 8, case_char)}"
        high, low = _surrogate_pair_for(cp)
        if style == "percent_u":
            return f"%u{_fmt_hex(high, 4, case_char)}%u{_fmt_hex(low, 4, case_char)}"
        if style == "u_braced":
            return f"\\u{{{_fmt_hex(high, 4, case_char)}}}\\u{{{_fmt_hex(low, 4, case_char)}}}"
        if style == "u8":
            return f"\\U{_fmt_hex(high, 4, case_char)}\\U{_fmt_hex(low, 4, case_char)}"
        return f"\\u{_fmt_hex(high, 4, case_char)}\\u{_fmt_hex(low, 4, case_char)}"
    if style == "u_braced":
        return f"\\u{{{_fmt_hex(cp, 0, case_char)}}}"
    if style == "percent_u":
        return f"%u{_fmt_hex(cp, 4, case_char)}"
    if style == "u8":
        return f"\\U{_fmt_hex(cp, 8, case_char)}"
    return f"\\u{_fmt_hex(cp, 4, case_char)}"

def encode_unicode_escape(
    value: Any,
    *,
    style: str = "u4",
    scope: str = "non_ascii",
    chars: Optional[Any] = None,
    encode_ascii: bool = False,
    astral: Optional[str] = None,
    hex_case: str = "upper",
    predicate: Optional[Callable[..., Any]] = None,
    errors: str = "surrogateescape",
) -> str:
    """Escape characters as ``\\uXXXX`` / ``\\u{...}`` / ``%uXXXX`` / ``\\UXXXXXXXX``."""
    op = "encode_unicode_escape"
    style_name = _validate_choice(style, UNICODE_STYLES, "style", op)
    scope_name = _validate_choice(scope, UNICODE_SCOPES, "scope", op)
    errors_name = _validate_errors(errors, op)
    text = _coerce_text(value, errors=errors_name, operation=op)
    case_char = _hex_case(hex_case)
    if astral is not None:
        astral_name = _validate_choice(astral, ASTRAL_MODES, "astral", op)
    else:
        astral_name = None
    if encode_ascii and scope_name in ("non_ascii", "ascii"):
        scope_name = "all"
    selected = set(
        _select_positions(
            text,
            scope=scope_name,
            chars=chars,
            predicate=predicate,
            operation=op,
        )
    )
    out: List[str] = []
    for idx, ch in enumerate(text):
        if idx not in selected:
            out.append(ch)
        else:
            out.append(
                _unicode_escape_cp(
                    ord(ch),
                    style=style_name,
                    hex_case=case_char,
                    astral=astral_name,
                )
            )
    return "".join(out)


def _handle_bad_codepoint(cp: int, raw: str, errors: str, operation: str) -> str:
    if errors == "strict":
        raise EncodingError(
            f"invalid or unmappable codepoint U+{cp:04X} in {operation}",
            code="invalid_codepoint",
            operation=operation,
            detail={"codepoint": cp, "raw": raw},
        )
    if errors == "replace":
        return "\ufffd"
    if errors == "ignore":
        return ""
    if errors == "backslashreplace":
        return raw
    if errors == "xmlcharrefreplace":
        return f"&#{cp};" if cp >= 0 else raw
    if errors == "surrogateescape":
        if 0 <= cp <= 0x10FFFF:
            return chr(cp)
        return raw
    return raw


def decode_unicode_escape(value: Any, *, errors: str = "strict") -> str:
    """Decode ``\\uXXXX`` / ``\\u{...}`` / ``%uXXXX`` / ``\\UXXXXXXXX`` escapes.

    Valid surrogate pairs are combined into astral characters.  Lone
    surrogates follow the requested error policy; malformed backslash
    sequences are preserved untouched.
    """
    op = "decode_unicode_escape"
    errors_name = _validate_errors(errors, op)
    text = _coerce_text(value, errors=errors_name, operation=op)
    tokens: List[Tuple[int, str, str]] = []  # (codepoint, raw, kind)
    pos = 0
    for m in _UNICODE_TOKEN_RE.finditer(text):
        if m.start() > pos:
            tokens.append((-1, text[pos:m.start()], "literal"))
        raw = m.group(0)
        kind = "u"
        if m.group("braced") is not None:
            cp = int(m.group("braced"), 16)
            kind = "braced"
        elif m.group("u4") is not None:
            cp = int(m.group("u4"), 16)
        elif m.group("u8") is not None:
            cp = int(m.group("u8"), 16)
            kind = "u8"
        elif m.group("percent") is not None:
            cp = int(m.group("percent"), 16)
            kind = "percent"
        else:
            cp = int(m.group("x2"), 16)
            kind = "x"
        tokens.append((cp, raw, kind))
        pos = m.end()
    if pos < len(text):
        tokens.append((-1, text[pos:], "literal"))

    out: List[str] = []
    i = 0
    while i < len(tokens):
        cp, raw, kind = tokens[i]
        if kind == "literal":
            out.append(raw)
            i += 1
            continue
        if cp > 0x10FFFF:
            out.append(_handle_bad_codepoint(cp, raw, errors_name, op))
            i += 1
            continue
        if 0xD800 <= cp <= 0xDBFF:
            # Look ahead across the token list (but not across literal text)
            # for a low surrogate token.
            if i + 1 < len(tokens):
                ncp, nraw, nkind = tokens[i + 1]
                if nkind != "literal" and 0xDC00 <= ncp <= 0xDFFF:
                    out.append(combine_surrogates(cp, ncp))
                    i += 2
                    continue
            out.append(_handle_bad_codepoint(cp, raw, errors_name, op))
            i += 1
            continue
        if 0xDC00 <= cp <= 0xDFFF:
            out.append(_handle_bad_codepoint(cp, raw, errors_name, op))
            i += 1
            continue
        out.append(chr(cp))
        i += 1
    return "".join(out)


def encode_utf16_units(value: Any, *, errors: str = "strict") -> List[int]:
    """Return UTF-16 code units (big-endian order) for ``value``."""
    op = "encode_utf16_units"
    errors_name = _validate_errors(errors, op)
    text = _coerce_text(value, errors=errors_name, operation=op)
    units: List[int] = []
    for ch in text:
        cp = ord(ch)
        try:
            raw = ch.encode("utf-16-be", "strict")
        except UnicodeEncodeError:
            if 0xD800 <= cp <= 0xDFFF:
                if errors_name == "strict":
                    raise EncodingError(
                        f"lone surrogate U+{cp:04X} cannot be encoded as UTF-16",
                        code="lone_surrogate",
                        operation=op,
                        detail={"codepoint": cp},
                    )
                if errors_name == "replace":
                    replacement = "\ufffd"
                elif errors_name == "ignore":
                    continue
                elif errors_name == "backslashreplace":
                    replacement = f"\\u{cp:04x}"
                elif errors_name == "xmlcharrefreplace":
                    replacement = f"&#{cp};"
                else:  # surrogateescape
                    units.append(cp)
                    continue
                for rch in replacement:
                    rraw = rch.encode("utf-16-be", "strict")
                    for j in range(0, len(rraw), 2):
                        units.append(int.from_bytes(rraw[j:j + 2], "big"))
                continue
            raise EncodingError(
                f"cannot encode U+{cp:X} as UTF-16",
                code="encode_error",
                operation=op,
            )
        for j in range(0, len(raw), 2):
            units.append(int.from_bytes(raw[j:j + 2], "big"))
    return units


def decode_utf16_units(units: Iterable[Any], *, errors: str = "strict") -> str:
    """Decode UTF-16 code units, combining surrogate pairs safely."""
    op = "decode_utf16_units"
    errors_name = _validate_errors(errors, op)
    vals: List[int] = []
    for item in units or []:
        try:
            v = int(item)
        except (TypeError, ValueError):
            if errors_name == "strict":
                raise EncodingError(
                    f"invalid UTF-16 code unit {item!r}",
                    code="invalid_utf16_unit",
                    operation=op,
                )
            v = 0xFFFD
        if v < 0 or v > 0x10FFFF:
            vals.append(-1)
        else:
            vals.append(v)
    out: List[str] = []
    i = 0
    while i < len(vals):
        v = vals[i]
        if v < 0:
            out.append(_handle_bad_codepoint(v, "", errors_name, op))
            i += 1
            continue
        if 0xD800 <= v <= 0xDBFF:
            if i + 1 < len(vals) and 0xDC00 <= vals[i + 1] <= 0xDFFF:
                out.append(combine_surrogates(v, vals[i + 1]))
                i += 2
                continue
            out.append(_handle_bad_codepoint(v, f"\\u{v:04x}", errors_name, op))
            i += 1
            continue
        if 0xDC00 <= v <= 0xDFFF:
            out.append(_handle_bad_codepoint(v, f"\\u{v:04x}", errors_name, op))
            i += 1
            continue
        out.append(chr(v))
        i += 1
    return "".join(out)


def encode_utf16_units_text(
    value: Any,
    *,
    style: str = "u4",
    hex_case: str = "upper",
    errors: str = "strict",
) -> str:
    """Escape text as UTF-16 code units (``\\uXXXX`` or ``%uXXXX``)."""
    style_name = _validate_choice(style, ("u4", "percent_u"), "style", "encode_utf16_units_text")
    case_char = _hex_case(hex_case)
    units = encode_utf16_units(value, errors=errors)
    if style_name == "percent_u":
        return "".join(f"%u{_fmt_hex(u, 4, case_char)}" for u in units)
    return "".join(f"\\u{_fmt_hex(u, 4, case_char)}" for u in units)


def encode_html_entities(
    value: Any,
    *,
    style: str = "hex",
    scope: str = "non_ascii",
    chars: Optional[Any] = None,
    encode_ascii: bool = False,
    padding: int = 0,
    hex_case: str = "upper",
    astral: str = "codepoint",
    omit_semicolon: bool = False,
    errors: str = "surrogateescape",
) -> str:
    """Encode selected characters as HTML numeric entities."""
    op = "encode_html_entities"
    style_name = _validate_choice(style, ("hex", "decimal", "dec"), "style", op)
    if style_name == "dec":
        style_name = "decimal"
    scope_name = _validate_choice(scope, UNICODE_SCOPES, "scope", op)
    errors_name = _validate_errors(errors, op)
    astral_name = _validate_choice(astral, ("codepoint", "surrogate_pair"), "astral", op)
    text = _coerce_text(value, errors=errors_name, operation=op)
    case_char = _hex_case(hex_case)
    if encode_ascii and scope_name in ("non_ascii", "ascii"):
        scope_name = "all"
    try:
        pad = max(0, int(padding))
    except (TypeError, ValueError) as exc:
        raise EncodingError(
            f"padding must be a non-negative integer, got {padding!r}",
            code="invalid_padding",
            operation=op,
        ) from exc
    selected = set(
        _select_positions(text, scope=scope_name, chars=chars, operation=op)
    )
    semi = "" if omit_semicolon else ";"
    out: List[str] = []
    for idx, ch in enumerate(text):
        if idx not in selected:
            out.append(ch)
            continue
        cp = ord(ch)
        cps = [cp]
        if cp > 0xFFFF and astral_name == "surrogate_pair":
            cps = list(_surrogate_pair_for(cp))
        for c in cps:
            if style_name == "hex":
                digits = _fmt_hex(c, pad, case_char) if pad else _fmt_hex(c, 0, case_char)
                out.append(f"&#x{digits}{semi}")
            else:
                digits = format(c, f"0{pad}d") if pad else str(c)
                out.append(f"&#{digits}{semi}")
    return "".join(out)


def decode_html_entities(value: Any, *, errors: str = "strict") -> str:
    """Decode HTML numeric entities (with optional leading zeros / semicolon)."""
    op = "decode_html_entities"
    errors_name = _validate_errors(errors, op)
    text = _coerce_text(value, errors=errors_name, operation=op)
    tokens: List[Tuple[Optional[int], str]] = []
    pos = 0
    for m in _HTML_ENTITY_RE.finditer(text):
        if m.start() > pos:
            tokens.append((None, text[pos:m.start()]))
        raw = m.group(0)
        if m.group("named") is not None:
            name = m.group("named")
            repl = _HTML_NAMED.get(name)
            tokens.append((None, repl if repl is not None else raw))
        else:
            if m.group("hex") is not None:
                cp = int(m.group("hex"), 16)
            else:
                cp = int(m.group("dec"), 10)
            tokens.append((cp, raw))
        pos = m.end()
    if pos < len(text):
        tokens.append((None, text[pos:]))
    out: List[str] = []
    i = 0
    while i < len(tokens):
        cp, raw = tokens[i]
        if cp is None:
            out.append(raw)
            i += 1
            continue
        if cp > 0x10FFFF:
            out.append(_handle_bad_codepoint(cp, raw, errors_name, op))
            i += 1
            continue
        if 0xD800 <= cp <= 0xDBFF and i + 1 < len(tokens):
            ncp, _nraw = tokens[i + 1]
            if ncp is not None and 0xDC00 <= ncp <= 0xDFFF:
                out.append(combine_surrogates(cp, ncp))
                i += 2
                continue
        if 0xD800 <= cp <= 0xDFFF:
            out.append(_handle_bad_codepoint(cp, raw, errors_name, op))
            i += 1
            continue
        out.append(chr(cp))
        i += 1
    return "".join(out)


# ---------------------------------------------------------------------------
# 3. Surrogate pairs / CESU-8 / UTF-16 helpers
# ---------------------------------------------------------------------------
SURROGATE_STYLES = ("u4", "percent_u", "u_braced")


def encode_surrogate_pair_escapes(
    value: Any,
    *,
    style: str = "u4",
    scope: str = "non_bmp",
    chars: Optional[Any] = None,
    encode_bmp: bool = False,
    hex_case: str = "upper",
    errors: str = "surrogateescape",
) -> str:
    """Escape astral characters as UTF-16 high/low surrogate pairs."""
    op = "encode_surrogate_pair_escapes"
    style_name = _validate_choice(style, SURROGATE_STYLES, "style", op)
    scope_name = _validate_choice(scope, ("non_bmp", "non_ascii", "all", "custom"), "scope", op)
    errors_name = _validate_errors(errors, op)
    text = _coerce_text(value, errors=errors_name, operation=op)
    case_char = _hex_case(hex_case)
    if encode_bmp and scope_name == "non_bmp":
        scope_name = "non_ascii"
    if scope_name == "non_ascii" and chars is None:
        # Select all non-ASCII; BMP as one escape, astral as a pair.
        positions = [i for i, ch in enumerate(text) if ord(ch) > 0x7F]
    else:
        positions = _select_positions(
            text,
            scope=scope_name if scope_name != "non_ascii" else "all",
            chars=chars,
            operation=op,
        )
        if scope_name == "non_ascii":
            positions = [i for i in positions if ord(text[i]) > 0x7F]
    selected = set(positions)

    def _esc(cp: int) -> str:
        if style_name == "percent_u":
            return f"%u{_fmt_hex(cp, 4, case_char)}"
        if style_name == "u_braced":
            return f"\\u{{{_fmt_hex(cp, 0, case_char)}}}"
        return f"\\u{_fmt_hex(cp, 4, case_char)}"

    out: List[str] = []
    for idx, ch in enumerate(text):
        if idx not in selected:
            out.append(ch)
            continue
        cp = ord(ch)
        if cp > 0xFFFF:
            high, low = _surrogate_pair_for(cp)
            out.append(_esc(high) + _esc(low))
        else:
            out.append(_esc(cp))
    return "".join(out)


def decode_surrogate_escapes(value: Any, *, errors: str = "strict") -> str:
    """Decode surrogate-pair escape forms (``\\uD83D\\uDE00`` / ``%u...``)."""
    return decode_unicode_escape(value, errors=errors)


def cesu8_encode(value: Any, *, errors: str = "strict") -> bytes:
    """Encode text to CESU-8 (astral chars become UTF-16 surrogate 3-byte forms)."""
    op = "cesu8_encode"
    errors_name = _validate_errors(errors, op)
    text = _coerce_text(value, errors=errors_name, operation=op)
    out = bytearray()
    for ch in text:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            if errors_name == "strict":
                raise EncodingError(
                    f"lone surrogate U+{cp:04X} in CESU-8 encode",
                    code="lone_surrogate",
                    operation=op,
                    detail={"codepoint": cp},
                )
            if errors_name == "replace":
                ch = "\ufffd"
            elif errors_name == "ignore":
                continue
            elif errors_name == "backslashreplace":
                out.extend(f"\\u{cp:04x}".encode("ascii"))
                continue
            elif errors_name == "xmlcharrefreplace":
                out.extend(f"&#{cp};".encode("ascii"))
                continue
            else:  # surrogateescape -> pass lone surrogate unit through
                out.extend(chr(cp).encode("utf-8", "surrogatepass"))
                continue
        if ord(ch) > 0xFFFF:
            high, low = _surrogate_pair_for(ord(ch))
            out.extend(chr(high).encode("utf-8", "surrogatepass"))
            out.extend(chr(low).encode("utf-8", "surrogatepass"))
        else:
            out.extend(ch.encode("utf-8", "strict"))
    return bytes(out)


def cesu8_decode(value: Any, *, errors: str = "strict") -> str:
    """Decode CESU-8, combining surrogate triples; lone ones follow ``errors``."""
    op = "cesu8_decode"
    errors_name = _validate_errors(errors, op)
    data = _coerce_bytes(value, errors=errors_name, operation=op)
    return _decode_cesu8_units(data, errors_name)

def _decode_cesu8_units(data: bytes, errors: str) -> str:
    # Parse into either surrogate units or decoded BMP/ASCII characters.
    items: List[Tuple[Optional[int], str]] = []
    i = 0
    n = len(data)
    while i < n:
        if data[i] < 0x80:
            orb = data[i]
            items.append((orb, chr(orb)))
            i += 1
            continue
        # Surrogate 3-byte form first.
        if (
            0xED <= data[i] <= 0xEF
            and i + 2 < n
            and 0x80 <= data[i + 1] <= 0xBF
            and 0x80 <= data[i + 2] <= 0xBF
        ):
            cp = ((data[i] & 0x0F) << 12) | ((data[i + 1] & 0x3F) << 6) | (data[i + 2] & 0x3F)
            if 0xD800 <= cp <= 0xDFFF:
                items.append((cp, data[i:i + 3].decode("latin-1")))
                i += 3
                continue
        # Normal UTF-8 sequence lengths.
        size = 0
        if 0xC2 <= data[i] <= 0xDF and i + 1 < n:
            size = 2
        elif 0xE0 <= data[i] <= 0xEF and i + 2 < n:
            size = 3
        elif 0xF0 <= data[i] <= 0xF4 and i + 3 < n:
            size = 4
        if size:
            chunk = data[i:i + size]
            try:
                text = chunk.decode("utf-8", "strict")
                if len(text) == 1:
                    items.append((ord(text), text))
                    i += size
                    continue
            except UnicodeDecodeError:
                pass
        items.append((None, data[i:i + 1].decode("latin-1")))
        i += 1
    out: List[str] = []
    k = 0
    while k < len(items):
        cp, raw = items[k]
        if cp is None:
            # Malformed byte fallback.
            byte_val = ord(raw)
            if errors == "strict":
                raise EncodingError(
                    f"invalid CESU-8 byte 0x{byte_val:02x}",
                    code="decode_error",
                    operation="cesu8_decode",
                    detail={"byte": byte_val},
                )
            if errors == "ignore":
                k += 1
                continue
            if errors == "backslashreplace":
                out.append(f"\\x{byte_val:02x}")
            elif errors == "xmlcharrefreplace":
                out.append(f"&#{byte_val};")
            elif errors == "surrogateescape":
                out.append(chr(0xDC00 + byte_val))
            else:
                out.append("\ufffd")
            k += 1
            continue
        if 0xD800 <= cp <= 0xDBFF and k + 1 < len(items):
            ncp, _nraw = items[k + 1]
            if ncp is not None and 0xDC00 <= ncp <= 0xDFFF:
                out.append(combine_surrogates(cp, ncp))
                k += 2
                continue
        if 0xD800 <= cp <= 0xDFFF:
            out.append(_handle_bad_codepoint(cp, raw, errors, "cesu8_decode"))
            k += 1
            continue
        out.append(chr(cp))
        k += 1
    return "".join(out)


# ---------------------------------------------------------------------------
# 4. Latin-1 / single-byte / UTF-8 / UTF-16 conversion with error policies
# ---------------------------------------------------------------------------
def encode_text(value: Any, encoding: str = "latin-1", errors: str = "strict") -> bytes:
    """Encode text to bytes with explicit, crash-free error policy support."""
    op = "encode_text"
    errors_name = _validate_errors(errors, op)
    enc = normalize_encoding_name(encoding)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    text = _coerce_text(value, errors=errors_name, operation=op)
    if enc == "utf-16":
        body = _encode_pieces(text, "utf-16-le", errors_name, op)
        return b"\xff\xfe" + body
    if enc == "utf-32":
        body = _encode_pieces(text, "utf-32-le", errors_name, op)
        return b"\xff\xfe\x00\x00" + body
    return _encode_pieces(text, enc, errors_name, op)


def _ascii_escape_char(ch: str) -> str:
    cp = ord(ch)
    if cp <= 0xFF:
        return f"\\x{cp:02x}"
    if cp <= 0xFFFF:
        return f"\\u{cp:04x}"
    return f"\\U{cp:08x}"


def _encode_pieces(text: str, enc: str, errors: str, op: str) -> bytes:
    out = bytearray()
    codec = codecs.lookup(enc)
    is_single_byte = codec.name in ("iso8859-1", "cp1252", "ascii", "latin-1")
    for ch in text:
        try:
            out.extend(ch.encode(enc, "strict"))
            continue
        except UnicodeEncodeError:
            pass
        cp = ord(ch)
        if errors == "strict":
            raise EncodingError(
                f"cannot encode U+{cp:04X} ({ch!r}) with {enc} under strict policy",
                code="encode_error",
                operation=op,
                detail={"codepoint": cp, "encoding": enc},
            )
        if errors == "ignore":
            continue
        if errors == "replace":
            out.extend("?".encode(enc, "strict"))
            continue
        if errors == "backslashreplace":
            out.extend(_ascii_escape_char(ch).encode(enc, "strict"))
            continue
        if errors == "xmlcharrefreplace":
            out.extend(f"&#{cp};".encode(enc, "strict"))
            continue
        # surrogateescape: raw byte for U+DC80..U+DCFF on byte-oriented codecs,
        # otherwise a safe replacement character (never crash).
        if 0xDC80 <= cp <= 0xDCFF and (is_single_byte or codec.name in ("utf-8", "utf-8-sig")):
            out.append(cp - 0xDC00)
        else:
            out.extend("?".encode(enc, "strict"))
    return bytes(out)


def _register_handlers() -> None:
    if getattr(_register_handlers, "_done", False):
        return

    def _xmlcharref_decode(exc: UnicodeDecodeError):
        if not isinstance(exc, UnicodeDecodeError):
            raise exc
        bad = exc.object[exc.start:exc.end]
        return ("".join(f"&#{b};" for b in bad), exc.end)

    def _surrogateescape_encode(exc: UnicodeEncodeError):
        if not isinstance(exc, UnicodeEncodeError):
            raise exc
        out = bytearray()
        for ch in exc.object[exc.start:exc.end]:
            cp = ord(ch)
            if 0xDC80 <= cp <= 0xDCFF:
                out.append(cp - 0xDC00)
            else:
                out.extend(b"?")
        return (bytes(out), exc.end)

    try:
        codecs.lookup_error("zipia_xmlcharrefreplace")
    except LookupError:
        codecs.register_error("zipia_xmlcharrefreplace", _xmlcharref_decode)
    try:
        codecs.lookup_error("zipia_surrogateescape")
    except LookupError:
        codecs.register_error("zipia_surrogateescape", _surrogateescape_encode)
    _register_handlers._done = True  # type: ignore[attr-defined]


def decode_bytes(value: Any, encoding: str = "latin-1", errors: str = "strict") -> str:
    """Decode bytes to text with explicit error policy support (never crashes)."""
    op = "decode_bytes"
    errors_name = _validate_errors(errors, op)
    enc = normalize_encoding_name(encoding)
    if isinstance(value, str):
        return value
    if isinstance(value, (bytearray, memoryview)):
        value = bytes(value)
    if not isinstance(value, bytes):
        raise EncodingError(
            f"decode_bytes expects bytes, got {type(value).__name__}",
            code="invalid_input",
            operation=op,
        )
    if enc == "utf-16":
        # Built-in utf-16 handles BOM / native endianness; fall back to LE for
        # odd-length / truncated payloads under non-strict policies.
        try:
            return value.decode("utf-16", "strict" if errors_name == "strict" else errors_name)
        except (UnicodeDecodeError, UnicodeError):
            if errors_name == "strict":
                raise EncodingError(
                    "cannot decode bytes as utf-16 under strict policy",
                    code="decode_error",
                    operation=op,
                )
            if errors_name == "ignore":
                return ""
            if errors_name == "replace":
                return "\ufffd"
            if errors_name == "surrogateescape":
                return "".join(chr(0xDC00 + b) for b in value)
            if errors_name == "backslashreplace":
                return "".join(f"\\x{b:02x}" for b in value)
            return "".join(f"&#{b};" for b in value)
    if enc == "utf-32":
        try:
            return value.decode("utf-32", errors_name)
        except (UnicodeDecodeError, UnicodeError):
            if errors_name == "strict":
                raise EncodingError(
                    "cannot decode bytes as utf-32 under strict policy",
                    code="decode_error",
                    operation=op,
                )
            if errors_name == "ignore":
                return ""
            if errors_name == "replace":
                return "\ufffd"
            if errors_name == "backslashreplace":
                return "".join(f"\\x{b:02x}" for b in value)
            if errors_name == "surrogateescape":
                return "".join(chr(0xDC00 + b) for b in value)
            return "".join(f"&#{b};" for b in value)
    try:
        if errors_name == "xmlcharrefreplace":
            _register_handlers()
            return value.decode(enc, "zipia_xmlcharrefreplace")
        if errors_name == "surrogateescape":
            _register_handlers()
            try:
                return value.decode(enc, "surrogateescape")
            except UnicodeError:
                return value.decode(enc, "zipia_surrogateescape")
        return value.decode(enc, errors_name)
    except UnicodeDecodeError as exc:
        if errors_name == "strict":
            raise EncodingError(
                f"cannot decode bytes with {enc} under strict policy at byte {exc.start}",
                code="decode_error",
                operation=op,
                detail={"encoding": enc, "start": exc.start, "end": exc.end},
            ) from exc
        # Fallback: decode byte-by-byte with the selected policy.
        out: List[str] = []
        for b in value:
            try:
                out.append(bytes([b]).decode(enc, "strict"))
            except UnicodeDecodeError:
                raws = bytes([b])
                if errors_name == "ignore":
                    continue
                if errors_name == "replace":
                    out.append("\ufffd")
                elif errors_name == "backslashreplace":
                    out.append(f"\\x{b:02x}")
                elif errors_name == "xmlcharrefreplace":
                    out.append(f"&#{b};")
                elif errors_name == "surrogateescape":
                    out.append(chr(0xDC00 + b))
                else:
                    out.append(raws.decode("utf-8", "replace"))
        return "".join(out)
    except Exception as exc:
        if isinstance(exc, EncodingError):
            raise
        raise EncodingError(
            f"cannot decode bytes with {enc}: {exc}",
            code="decode_error",
            operation=op,
        ) from exc


def bytes_representation(
    value: Any,
    *,
    encoding: str = "latin-1",
    errors: str = "strict",
    form: str = "hex",
    uppercase: bool = True,
    separator: str = "",
    prefix: str = "",
    base64url: bool = False,
) -> Union[str, bytes]:
    """Render bytes (or encoded text) in a byte-level representation."""
    op = "bytes_representation"
    form_name = str(form or "hex").strip().lower()
    data = (
        _coerce_bytes(value, encoding=encoding, errors=errors, operation=op)
        if not isinstance(value, (bytes, bytearray, memoryview))
        else bytes(value)
    )
    if form_name in ("raw", "bytes", "raw_bytes"):
        return data
    if form_name in ("hex", "hexstring"):
        text = data.hex()
        if not uppercase:
            text = text.lower()
        else:
            text = text.upper()
        if separator:
            pairs = [text[i:i + 2] for i in range(0, len(text), 2)]
            text = separator.join(pairs)
        return (prefix + text) if prefix else text
    if form_name in ("x", "escaped", "escaped_hex", "x_escape", "hex_escape"):
        fmt = "\\x%02X" if uppercase else "\\x%02x"
        return "".join(fmt % b for b in data)
    if form_name in ("url", "percent", "percent_bytes"):
        fmt = "%%%02X" if uppercase else "%%%02x"
        return "".join(fmt % b for b in data)
    if form_name in ("python_escape", "c_escape", "string_escape"):
        out: List[str] = []
        for b in data:
            if b == 0x5C:
                out.append("\\\\")
            elif b == 0x27:
                out.append("\\'")
            elif b == 0x22:
                out.append('\\"')
            elif 0x20 <= b <= 0x7E:
                out.append(chr(b))
            elif b == 0x0A:
                out.append("\\n")
            elif b == 0x0D:
                out.append("\\r")
            elif b == 0x09:
                out.append("\\t")
            else:
                out.append(("\\x%02X" if uppercase else "\\x%02x") % b)
        return "".join(out)
    if form_name in ("octal", "oct"):
        return "".join("\\%03o" % b for b in data)
    if form_name in ("decimal", "dec", "bytes_list"):
        return " ".join(str(b) for b in data)
    if form_name in ("c_array", "array"):
        return "{" + ", ".join(f"0x{b:02X}" for b in data) + "}"
    if form_name in ("base64", "b64", "base64url"):
        use_url = base64url or form_name == "base64url"
        if use_url:
            return _base64.urlsafe_b64encode(data).decode("ascii")
        return _base64.b64encode(data).decode("ascii")
    raise EncodingError(
        f"unknown byte representation form {form!r}",
        code="invalid_form",
        operation=op,
        detail={"form": form},
    )


def decode_base64(value: Any, *, urlsafe: Optional[bool] = None, errors: str = "strict") -> bytes:
    """Decode base64 with padding repair and explicit error handling."""
    op = "decode_base64"
    errors_name = _validate_errors(errors, op)
    text = _coerce_text(value, errors=errors_name, operation=op).strip()
    text = re.sub(r"\s+", "", text)
    if urlsafe is None:
        urlsafe = ("-" in text or "_" in text) and ("+" not in text and "/" not in text)
    if urlsafe:
        text = text.replace("-", "+").replace("_", "/")
    pad = (-len(text)) % 4
    if pad and pad <= 2:
        text += "=" * pad
    try:
        return _base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        if errors_name == "strict":
            raise EncodingError(
                "invalid base64 input",
                code="invalid_base64",
                operation=op,
            ) from exc
        if errors_name == "ignore":
            cleaned = re.sub(r"[^A-Za-z0-9+/=]", "", text)
            try:
                return _base64.b64decode(cleaned, validate=False)
            except Exception:
                return b""
        if errors_name == "replace":
            cleaned = re.sub(r"[^A-Za-z0-9+/=]", "", text)
            try:
                return _base64.b64decode(cleaned + "=" * ((-len(cleaned)) % 4), validate=False)
            except Exception:
                return b""
        return b""


def _unescape_literal_bytes(text: str, errors: str, operation: str) -> bytes:
    """Decode escaped ``\\xNN`` / contiguous hex / ``%XX`` / decimal literals."""
    cleaned = text.strip()
    if not cleaned:
        return b""
    if re.fullmatch(r"(?:\\x[0-9a-fA-F]{2})+", cleaned):
        return bytes(int(m, 16) for m in re.findall(r"\\x([0-9a-fA-F]{2})", cleaned))
    if re.fullmatch(r"(?:%[0-9a-fA-F]{2})+", cleaned):
        return bytes(int(m, 16) for m in re.findall(r"%([0-9a-fA-F]{2})", cleaned))
    if re.fullmatch(r"(?:0x[0-9a-fA-F]{1,2},?\s*)+", cleaned):
        return bytes(int(m, 16) for m in re.findall(r"0x([0-9a-fA-F]{1,2})", cleaned))
    if re.fullmatch(r"(?:\d{1,3}[,\s]+)+\d{0,3}\s*", cleaned):
        vals = [int(x) for x in re.findall(r"\d+", cleaned)]
        if all(0 <= v <= 255 for v in vals):
            return bytes(vals)
    compact = re.sub(r"[\s:,_-]", "", cleaned)
    if compact.startswith("0x"):
        compact = compact[2:]
    if compact and re.fullmatch(r"[0-9a-fA-F]+", compact):
        if len(compact) % 2:
            if errors == "strict":
                raise EncodingError(
                    "odd-length hex literal",
                    code="invalid_hex",
                    operation=operation,
                )
            compact = compact[:-1]
        return bytes.fromhex(compact)
    if errors == "strict":
        raise EncodingError(
            "unrecognized byte literal form",
            code="invalid_byte_literal",
            operation=operation,
        )
    if errors == "ignore":
        return b""
    # best-effort: extract hex pairs / percent tokens
    found = re.findall(r"\\x([0-9a-fA-F]{2})|%([0-9a-fA-F]{2})", cleaned)
    return bytes(int(a or b, 16) for a, b in found)


def parse_byte_representation(
    value: Any,
    *,
    form: str = "auto",
    encoding: str = "latin-1",
    errors: str = "strict",
) -> bytes:
    """Parse hex / escaped / percent / base64 / decimal byte representations."""
    op = "parse_byte_representation"
    form_name = str(form or "auto").strip().lower()
    text = _coerce_text(value, errors=errors, operation=op)
    if form_name in ("base64", "b64", "base64url"):
        return decode_base64(text, urlsafe=form_name == "base64url", errors=errors)
    if form_name in ("hex", "hexstring"):
        compact = re.sub(r"\s+", "", text)
        if compact.lower().startswith("0x"):
            compact = compact[2:]
        if len(compact) % 2:
            if errors == "strict":
                raise EncodingError("odd-length hex string", code="invalid_hex", operation=op)
            compact = compact[:-1]
        if not re.fullmatch(r"[0-9a-fA-F]*", compact):
            if errors == "strict":
                raise EncodingError("invalid hex characters", code="invalid_hex", operation=op)
            compact = re.sub(r"[^0-9a-fA-F]", "", compact)
            if len(compact) % 2:
                compact = compact[:-1]
        return bytes.fromhex(compact)
    if form_name in ("decimal", "dec", "bytes_list"):
        tokens = re.findall(r"-?\d+", text)
        vals: List[int] = []
        for tok in tokens:
            try:
                v = int(tok)
            except ValueError:
                if errors == "strict":
                    raise EncodingError(f"invalid decimal byte {tok!r}", code="invalid_byte_literal", operation=op)
                continue
            if 0 <= v <= 255:
                vals.append(v)
            elif errors == "strict":
                raise EncodingError(f"decimal byte out of range: {v}", code="invalid_byte_literal", operation=op)
        return bytes(vals)
    if form_name in ("x", "escaped", "escaped_hex", "url", "percent", "array", "c_array"):
        return _unescape_literal_bytes(text, errors, op)
    if form_name in ("raw", "bytes", "text"):
        return encode_text(value, encoding=encoding, errors=errors)
    # auto
    if re.match(r"^\s*(?:[A-Za-z0-9+/]{4,}={0,2})\s*$", text) and len(text.strip()) % 4 == 0 and not re.fullmatch(r"[0-9a-fA-F]+", text.strip()):
        try:
            return decode_base64(text, errors="strict")
        except EncodingError:
            pass
    return _unescape_literal_bytes(text, errors, op)


def encode_latin1(value: Any, *, errors: str = "strict") -> bytes:
    return encode_text(value, "latin-1", errors)


def decode_latin1(value: Any, *, errors: str = "strict") -> str:
    return decode_bytes(value, "latin-1", errors)


def utf16_encode(value: Any, *, encoding: str = "utf-16-le", errors: str = "strict") -> bytes:
    return encode_text(value, encoding=encoding, errors=errors)


def utf16_decode(value: Any, *, encoding: str = "utf-16-le", errors: str = "strict") -> str:
    return decode_bytes(value, encoding=encoding, errors=errors)


# ---------------------------------------------------------------------------
# 5. Encoding chains + pipeline-spec parser
# ---------------------------------------------------------------------------
StepSpec = Dict[str, Any]


def _normalize_step_name(name: str) -> str:
    aliases = {
        "url": "url_encode",
        "urlencode": "url_encode",
        "url_encode": "url_encode",
        "urldecode": "url_decode",
        "url_decode": "url_decode",
        "unicode": "encode_unicode_escape",
        "unicode_escape": "encode_unicode_escape",
        "u": "encode_unicode_escape",
        "unicode_decode": "decode_unicode_escape",
        "ununicode": "decode_unicode_escape",
        "utf16_units": "encode_utf16_units_text",
        "surrogate": "encode_surrogate_pair_escapes",
        "surrogate_encode": "encode_surrogate_pair_escapes",
        "surrogate_decode": "decode_surrogate_escapes",
        "html": "encode_html_entities",
        "html_entity": "encode_html_entities",
        "html_entities": "encode_html_entities",
        "html_numeric": "encode_html_entities",
        "html_decode": "decode_html_entities",
        "cesu8": "cesu8_encode",
        "cesu8_decode": "cesu8_decode",
        "to_bytes": "encode_text",
        "encode_bytes": "encode_text",
        "bytes": "encode_text",
        "from_bytes": "decode_bytes",
        "decode_bytes": "decode_bytes",
        "latin1": "latin1_encode",
        "latin-1": "latin1_encode",
        "cp1252": "cp1252_encode",
        "utf8": "utf8_encode",
        "utf-8": "utf8_encode",
        "utf16": "utf16_encode",
        "utf16le": "utf16le_encode",
        "utf16be": "utf16be_encode",
        "de_latin1": "latin1_decode",
        "de_utf8": "utf8_decode",
        "hex": "bytes_hex",
        "bytes_hex": "bytes_hex",
        "x_hex": "bytes_x_escape",
        "escaped_hex": "bytes_x_escape",
        "bytes_x": "bytes_x_escape",
        "base64": "bytes_base64",
        "b64": "bytes_base64",
        "base64url": "bytes_base64url",
        "base64_decode": "base64_decode",
        "url_bytes": "bytes_url",
        "percent_bytes": "bytes_url",
        "reverse": "reverse_text",
        "length": "length_meta",
    }
    key = str(name or "").strip().lower()
    return aliases.get(key, key)


_STEP_ALIASES_BY_CANON: Dict[str, str] = {
    "url_encode": "url_encode",
    "url_decode": "url_decode",
    "encode_unicode_escape": "encode_unicode_escape",
    "decode_unicode_escape": "decode_unicode_escape",
    "encode_utf16_units_text": "encode_utf16_units_text",
    "encode_surrogate_pair_escapes": "encode_surrogate_pair_escapes",
    "decode_surrogate_escapes": "decode_surrogate_escapes",
    "encode_html_entities": "encode_html_entities",
    "decode_html_entities": "decode_html_entities",
    "cesu8_encode": "cesu8_encode",
    "cesu8_decode": "cesu8_decode",
    "encode_text": "encode_text",
    "decode_bytes": "decode_bytes",
    "latin1_encode": "latin1_encode",
    "cp1252_encode": "cp1252_encode",
    "utf8_encode": "utf8_encode",
    "utf16_encode": "utf16_encode",
    "utf16le_encode": "utf16le_encode",
    "utf16be_encode": "utf16be_encode",
    "latin1_decode": "latin1_decode",
    "utf8_decode": "utf8_decode",
    "bytes_hex": "bytes_hex",
    "bytes_x_escape": "bytes_x_escape",
    "bytes_base64": "bytes_base64",
    "bytes_base64url": "bytes_base64url",
    "base64_decode": "base64_decode",
    "bytes_url": "bytes_url",
    "reverse_text": "reverse_text",
    "length_meta": "length_meta",
}


def _coerce_param_value(raw: str) -> Any:
    text = str(raw).strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        inner = text[1:-1]
        try:
            if text[0] == '"':
                import json as _json

                return _json.loads(text)
        except Exception:
            pass
        return inner.replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\")
    low = text.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("none", "null"):
        return None
    if re.fullmatch(r"[+-]?\d+", text):
        try:
            return int(text)
        except ValueError:
            pass
    if re.fullmatch(r"[+-]?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?", text):
        try:
            return float(text)
        except ValueError:
            pass
    return text


def _split_top_level(text: str, sep: str) -> List[str]:
    parts: List[str] = []
    cur: List[str] = []
    depth = 0
    quote: Optional[str] = None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(text):
                cur.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif depth == 0 and text.startswith(sep, i):
            parts.append("".join(cur).strip())
            cur = []
            i += len(sep)
            continue
        else:
            cur.append(ch)
        i += 1
    if quote:
        raise EncodingError(
            "unterminated quote in chain specification",
            code="invalid_chain_spec",
            operation="parse_chain_spec",
        )
    parts.append("".join(cur).strip())
    return parts


def parse_chain_spec(spec: Any) -> List[StepSpec]:
    """Parse ``"latin1 -> url(level=2,scope=non_alnum) -> unicode:u4"``."""
    op = "parse_chain_spec"
    if isinstance(spec, (list, tuple)):
        out: List[StepSpec] = []
        for item in spec:
            if isinstance(item, dict):
                out.append(dict(item))
            elif isinstance(item, str):
                out.extend(parse_chain_spec(item))
            else:
                raise EncodingError(
                    f"invalid chain step {item!r}",
                    code="invalid_chain_spec",
                    operation=op,
                )
        return out
    text = str(spec or "").strip()
    if not text:
        raise EncodingError(
            "empty encoding chain specification",
            code="invalid_chain_spec",
            operation=op,
        )
    # Split on -> or | while respecting quotes and parentheses.
    raw_steps: List[str] = []
    for part in _split_top_level(text, "->"):
        raw_steps.extend(_split_top_level(part, "|"))
    steps: List[StepSpec] = []
    for raw_step in raw_steps:
        raw_step = raw_step.strip()
        if not raw_step:
            continue
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*(.*)$", raw_step)
        if not m:
            raise EncodingError(
                f"invalid chain step {raw_step!r}",
                code="invalid_chain_spec",
                operation=op,
            )
        name_raw, rest = m.group(1), m.group(2).strip()
        params: Dict[str, Any] = {}
        if rest.startswith("("):
            if not rest.endswith(")"):
                raise EncodingError(
                    f"unterminated parameter list in step {raw_step!r}",
                    code="invalid_chain_spec",
                    operation=op,
                )
            inner = rest[1:-1].strip()
            if inner:
                for token in _split_top_level(inner, ","):
                    if not token:
                        continue
                    if "=" in token:
                        k, v = token.split("=", 1)
                        params[k.strip()] = _coerce_param_value(v)
                    else:
                        params.setdefault("_arg", _coerce_param_value(token))
        elif rest.startswith(":"):
            inner = rest[1:].strip()
            if inner:
                if "=" in inner:
                    for token in _split_top_level(inner, ","):
                        if "=" in token:
                            k, v = token.split("=", 1)
                            params[k.strip()] = _coerce_param_value(v)
                        elif token.strip():
                            params.setdefault("style", _coerce_param_value(token))
                else:
                    params["_arg"] = _coerce_param_value(inner)
        elif rest:
            raise EncodingError(
                f"unexpected trailing text in step {raw_step!r}",
                code="invalid_chain_spec",
                operation=op,
            )
        steps.append({"name": _normalize_step_name(name_raw), "params": params})
    if not steps:
        raise EncodingError(
            "encoding chain has no steps",
            code="invalid_chain_spec",
            operation=op,
        )
    return steps


def _step_apply(step: StepSpec, value: Any, default_errors: str) -> Tuple[Any, List[StepSpec], Dict[str, Any]]:
    name = _normalize_step_name(step.get("name", ""))
    params = {k: v for k, v in (step.get("params") or {}).items() if k != "_arg"}
    arg = (step.get("params") or {}).get("_arg")
    errors = str(params.pop("errors", default_errors) or default_errors)
    if arg is not None and str(arg).strip().lower() in ENCODING_ERROR_POLICIES and "errors" not in params:
        errors = str(arg).strip().lower()

    def _call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        return fn(*args, **kwargs)

    if name == "url_encode":
        if arg is not None and "level" not in params:
            params["level"] = arg
        if "hex_case" not in params and "uppercase" in params:
            params["hex_case"] = "upper" if params.pop("uppercase") else "lower"
        res = url_encode(value, errors=errors, **params)
        inv_params: Dict[str, Any] = {
            "level": params.get("level", 1),
            "plus_as_space": bool(params.get("space_as_plus", False)),
        }
        return res, [{"name": "url_decode", "params": inv_params}], {"kind": "url", "level": params.get("level", 1)}
    if name == "url_decode":
        if arg is not None and "level" not in params:
            params["level"] = arg
        res = url_decode(value, errors=errors, **params)
        return res, [], {"kind": "url_decode"}
    if name == "encode_unicode_escape":
        if arg is not None and "style" not in params:
            params["style"] = arg
        if "encode_ascii" in params and "scope" not in params:
            params["scope"] = "all" if params["encode_ascii"] else "non_ascii"
        res = encode_unicode_escape(value, errors=errors, **params)
        return res, [{"name": "decode_unicode_escape", "params": {"errors": errors}}], {"kind": "unicode"}
    if name == "decode_unicode_escape":
        res = decode_unicode_escape(value, errors=errors)
        return res, [], {"kind": "unicode_decode"}
    if name == "encode_utf16_units_text":
        if arg is not None and "style" not in params:
            params["style"] = arg
        res = encode_utf16_units_text(value, errors=errors, **params)
        return res, [{"name": "decode_unicode_escape", "params": {"errors": errors}}], {"kind": "utf16_units"}
    if name == "encode_surrogate_pair_escapes":
        if arg is not None and "style" not in params:
            params["style"] = arg
        res = encode_surrogate_pair_escapes(value, errors=errors, **params)
        return res, [{"name": "decode_surrogate_escapes", "params": {"errors": errors}}], {"kind": "surrogate"}
    if name == "decode_surrogate_escapes":
        res = decode_surrogate_escapes(value, errors=errors)
        return res, [], {"kind": "surrogate_decode"}
    if name == "encode_html_entities":
        if arg is not None and "style" not in params:
            params["style"] = arg
        res = encode_html_entities(value, errors=errors, **params)
        return res, [{"name": "decode_html_entities", "params": {"errors": errors}}], {"kind": "html"}
    if name == "decode_html_entities":
        res = decode_html_entities(value, errors=errors)
        return res, [], {"kind": "html_decode"}
    if name == "cesu8_encode":
        res = cesu8_encode(value, errors=errors, **params)
        return res, [{"name": "cesu8_decode", "params": {"errors": errors}}], {"kind": "cesu8"}
    if name == "cesu8_decode":
        res = cesu8_decode(value, errors=errors)
        return res, [], {"kind": "cesu8_decode"}
    if name in ("latin1_encode", "cp1252_encode", "utf8_encode", "utf16_encode", "utf16le_encode", "utf16be_encode"):
        mapping = {
            "latin1_encode": "latin-1",
            "cp1252_encode": "cp1252",
            "utf8_encode": "utf-8",
            "utf16_encode": "utf-16",
            "utf16le_encode": "utf-16-le",
            "utf16be_encode": "utf-16-be",
        }
        enc = mapping[name]
        res = encode_text(value, encoding=enc, errors=errors)
        return res, [{"name": "decode_bytes", "params": {"encoding": enc, "errors": errors}}], {"kind": "bytes", "encoding": enc}
    if name == "encode_text":
        if arg is not None and "encoding" not in params:
            params["encoding"] = arg
        enc = str(params.get("encoding", "latin-1"))
        res = encode_text(value, encoding=enc, errors=errors, **{k: v for k, v in params.items() if k != "encoding"})
        return res, [{"name": "decode_bytes", "params": {"encoding": enc, "errors": errors}}], {"kind": "bytes", "encoding": enc}
    if name in ("decode_bytes", "latin1_decode", "utf8_decode"):
        if name == "latin1_decode":
            params.setdefault("encoding", "latin-1")
        elif name == "utf8_decode":
            params.setdefault("encoding", "utf-8")
        elif arg is not None and "encoding" not in params:
            params["encoding"] = arg
        enc = str(params.get("encoding", "latin-1"))
        res = decode_bytes(value, encoding=enc, errors=errors, **{k: v for k, v in params.items() if k != "encoding"})
        return res, [], {"kind": "decode_bytes", "encoding": enc}
    if name in ("bytes_hex", "bytes_x_escape", "bytes_base64", "bytes_base64url", "bytes_url"):
        if not isinstance(value, (bytes, bytearray, memoryview)):
            # Allow bytes-form steps on text by encoding through latin-1 safe path.
            value = encode_text(value, encoding="latin-1", errors="xmlcharrefreplace")
        form_map = {
            "bytes_hex": "hex",
            "bytes_x_escape": "x_escape",
            "bytes_base64": "base64",
            "bytes_base64url": "base64url",
            "bytes_url": "url",
        }
        form = form_map[name]
        if "hex_case" in params:
            params["uppercase"] = str(params.pop("hex_case")).lower().startswith("u")
        if "uppercase" in params:
            params["uppercase"] = bool(params["uppercase"])
        res = bytes_representation(value, form=form, errors=errors, **params)
        inv: List[StepSpec] = []
        if form == "hex":
            inv = [{"name": "parse_byte_representation", "params": {"form": "hex", "errors": errors}}]
        elif form in ("base64", "base64url"):
            inv = [{"name": "base64_decode", "params": {"errors": errors}}]
        elif form == "x_escape":
            inv = [{"name": "parse_byte_representation", "params": {"form": "x", "errors": errors}}]
        elif form == "url":
            inv = [{"name": "parse_byte_representation", "params": {"form": "url", "errors": errors}}]
        return res, inv, {"kind": "byte_repr", "form": form}
    if name == "parse_byte_representation":
        if arg is not None and "form" not in params and "form" not in params:
            params["form"] = arg
        res = parse_byte_representation(value, errors=errors, **params)
        return res, [], {"kind": "parse_bytes"}
    if name == "base64_decode":
        res = decode_base64(value, errors=errors)
        return res, [], {"kind": "base64_decode"}
    if name == "reverse_text":
        text = _coerce_text(value, errors="surrogateescape")
        return text[::-1], [{"name": "reverse_text", "params": {}}], {"kind": "reverse"}
    if name == "length_meta":
        text = value if isinstance(value, (bytes, bytearray, str)) else _coerce_text(value)
        return value, [], {"kind": "length", "value": len(text)}
    raise EncodingError(
        f"unknown encoding chain step {step.get('name')!r}",
        code="unknown_step",
        operation="apply_chain",
        detail={"step": step.get("name")},
    )


def apply_chain(
    value: Any,
    steps: Union[str, Sequence[Any]],
    *,
    errors: str = "strict",
    include_metadata: bool = True,
) -> EncodingResult:
    """Apply an encoding chain; never raises, returns metadata + round-trip."""
    meta: Dict[str, Any] = {"steps": [], "chain": [], "roundtrip_ok": None}
    original = value
    current: Any = value
    inverse_steps: List[StepSpec] = []
    try:
        default_errors = _validate_errors(errors, "apply_chain")
        parsed = parse_chain_spec(steps) if isinstance(steps, (str, list, tuple)) else list(steps)
        for idx, step in enumerate(parsed):
            if isinstance(step, str):
                step = {"name": step, "params": {}}
            if not isinstance(step, dict) or not step.get("name"):
                raise EncodingError(
                    f"invalid chain step at index {idx}",
                    code="invalid_chain_spec",
                    operation="apply_chain",
                )
            before_type = type(current).__name__
            before_len = len(current) if hasattr(current, "__len__") else None
            current, inv, extra = _step_apply(step, current, default_errors)
            inverse_steps = inv + inverse_steps
            step_meta = {
                "index": idx,
                "name": _normalize_step_name(str(step.get("name"))),
                "params": step.get("params") or {},
                "input_type": before_type,
                "input_length": before_len,
                "output_type": type(current).__name__,
                "output_length": len(current) if hasattr(current, "__len__") else None,
                **extra,
            }
            if include_metadata:
                meta["steps"].append(step_meta)
            meta["chain"].append(
                {"step": step_meta["name"], "params": step_meta["params"], **extra}
            )
        # Best-effort round-trip using collected inverse steps.
        if inverse_steps:
            recovered: Any = current
            inverse_ok = True
            try:
                for step in inverse_steps:
                    recovered, _inv2, _extra = _step_apply(step, recovered, default_errors)
                if isinstance(original, bytes) and isinstance(recovered, bytes):
                    meta["roundtrip_ok"] = recovered == original
                elif isinstance(original, str) and isinstance(recovered, str):
                    meta["roundtrip_ok"] = recovered == original
                elif isinstance(original, str) and isinstance(recovered, bytes):
                    try:
                        meta["roundtrip_ok"] = recovered.decode("latin-1") == original
                    except Exception:
                        meta["roundtrip_ok"] = False
                else:
                    meta["roundtrip_ok"] = recovered == original
            except Exception as exc:
                inverse_ok = False
                meta["roundtrip_ok"] = False
                meta["roundtrip_error"] = str(exc)
            if not inverse_ok:
                meta["roundtrip_ok"] = False
        else:
            meta["roundtrip_ok"] = None
        meta["input_type"] = type(original).__name__
        meta["output_type"] = type(current).__name__
        meta["output_length"] = len(current) if hasattr(current, "__len__") else None
        return EncodingResult(True, current, metadata=meta)
    except EncodingError as exc:
        meta["error_detail"] = exc.to_dict()
        return EncodingResult(
            False,
            None,
            error=str(exc),
            error_code=exc.code,
            metadata=meta,
        )
    except Exception as exc:
        meta["error_detail"] = {"code": "unexpected", "message": str(exc)}
        return EncodingResult(
            False,
            None,
            error=f"encoding chain failed: {exc}",
            error_code="chain_error",
            metadata=meta,
        )


def apply_chain_spec(
    spec: Any,
    value: Any = "",
    *,
    errors: str = "strict",
) -> EncodingResult:
    return apply_chain(value, spec, errors=errors)


def encoding_chain_variants(
    value: Any,
    specs: Sequence[str],
    *,
    errors: str = "strict",
) -> List[Dict[str, Any]]:
    """Run multiple named specs, returning safe per-variant records."""
    out: List[Dict[str, Any]] = []
    for spec in specs:
        res = apply_chain_spec(spec, value, errors=errors)
        out.append(
            {
                "spec": str(spec),
                "ok": res.ok,
                "value": res.value,
                "error": res.error,
                "metadata": res.metadata,
            }
        )
    return out


# ---------------------------------------------------------------------------
# 6. Payload-variant generation (used by Zipia exploration / mutations)
# ---------------------------------------------------------------------------
def _safe_variant_payload(text: str, url_position: bool) -> str:
    p = str(text or "")
    p = p.replace("\r", "").replace("\n", "").replace("\x00", "").strip()
    if not p:
        return ""
    if url_position:
        p = p.replace(" ", "%20").replace("#", "%23")
    return p


def _variant_label(kind: str, params: Dict[str, Any]) -> str:
    small = ", ".join(f"{k}={v}" for k, v in params.items() if v is not None and v is not False)
    return f"{kind}({small})" if small else kind


def generate_encoding_variants(
    seeds: Union[Any, Iterable[Any]],
    *,
    count: Optional[int] = None,
    url_position: bool = False,
    avoid: Optional[Iterable[str]] = None,
    max_per_seed: Optional[int] = None,
    include_chains: bool = True,
) -> List[Dict[str, Any]]:
    """Generate deterministic encoded payload variants with lineage metadata.

    Accepts strings or payload metadata dicts.  Each candidate is a normal
    Zipia payload record (``payload/category/technique/rationale/parent_payload/
    mutation/encoding``) so it flows through novelty scoring, ffuf execution
    and mutation-lineage reporting.  Families are emitted round-robin (URL /
    unicode / bytes / chains) so small budgets still cover diverse encodings.
    Malformed seeds or failing transforms are skipped instead of raising.
    """
    if isinstance(seeds, (str, bytes, dict)):
        seed_list: List[Any] = [seeds]
    else:
        try:
            seed_list = list(seeds or [])
        except TypeError:
            seed_list = []
    seen: Set[str] = set(str(x) for x in (avoid or []))
    out: List[Dict[str, Any]] = []
    limit = None if count is None else max(0, int(count))
    if limit == 0:
        return []

    def commit(
        encoded: Any,
        parent: str,
        category: str,
        family: str,
        kind: str,
        params: Dict[str, Any],
        *,
        chain: Optional[Sequence[Any]] = None,
        roundtrip: Optional[bool] = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> bool:
        if limit is not None and len(out) >= limit:
            return False
        if isinstance(encoded, (bytes, bytearray)):
            encoded = bytes_representation(encoded, form="hex", uppercase=True)
        if not isinstance(encoded, str):
            encoded = str(encoded or "")
        payload = _safe_variant_payload(encoded, url_position)
        if not payload or payload in seen:
            return False
        if payload == _safe_variant_payload(parent, url_position):
            return False
        seen.add(payload)
        label = _variant_label(kind, params)
        rec: Dict[str, Any] = {
            "payload": payload,
            "category": category or "generic",
            "technique": f"encoding variant: {label}",
            "rationale": f"deterministic encoding-derived {family} variant of parent payload",
            "parent_payload": parent,
            "mutation": "encoding_variant",
            "encoding": {
                "family": family,
                "name": kind,
                "params": params,
                "chain": list(chain) if chain is not None else [{"step": kind, "params": params}],
                "roundtrip": roundtrip,
            },
        }
        if extra:
            rec.update(extra)
        out.append(rec)
        return True

    def try_call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Tuple[bool, Any]:
        try:
            return True, fn(*args, **kwargs)
        except Exception:
            return False, None

    for seed in seed_list:
        if limit is not None and len(out) >= limit:
            break
        if isinstance(seed, dict):
            parent = str(seed.get("payload") or "")
            category = str(seed.get("category") or "generic")
            parent_extra = {
                k: seed.get(k)
                for k in ("chain_stage", "source_task", "signal_family")
                if seed.get(k) is not None
            }
        else:
            parent = str(seed or "")
            category = "generic"
            parent_extra = {}
        if not parent:
            continue

        buckets: Dict[str, List[Dict[str, Any]]] = {}
        local_seen: Set[str] = set()

        def bucket(
            family: str,
            encoded: Any,
            kind: str,
            params: Dict[str, Any],
            *,
            chain: Optional[Sequence[Any]] = None,
            roundtrip: Optional[bool] = None,
        ) -> None:
            if isinstance(encoded, (bytes, bytearray)):
                encoded = bytes_representation(encoded, form="hex", uppercase=True)
            if not isinstance(encoded, str):
                encoded = str(encoded or "")
            payload = _safe_variant_payload(encoded, url_position)
            if not payload or payload in local_seen:
                return
            if payload == _safe_variant_payload(parent, url_position):
                return
            local_seen.add(payload)
            buckets.setdefault(family, []).append(
                {
                    "encoded": payload,
                    "family": family,
                    "kind": kind,
                    "params": params,
                    "chain": chain,
                    "roundtrip": roundtrip,
                }
            )

        # --- URL variants: full / non-alnum / key / partial mixed ---
        for level in (1, 2, 3):
            for scope in ("non_alnum", "all"):
                ok, val = try_call(url_encode, parent, level=level, scope=scope)
                if ok:
                    bucket("url_full", val, "url_encode", {"level": level, "scope": scope})
        for params, tag in (
            ({"level": 2, "scope": "all", "ratio": 0.5}, "partial_ratio"),
            ({"level": 2, "scope": "all", "first": 3}, "partial_first"),
            ({"level": 2, "scope": "all", "indices": [0, 2]}, "partial_indices"),
            ({"level": 3, "scope": "key"}, "key_triple"),
            ({"level": 1, "scope": "key"}, "key_single"),
        ):
            ok, val = try_call(url_encode, parent, **params)
            if ok:
                bucket("url_partial", val, "url_encode", {**params, "partial": tag})
        if " " in parent:
            ok, val = try_call(url_encode, parent, level=1, scope="non_alnum", space_as_plus=True)
            if ok:
                bucket(
                    "url_partial",
                    val,
                    "url_encode",
                    {"level": 1, "scope": "non_alnum", "space_as_plus": True},
                )
        ok, val = try_call(url_encode, parent, level=1, scope="all", hex_case="lower")
        if ok:
            bucket("url_partial", val, "url_encode", {"level": 1, "scope": "all", "hex_case": "lower"})

        # --- Unicode / HTML variants ---
        unicode_specs = [
            ("encode_unicode_escape", {"style": "u4", "scope": "all"}),
            ("encode_unicode_escape", {"style": "percent_u", "scope": "all"}),
            ("encode_html_entities", {"style": "hex", "scope": "all", "encode_ascii": True}),
            ("encode_html_entities", {"style": "decimal", "scope": "all", "encode_ascii": True}),
            ("encode_unicode_escape", {"style": "u_braced", "scope": "all"}),
            ("encode_unicode_escape", {"style": "u8", "scope": "all"}),
            ("encode_unicode_escape", {"style": "u4", "scope": "key"}),
            ("encode_html_entities", {"style": "hex", "scope": "all", "encode_ascii": True, "padding": 4}),
            ("encode_html_entities", {"style": "hex", "scope": "key"}),
        ]
        for kind_name, params in unicode_specs:
            ok, val = try_call(
                encode_html_entities if kind_name == "encode_html_entities" else encode_unicode_escape,
                parent,
                **params,
            )
            if ok:
                bucket("unicode", val, kind_name, params)

        # --- Surrogate pair escapes for astral payloads ---
        if any(ord(c) > 0xFFFF for c in parent):
            for style in ("u4", "percent_u"):
                ok, val = try_call(
                    encode_surrogate_pair_escapes,
                    parent,
                    style=style,
                    scope="non_ascii",
                )
                if ok:
                    bucket(
                        "surrogate",
                        val,
                        "encode_surrogate_pair_escapes",
                        {"style": style, "scope": "non_ascii"},
                    )
            ok, val = try_call(
                lambda p: bytes_representation(
                    cesu8_encode(p, errors="surrogateescape"),
                    form="x_escape",
                    uppercase=False,
                ),
                parent,
            )
            if ok:
                bucket(
                    "surrogate",
                    val,
                    "cesu8_encode",
                    {"style": "cesu8", "form": "x_escape"},
                )

        # --- Latin-1 / bytes / byte forms with error-policy variants ---
        for enc, form, uppercase in (
            ("latin-1", "x_escape", False),
            ("latin-1", "hex", True),
            ("utf-8", "x_escape", False),
            ("utf-16-le", "x_escape", False),
        ):
            ok, val = try_call(
                lambda p, enc=enc, form=form, uppercase=uppercase: bytes_representation(
                    p, encoding=enc, errors="strict", form=form, uppercase=uppercase
                ),
                parent,
            )
            if ok:
                bucket(
                    "latin1_bytes",
                    val,
                    f"bytes:{enc}:{form}",
                    {"encoding": enc, "errors": "strict", "form": form},
                )
        if any(ord(c) > 0xFF for c in parent):
            for policy in ("replace", "ignore", "backslashreplace", "xmlcharrefreplace", "surrogateescape"):
                ok, val = try_call(
                    lambda p, pol=policy: bytes_representation(
                        p, encoding="latin-1", errors=pol, form="x_escape", uppercase=False
                    ),
                    parent,
                )
                if ok:
                    bucket(
                        "latin1_error_policy",
                        val,
                        "latin1_error_policy",
                        {"encoding": "latin-1", "errors": policy, "form": "x_escape"},
                    )

        # --- Explicit chaining variants (pipeline parser exercised) ---
        if include_chains:
            for spec in (
                "url(level=1, scope=non_alnum) -> unicode(style=u4, scope=all)",
                "unicode(style=u4, scope=all) -> url(level=1, scope=all)",
                "latin1 -> hex",
                "latin1 -> base64",
                "latin1 -> url_bytes",
                "utf8 -> url_bytes",
                "url(level=1, scope=non_alnum) -> unicode(style=percent_u, scope=all)",
                "url(level=1, scope=non_alnum) -> unicode(style=u4, scope=all) -> url(level=1, scope=all)",
            ):
                res = apply_chain_spec(spec, parent, errors="strict")
                if not res.ok:
                    continue
                val = res.value
                if isinstance(val, (bytes, bytearray)):
                    val = bytes_representation(val, form="hex", uppercase=True)
                if not isinstance(val, str):
                    val = str(val)
                bucket(
                    "chain",
                    val,
                    "encoding_chain",
                    {"spec": spec},
                    chain=res.metadata.get("chain") or [],
                    roundtrip=res.metadata.get("roundtrip_ok"),
                )

        # Round-robin commit across families so small counts stay diverse.
        order = [
            "url_full",
            "unicode",
            "latin1_bytes",
            "chain",
            "url_partial",
            "latin1_error_policy",
            "surrogate",
        ]
        emitted_this_seed = 0
        while True:
            if limit is not None and len(out) >= limit:
                break
            if max_per_seed is not None and emitted_this_seed >= max_per_seed:
                break
            progressed = False
            for fam in order:
                if limit is not None and len(out) >= limit:
                    break
                if max_per_seed is not None and emitted_this_seed >= max_per_seed:
                    break
                items = buckets.get(fam) or []
                if not items:
                    continue
                cand = items.pop(0)
                before = len(out)
                ok = commit(
                    cand["encoded"],
                    parent,
                    category,
                    cand["family"],
                    cand["kind"],
                    cand["params"],
                    chain=cand["chain"],
                    roundtrip=cand["roundtrip"],
                    extra=extra_with_stage(parent_extra),
                )
                if ok or len(out) > before:
                    emitted_this_seed += 1
                progressed = True
            if not progressed:
                break
    return out[:limit] if limit is not None else out

def extra_with_stage(parent_extra: Dict[str, Any]) -> Dict[str, Any]:
    return dict(parent_extra or {})


def augment_payloads_with_encoding(
    payloads: Sequence[Dict[str, Any]],
    *,
    count: Optional[int] = None,
    url_position: bool = False,
    avoid: Optional[Iterable[str]] = None,
    max_fraction: float = 0.34,
    max_variants: Optional[int] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Mix encoded variants derived from existing payloads into a payload list.

    The existing payloads keep priority/order; encoded variants fill remaining
    capacity (or replace trailing duplicates when a hard ``count`` is full) so
    they participate in the normal novelty/exploration budget instead of being
    standalone hardcoded probes.
    """
    items = [dict(p) for p in (payloads or []) if isinstance(p, dict)]
    seen: Set[str] = {str(p.get("payload") or "") for p in items}
    seen.update(str(x) for x in (avoid or []))
    total_cap = len(items) if count is None else max(0, int(count))
    if total_cap <= 0 or not items:
        return items[:total_cap], {
            "added": 0,
            "total": len(items[:total_cap]),
            "derived_from": 0,
            "families": {},
        }
    frac = max(0.0, min(1.0, float(max_fraction)))
    budget = int(math.ceil(total_cap * frac)) if frac > 0 else 0
    if frac > 0 and budget == 0:
        budget = 1
    if max_variants is not None:
        budget = min(budget, max(0, int(max_variants)))
    budget = max(0, budget)
    if budget == 0:
        return items[:total_cap], {
            "added": 0,
            "total": len(items[:total_cap]),
            "derived_from": 0,
            "families": {},
        }
    variants = generate_encoding_variants(
        items,
        count=budget,
        url_position=url_position,
        avoid=seen,
        max_per_seed=max(2, min(8, budget)),
    )
    added = 0
    families: Dict[str, int] = {}
    for variant in variants:
        payload = str(variant.get("payload") or "")
        if not payload or payload in seen or added >= budget:
            continue
        seen.add(payload)
        families[variant.get("encoding", {}).get("family", "encoding")] = (
            families.get(variant.get("encoding", {}).get("family", "encoding"), 0) + 1
        )
        if len(items) < total_cap:
            items.append(variant)
            added += 1
            continue
        # Full: replace the lowest-value trailing non-critical entry (never a
        # polyglot-first probe) to stay within the exploration budget.
        replace_idx = None
        for idx in range(len(items) - 1, -1, -1):
            if items[idx].get("category") != "polyglot" and not items[idx].get("pinned"):
                replace_idx = idx
                break
        if replace_idx is None:
            break
        items[replace_idx] = variant
        added += 1
    summary = {
        "added": added,
        "total": len(items[:total_cap]),
        "derived_from": len(items),
        "families": families,
        "budget": budget,
    }
    return items[:total_cap], summary


def encoding_variants_for_feedback(
    feedback: Sequence[Dict[str, Any]],
    *,
    count: int = 6,
    avoid: Optional[Iterable[str]] = None,
    url_position: bool = True,
) -> List[Dict[str, Any]]:
    """Derive feedback-guided encoded mutations with observed-behavior lineage."""
    if count <= 0:
        return []
    seen: Set[str] = set(str(x) for x in (avoid or []))
    out: List[Dict[str, Any]] = []
    for fb in feedback or []:
        if len(out) >= count:
            break
        parent = str(fb.get("payload") or "")
        if not parent:
            continue
        behavior = str(fb.get("filter_behavior") or "none")
        reason = {
            "rejected": "filter rejected payload; encoding variant evades signature match",
            "encoded": "filter transformed/encoded payload; nested encoding variant",
            "error_echo": "error signal observed; encoding variant confirms parser handling",
            "reflected": "payload reflected; encoded reflection-context variant",
            "diff": "differential response; encoded variant probes decoder",
        }.get(behavior, "feedback-guided encoding variant")
        cat = str(fb.get("category") or "generic")
        variants = generate_encoding_variants(
            [{"payload": parent, "category": cat}],
            count=max(1, count - len(out)),
            url_position=url_position,
            avoid=seen,
            max_per_seed=max(1, count),
        )
        for v in variants:
            if len(out) >= count:
                break
            payload = str(v.get("payload") or "")
            if not payload or payload in seen:
                continue
            seen.add(payload)
            v = dict(v)
            v["mutation"] = "feedback_guided"
            v["technique"] = f"feedback mutation: filter evasion encoded variant — {v.get('technique', '')}"
            v["rationale"] = f"feedback-guided mutation from {parent[:100]}: {reason}"
            v["parent_payload"] = parent[:500]
            v["mutation_reason"] = reason
            out.append(v)
    return out[:count]


# ---------------------------------------------------------------------------
# Convenience summary / exports
# ---------------------------------------------------------------------------
def summarize_encoding_library() -> Dict[str, Any]:
    return {
        "url_levels": list(URL_LEVELS),
        "url_scopes": list(URL_SCOPES),
        "unicode_styles": list(UNICODE_STYLES),
        "astral_modes": list(ASTRAL_MODES),
        "error_policies": list(ENCODING_ERROR_POLICIES),
        "encodings": list(LATIN1_ENCODINGS),
        "key_chars": "".join(sorted(KEY_CHARS)),
    }


__all__ = [
    "EncodingError",
    "EncodingResult",
    "ENCODING_ERROR_POLICIES",
    "URL_LEVELS",
    "URL_SCOPES",
    "UNICODE_STYLES",
    "ASTRAL_MODES",
    "KEY_CHARS",
    "normalize_encoding_name",
    "url_encode",
    "url_decode",
    "encode_unicode_escape",
    "decode_unicode_escape",
    "encode_utf16_units",
    "decode_utf16_units",
    "encode_utf16_units_text",
    "encode_html_entities",
    "decode_html_entities",
    "surrogate_pair_for_codepoint",
    "combine_surrogates",
    "encode_surrogate_pair_escapes",
    "decode_surrogate_escapes",
    "cesu8_encode",
    "cesu8_decode",
    "encode_text",
    "decode_bytes",
    "bytes_representation",
    "parse_byte_representation",
    "decode_base64",
    "encode_latin1",
    "decode_latin1",
    "utf16_encode",
    "utf16_decode",
    "parse_chain_spec",
    "apply_chain",
    "apply_chain_spec",
    "encoding_chain_variants",
    "generate_encoding_variants",
    "augment_payloads_with_encoding",
    "encoding_variants_for_feedback",
    "summarize_encoding_library",
]
