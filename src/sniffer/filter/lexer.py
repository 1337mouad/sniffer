"""Display filter tokens.

Values are not typed here: ``10.0.0.0/8``, ``aa:bb:cc``, ``0x0800`` and
``example.com`` are all just *words*. Whether a word is a field, a number, an
address or a name is decided later, once we know what it's compared with
(the same approach Wireshark takes).
"""

from __future__ import annotations

from dataclasses import dataclass

from sniffer.filter.errors import FilterError


@dataclass(frozen=True, slots=True)
class Token:
    kind: str  # word, string, op, and, or, not, xor, (, ), {, }, ",", .., end
    value: str  # canonical: operators normalized, strings unescaped
    pos: int
    length: int
    raw: bytes = b""  # strings only: their exact bytes (\xNN escapes are single bytes)


WORD_CHARS = set("_-.:/%")

# Longest first, so "===" wins over "==" and "&&" over "&".
SYMBOLS = [
    ("===", "op", "==="), ("!==", "op", "!=="), ("==", "op", "=="), ("!=", "op", "!="),
    ("~=", "op", "!=="), ("<=", "op", "<="), (">=", "op", ">="), ("&&", "and", "and"),
    ("||", "or", "or"), ("^^", "xor", "xor"), ("..", "..", ".."), ("<", "op", "<"),
    (">", "op", ">"), ("!", "not", "not"), ("~", "op", "matches"), ("&", "op", "&"),
    ("(", "(", "("), (")", ")", ")"), ("{", "{", "{"), ("}", "}", "}"), (",", ",", ","),
]
KEYWORDS = {
    "and": ("and", "and"), "or": ("or", "or"), "not": ("not", "not"), "xor": ("xor", "xor"),
    "eq": ("op", "=="), "any_eq": ("op", "=="), "ne": ("op", "!="), "all_ne": ("op", "!="),
    "all_eq": ("op", "==="), "any_ne": ("op", "!=="), "gt": ("op", ">"), "lt": ("op", "<"),
    "ge": ("op", ">="), "le": ("op", "<="), "contains": ("op", "contains"),
    "matches": ("op", "matches"), "in": ("op", "in"),
}
ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "a": "\a", "b": "\b",
           "f": "\f", "v": "\v"}


def tokenize(text: str) -> list[Token]:
    tokens: list[Token] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
        elif c == '"' or (c in "rR" and i + 1 < n and text[i + 1] == '"'):
            start = i
            raw_string = c != '"'
            value, raw, i = _string(text, i + (2 if raw_string else 1), start, raw_string)
            tokens.append(Token("string", value, start, i - start, raw))
        elif c.isalnum() or c in WORD_CHARS:
            start = i
            while i < n and (text[i].isalnum() or text[i] in WORD_CHARS):
                i += 1
            word = text[start:i]
            if word == "..":
                tokens.append(Token("..", "..", start, 2))
                continue
            kind, value = KEYWORDS.get(word.lower(), ("word", word))
            tokens.append(Token(kind, value, start, i - start))
        else:
            for symbol, kind, value in SYMBOLS:
                if text.startswith(symbol, i):
                    tokens.append(Token(kind, value, i, len(symbol)))
                    i += len(symbol)
                    break
            else:
                raise FilterError(f"unexpected character {c!r}", text, i)
    tokens.append(Token("end", "", n, 1))
    return tokens


def _string(text: str, i: int, start: int, raw_string: bool) -> tuple[str, bytes, int]:
    """Read a quoted string starting after its opening quote; return (text, bytes, next index)."""
    chars: list[str] = []
    data = bytearray()
    n = len(text)
    while i < n:
        c = text[i]
        if c == '"':
            return "".join(chars), bytes(data), i + 1
        if c == "\\" and raw_string:  # raw strings keep backslashes; \" doesn't end them
            piece = text[i : i + 2] if text[i + 1 : i + 2] == '"' else c
            chars.append(piece)
            data += piece.encode()
            i += len(piece)
            continue
        if c == "\\":
            escape = text[i + 1 : i + 2]
            if escape in ESCAPES:
                chars.append(ESCAPES[escape])
                data += ESCAPES[escape].encode()
                i += 2
            elif escape == "x" and _is_hex(text[i + 2 : i + 4]):
                byte = int(text[i + 2 : i + 4], 16)
                chars.append(chr(byte))
                data.append(byte)
                i += 4
            elif escape and escape in "01234567":
                digits = escape
                while len(digits) < 3 and text[i + 1 + len(digits) : i + 2 + len(digits)] in list(
                        "01234567"):
                    digits += text[i + 1 + len(digits)]
                byte = int(digits, 8) & 0xFF
                chars.append(chr(byte))
                data.append(byte)
                i += 1 + len(digits)
            elif escape:
                # Anything else keeps its backslash, so regexes like "example\.com" or
                # "\d+" can be typed naturally in `matches`.
                chars.append("\\" + escape)
                data += ("\\" + escape).encode()
                i += 2
            else:
                raise FilterError("this string is missing its closing quote", text, start,
                                  n - start)
            continue
        chars.append(c)
        data += c.encode()
        i += 1
    raise FilterError("this string is missing its closing quote", text, start, n - start)


def _is_hex(s: str) -> bool:
    return len(s) == 2 and all(ch in "0123456789abcdefABCDEF" for ch in s)
