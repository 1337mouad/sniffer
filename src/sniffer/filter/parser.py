"""Display filter grammar (recursive descent) and syntax tree.

    filter     := <empty> | or
    or         := xor ( ("or" | "||") xor )*
    xor        := and ( ("xor" | "^^") and )*
    and        := not ( ("and" | "&&") not )*
    not        := ("not" | "!") not | primary
    primary    := "(" or ")" | operand [ op operand | "in" set ]
    operand    := WORD | STRING | WORD "(" operand ("," operand)* ")"
    set        := "{" item ( [","] item )* "}"      item := operand [ ".." operand ]

So ``not`` binds tightest, then ``and``, then ``xor``, then ``or``.
"""

from __future__ import annotations

from dataclasses import dataclass

from sniffer.filter.errors import FilterError
from sniffer.filter.lexer import Token, tokenize

# --- syntax tree -----------------------------------------------------------------------------


@dataclass(frozen=True)
class Word:
    """A field name or an unquoted value; which one is decided by the compiler."""

    text: str
    pos: int
    length: int


@dataclass(frozen=True)
class String:
    value: str
    raw: bytes
    pos: int
    length: int


@dataclass(frozen=True)
class Call:
    name: str
    args: tuple
    pos: int
    length: int


@dataclass(frozen=True)
class Range:
    low: Word | String
    high: Word | String
    pos: int
    length: int


@dataclass(frozen=True)
class SetOf:
    items: tuple
    pos: int
    length: int


@dataclass(frozen=True)
class Compare:
    op: str
    left: Word | String | Call
    right: Word | String | Call | SetOf
    pos: int  # of the operator
    length: int


@dataclass(frozen=True)
class Test:
    """A field (or function) on its own: "is it present?"."""

    operand: Word | String | Call


@dataclass(frozen=True)
class Not:
    expr: object


@dataclass(frozen=True)
class And:
    left: object
    right: object


@dataclass(frozen=True)
class Or:
    left: object
    right: object


@dataclass(frozen=True)
class Xor:
    left: object
    right: object


@dataclass(frozen=True)
class Everything:
    """The empty filter: every packet matches."""


# --- parser ----------------------------------------------------------------------------------


def parse(text: str):
    return _Parser(text).parse()


class _Parser:
    def __init__(self, text: str):
        self.text = text
        self.tokens = tokenize(text)
        self.i = 0

    def parse(self):
        if self._peek().kind == "end":
            return Everything()
        expr = self._or()
        token = self._peek()
        if token.kind != "end":
            hint = " (there's no '(' for it)" if token.kind == ")" else ""
            raise self._error(token, f"unexpected {self._describe(token)}{hint}")
        return expr

    def _or(self):
        left = self._xor()
        while self._peek().kind == "or":
            self._advance()
            left = Or(left, self._xor())
        return left

    def _xor(self):
        left = self._and()
        while self._peek().kind == "xor":
            self._advance()
            left = Xor(left, self._and())
        return left

    def _and(self):
        left = self._not()
        while self._peek().kind == "and":
            self._advance()
            left = And(left, self._not())
        return left

    def _not(self):
        if self._peek().kind == "not":
            self._advance()
            return Not(self._not())
        return self._primary()

    def _primary(self):
        token = self._peek()
        if token.kind == "(":
            self._advance()
            expr = self._or()
            if self._peek().kind != ")":
                raise self._error(token, "this '(' is never closed")
            self._advance()
            return expr
        left = self._operand()
        if self._peek().kind == "op":
            op = self._advance()
            right = self._set() if op.value == "in" else self._operand(after=op)
            return Compare(op.value, left, right, op.pos, op.length)
        return Test(left)

    def _operand(self, after: Token | None = None):
        token = self._peek()
        if token.kind == "word":
            self._advance()
            if self._peek().kind == "(":
                return self._call(token)
            return Word(token.value, token.pos, token.length)
        if token.kind == "string":
            self._advance()
            return String(token.value, token.raw, token.pos, token.length)
        if after is not None:
            raise self._error(token, f'expected a value after "{self._source(after)}", '
                                     f"found {self._describe(token)}")
        raise self._error(token, f"expected a field or a value, found {self._describe(token)}")

    def _call(self, name: Token) -> Call:
        self._advance()  # "("
        args = []
        if self._peek().kind != ")":
            args.append(self._operand())
            while self._peek().kind == ",":
                self._advance()
                args.append(self._operand())
        close = self._peek()
        if close.kind != ")":
            raise self._error(close, f"missing ')' after the arguments of {name.value}()")
        self._advance()
        return Call(name.value, tuple(args), name.pos, close.pos + 1 - name.pos)

    def _set(self) -> SetOf:
        opening = self._peek()
        if opening.kind != "{":
            raise self._error(opening, 'expected a set like {80 443} after "in"')
        self._advance()
        items = []
        while self._peek().kind != "}":
            if self._peek().kind == "end":
                raise self._error(opening, "this '{' is never closed")
            item = self._operand()
            if self._peek().kind == "..":
                self._advance()
                high = self._operand()
                item = Range(item, high, item.pos, high.pos + high.length - item.pos)
            elif isinstance(item, Word) and ".." in item.text:
                item = self._split_range(item)
            items.append(item)
            if self._peek().kind == ",":
                self._advance()
        closing = self._advance()
        if not items:
            raise self._error(opening, "this set is empty")
        return SetOf(tuple(items), opening.pos, closing.pos + 1 - opening.pos)

    def _split_range(self, word: Word) -> Range:
        """``1..1024`` written without spaces arrives as one word."""
        low_text, _, high_text = word.text.partition("..")
        if not low_text or not high_text or ".." in high_text:
            raise FilterError(f'"{word.text}" isn\'t a complete range like 1..1024', self.text,
                              word.pos, word.length)
        high_pos = word.pos + len(low_text) + 2
        return Range(Word(low_text, word.pos, len(low_text)),
                     Word(high_text, high_pos, len(high_text)), word.pos, word.length)

    # --- helpers ---

    def _peek(self) -> Token:
        return self.tokens[self.i]

    def _advance(self) -> Token:
        token = self.tokens[self.i]
        self.i = min(self.i + 1, len(self.tokens) - 1)
        return token

    def _source(self, token: Token) -> str:
        return self.text[token.pos : token.pos + token.length]

    def _describe(self, token: Token) -> str:
        return "the end of the filter" if token.kind == "end" else f'"{self._source(token)}"'

    def _error(self, token: Token, message: str) -> FilterError:
        return FilterError(message, self.text, token.pos, token.length)
