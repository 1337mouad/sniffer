"""HTTP/1.x (RFC 9112): requests, responses, headers and bodies.

Over TCP, the TCP layer first puts each message back together (see ``message_length``),
so a response spread over many segments is dissected once, whole, in the frame that
completes it. Chunked bodies are joined, gzip/deflate bodies are uncompressed, and text
bodies are shown line by line. Requests and responses are paired up: a request points to
the frame of its response, and the response to its request with the time in between.

SSDP (HTTP over UDP, for device discovery) reuses ``dissect_message``.
"""

from __future__ import annotations

import base64
import binascii
import zlib
from collections import deque
from dataclasses import dataclass
from dataclasses import field as dc_field

from sniffer.core.fields import FieldType, field, protocol
from sniffer.core.registry import REGISTRY
from sniffer.core.tree import Severity

R = REGISTRY

METHODS = frozenset(
    b"GET POST HEAD PUT DELETE OPTIONS PATCH CONNECT TRACE PROPFIND PROPPATCH MKCOL COPY MOVE "
    b"LOCK UNLOCK SEARCH REPORT NOTIFY M-SEARCH SUBSCRIBE UNSUBSCRIBE".split()
)
STARTS = (b"HTTP/", *(m + b" " for m in METHODS))
MAX_HEADER = 64 * 1024  # header blocks bigger than this aren't HTTP (or aren't worth it)
MAX_UNCOMPRESSED = 16 << 20
MAX_TEXT_LINES = 500
TEXT_TYPES = ("text/", "application/json", "application/xml", "application/javascript",
              "application/x-www-form-urlencoded", "application/xhtml", "application/rss",
              "application/atom", "application/ld+json", "application/problem+json",
              "image/svg+xml")
STATUS = {
    100: "Continue", 101: "Switching Protocols", 103: "Early Hints", 200: "OK", 201: "Created",
    202: "Accepted", 203: "Non-Authoritative Information", 204: "No Content",
    206: "Partial Content", 207: "Multi-Status", 301: "Moved Permanently", 302: "Found",
    303: "See Other", 304: "Not Modified", 307: "Temporary Redirect",
    308: "Permanent Redirect", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
    404: "Not Found", 405: "Method Not Allowed", 406: "Not Acceptable",
    407: "Proxy Authentication Required", 408: "Request Timeout", 409: "Conflict",
    410: "Gone", 411: "Length Required", 412: "Precondition Failed", 413: "Content Too Large",
    414: "URI Too Long", 415: "Unsupported Media Type", 416: "Range Not Satisfiable",
    421: "Misdirected Request", 422: "Unprocessable Content", 426: "Upgrade Required",
    429: "Too Many Requests", 431: "Request Header Fields Too Large",
    451: "Unavailable For Legal Reasons", 500: "Internal Server Error",
    501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable",
    504: "Gateway Timeout", 505: "HTTP Version Not Supported",
}

PROTO = protocol("http", "Hypertext Transfer Protocol", "HTTP")
REQUEST = field("http.request", "Request", FieldType.BOOL)
RESPONSE = field("http.response", "Response", FieldType.BOOL)
METHOD = field("http.request.method", "Request Method", FieldType.STRING)
URI = field("http.request.uri", "Request URI", FieldType.STRING)
REQUEST_VERSION = field("http.request.version", "Request Version", FieldType.STRING)
FULL_URI = field("http.request.full_uri", "Full request URI", FieldType.STRING)
REQUEST_LINE = field("http.request.line", "Request line", FieldType.STRING)
RESPONSE_VERSION = field("http.response.version", "Response Version", FieldType.STRING)
CODE = field("http.response.code", "Status Code")
CODE_DESC = field("http.response.code.desc", "Status Code Description", FieldType.STRING)
PHRASE = field("http.response.phrase", "Response Phrase", FieldType.STRING)
RESPONSE_LINE = field("http.response.line", "Response line", FieldType.STRING)
CONTENT_LENGTH_HEADER = field("http.content_length_header", "Content-Length", FieldType.STRING)
CONTENT_LENGTH = field("http.content_length", "Content length")
COOKIE_PAIR = field("http.cookie_pair", "Cookie pair", FieldType.STRING)
AUTH_BASIC = field("http.authbasic", "Credentials", FieldType.STRING)
FILE_DATA = field("http.file_data", "File Data", FieldType.BYTES)
REQUEST_IN = field("http.request_in", "Request in frame")
RESPONSE_IN = field("http.response_in", "Response in frame")
TIME = field("http.time", "Time since request", FieldType.RELATIVE_TIME)
REQUEST_NUMBER = field("http.request_number", "HTTP request")
RESPONSE_NUMBER = field("http.response_number", "HTTP response")
RESPONSE_FOR_URI = field("http.response_for.uri", "Request URI", FieldType.STRING)
CHUNKED = field("http.chunked", "HTTP chunked response", FieldType.NONE)
CHUNK_SIZE = field("http.chunk_size", "Chunk size", unit=" octets")
CHUNK_DATA = field("http.chunk_data", "Chunk data", FieldType.BYTES)
CHUNK_BOUNDARY = field("http.chunk_boundary", "Chunk boundary", FieldType.BYTES)
ENCODED = field("http.content_encoded_entity", "Content-encoded entity body", FieldType.NONE)

TEXT_PROTO = protocol("data-text-lines", "Line-based text data", "Line-based text data")
MEDIA_PROTO = protocol("media", "Media Type", "Media")
MEDIA_TYPE = field("media.type", "Media type", FieldType.STRING)

# Headers with a field of their own (the rest are found as http.request.line/response.line)
HEADER_FIELDS = {
    name: field(f"http.{abbrev}", label, FieldType.STRING)
    for name, abbrev, label in [
        ("host", "host", "Host"),
        ("user-agent", "user_agent", "User-Agent"),
        ("accept", "accept", "Accept"),
        ("accept-encoding", "accept_encoding", "Accept-Encoding"),
        ("accept-language", "accept_language", "Accept-Language"),
        ("connection", "connection", "Connection"),
        ("content-type", "content_type", "Content-Type"),
        ("content-encoding", "content_encoding", "Content-Encoding"),
        ("transfer-encoding", "transfer_encoding", "Transfer-Encoding"),
        ("server", "server", "Server"),
        ("cookie", "cookie", "Cookie"),
        ("set-cookie", "set_cookie", "Set-Cookie"),
        ("referer", "referer", "Referer"),
        ("location", "location", "Location"),
        ("authorization", "authorization", "Authorization"),
        ("proxy-authorization", "proxy_authorization", "Proxy-Authorization"),
        ("www-authenticate", "www_authenticate", "WWW-Authenticate"),
        ("cache-control", "cache_control", "Cache-Control"),
        ("date", "date", "Date"),
        ("last-modified", "last_modified", "Last-Modified"),
        ("upgrade", "upgrade", "Upgrade"),
        ("x-forwarded-for", "x_forwarded_for", "X-Forwarded-For"),
    ]
}


# --- finding message boundaries (no tree, just bytes) ---------------------------------------


def starts_message(data) -> bool:
    return bytes(data[:16]).startswith(STARTS)


def _could_start(data) -> bool:
    """Too short to tell, but could still become the start of a message."""
    return len(data) < 16 and any(s.startswith(bytes(data)) for s in STARTS)


def _header_end(data, limit: int = MAX_HEADER) -> tuple[int, int]:
    """(end of the header block, length of its terminator), or (-1, 0)."""
    end = data.find(b"\r\n\r\n", 0, limit)
    if end >= 0:
        return end, 4
    end = data.find(b"\n\n", 0, limit)
    return (end, 2) if end >= 0 else (-1, 0)


@dataclass(slots=True)
class _Head:
    """What the start line and headers say about the body."""

    request: bool
    method: str = ""
    uri: str = ""
    status: int = 0
    phrase: str = ""
    version: str = ""
    headers: list[tuple[str, str, int, int]] = dc_field(default_factory=list)
    # (lower-case name, value, offset of the line, length of the line with its end)
    length: int | None = None  # Content-Length
    chunked: bool = False
    close: bool = False  # Connection: close

    def get(self, name: str) -> str | None:
        return next((v for n, v, _, _ in self.headers if n == name), None)


def _parse_head(data, end: int) -> tuple[_Head, int]:
    """Parse the start line and headers in data[:end]. Returns the head and the start
    line's length (with its line end)."""
    first = data.find(b"\n", 0, end + 1)
    first = end if first < 0 else first
    line = bytes(data[:first]).rstrip(b"\r").decode("latin-1")
    head = _Head(request=not line.startswith("HTTP/"))
    parts = line.split(" ", 2)
    if head.request:
        head.method = parts[0]
        head.uri = parts[1] if len(parts) > 1 else ""
        head.version = parts[2] if len(parts) > 2 else ""
    else:
        head.version = parts[0]
        if len(parts) > 1 and parts[1].isdigit():
            head.status = int(parts[1])
        head.phrase = parts[2] if len(parts) > 2 else ""
    position = first + 1
    while position < end:
        nl = data.find(b"\n", position, end + 1)
        stop = end if nl < 0 else nl
        raw = bytes(data[position:stop]).rstrip(b"\r")
        length = (stop + 1 if nl >= 0 else stop) - position
        name, sep, value = raw.decode("latin-1").partition(":")
        if sep:
            key = name.strip().lower()
            value = value.strip()
            head.headers.append((key, value, position, length))
            if key == "content-length" and value.isdigit():
                head.length = int(value)
            elif key == "transfer-encoding" and "chunked" in value.lower():
                head.chunked = True
            elif key == "connection" and "close" in value.lower():
                head.close = True
        else:
            head.headers.append(("", raw.decode("latin-1"), position, length))
        position = stop + 1
    return head, first + 1


def _chunked_end(data, start: int) -> int | None:
    """Where a chunked body starting at ``start`` ends, or None if it hasn't yet."""
    position = start
    while True:
        nl = data.find(b"\n", position, position + 1024)
        if nl < 0:
            return None if len(data) - position < 1024 else start
        size_text = bytes(data[position:nl]).split(b";")[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            return start  # not chunked after all: stop at the headers
        if size == 0:  # last chunk, then optional trailers and an empty line
            if data[nl + 1 : nl + 3] == b"\r\n":
                return nl + 3
            if data[nl + 1 : nl + 2] == b"\n":
                return nl + 2
            trailers_end, term = _header_end(data[nl + 1 :])
            return None if trailers_end < 0 else nl + 1 + trailers_end + term
        position = nl + 1 + size
        if len(data) < position + 1:
            return None
        if data[position : position + 2] == b"\r\n":
            position += 2
        elif data[position : position + 1] == b"\n":
            position += 1
        elif len(data) < position + 2:
            return None


def _no_body(head: _Head) -> bool:
    if head.request:
        return not head.chunked and not head.length
    return 100 <= head.status < 200 or head.status in (204, 304)


def message_length(data) -> int | None:
    """For TCP reassembly: the length of the HTTP message at the start of ``data``."""
    if not starts_message(data):
        return None if _could_start(data) else 0
    end, term = _header_end(data)
    if end < 0:
        return 0 if len(data) >= MAX_HEADER else None
    head, _ = _parse_head(data, end)
    body_start = end + term
    if _no_body(head):
        return body_start
    if head.chunked:
        return _chunked_end(data, body_start)
    if head.length is not None:
        return body_start + head.length
    if head.request:
        return body_start
    # A response with no length: it lasts until the server closes the connection
    # (HTTP/1.0, or Connection: close); otherwise assume it has no body.
    return None if head.close or head.version == "HTTP/1.0" else body_start


# --- pairing requests and responses -------------------------------------------------------


@dataclass(slots=True)
class _Exchange:
    request_frame: int
    time_ns: int
    full_uri: str
    uri: str
    number: int
    response_frame: int = 0


class HttpTracker:
    """Per TCP stream, requests waiting for their response (first pass, then cached)."""

    def __init__(self) -> None:
        self.pending: dict[int, deque[_Exchange]] = {}
        self.counts: dict[int, int] = {}
        self.messages: dict[tuple[int, int], tuple[str, _Exchange]] = {}

    def request(self, key, stream, frame, time_ns, full_uri, uri) -> _Exchange:
        found = self.messages.get(key)
        if found is None:
            self.counts[stream] = number = self.counts.get(stream, 0) + 1
            exchange = _Exchange(frame, time_ns, full_uri, uri, number)
            self.pending.setdefault(stream, deque()).append(exchange)
            found = self.messages[key] = ("request", exchange)
        return found[1]

    def response(self, key, stream, frame, status) -> _Exchange | None:
        found = self.messages.get(key)
        if found is None:
            queue = self.pending.get(stream)
            exchange = None
            if queue:
                # an interim response (100 Continue...) doesn't end the exchange
                interim = 100 <= status < 200 and status != 101
                exchange = queue[0] if interim else queue.popleft()
                if not interim:
                    exchange.response_frame = frame
            found = self.messages[key] = ("response", exchange)
        return found[1]


# --- the dissector -------------------------------------------------------------------------


@R.dissector(PROTO, pdu_length=message_length)
def dissect_http(buf, pkt, tree):
    return dissect_message(buf, pkt, tree, PROTO)


def dissect_message(buf, pkt, tree, proto, *, track: bool = True) -> int:
    """One HTTP message at the start of ``buf``. Returns how many bytes it used."""
    size = buf.captured_length
    window = buf.get_bytes(0, min(size, MAX_HEADER))
    if not starts_message(window):
        node = tree.add_protocol(proto, buf)
        node.add_text(f"Continuation ({size} bytes)", 0, size)
        pkt.columns.set(protocol=proto.short_name, info="Continuation")
        return size
    end, term = _header_end(window)
    complete = end >= 0
    if not complete:
        end, term = len(window), 0
    head, first_length = _parse_head(window, end)
    node = tree.add_protocol(proto, buf, 0, None)
    _start_line(node, buf, head, window[:first_length])
    _headers(node, buf, head)
    if not complete:
        node.add_expert(Severity.WARNING, "The HTTP headers end abruptly (message incomplete)")
        pkt.columns.set(protocol=proto.short_name, info=_info(head) + " [incomplete]")
        node.length = size
        return size
    node.add_text("\\r\\n" if term == 4 else "\\n", end + term // 2, term // 2)
    body_start = end + term

    content_type = (head.get("content-type") or "").split(";")[0].strip().lower()
    used = _body(node, buf, pkt, tree, head, body_start, content_type)
    node.length = min(used, buf.reported_length)
    if track:
        _track(node, pkt, head)
    info = _info(head)
    if not head.request and content_type:
        info += f"  ({content_type})"
    pkt.columns.set(protocol=proto.short_name, info=info)
    return used


def _info(head: _Head) -> str:
    if head.request:
        return f"{head.method} {head.uri} {head.version}".rstrip()
    return f"{head.version} {head.status} {head.phrase}".rstrip()


def _start_line(node, buf, head: _Head, raw: bytes) -> None:
    text = raw.rstrip(b"\r\n").decode("latin-1")
    ending = "\\r\\n" if raw.endswith(b"\r\n") else "\\n" if raw.endswith(b"\n") else ""
    line = node.add_text(f"{text}{ending}", 0, len(raw))
    parts = text.split(" ", 2)
    first = len(parts[0])
    if head.request:
        node.add_generated(REQUEST, True).hidden = True
        line.add(METHOD, 0, first, value=parts[0])
        uri = head.uri
        if uri:
            line.add(URI, first + 1, len(uri), value=uri)
        if len(parts) > 2:
            line.add(REQUEST_VERSION, first + len(uri) + 2, len(parts[2]), value=parts[2])
    else:
        node.add_generated(RESPONSE, True).hidden = True
        line.add(RESPONSE_VERSION, 0, first, value=parts[0])
        if len(parts) > 1:
            line.add(CODE, first + 1, len(parts[1]), value=head.status)
            line.add_generated(CODE_DESC, STATUS.get(head.status, "Unknown"))
        if len(parts) > 2:
            line.add(PHRASE, first + len(parts[1]) + 2, len(parts[2]), value=parts[2])


def _headers(node, buf, head: _Head) -> None:
    line_field = REQUEST_LINE if head.request else RESPONSE_LINE
    for name, value, offset, length in head.headers:
        raw = buf.get_bytes(offset, length)
        text = raw.rstrip(b"\r\n").decode("latin-1")
        ending = "\\r\\n" if raw.endswith(b"\r\n") else "\\n"
        label = f"{text}{ending}"
        specific = HEADER_FIELDS.get(name)
        if name == "content-length":
            item = node.add(CONTENT_LENGTH_HEADER, offset, length, value=value, label=label)
            if value.isdigit():
                item.add_generated(CONTENT_LENGTH, int(value))
        elif specific is not None:
            item = node.add(specific, offset, length, value=value, label=label)
            if name == "cookie":
                for pair in value.split(";"):
                    if pair.strip():
                        item.add_generated(COOKIE_PAIR, pair.strip())
            elif name in ("authorization", "proxy-authorization"):
                _basic_credentials(item, value)
        else:
            item = node.add(line_field, offset, length, value=text, label=label)
            continue
        item.add(line_field, offset, length, value=text, hidden=True)


def _basic_credentials(item, value: str) -> None:
    scheme, _, token = value.partition(" ")
    if scheme.lower() != "basic":
        return
    try:
        credentials = base64.b64decode(token.strip(), validate=True).decode("latin-1")
    except (binascii.Error, ValueError):
        return
    item.add_generated(AUTH_BASIC, credentials)


def _body(node, buf, pkt, tree, head: _Head, start: int, content_type: str) -> int:
    """Show the body; returns where the message ends."""
    available = buf.captured_length - start
    if _no_body(head) or (available <= 0 and not head.length):
        return start
    if head.chunked:
        body, end = _dechunk(node, buf, pkt, start)
    else:
        length = available if head.length is None else min(head.length, available)
        if head.length is not None and head.length > available:
            node.add_expert(Severity.NOTE, f"Body incomplete: {available} of {head.length} "
                            "bytes are here")
        body = buf.subset(start, length)
        end = start + length
    if body.reported_length == 0:
        return end
    encoding = (head.get("content-encoding") or "").strip().lower()
    if encoding in ("gzip", "x-gzip", "deflate"):
        body = _uncompress(node, pkt, body, encoding)
    elif encoding and encoding != "identity":
        node.add_text(f"Content-encoded entity body ({encoding}): {body.reported_length} bytes "
                      "(not decoded)")
    node.add(FILE_DATA, 0, body.reported_length, buffer=body,
             label=f"File Data: {body.reported_length} bytes")
    _media(tree, body, content_type)
    return end


def _dechunk(node, buf, pkt, start: int):
    chunked = node.add(CHUNKED, start, 0, value=None)
    data = bytearray()
    position = start
    window = buf.get_bytes(0, buf.captured_length)
    count = 0
    while position < len(window):
        nl = window.find(b"\n", position)
        if nl < 0:
            break
        size_text = window[position:nl].split(b";")[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            chunked.add_expert(Severity.WARNING, "Invalid chunk size", position, nl - position)
            break
        line_end = nl + 1
        if size == 0:
            last = chunked.add_text("End of chunked encoding", position, line_end - position)
            last.add(CHUNK_SIZE, position, len(size_text), value=0)
            position = line_end
            if window[position : position + 2] == b"\r\n":
                position += 2
            elif window[position : position + 1] == b"\n":
                position += 1
            else:  # trailer fields, then an empty line
                trailers, term = _header_end(window[position:])
                position = len(window) if trailers < 0 else position + trailers + term
            chunked.add_text("\\r\\n", line_end, position - line_end)
            break
        count += 1
        available = min(size, len(window) - line_end)
        chunk = chunked.add_text(f"Data chunk ({size} octets)", position,
                                 line_end - position + available)
        chunk.add(CHUNK_SIZE, position, len(size_text), value=size)
        chunk.add(CHUNK_DATA, line_end, available)
        data += window[line_end : line_end + available]
        position = line_end + available
        boundary = 2 if window[position : position + 2] == b"\r\n" else 1
        if position < len(window):
            chunk.add(CHUNK_BOUNDARY, position, boundary)
        position += boundary
    chunked.length = min(position, len(window)) - start
    chunked.label = f"HTTP chunked response ({count} chunk{'s' if count != 1 else ''})"
    body = pkt.add_source(bytes(data), f"De-chunked entity body ({len(data)} bytes)")
    return body, min(position, len(window))


def _uncompress(node, pkt, body, encoding: str):
    raw = body.get_bytes(0, body.captured_length)
    wbits = 16 + zlib.MAX_WBITS if "gzip" in encoding else zlib.MAX_WBITS
    try:
        inflater = zlib.decompressobj(wbits)
        out = inflater.decompress(raw, MAX_UNCOMPRESSED)
        if not out and encoding == "deflate":
            raise zlib.error("empty")
    except zlib.error:
        try:  # "deflate" is often sent raw, without the zlib header
            out = zlib.decompressobj(-zlib.MAX_WBITS).decompress(raw, MAX_UNCOMPRESSED)
        except zlib.error as exc:
            node.add_expert(Severity.WARNING, f"Decompression failed ({encoding}): {exc}")
            return body
    node.add(ENCODED, 0, body.reported_length, buffer=body, value=None,
             label=f"Content-encoded entity body ({encoding}): {len(raw)} bytes -> "
             f"{len(out)} bytes")
    return pkt.add_source(out, f"Uncompressed entity body ({len(out)} bytes)")


def _media(tree, body, content_type: str) -> None:
    size = body.reported_length
    if content_type.startswith(TEXT_TYPES) or content_type.endswith(("+json", "+xml")):
        data = body.get_bytes(0, body.captured_length)
        lines = data.split(b"\n")
        if lines and lines[-1] == b"":
            lines.pop()
        node = tree.add_protocol(TEXT_PROTO, body, 0, size,
                                 label=f"Line-based text data: {content_type} "
                                 f"({len(lines)} lines)")
        offset = 0
        for number, line in enumerate(lines):
            length = len(line) + 1
            if number >= MAX_TEXT_LINES:
                node.add_text(f"[{len(lines) - number} more lines]", offset, size - offset)
                break
            text = line.rstrip(b"\r").decode("utf-8", "replace")
            ending = "\\r\\n" if line.endswith(b"\r") else "\\n"
            node.add_text(f"{text}{ending}", offset, min(length, size - offset))
            offset += length
        return
    node = tree.add_protocol(MEDIA_PROTO, body, 0, size, label="Media Type")
    node.add(MEDIA_TYPE, 0, size, value=content_type or "application/octet-stream",
             label=f"Media type: {content_type or 'unknown'} ({size} bytes)")


def _track(node, pkt, head: _Head) -> None:
    analysis = pkt.data.get("tcp.analysis")
    if analysis is None or pkt.in_error_packet:
        return
    tracker = pkt.state.setdefault("http", HttpTracker())
    ordinal = pkt.data["http.ordinal"] = pkt.data.get("http.ordinal", 0) + 1
    key = (pkt.frame.number, ordinal)
    if head.request:
        host = head.get("host") or str(pkt.net_dst)
        uri = head.uri
        full = uri if "://" in uri else f"http://{host}{uri}" if uri.startswith("/") else uri
        exchange = tracker.request(key, analysis.stream, pkt.frame.number,
                                   pkt.frame.timestamp_ns, full, uri)
        node.add_generated(FULL_URI, full)
        node.add_generated(REQUEST_NUMBER, exchange.number,
                           label=f"HTTP request {exchange.number}")
        if exchange.response_frame:
            node.add_generated(RESPONSE_IN, exchange.response_frame)
        return
    exchange = tracker.response(key, analysis.stream, pkt.frame.number, head.status)
    if exchange is None:
        return
    node.add_generated(RESPONSE_NUMBER, exchange.number, label=f"HTTP response {exchange.number}")
    node.add_generated(REQUEST_IN, exchange.request_frame)
    node.add_generated(TIME, pkt.frame.timestamp_ns - exchange.time_ns,
                       label="Time since request: "
                       f"{(pkt.frame.timestamp_ns - exchange.time_ns) / 1e9:.9f} seconds")
    node.add_generated(RESPONSE_FOR_URI, exchange.uri)
    node.add_generated(FULL_URI, exchange.full_uri)


def _heuristic(buf, pkt) -> bool:
    return starts_message(buf.get_bytes(0, min(buf.captured_length, 16)))


for _port in (80, 3128, 8000, 8008, 8080, 8088, 8888):
    R.register("tcp.port", _port, "http")
R.heuristic("tcp", "http", _heuristic)
