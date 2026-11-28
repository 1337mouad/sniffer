"""HTTP/1.x: requests, responses, headers, bodies (chunked, gzip, text) and pairing."""

import base64
import gzip

import pytest

from sniffer.core.engine import Session
from sniffer.core.store import PacketStore
from sniffer.dissectors.http import message_length
from sniffer.fileio import PcapngWriter
from sniffer.filter import compile_filter

from conversation import Conversation

GET = (b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test/1.0\r\n"
       b"Accept: */*\r\nCookie: a=1; b=2\r\n\r\n")
HTML = b"<html>\n<body>Hello</body>\n</html>\n"


def response(body: bytes, *, status=b"200 OK", headers=b"Content-Type: text/html\r\n") -> bytes:
    return (b"HTTP/1.1 " + status + b"\r\n" + headers
            + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


def dissect_all(conversation):
    session = Session()
    return [session.dissect(f) for f in conversation.frames]


def store_of(tmp_path, conversation):
    path = tmp_path / "http.pcapng"
    with PcapngWriter(path) as writer:
        for f in conversation.frames:
            writer.write(f)
    store = PacketStore.open(path)
    store.analyze()
    return store


# --- message boundaries -----------------------------------------------------------------------


@pytest.mark.parametrize(("data", "expected"), [
    (b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", 27),
    (b"GET / HTTP/1.1\r\nHost: x\r\n", None),  # headers not finished
    (b"GE", None),  # could still become "GET "
    (b"\x16\x03\x01\x00\x10", 0),  # not HTTP
    (b"POST /x HTTP/1.1\r\nContent-Length: 5\r\n\r\nab", 39 + 5),  # headers + body
    (b"HTTP/1.1 304 Not Modified\r\nContent-Length: 99\r\n\r\n", 49),  # 304: never a body
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", None),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", 62),
    (b"HTTP/1.0 200 OK\r\n\r\nbody until close", None),
    (b"HTTP/1.1 200 OK\r\n\r\n", 19),  # keep-alive and no length: no body
])
def test_message_length(data, expected):
    assert message_length(data) == expected


# --- requests and responses -------------------------------------------------------------------


def test_get_request():
    c = Conversation()
    [number] = c.send(GET)
    d = dissect_all(c)[number - 1]
    assert d.columns.protocol == "HTTP"
    assert d.columns.info == "GET /index.html HTTP/1.1"
    assert d.protocols == "frame:eth:ip:tcp:http"
    assert d.value("http.request.method") == "GET"
    assert d.value("http.request.uri") == "/index.html"
    assert d.value("http.request.version") == "HTTP/1.1"
    assert d.value("http.host") == "example.com"
    assert d.value("http.user_agent") == "test/1.0"
    assert d.value("http.request.full_uri") == "http://example.com/index.html"
    assert d.values("http.cookie_pair") == ["a=1", "b=2"]
    assert "Accept: */*\\r\\n" in [n.text for n in d.walk()]
    assert compile_filter('http.request.method == "GET" && http.host contains "example"'
                          ).matches(d)
    assert compile_filter("http.request").matches(d)
    assert not compile_filter("http.response").matches(d)


def test_response_split_over_segments_is_reassembled(tmp_path):
    c = Conversation()
    c.send(GET)
    numbers = c.send(response(HTML), from_client=False, size=30)
    store = store_of(tmp_path, c)
    try:
        last = store.dissect(numbers[-1] - 1)
        assert last.columns.info == "HTTP/1.1 200 OK  (text/html)"
        assert last.value("http.response.code") == 200
        assert last.value("http.response.code.desc") == "OK"
        assert last.value("http.response.phrase") == "OK"
        assert last.value("http.content_length") == len(HTML)
        assert last.value("http.file_data") == HTML
        assert last.value("http.request_in") == 4
        assert last.value("http.time") == (numbers[-1] - 4) * 1_000_000
        assert last.value("http.response_for.uri") == "/index.html"
        assert last.value("tcp.segment.count") == len(numbers)
        text = last.find("data-text-lines")
        assert text.text == "Line-based text data: text/html (3 lines)"
        assert [n.text for n in text.children] == ["<html>\\n", "<body>Hello</body>\\n",
                                                  "</html>\\n"]
        middle = store.dissect(numbers[1] - 1)
        assert middle.columns.protocol == "TCP"
        assert middle.value("tcp.reassembled_in") == numbers[-1]
        request = store.dissect(3)
        assert request.value("http.response_in") == numbers[-1]
    finally:
        store.close()


def test_chunked_gzip_response():
    body = gzip.compress(HTML)
    chunked = (f"{10:x}\r\n".encode() + body[:10] + b"\r\n"
               + f"{len(body) - 10:x}\r\n".encode() + body[10:] + b"\r\n0\r\n\r\n")
    c = Conversation()
    c.send(GET)
    [*_, last] = c.send(b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                        b"Transfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n"
                        + chunked, from_client=False, size=40)
    d = dissect_all(c)[last - 1]
    assert d.columns.info == "HTTP/1.1 200 OK  (text/html)"
    assert d.values("http.chunk_size") == [10, len(body) - 10, 0]
    assert d.value("http.file_data") == HTML
    names = [s.name for s in d.sources]
    assert names[1:] == [f"De-chunked entity body ({len(body)} bytes)",
                         f"Uncompressed entity body ({len(HTML)} bytes)"]
    assert names[0].startswith("Reassembled TCP")
    assert d.find("data-text-lines") is not None
    assert not d.malformed


def test_pipelined_requests_in_one_segment():
    c = Conversation()
    [number] = c.send(GET + GET.replace(b"/index.html", b"/two"))
    d = dissect_all(c)[number - 1]
    assert d.columns.info == "GET /index.html HTTP/1.1, GET /two HTTP/1.1"
    assert d.values("http.request.uri") == ["/index.html", "/two"]
    assert d.values("http.request_number") == [1, 2]


def test_not_modified_then_next_response_in_the_same_segment():
    c = Conversation()
    c.send(GET + GET)
    [number] = c.send(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 1234\r\n\r\n"
                      + response(b"hi", headers=b""), from_client=False)
    d = dissect_all(c)[number - 1]
    assert d.values("http.response.code") == [304, 200]
    assert d.values("http.request_in") == [4, 4]


def test_response_until_the_connection_closes():
    c = Conversation()
    c.send(GET)
    c.send(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nline one\n", from_client=False)
    c.send(b"line two\n", from_client=False)
    fin = c.fin(from_client=False)
    frames = dissect_all(c)
    d = frames[fin - 1]
    assert d.columns.info == "HTTP/1.0 200 OK  (text/plain)"
    assert d.value("http.file_data") == b"line one\nline two\n"


def test_basic_credentials():
    auth = base64.b64encode(b"alice:secret")
    c = Conversation()
    [number] = c.send(b"GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Basic " + auth + b"\r\n\r\n")
    assert dissect_all(c)[number - 1].value("http.authbasic") == "alice:secret"


def test_found_by_heuristic_on_another_port():
    c = Conversation(server=("127.0.0.1", 5000))
    [number] = c.send(GET)
    assert dissect_all(c)[number - 1].columns.info == "GET /index.html HTTP/1.1"


def test_non_http_bytes_on_port_80_are_a_continuation():
    c = Conversation()
    [number] = c.send(b"\x00\x01binary stuff")
    d = dissect_all(c)[number - 1]
    assert (d.columns.protocol, d.columns.info) == ("HTTP", "Continuation")


def test_binary_body_is_a_media_type():
    c = Conversation()
    c.send(GET)
    [number] = c.send(response(b"\x89PNG....", headers=b"Content-Type: image/png\r\n"),
                      from_client=False)
    d = dissect_all(c)[number - 1]
    assert d.value("media.type") == "image/png"
    assert d.columns.info == "HTTP/1.1 200 OK  (image/png)"


def test_truncated_headers_are_reported():
    from sniffer.core.engine import dissect

    c = Conversation(handshake=False)
    [number] = c.send(b"GET / HTTP/1.1\r\nHost: x\r\n")
    d = dissect(c.frames[number - 1])
    assert d.columns.info.endswith("[TCP segment of a reassembled PDU]")
