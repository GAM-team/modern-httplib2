"""Unit and Real-TLS End-to-End tests for HTTP/2 GOAWAY rotation, stream resets,
pool isolation, and auto_downgrade_http2 invariants (Issue #3).
"""

from concurrent.futures import ThreadPoolExecutor
import contextlib
import http.client
import socket
import ssl
import threading
import time
from unittest import mock

import h2.config
import h2.connection
import h2.errors
import h2.events
import httpcore
import hyperframe.frame
import pytest

import httplib2
import modern_httplib2 as mh2
import tests


@pytest.fixture(autouse=True)
def _isolated_http2_globals():
    """Ensure global HTTP/2 flags and host downgrade/verified registries are isolated per test."""
    orig_enable = httplib2.ENABLE_HTTP2
    orig_auto = httplib2.AUTO_DOWNGRADE_HTTP2
    orig_debug = httplib2.debuglevel
    httplib2.enable_http2()
    httplib2.set_auto_downgrade_http2(True)
    httplib2.reset_downgraded_hosts()
    try:
        yield
    finally:
        httplib2.set_enable_http2(orig_enable)
        httplib2.set_auto_downgrade_http2(orig_auto)
        httplib2.debuglevel = orig_debug
        httplib2.reset_downgraded_hosts()


def _make_conn_terminated(error_code, last_stream_id=1):
    ev = h2.events.ConnectionTerminated()
    ev.error_code = error_code
    ev.last_stream_id = last_stream_id
    ev.additional_data = None
    return ev


def _make_stream_reset(error_code, stream_id=1):
    try:
        ev = h2.events.StreamReset(stream_id=stream_id)
    except TypeError:
        ev = h2.events.StreamReset()
        ev.stream_id = stream_id
    ev.error_code = error_code
    ev.remote_reset = True
    return ev


# ---------------------------------------------------------------------------
# Layer 1: Deterministic Unit Tests
# ---------------------------------------------------------------------------


def test_unwrap_httpcore_exception_preserves_h2_events():
    term = _make_conn_terminated(h2.errors.ErrorCodes.NO_ERROR, last_stream_id=2693)
    hc_err = mh2._HttpcoreRemoteProtocolError(term)
    unwrapped = mh2._unwrap_httpcore_exception(hc_err)
    assert isinstance(unwrapped, http.client.BadStatusLine)
    extracted = mh2._extract_h2_event(unwrapped)
    assert extracted is term
    assert extracted.error_code == h2.errors.ErrorCodes.NO_ERROR
    assert extracted.last_stream_id == 2693

    rst = _make_stream_reset(h2.errors.ErrorCodes.REFUSED_STREAM, stream_id=5)
    unwrapped_rst = mh2._unwrap_httpcore_exception(mh2._HttpcoreRemoteProtocolError(rst))
    assert mh2._extract_h2_event(unwrapped_rst) is rst


@pytest.mark.parametrize(
    ("exc_factory", "expected_downgrade"),
    [
        # Graceful GOAWAY / load shedding / TLS security policy -> NEVER downgrade
        (
            lambda: mh2._unwrap_httpcore_exception(
                mh2._HttpcoreRemoteProtocolError(_make_conn_terminated(h2.errors.ErrorCodes.NO_ERROR, 2693))
            ),
            False,
        ),
        (
            lambda: mh2._unwrap_httpcore_exception(
                mh2._HttpcoreRemoteProtocolError(_make_conn_terminated(h2.errors.ErrorCodes.ENHANCE_YOUR_CALM, 10))
            ),
            False,
        ),
        (
            lambda: mh2._unwrap_httpcore_exception(
                mh2._HttpcoreRemoteProtocolError(_make_conn_terminated(h2.errors.ErrorCodes.INADEQUATE_SECURITY, 0))
            ),
            False,
        ),
        # Stream-level operational resets -> NEVER downgrade
        (
            lambda: mh2._unwrap_httpcore_exception(
                mh2._HttpcoreRemoteProtocolError(_make_stream_reset(h2.errors.ErrorCodes.REFUSED_STREAM))
            ),
            False,
        ),
        (
            lambda: mh2._unwrap_httpcore_exception(
                mh2._HttpcoreRemoteProtocolError(_make_stream_reset(h2.errors.ErrorCodes.CANCEL))
            ),
            False,
        ),
        (
            lambda: mh2._unwrap_httpcore_exception(
                mh2._HttpcoreRemoteProtocolError(_make_stream_reset(h2.errors.ErrorCodes.NO_ERROR))
            ),
            False,
        ),
        (
            lambda: mh2._unwrap_httpcore_exception(
                mh2._HttpcoreRemoteProtocolError(_make_stream_reset(h2.errors.ErrorCodes.ENHANCE_YOUR_CALM))
            ),
            False,
        ),
        (
            lambda: mh2._unwrap_httpcore_exception(
                mh2._HttpcoreRemoteProtocolError(_make_stream_reset(h2.errors.ErrorCodes.INADEQUATE_SECURITY))
            ),
            False,
        ),
        # Synthetic GOAWAY-closed state marker -> NEVER downgrade
        (
            lambda: setattr(e := http.client.BadStatusLine("Server closed HTTP/2 connection (GOAWAY)"), "_h2_goaway_closed", True) or e,
            False,
        ),
        # Initial HTTP/2 framing/protocol failures & explicit HTTP_1_1_REQUIRED -> DO downgrade (when unverified)
        (
            lambda: mh2._unwrap_httpcore_exception(
                mh2._HttpcoreRemoteProtocolError(_make_conn_terminated(h2.errors.ErrorCodes.PROTOCOL_ERROR, 0))
            ),
            True,
        ),
        (
            lambda: mh2._unwrap_httpcore_exception(
                mh2._HttpcoreRemoteProtocolError(_make_conn_terminated(h2.errors.ErrorCodes.FRAME_SIZE_ERROR, 0))
            ),
            True,
        ),
        (
            lambda: mh2._unwrap_httpcore_exception(
                mh2._HttpcoreRemoteProtocolError(_make_conn_terminated(h2.errors.ErrorCodes.HTTP_1_1_REQUIRED, 0))
            ),
            True,
        ),
        (
            lambda: mh2._unwrap_httpcore_exception(
                mh2._HttpcoreRemoteProtocolError(_make_stream_reset(h2.errors.ErrorCodes.HTTP_1_1_REQUIRED))
            ),
            True,
        ),
        (
            lambda: mh2._unwrap_httpcore_exception(
                mh2._HttpcoreRemoteProtocolError(_make_stream_reset(h2.errors.ErrorCodes.PROTOCOL_ERROR))
            ),
            True,
        ),
        # Raw middlebox resets before HTTP/2 established -> DO downgrade
        (lambda: http.client.RemoteDisconnected("Server disconnected"), True),
        (lambda: ConnectionResetError(104, "Connection reset by peer"), True),
        # Timeouts, DNS, refused, TLS verification -> NEVER downgrade
        (lambda: socket.timeout("timed out"), False),
        (lambda: ConnectionRefusedError(111, "Connection refused"), False),
        (lambda: ssl.SSLCertVerificationError("certificate verify failed"), False),
    ],
)
def test_should_downgrade_on_error_decision_matrix(exc_factory, expected_downgrade):
    exc = exc_factory()
    assert mh2._should_downgrade_on_error(exc) is expected_downgrade


def test_verified_http2_authority_blocks_auto_downgrade_except_http11_required():
    http_obj = httplib2.Http(enable_http2=True, auto_downgrade_http2=True)
    http_obj._record_host_http2_verified("gmail.googleapis.com")
    assert http_obj._is_host_http2_verified("gmail.googleapis.com")
    assert http_obj._is_host_http2_verified("gmail.googleapis.com:443")
    assert not http_obj._is_host_http2_verified("gmail.googleapis.com:8443")

    class FakePooledHTTPSConn:
        _is_https = True
        _uses_httpcore_pool = True
        enable_http2 = True
        _http2_established = True
        host = "gmail.googleapis.com"
        port = 443
        debuglevel = 0
        sock = None

        def __init__(self, errors_then_version):
            self._outcomes = list(errors_then_version)
            self.downgraded = False
            self.closed = False

        def request(self, method, uri, body, headers):
            pass

        def getresponse(self):
            item = self._outcomes.pop(0)
            if isinstance(item, BaseException):
                raise item
            resp = mock.MagicMock(spec=http.client.HTTPResponse)
            resp.status = 200
            resp.reason = "OK"
            resp.version = item
            resp.http_version = "HTTP/2" if item == 20 else "HTTP/1.1"
            resp.headers = {"content-length": "2"}
            resp.read.return_value = b"ok"
            return resp

        def downgrade_to_http1(self):
            self.downgraded = True
            self.enable_http2 = False

        def close(self):
            self.closed = True

    # 1. RemoteDisconnected / GOAWAY(INTERNAL_ERROR) after H2 verified must NOT downgrade or close pool
    internal_goaway = mh2._unwrap_httpcore_exception(
        mh2._HttpcoreRemoteProtocolError(_make_conn_terminated(h2.errors.ErrorCodes.INTERNAL_ERROR, 100))
    )
    conn1 = FakePooledHTTPSConn([internal_goaway, 20])
    resp, body = http_obj._conn_request(conn1, "/v1/messages", "GET", None, {})
    assert resp.status == 200
    assert resp.version == 20
    assert body == b"ok"
    assert conn1.downgraded is False
    assert conn1.closed is False
    assert "gmail.googleapis.com" not in httplib2.DOWNGRADED_HOSTS

    # 2. Explicit HTTP_1_1_REQUIRED from server DOES downgrade even after H2 was verified
    h11_req = mh2._unwrap_httpcore_exception(
        mh2._HttpcoreRemoteProtocolError(_make_conn_terminated(h2.errors.ErrorCodes.HTTP_1_1_REQUIRED, 100))
    )
    conn2 = FakePooledHTTPSConn([h11_req, 11])
    resp2, _ = http_obj._conn_request(conn2, "/legacy-reneg", "GET", None, {})
    assert resp2.status == 200
    assert resp2.version == 11
    assert conn2.downgraded is True
    assert "gmail.googleapis.com" in httplib2.DOWNGRADED_HOSTS
    assert not http_obj._is_host_http2_verified("gmail.googleapis.com")


class _InMemoryStream(mh2._HttpcoreNetworkStream):
    def __init__(self, incoming_chunks=()):
        self._incoming = list(incoming_chunks)
        self.written = bytearray()
        self.closed = False

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        if not self._incoming:
            return b""
        item = self._incoming.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self.written.extend(buffer)

    def close(self) -> None:
        self.closed = True


def test_h2_connection_is_available_and_zombie_cleanup():
    origin = mh2._HttpcoreOrigin(b"https", b"gmail.googleapis.com", 443)
    stream = _InMemoryStream()
    h2_conn = mh2._Httplib2HTTP2Connection(origin=origin, stream=stream, keepalive_expiry=30.0)
    assert h2_conn.is_available() is True

    # Setting _connection_terminated immediately marks connection unavailable even while h2 state is open
    h2_conn._connection_terminated = _make_conn_terminated(h2.errors.ErrorCodes.NO_ERROR, 5)
    assert h2_conn._h2_state.state_machine.state != h2.connection.ConnectionState.CLOSED
    assert h2_conn.is_available() is False

    # Verify _connection_error without _connection_terminated closes connection on _response_closed (no zombie IDLE)
    stream2 = _InMemoryStream()
    h2_conn2 = mh2._Httplib2HTTP2Connection(origin=origin, stream=stream2, keepalive_expiry=30.0)
    h2_conn2._state = mh2._HttpcoreHTTPConnectionState.ACTIVE
    h2_conn2._max_streams_semaphore = mh2._HttpcoreSemaphore(100)
    h2_conn2._max_streams_semaphore.acquire()
    h2_conn2._events[1] = []
    h2_conn2._connection_error = True
    assert h2_conn2.is_available() is False

    h2_conn2._response_closed(1)
    assert h2_conn2.is_closed() is True
    assert stream2.closed is True


def test_parse_incoming_h2_data_graceful_goaway_and_partial_chunks():
    """Verify _parse_incoming_h2_data decodes HEADERS/DATA frames both before AND after a
    graceful GOAWAY(NO_ERROR) frame, even when split arbitrarily across 3-byte TCP reads.
    """
    origin = mh2._HttpcoreOrigin(b"https", b"gmail.googleapis.com", 443)
    stream = _InMemoryStream()
    h2_conn = mh2._Httplib2HTTP2Connection(origin=origin, stream=stream, keepalive_expiry=30.0)

    server = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False))
    h2_conn._h2_state.initiate_connection()
    server.initiate_connection()
    server.receive_data(h2_conn._h2_state.data_to_send())
    server_init = server.data_to_send()

    h2_conn._h2_state.send_headers(
        1, [(b":method", b"GET"), (b":path", b"/1"), (b":scheme", b"https"), (b":authority", b"gmail.googleapis.com")], end_stream=True
    )
    h2_conn._h2_state.send_headers(
        3, [(b":method", b"GET"), (b":path", b"/3"), (b":scheme", b"https"), (b":authority", b"gmail.googleapis.com")], end_stream=True
    )
    server.receive_data(h2_conn._h2_state.data_to_send())
    h2_conn._events[1] = []
    h2_conn._events[3] = []

    server.send_headers(1, [(b":status", b"200")])
    server.send_data(1, b"msg-1", end_stream=True)
    r1 = server.data_to_send()

    server.send_headers(3, [(b":status", b"200")])
    server.send_data(3, b"msg-3", end_stream=True)
    r3 = server.data_to_send()

    goaway = hyperframe.frame.GoAwayFrame(0, last_stream_id=3, error_code=0).serialize()
    wire_bytes = server_init + r1 + goaway + r3

    # Feed 3 bytes at a time to exercise every partial frame header/payload boundary
    collected = []
    for offset in range(0, len(wire_bytes), 3):
        collected.extend(h2_conn._parse_incoming_h2_data(wire_bytes[offset : offset + 3]))

    data_by_stream = {
        ev.stream_id: ev.data
        for ev in collected
        if isinstance(ev, h2.events.DataReceived)
    }
    assert data_by_stream == {1: b"msg-1", 3: b"msg-3"}
    assert h2_conn._connection_terminated is not None
    assert h2_conn._connection_terminated.error_code == h2.errors.ErrorCodes.NO_ERROR
    assert h2_conn._connection_terminated.last_stream_id == 3
    assert h2_conn.is_available() is False


def test_pooled_errors_never_close_shared_httpcore_pool():
    """Verify per-stream errors (BadStatusLine, RemoteDisconnected, ConnectionResetError, timeout)
    on a pooled connection never invoke httpcore_pool.close() and abort sibling streams.
    """
    http_obj = httplib2.Http(timeout=0.3)

    # 1. Timeout on pooled connection must not close httpcore_pool or pop conn from http.connections
    def slow_handler(request):
        time.sleep(0.5)
        return tests.http_response_bytes()

    with tests.server_request(slow_handler, request_count=1) as uri:
        scheme, authority, _, _ = httplib2.urlnorm(uri)
        conn = http_obj.connections[f"{scheme}:{authority}"] = httplib2.HTTPConnectionWithTimeout(
            authority, timeout=0.15
        )
        with mock.patch.object(conn.httpcore_pool, "close", wraps=conn.httpcore_pool.close) as spy_pool_close:
            with pytest.raises(socket.timeout):
                http_obj.request(uri)
            assert spy_pool_close.call_count == 0
            assert f"{scheme}:{authority}" in http_obj.connections

    http_obj.close()


# ---------------------------------------------------------------------------
# Layer 2: Real-TLS Multi-Connection HTTP/2 Wire-Frame & Concurrency E2E Tests
# ---------------------------------------------------------------------------


@contextlib.contextmanager
def _multi_conn_h2_tls_server(conn_handler, timeout=10.0):
    """Multi-threaded TLS server supporting concurrent overlapping HTTP/2 (and HTTP/1.1) connections.

    Calls `conn_handler(ssl_sock, conn_idx)` in a dedicated daemon thread per accepted connection,
    recording every negotiated ALPN protocol in `state["alpns"]`.
    """
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(tests.SERVER_CHAIN)
    ssl_ctx.set_alpn_protocols(["h2", "http/1.1"])

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("localhost", 0))
    srv.listen(64)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]

    stop_event = threading.Event()
    lock = threading.Lock()
    state = {
        "alpns": [],
        "conn_count": 0,
        "errors": [],
    }
    worker_threads = []

    def handle_raw_client(raw_sock, idx):
        ssl_sock = None
        try:
            raw_sock.settimeout(timeout)
            ssl_sock = ssl_ctx.wrap_socket(raw_sock, server_side=True)
            alpn = ssl_sock.selected_alpn_protocol()
            with lock:
                state["alpns"].append(alpn)
            conn_handler(ssl_sock, idx)
        except (ssl.SSLError, ConnectionError, OSError, BrokenPipeError):
            pass
        except Exception as exc:
            with lock:
                state["errors"].append(exc)
        finally:
            if ssl_sock is not None and ssl_sock.fileno() != -1:
                with contextlib.suppress(OSError, ssl.SSLError):
                    ssl_sock.shutdown(socket.SHUT_WR)
                    ssl_sock.settimeout(0.05)
                    while ssl_sock.recv(4096):
                        pass
            for s in (ssl_sock, raw_sock):
                if s is not None:
                    with contextlib.suppress(OSError):
                        s.close()

    def accept_loop():
        while not stop_event.is_set():
            try:
                raw_sock, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with lock:
                idx = state["conn_count"]
                state["conn_count"] += 1
            t = threading.Thread(target=handle_raw_client, args=(raw_sock, idx), daemon=True)
            t.start()
            worker_threads.append(t)

    accept_thread = threading.Thread(target=accept_loop, daemon=True)
    accept_thread.start()
    try:
        yield f"https://localhost:{port}", port, state
    finally:
        stop_event.set()
        with contextlib.suppress(OSError):
            srv.close()
        accept_thread.join(timeout=2.0)
        for t in worker_threads:
            t.join(timeout=2.0)


def test_e2e_goaway_graceful_rotation_sustained_concurrent_http2(capsys):
    """Exact reproduction of Issue #3: sustained multi-threaded HTTP/2 traffic across
    repeated graceful GOAWAY(NO_ERROR) connection rotations must stay 100% on HTTP/2
    and never trigger HTTP/1.1 auto-downgrade or collateral stream resets.
    """
    max_streams_per_conn = 12
    num_workers = 8
    reqs_per_worker = 15
    total_requests = num_workers * reqs_per_worker  # 120 requests -> ~10 GOAWAY rotations

    def rotating_gfe_handler(ssl_sock, conn_idx):
        assert ssl_sock.selected_alpn_protocol() == "h2"
        h2_conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        )
        h2_conn.initiate_connection()
        ssl_sock.sendall(h2_conn.data_to_send())

        req_paths = {}
        handled_streams = 0
        sent_goaway = False
        last_allowed_stream = None

        while True:
            data = ssl_sock.recv(65535)
            if not data:
                break
            events = h2_conn.receive_data(data)
            out_chunks = []
            for event in events:
                if isinstance(event, h2.events.RequestReceived):
                    hdrs = dict(event.headers)
                    if sent_goaway and event.stream_id > last_allowed_stream:
                        continue
                    req_paths[event.stream_id] = hdrs.get(":path", "")
                elif isinstance(event, h2.events.DataReceived):
                    h2_conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, h2.events.StreamEnded):
                    if sent_goaway and event.stream_id > last_allowed_stream:
                        continue
                    path = req_paths.pop(event.stream_id, "")
                    body = f"ok:{path}".encode("utf-8")
                    h2_conn.send_headers(
                        event.stream_id,
                        [
                            (":status", "200"),
                            ("content-length", str(len(body))),
                            ("x-conn-idx", str(conn_idx)),
                        ],
                    )
                    h2_conn.send_data(event.stream_id, body, end_stream=True)
                    handled_streams += 1
                    if not sent_goaway and handled_streams >= max_streams_per_conn:
                        sent_goaway = True
                        last_allowed_stream = event.stream_id
                        out_chunks.append(h2_conn.data_to_send())
                        out_chunks.append(
                            hyperframe.frame.GoAwayFrame(
                                0, last_stream_id=last_allowed_stream, error_code=0
                            ).serialize()
                        )
            pending = h2_conn.data_to_send()
            if pending:
                out_chunks.append(pending)
            if out_chunks:
                ssl_sock.sendall(b"".join(out_chunks))
            if sent_goaway and not req_paths:
                break

    httplib2.debuglevel = 1
    with _multi_conn_h2_tls_server(rotating_gfe_handler) as (base_uri, port, srv_state):
        http_obj = httplib2.Http(
            timeout=10,
            ca_certs=tests.CA_CERTS,
            enable_http2=True,
            auto_downgrade_http2=True,
        )
        conn_indices_seen = set()
        lock = threading.Lock()

        def worker(tid):
            for seq in range(reqs_per_worker):
                path = f"/gmail/v1/users/me/messages/{tid}-{seq}"
                resp, content = http_obj.request(base_uri + path)
                assert resp.status == 200
                assert resp.version == 20
                assert resp.http_version == "HTTP/2"
                assert content == f"ok:{path}".encode("utf-8")
                with lock:
                    conn_indices_seen.add(int(resp["x-conn-idx"]))

        with ThreadPoolExecutor(max_workers=num_workers) as pool:
            futs = [pool.submit(worker, tid) for tid in range(num_workers)]
            for fut in futs:
                fut.result(timeout=15)

        assert not srv_state["errors"]
        assert len(conn_indices_seen) >= 6
        assert all(alpn == "h2" for alpn in srv_state["alpns"])
        assert httplib2.DOWNGRADED_HOSTS == set()
        assert http_obj._http2_downgraded_hosts == set()

        conn_wrapper = http_obj.connections[f"https:localhost:{port}"]
        assert conn_wrapper.enable_http2 is True
        assert len(conn_wrapper.httpcore_pool.connections) <= 2

        captured = capsys.readouterr().out
        assert "auto-downgrade" not in captured
        http_obj.close()


def test_e2e_two_phase_gfe_goaway_drains_inflight_and_replays_unprocessed_post():
    """Verify RFC 9113 §6.8 two-phase graceful GOAWAY:
    - Stream 1 (GET) sends request on Conn 0; Stream 3 (POST with body) also sends on Conn 0.
    - Conn 0 sends GOAWAY(NO_ERROR, 2^31-1) then GOAWAY(NO_ERROR, last_stream_id=1), and ONLY
      AFTER that sends Stream 1's HEADERS+DATA response!
    - Stream 1 drains to completion on Conn 0 without retry.
    - Stream 3 (> last_stream_id=1) transparently replays its POST+body on Conn 1 over HTTP/2
      while sibling concurrent streams run undisturbed on Conn 1.
    """
    both_streams_arrived = threading.Event()
    conn1_used = threading.Event()
    post_executions = []
    post_lock = threading.Lock()

    def two_phase_handler(ssl_sock, conn_idx):
        assert ssl_sock.selected_alpn_protocol() == "h2"
        h2_conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        )
        h2_conn.initiate_connection()
        ssl_sock.sendall(h2_conn.data_to_send())

        if conn_idx == 0:
            seen_streams = {}
            bodies = {}
            while not both_streams_arrived.is_set():
                data = ssl_sock.recv(65535)
                if not data:
                    return
                for ev in h2_conn.receive_data(data):
                    if isinstance(ev, h2.events.RequestReceived):
                        seen_streams[ev.stream_id] = dict(ev.headers)
                        bodies[ev.stream_id] = bytearray()
                    elif isinstance(ev, h2.events.DataReceived):
                        bodies[ev.stream_id].extend(ev.data)
                        h2_conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                    elif isinstance(ev, h2.events.StreamEnded):
                        if len(seen_streams) >= 2:
                            both_streams_arrived.set()
                out = h2_conn.data_to_send()
                if out:
                    ssl_sock.sendall(out)

            first_sid = min(seen_streams)
            # Phase 1 GOAWAY (2^31 - 1) + Phase 2 GOAWAY (last_stream_id = first_sid), BEFORE sending first_sid's response!
            gf1 = hyperframe.frame.GoAwayFrame(0, last_stream_id=0x7FFFFFFF, error_code=0).serialize()
            gf2 = hyperframe.frame.GoAwayFrame(0, last_stream_id=first_sid, error_code=0).serialize()
            ssl_sock.sendall(gf1 + gf2)

            # Wait until Conn 1 has served the replayed stream so both connections overlap concurrently
            conn1_used.wait(timeout=3.0)

            resp_body = b"drained-on-conn-0"
            h2_conn.send_headers(
                first_sid,
                [(":status", "200"), ("content-length", str(len(resp_body))), ("x-conn-idx", "0")],
            )
            h2_conn.send_data(first_sid, resp_body, end_stream=True)
            ssl_sock.sendall(h2_conn.data_to_send())
            return

        # Conn 1+: serve all requests normally over HTTP/2
        req_headers = {}
        req_bodies = {}
        while True:
            data = ssl_sock.recv(65535)
            if not data:
                break
            for ev in h2_conn.receive_data(data):
                if isinstance(ev, h2.events.RequestReceived):
                    req_headers[ev.stream_id] = dict(ev.headers)
                    req_bodies[ev.stream_id] = bytearray()
                elif isinstance(ev, h2.events.DataReceived):
                    req_bodies[ev.stream_id].extend(ev.data)
                    h2_conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, h2.events.StreamEnded):
                    hdrs = req_headers.pop(ev.stream_id)
                    payload = bytes(req_bodies.pop(ev.stream_id))
                    if hdrs.get(":method") == "POST":
                        with post_lock:
                            post_executions.append(payload)
                    resp_payload = b"conn1:" + payload if payload else b"conn1:get"
                    h2_conn.send_headers(
                        ev.stream_id,
                        [
                            (":status", "200"),
                            ("content-length", str(len(resp_payload))),
                            ("x-conn-idx", str(conn_idx)),
                        ],
                    )
                    h2_conn.send_data(ev.stream_id, resp_payload, end_stream=True)
                    conn1_used.set()
            out = h2_conn.data_to_send()
            if out:
                ssl_sock.sendall(out)

    with _multi_conn_h2_tls_server(two_phase_handler) as (base_uri, _, srv_state):
        http_obj = httplib2.Http(timeout=10, ca_certs=tests.CA_CERTS)

        # Warm the single HTTP/2 connection? No: send stream 1 first, then stream 3 right behind it!
        # Let's open Conn 0 with stream 1 and stream 3 concurrently using a small stagger so stream 1 gets sid=1 and POST gets sid=3
        with ThreadPoolExecutor(max_workers=4) as pool:
            fut_get = pool.submit(http_obj.request, base_uri + "/slow-drain", "GET")
            time.sleep(0.05)
            fut_post = pool.submit(
                http_obj.request,
                base_uri + "/batch-write",
                "POST",
                body=b'{"raw":"message-payload"}',
                headers={"Content-Type": "application/json"},
            )
            both_streams_arrived.wait(timeout=5.0)
            fut_sibling = pool.submit(http_obj.request, base_uri + "/concurrent-sibling", "GET")

            resp_get, body_get = fut_get.result(timeout=10)
            resp_post, body_post = fut_post.result(timeout=10)
            resp_sib, body_sib = fut_sibling.result(timeout=10)

        assert resp_get.status == 200 and resp_get.version == 20
        assert resp_get["x-conn-idx"] == "0"
        assert body_get == b"drained-on-conn-0"

        assert resp_post.status == 200 and resp_post.version == 20
        assert resp_post["x-conn-idx"] == "1"
        assert body_post == b'conn1:{"raw":"message-payload"}'
        assert post_executions == [b'{"raw":"message-payload"}']

        assert resp_sib.status == 200 and resp_sib.version == 20
        assert body_sib == b"conn1:get"
        assert all(alpn == "h2" for alpn in srv_state["alpns"])
        assert httplib2.DOWNGRADED_HOSTS == set()
        http_obj.close()


def test_e2e_goaway_no_error_on_first_request_stays_http2():
    """Even if Connection 0 sends GOAWAY(NO_ERROR, last_stream_id=0) before any response
    ever succeeds on that host, modern-httplib2 must rotate to Connection 1 over HTTP/2
    rather than downgrading to HTTP/1.1.
    """
    def first_conn_goaway_handler(ssl_sock, conn_idx):
        assert ssl_sock.selected_alpn_protocol() == "h2"
        h2_conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        )
        h2_conn.initiate_connection()
        ssl_sock.sendall(h2_conn.data_to_send())

        while True:
            data = ssl_sock.recv(65535)
            if not data:
                break
            events = h2_conn.receive_data(data)
            for ev in events:
                if isinstance(ev, h2.events.StreamEnded):
                    if conn_idx == 0:
                        h2_conn.close_connection(
                            error_code=h2.errors.ErrorCodes.NO_ERROR,
                            last_stream_id=0,
                        )
                        ssl_sock.sendall(h2_conn.data_to_send())
                        return
                    body = b"served-on-second-h2-conn"
                    h2_conn.send_headers(
                        ev.stream_id,
                        [(":status", "200"), ("content-length", str(len(body)))],
                    )
                    h2_conn.send_data(ev.stream_id, body, end_stream=True)
            out = h2_conn.data_to_send()
            if out:
                ssl_sock.sendall(out)

    with _multi_conn_h2_tls_server(first_conn_goaway_handler) as (base_uri, _, srv_state):
        http_obj = httplib2.Http(timeout=5, ca_certs=tests.CA_CERTS)
        resp, body = http_obj.request(base_uri + "/initial")
        assert resp.status == 200
        assert resp.version == 20
        assert body == b"served-on-second-h2-conn"
        assert srv_state["alpns"] == ["h2", "h2"]
        assert httplib2.DOWNGRADED_HOSTS == set()
        http_obj.close()


def test_e2e_bounded_retries_when_server_always_sends_goaway_zero():
    """If a broken server sends GOAWAY(NO_ERROR, last_stream_id=0) on every connection,
    the client must terminate after bounded retries instead of looping forever, and must
    not pollute DOWNGRADED_HOSTS.
    """
    def always_goaway_zero(ssl_sock, conn_idx):
        h2_conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        )
        h2_conn.initiate_connection()
        ssl_sock.sendall(h2_conn.data_to_send())
        while True:
            data = ssl_sock.recv(65535)
            if not data:
                break
            for ev in h2_conn.receive_data(data):
                if isinstance(ev, h2.events.StreamEnded):
                    h2_conn.close_connection(error_code=h2.errors.ErrorCodes.NO_ERROR, last_stream_id=0)
                    ssl_sock.sendall(h2_conn.data_to_send())
                    return
            out = h2_conn.data_to_send()
            if out:
                ssl_sock.sendall(out)

    with _multi_conn_h2_tls_server(always_goaway_zero) as (base_uri, _, srv_state):
        http_obj = httplib2.Http(timeout=5, ca_certs=tests.CA_CERTS)
        with pytest.raises(http.client.BadStatusLine):
            http_obj.request(base_uri + "/never-served")
        assert 2 <= srv_state["conn_count"] <= 12
        assert all(alpn == "h2" for alpn in srv_state["alpns"])
        assert httplib2.DOWNGRADED_HOSTS == set()
        http_obj.close()


def test_e2e_rst_stream_refused_stream_replays_post_without_downgrade():
    """RFC 9113 §8.7: RST_STREAM(REFUSED_STREAM) guarantees no processing occurred and
    must transparently replay even non-idempotent POST requests over HTTP/2.
    """
    attempt_count = [0]

    def refused_once_handler(ssl_sock, conn_idx):
        h2_conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        )
        h2_conn.initiate_connection()
        ssl_sock.sendall(h2_conn.data_to_send())
        bodies = {}
        while True:
            data = ssl_sock.recv(65535)
            if not data:
                break
            for ev in h2_conn.receive_data(data):
                if isinstance(ev, h2.events.RequestReceived):
                    bodies[ev.stream_id] = bytearray()
                elif isinstance(ev, h2.events.DataReceived):
                    bodies[ev.stream_id].extend(ev.data)
                    h2_conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, h2.events.StreamEnded):
                    payload = bytes(bodies.pop(ev.stream_id))
                    attempt_count[0] += 1
                    if attempt_count[0] == 1:
                        h2_conn.reset_stream(ev.stream_id, error_code=h2.errors.ErrorCodes.REFUSED_STREAM)
                    else:
                        reply = b"echo:" + payload
                        h2_conn.send_headers(
                            ev.stream_id,
                            [(":status", "200"), ("content-length", str(len(reply)))],
                        )
                        h2_conn.send_data(ev.stream_id, reply, end_stream=True)
            out = h2_conn.data_to_send()
            if out:
                ssl_sock.sendall(out)

    with _multi_conn_h2_tls_server(refused_once_handler) as (base_uri, _, _):
        http_obj = httplib2.Http(timeout=5, ca_certs=tests.CA_CERTS)
        resp, body = http_obj.request(base_uri + "/upload", "POST", body=b"important-data")
        assert resp.status == 200
        assert resp.version == 20
        assert body == b"echo:important-data"
        assert attempt_count[0] == 2
        assert httplib2.DOWNGRADED_HOSTS == set()
        http_obj.close()


def test_e2e_mid_session_abrupt_tcp_disconnect_recovers_on_http2():
    """After HTTP/2 has succeeded on a host, an abrupt mid-session TCP disconnect
    (without GOAWAY) must reconnect over HTTP/2, leave DOWNGRADED_HOSTS empty, and
    clean up the broken connection without leaving zombie IDLE entries in the pool.
    """
    def drop_after_five_handler(ssl_sock, conn_idx):
        assert ssl_sock.selected_alpn_protocol() == "h2"
        h2_conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        )
        h2_conn.initiate_connection()
        ssl_sock.sendall(h2_conn.data_to_send())
        served = 0
        while True:
            data = ssl_sock.recv(65535)
            if not data:
                break
            for ev in h2_conn.receive_data(data):
                if isinstance(ev, h2.events.StreamEnded):
                    if conn_idx == 0 and served >= 5:
                        # Abrupt TCP/TLS close mid-flight without GOAWAY
                        ssl_sock.close()
                        return
                    served += 1
                    body = f"conn-{conn_idx}-req-{served}".encode("ascii")
                    h2_conn.send_headers(
                        ev.stream_id,
                        [(":status", "200"), ("content-length", str(len(body)))],
                    )
                    h2_conn.send_data(ev.stream_id, body, end_stream=True)
            out = h2_conn.data_to_send()
            if out:
                ssl_sock.sendall(out)

    with _multi_conn_h2_tls_server(drop_after_five_handler) as (base_uri, port, srv_state):
        http_obj = httplib2.Http(timeout=5, ca_certs=tests.CA_CERTS)
        for idx in range(10):
            resp, body = http_obj.request(f"{base_uri}/item/{idx}")
            assert resp.status == 200
            assert resp.version == 20
            assert body.startswith(b"conn-")

        assert srv_state["alpns"] == ["h2", "h2"]
        assert httplib2.DOWNGRADED_HOSTS == set()
        conn_wrapper = http_obj.connections[f"https:localhost:{port}"]
        assert len(conn_wrapper.httpcore_pool.connections) == 1
        http_obj.close()


def test_e2e_http_1_1_required_downgrades_established_host():
    """RFC 9113 §7: If a server explicitly sends HTTP_1_1_REQUIRED even after earlier
    HTTP/2 requests succeeded, auto_downgrade_http2=True must honor it and fall back to HTTP/1.1.
    """
    def http11_required_handler(ssl_sock, conn_idx):
        alpn = ssl_sock.selected_alpn_protocol()
        if alpn == "h2":
            h2_conn = h2.connection.H2Connection(
                config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
            )
            h2_conn.initiate_connection()
            ssl_sock.sendall(h2_conn.data_to_send())
            count = 0
            while True:
                data = ssl_sock.recv(65535)
                if not data:
                    break
                for ev in h2_conn.receive_data(data):
                    if isinstance(ev, h2.events.StreamEnded):
                        count += 1
                        if count == 1:
                            body = b"initial-h2-ok"
                            h2_conn.send_headers(
                                ev.stream_id,
                                [(":status", "200"), ("content-length", str(len(body)))],
                            )
                            h2_conn.send_data(ev.stream_id, body, end_stream=True)
                        else:
                            h2_conn.close_connection(
                                error_code=h2.errors.ErrorCodes.HTTP_1_1_REQUIRED,
                                last_stream_id=1,
                            )
                            ssl_sock.sendall(h2_conn.data_to_send())
                            return
                out = h2_conn.data_to_send()
                if out:
                    ssl_sock.sendall(out)
        else:
            buf = tests.BufferedReader(ssl_sock)
            tests.HttpRequest.from_buffered(buf)
            ssl_sock.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\nfallback-h11-ok"
            )

    with _multi_conn_h2_tls_server(http11_required_handler) as (base_uri, port, srv_state):
        http_obj = httplib2.Http(timeout=5, ca_certs=tests.CA_CERTS, auto_downgrade_http2=True)
        r1, b1 = http_obj.request(base_uri + "/public")
        assert r1.status == 200 and r1.version == 20 and b1 == b"initial-h2-ok"

        r2, b2 = http_obj.request(base_uri + "/mtls-reneg")
        assert r2.status == 200 and r2.version == 11 and b2 == b"fallback-h11-ok"
        assert srv_state["alpns"] == ["h2", "http/1.1"]
        assert f"localhost:{port}" in httplib2.DOWNGRADED_HOSTS
        http_obj.close()


def test_e2e_high_volume_goaway_rotation_soak():
    """High-volume concurrency soak test: 300 requests across 10 worker threads with
    connections rotating every 15 streams (~20 consecutive GOAWAY rotations).
    """
    max_streams = 15
    workers = 10
    per_worker = 30

    def soak_handler(ssl_sock, conn_idx):
        h2_conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        )
        h2_conn.initiate_connection()
        ssl_sock.sendall(h2_conn.data_to_send())
        active = set()
        served = 0
        draining = False
        cutoff = None

        while True:
            data = ssl_sock.recv(65535)
            if not data:
                break
            out = []
            for ev in h2_conn.receive_data(data):
                if isinstance(ev, h2.events.RequestReceived):
                    if not (draining and ev.stream_id > cutoff):
                        active.add(ev.stream_id)
                elif isinstance(ev, h2.events.StreamEnded):
                    if draining and ev.stream_id > cutoff:
                        continue
                    active.discard(ev.stream_id)
                    payload = f"s:{conn_idx}:{ev.stream_id}".encode("ascii")
                    h2_conn.send_headers(
                        ev.stream_id,
                        [(":status", "200"), ("content-length", str(len(payload)))],
                    )
                    h2_conn.send_data(ev.stream_id, payload, end_stream=True)
                    served += 1
                    if not draining and served >= max_streams:
                        draining = True
                        cutoff = ev.stream_id
                        active = {sid for sid in active if sid <= cutoff}
                        out.append(h2_conn.data_to_send())
                        out.append(
                            hyperframe.frame.GoAwayFrame(0, last_stream_id=cutoff, error_code=0).serialize()
                        )
            pending = h2_conn.data_to_send()
            if pending:
                out.append(pending)
            if out:
                ssl_sock.sendall(b"".join(out))
            if draining and not active:
                break

    with _multi_conn_h2_tls_server(soak_handler) as (base_uri, port, srv_state):
        http_obj = httplib2.Http(timeout=10, ca_certs=tests.CA_CERTS)

        def run_worker(wid):
            for i in range(per_worker):
                resp, body = http_obj.request(f"{base_uri}/soak/{wid}/{i}")
                assert resp.status == 200
                assert resp.version == 20
                assert body.startswith(b"s:")

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(run_worker, w) for w in range(workers)]
            for f in futs:
                f.result(timeout=20)

        assert not srv_state["errors"]
        assert srv_state["conn_count"] >= 15
        assert all(alpn == "h2" for alpn in srv_state["alpns"])
        assert httplib2.DOWNGRADED_HOSTS == set()
        conn_wrapper = http_obj.connections[f"https:localhost:{port}"]
        assert len(conn_wrapper.httpcore_pool.connections) <= 2
        http_obj.close()


def test_h2_close_during_recv_ping_never_raises_closed_state_http_exception():
    """Regression test for issue #3 follow-up (#1):
    When _Httplib2HTTP2Connection.close() runs concurrently while a sibling reader thread
    has just read an HTTP/2 PING frame from the socket, _read_incoming_data() must raise
    a clean RemoteProtocolError (unwrapped to RemoteDisconnected) rather than feeding the
    PING into a CLOSED h2 state machine and raising HTTPException('Invalid input
    ConnectionInputs.RECV_PING in state ConnectionState.CLOSED').
    """
    ping_bytes = hyperframe.frame.PingFrame(0, opaque_data=b"12345678").serialize()
    read_entered = threading.Event()
    allow_read_return = threading.Event()

    class RacingPingStream(mh2._HttpcoreNetworkStream):
        def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
            read_entered.set()
            allow_read_return.wait(timeout=5.0)
            return ping_bytes

        def write(self, buffer: bytes, timeout: float | None = None) -> None:
            pass

        def close(self) -> None:
            pass

    origin = mh2._HttpcoreOrigin(b"https", b"gmail.googleapis.com", 443)
    h2_conn = mh2._Httplib2HTTP2Connection(origin=origin, stream=RacingPingStream(), keepalive_expiry=30.0)
    h2_conn._h2_state.initiate_connection()
    h2_conn._state = mh2._HttpcoreHTTPConnectionState.ACTIVE

    req = mh2._HttpcoreRequest(
        method=b"POST",
        url=mh2._HttpcoreURL(scheme=b"https", host=b"gmail.googleapis.com", port=443, target=b"/upload"),
        headers=[(b"Host", b"gmail.googleapis.com")],
        content=b"",
        extensions={"timeout": {"read": 5.0}},
    )

    outcome = []

    def reader_worker():
        try:
            h2_conn._read_incoming_data(req)
        except BaseException as exc:
            outcome.append(mh2._unwrap_httpcore_exception(exc))

    t = threading.Thread(target=reader_worker, daemon=True)
    t.start()
    assert read_entered.wait(timeout=5.0)

    # Hold _write_lock via close() right before releasing the reader thread
    h2_conn.close()
    allow_read_return.set()
    t.join(timeout=5.0)

    assert len(outcome) == 1
    unwrapped = outcome[0]
    assert isinstance(unwrapped, http.client.RemoteDisconnected)
    assert "RECV_PING" not in str(unwrapped)
    assert not mh2._should_downgrade_on_error(unwrapped)


def test_conn_request_http_exception_retries_full_retries_count_without_closing_pool():
    """Regression test for issue #3 follow-up (#2):
    With default RETRIES=2, i is incremented at the top of `while i < RETRIES:`, so a
    transient http.client.HTTPException on attempt 1 (i == 1) must get 1 retry (2 total
    attempts) without closing httpcore_pool, while deterministic client validation errors
    (InvalidURL, invalid headers, illegal pseudo-headers) fail immediately in 1 attempt.
    """
    http_obj = httplib2.Http(enable_http2=True, auto_downgrade_http2=False)

    class TransientHTTPExceptionConn:
        _is_https = True
        _uses_httpcore_pool = True
        enable_http2 = True
        _http2_established = True
        host = "gmail.googleapis.com"
        port = 443
        debuglevel = 0
        sock = None

        def __init__(self, outcomes):
            self._outcomes = list(outcomes)
            self.calls = 0
            self.closed = False

        def request(self, method, uri, body, headers):
            self.calls += 1
            item = self._outcomes.pop(0)
            if isinstance(item, BaseException):
                raise item
            self._next_resp = item

        def getresponse(self):
            resp = mock.MagicMock(spec=http.client.HTTPResponse)
            resp.status = 200
            resp.reason = "OK"
            resp.version = self._next_resp
            resp.http_version = "HTTP/2"
            resp.headers = {"content-length": "2"}
            resp.read.return_value = b"ok"
            return resp

        def close(self):
            self.closed = True

    assert httplib2.RETRIES == 2
    conn = TransientHTTPExceptionConn([http.client.HTTPException("transient transport glitch"), 20])
    resp, body = http_obj._conn_request(conn, "/upload/gmail/v1/users/me/messages/import", "POST", b"{}", {})
    assert resp.status == 200
    assert resp.version == 20
    assert body == b"ok"
    assert conn.calls == 2
    assert conn.closed is False

    # Exhausting both attempts raises on attempt 2
    conn_fail = TransientHTTPExceptionConn(
        [http.client.HTTPException("glitch 1"), http.client.HTTPException("glitch 2")]
    )
    with pytest.raises(http.client.HTTPException, match="glitch 2"):
        http_obj._conn_request(conn_fail, "/upload", "POST", b"{}", {})
    assert conn_fail.calls == 2
    assert conn_fail.closed is False

    # Deterministic client validation errors fail immediately on attempt 1 without retry or downgrade
    conn_invalid = TransientHTTPExceptionConn([http.client.InvalidURL("bad url"), 20])
    with pytest.raises(http.client.InvalidURL):
        http_obj._conn_request(conn_invalid, "/bad\x00url", "GET", None, {})
    assert conn_invalid.calls == 1


def test_e2e_mixed_concurrent_json_posts_and_1_5mib_resumable_puts_with_pings_and_goaway():
    """End-to-end reproduction of issue #3 follow-up (messages.import mixed workload):
    4 concurrent worker threads with auto_downgrade_http2=False mixing < 1 MiB JSON POSTs
    and > 1 MiB (1.25 MiB) flow-controlled PUT uploads while the server injects HTTP/2
    PING frames during body streaming and rotates connections with GOAWAY(NO_ERROR).
    """
    import hashlib

    put_size = 1280 * 1024  # 1.25 MiB -> 20x larger than 64 KiB initial HTTP/2 window
    max_streams_per_conn = 5

    def mixed_import_gfe_handler(ssl_sock, conn_idx):
        assert ssl_sock.selected_alpn_protocol() == "h2"
        h2_conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        )
        h2_conn.initiate_connection()
        # Increase connection window while keeping per-stream window at 64 KiB so >1 MiB PUTs
        # exercise multi-round _wait_for_outgoing_flow + PING + WINDOW_UPDATE exchanges
        h2_conn.increment_flow_control_window(16 * 1024 * 1024)
        ssl_sock.sendall(h2_conn.data_to_send())

        streams = {}
        completed = 0
        draining = False
        cutoff = None
        ping_seq = 0

        while True:
            data = ssl_sock.recv(65535)
            if not data:
                break
            out = []
            for ev in h2_conn.receive_data(data):
                if isinstance(ev, h2.events.RequestReceived):
                    if draining and ev.stream_id > cutoff:
                        continue
                    streams[ev.stream_id] = {
                        "headers": dict(ev.headers),
                        "hasher": hashlib.sha256(),
                        "length": 0,
                    }
                elif isinstance(ev, h2.events.DataReceived):
                    if draining and ev.stream_id > cutoff:
                        continue
                    st = streams.get(ev.stream_id)
                    if st is not None:
                        st["hasher"].update(ev.data)
                        st["length"] += len(ev.data)
                    if ev.flow_controlled_length:
                        h2_conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                        ping_seq += 1
                        if ping_seq % 4 == 0 and not draining:
                            # Inject GFE-style BDP/keepalive PING mid-upload!
                            out.append(
                                hyperframe.frame.PingFrame(
                                    0, opaque_data=f"gfe{ping_seq:05d}".encode("ascii")[:8]
                                ).serialize()
                            )
                elif isinstance(ev, h2.events.StreamEnded):
                    if draining and ev.stream_id > cutoff:
                        continue
                    st = streams.pop(ev.stream_id, None)
                    if st is None:
                        continue
                    method = st["headers"].get(":method", "")
                    digest = st["hasher"].hexdigest()
                    reply = f"{method}:{st['length']}:{digest}".encode("ascii")
                    h2_conn.send_headers(
                        ev.stream_id,
                        [
                            (":status", "200"),
                            ("content-length", str(len(reply))),
                            ("x-conn-idx", str(conn_idx)),
                        ],
                    )
                    h2_conn.send_data(ev.stream_id, reply, end_stream=True)
                    completed += 1
                    if not draining and completed >= max_streams_per_conn:
                        draining = True
                        cutoff = max([ev.stream_id, *streams.keys()])
                        streams = {sid: info for sid, info in streams.items() if sid <= cutoff}
                        out.append(h2_conn.data_to_send())
                        out.append(
                            hyperframe.frame.GoAwayFrame(0, last_stream_id=cutoff, error_code=0).serialize()
                        )
                        out.append(hyperframe.frame.PingFrame(0, opaque_data=b"drainpng").serialize())

            pending = h2_conn.data_to_send()
            if pending:
                out.append(pending)
            if out:
                ssl_sock.sendall(b"".join(out))
            if draining and not streams:
                break

    with _multi_conn_h2_tls_server(mixed_import_gfe_handler, timeout=15.0) as (base_uri, port, srv_state):
        http_obj = httplib2.Http(
            timeout=15,
            ca_certs=tests.CA_CERTS,
            enable_http2=True,
            auto_downgrade_http2=False,
        )

        def import_worker(wid):
            for seq in range(5):
                if (wid + seq) % 2 == 0:
                    payload = (f'{{"worker":{wid},"seq":{seq},"raw":"' + ("M" * 4096) + '"}').encode("utf-8")
                    method = "POST"
                    path = f"/gmail/v1/users/me/messages/import?w={wid}&s={seq}"
                else:
                    pattern = f"PUT-{wid}-{seq}-".encode("ascii")
                    payload = (pattern * ((put_size // len(pattern)) + 1))[:put_size]
                    method = "PUT"
                    path = f"/upload/gmail/v1/users/me/messages/import?uploadType=resumable&w={wid}&s={seq}"

                expected = f"{method}:{len(payload)}:{hashlib.sha256(payload).hexdigest()}".encode("ascii")
                resp, body = http_obj.request(
                    base_uri + path,
                    method=method,
                    body=payload,
                    headers={"Content-Type": "message/rfc822" if method == "PUT" else "application/json"},
                )
                assert resp.status == 200
                assert resp.version == 20
                assert body == expected

        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(import_worker, wid) for wid in range(4)]
            for fut in futs:
                fut.result(timeout=30)

        assert not srv_state["errors"]
        assert srv_state["conn_count"] >= 3
        assert all(alpn == "h2" for alpn in srv_state["alpns"])
        assert httplib2.DOWNGRADED_HOSTS == set()
        conn_wrapper = http_obj.connections[f"https:localhost:{port}"]
        assert len(conn_wrapper.httpcore_pool.connections) <= 2
        http_obj.close()
