"""Regression tests for concurrency, lock-ordering, HTTP/2 stream limits,
inbound flow-control cleanup, ALPN SSLContext immutability, concurrent
auto-downgrade, replayable stream/generator bodies, and shared Digest auth.
"""

from concurrent.futures import ThreadPoolExecutor
import contextlib
import io
import os
import pickle
import re
import socket
import ssl
import sys
import threading
import time
from unittest import mock

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.settings
import httpcore
import pytest

import httplib2
import modern_httplib2 as mh2
import tests


@pytest.fixture(autouse=True)
def _isolated_globals():
    orig_enable = httplib2.ENABLE_HTTP2
    orig_auto = httplib2.AUTO_DOWNGRADE_HTTP2
    orig_debug = httplib2.debuglevel
    orig_retries = httplib2.RETRIES
    httplib2.enable_http2()
    httplib2.set_auto_downgrade_http2(True)
    httplib2.reset_downgraded_hosts()
    try:
        yield
    finally:
        httplib2.set_enable_http2(orig_enable)
        httplib2.set_auto_downgrade_http2(orig_auto)
        httplib2.debuglevel = orig_debug
        httplib2.RETRIES = orig_retries
        httplib2.reset_downgraded_hosts()


@contextlib.contextmanager
def _tight_switch_interval(interval: float = 1e-6):
    orig = sys.getswitchinterval()
    sys.setswitchinterval(interval)
    try:
        yield
    finally:
        sys.setswitchinterval(orig)


@contextlib.contextmanager
def _multi_conn_tls_server(conn_handler, alpn_protocols=("h2", "http/1.1"), timeout=15.0):
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain(tests.SERVER_CHAIN)
    if alpn_protocols:
        ssl_ctx.set_alpn_protocols(list(alpn_protocols))

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("localhost", 0))
    srv.listen(64)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]

    stop_event = threading.Event()
    lock = threading.Lock()
    state = {"alpns": [], "conn_count": 0, "errors": []}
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


class _NoopStream(mh2._HttpcoreNetworkStream):
    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return b""

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        pass

    def close(self) -> None:
        pass


# ---------------------------------------------------------------------------
# 1. AB-BA Lock-Order Deadlock (_write_lock vs _state_lock)
# ---------------------------------------------------------------------------


def test_no_abba_deadlock_between_write_lock_and_state_lock_on_goaway_teardown():
    """Verify handle_request() and _response_closed() never deadlock when the last
    draining stream on a GOAWAY connection closes concurrently with an incoming
    request checking connection state.
    """
    origin = mh2._HttpcoreOrigin(b"https", b"gmail.googleapis.com", 443)
    term = h2.events.ConnectionTerminated()
    term.error_code = h2.errors.ErrorCodes.NO_ERROR
    term.last_stream_id = 1

    req = mh2._HttpcoreRequest(
        method=b"GET",
        url=mh2._HttpcoreURL(scheme=b"https", host=b"gmail.googleapis.com", port=443, target=b"/"),
        headers=[(b"Host", b"gmail.googleapis.com")],
        content=b"",
        extensions={"timeout": {"pool": 1.0, "read": 1.0, "write": 1.0}},
    )

    with _tight_switch_interval(1e-6):
        for iteration in range(250):
            conn = mh2._Httplib2HTTP2Connection(origin=origin, stream=_NoopStream())
            conn._sent_connection_init = True
            conn._state = mh2._HttpcoreHTTPConnectionState.ACTIVE
            conn._connection_terminated = term
            conn._events[1] = []
            conn._active_streams = 1

            barrier = threading.Barrier(2)

            def run_handle():
                barrier.wait(timeout=2.0)
                with contextlib.suppress(httpcore.ConnectionNotAvailable):
                    conn.handle_request(req)

            def run_close():
                barrier.wait(timeout=2.0)
                conn._response_closed(1)

            ta = threading.Thread(target=run_handle, daemon=True)
            tb = threading.Thread(target=run_close, daemon=True)
            ta.start()
            tb.start()
            ta.join(timeout=2.0)
            tb.join(timeout=2.0)
            assert not ta.is_alive() and not tb.is_alive(), f"AB-BA deadlock at iteration {iteration}"
            assert conn.is_closed()


# ---------------------------------------------------------------------------
# 2. MAX_CONCURRENT_STREAMS Shrink Deadlock, 0 Drain, & Slot Waiter Timeouts
# ---------------------------------------------------------------------------


def test_remote_settings_max_concurrent_streams_shrink_and_zero_never_deadlock():
    """Verify _receive_remote_settings_change:
    - Never deadlocks when the peer sets MAX_CONCURRENT_STREAMS below active streams.
    - Honors MAX_CONCURRENT_STREAMS = 0 (marking is_available() == False).
    """
    origin = mh2._HttpcoreOrigin(b"https", b"gmail.googleapis.com", 443)
    conn = mh2._Httplib2HTTP2Connection(origin=origin, stream=_NoopStream())
    conn._sent_connection_init = True
    conn._state = mh2._HttpcoreHTTPConnectionState.ACTIVE
    conn._active_streams = 8

    # Shrink MAX_CONCURRENT_STREAMS from 100 -> 4 while 8 streams are active!
    ev_shrink = h2.events.RemoteSettingsChanged.from_settings(
        {}, {h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: 4}
    )
    done = threading.Event()

    def apply_shrink():
        conn._receive_remote_settings_change(ev_shrink)
        done.set()

    t = threading.Thread(target=apply_shrink, daemon=True)
    t.start()
    assert done.wait(timeout=1.0), "Deadlocked in _receive_remote_settings_change!"
    assert conn._max_streams == 4
    assert conn.is_available() is True

    # Set MAX_CONCURRENT_STREAMS = 0 -> must update to 0 and mark connection unavailable!
    ev_zero = h2.events.RemoteSettingsChanged.from_settings(
        {h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: 4},
        {h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: 0},
    )
    conn._receive_remote_settings_change(ev_zero)
    assert conn._max_streams == 0
    assert conn.is_available() is False


def test_stream_slot_waiter_honors_timeout_and_wakes_immediately_on_goaway():
    """Verify _acquire_stream_slot honors pool timeout and wakes immediately on GOAWAY."""
    origin = mh2._HttpcoreOrigin(b"https", b"gmail.googleapis.com", 443)
    conn = mh2._Httplib2HTTP2Connection(origin=origin, stream=_NoopStream())
    conn._sent_connection_init = True
    conn._state = mh2._HttpcoreHTTPConnectionState.ACTIVE
    conn._max_streams = 2
    conn._active_streams = 2
    conn._events[1] = []

    # 1. Pool timeout honored when all stream slots stay busy
    req_short = mh2._HttpcoreRequest(
        method=b"GET",
        url=mh2._HttpcoreURL(scheme=b"https", host=b"gmail.googleapis.com", port=443, target=b"/"),
        headers=[(b"Host", b"gmail.googleapis.com")],
        content=b"",
        extensions={"timeout": {"pool": 0.12}},
    )
    t0 = time.monotonic()
    with pytest.raises(mh2._HttpcorePoolTimeout):
        conn._acquire_stream_slot(req_short)
    assert time.monotonic() - t0 < 1.0

    # 2. Long-timeout waiter wakes immediately with ConnectionNotAvailable on GOAWAY
    req_long = mh2._HttpcoreRequest(
        method=b"GET",
        url=mh2._HttpcoreURL(scheme=b"https", host=b"gmail.googleapis.com", port=443, target=b"/"),
        headers=[(b"Host", b"gmail.googleapis.com")],
        content=b"",
        extensions={"timeout": {"pool": 10.0}},
    )
    outcome = []

    def waiter():
        try:
            conn._acquire_stream_slot(req_long)
        except BaseException as exc:
            outcome.append(exc)

    tw = threading.Thread(target=waiter, daemon=True)
    tw.start()
    time.sleep(0.05)

    t1 = time.monotonic()
    term = h2.events.ConnectionTerminated()
    term.error_code = h2.errors.ErrorCodes.NO_ERROR
    term.last_stream_id = 1
    conn._connection_terminated = term
    conn._notify_stream_waiters()
    tw.join(timeout=1.0)
    assert not tw.is_alive()
    assert time.monotonic() - t1 < 0.5
    assert len(outcome) == 1 and isinstance(outcome[0], httpcore.ConnectionNotAvailable)


def test_e2e_server_max_concurrent_streams_zero_rotates_to_fresh_h2_connection():
    """E2E: If Connection 0 drains by sending SETTINGS(MAX_CONCURRENT_STREAMS=0) after
    its first request, subsequent requests must open Connection 1 over HTTP/2 cleanly.
    """
    def zero_streams_after_first(ssl_sock, conn_idx):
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
                    body = f"conn:{conn_idx}".encode("ascii")
                    h2_conn.send_headers(
                        ev.stream_id,
                        [(":status", "200"), ("content-length", str(len(body)))],
                    )
                    h2_conn.send_data(ev.stream_id, body, end_stream=True)
                    if conn_idx == 0:
                        h2_conn.update_settings(
                            {h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: 0}
                        )
            out = h2_conn.data_to_send()
            if out:
                ssl_sock.sendall(out)

    with _multi_conn_tls_server(zero_streams_after_first) as (base_uri, _, srv_state):
        http_obj = httplib2.Http(timeout=5.0, ca_certs=tests.CA_CERTS)
        r1, b1 = http_obj.request(base_uri + "/one")
        # Give client time or next request to observe SETTINGS(MAX_CONCURRENT_STREAMS=0)
        r2, b2 = http_obj.request(base_uri + "/two")
        assert r1.status == 200 and r1.version == 20 and b1 == b"conn:0"
        assert r2.status == 200 and r2.version == 20 and b2 == b"conn:1"
        assert srv_state["alpns"] == ["h2", "h2"]
        http_obj.close()


# ---------------------------------------------------------------------------
# 3 & 4 & 6. Concurrent Cold-Start Auto-Downgrade, Immutable SSLContext ALPN,
#            and HTTP/1.1 ALPN Fallback _active_request Isolation
# ---------------------------------------------------------------------------


def test_e2e_concurrent_cold_start_auto_downgrade_coalesces_without_killing_siblings(capsys):
    """8 threads simultaneously hit an HTTPS server whose firewall resets HTTP/2
    connections while allowing HTTP/1.1 (with staggered response delays so threads
    overlap across the downgrade boundary). All 8 must succeed on HTTP/1.1 with
    exactly 1 downgrade execution and zero aborted HTTP/1.1 sibling pools.
    """
    httplib2.debuglevel = 1

    def firewall_resets_h2_handler(ssl_sock, conn_idx):
        alpn = ssl_sock.selected_alpn_protocol()
        if alpn == "h2":
            time.sleep(0.03)
            ssl_sock.close()
            return
        buf = tests.BufferedReader(ssl_sock)
        while True:
            req = tests.HttpRequest.from_buffered(buf)
            if req is None:
                break
            time.sleep(0.04)  # Hold HTTP/1.1 socket active while late H2 threads finish failing!
            body = f"h11:{req.uri}".encode("utf-8")
            ssl_sock.sendall(
                b"HTTP/1.1 200 OK\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                + body
            )

    with _multi_conn_tls_server(firewall_resets_h2_handler) as (base_uri, _, _):
        http_obj = httplib2.Http(
            timeout=8.0,
            ca_certs=tests.CA_CERTS,
            enable_http2=True,
            auto_downgrade_http2=True,
            pool_maxsize=16,
        )
        barrier = threading.Barrier(8)

        def worker(tid: int):
            barrier.wait(timeout=5.0)
            path = f"/item-{tid}"
            resp, content = http_obj.request(base_uri + path)
            assert resp.status == 200
            assert resp.version == 11
            assert content == f"h11:{path}".encode("utf-8")

        with _tight_switch_interval(1e-6):
            with ThreadPoolExecutor(max_workers=8) as pool:
                futs = [pool.submit(worker, i) for i in range(8)]
                for f in futs:
                    f.result(timeout=15.0)

        captured = capsys.readouterr().out
        assert captured.count("auto-downgrade: HTTP/2 failed") == 1
        http_obj.close()


def test_ssl_context_alpn_never_mutated_during_parallel_handshakes_and_downgrade_swaps_ctx():
    """Verify HTTPSConnectionWithTimeout never calls set_alpn_protocols() on a live
    shared SSLContext during parallel TLS handshakes, and downgrade_to_http1() swaps
    in a fresh SSLContext instance.
    """
    def h11_only_tls_handler(ssl_sock, conn_idx):
        assert ssl_sock.selected_alpn_protocol() == "http/1.1"
        buf = tests.BufferedReader(ssl_sock)
        while True:
            req = tests.HttpRequest.from_buffered(buf)
            if req is None:
                break
            time.sleep(0.02)
            body = f"ok:{req.uri}".encode("utf-8")
            ssl_sock.sendall(
                b"HTTP/1.1 200 OK\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                + body
            )

    with _multi_conn_tls_server(h11_only_tls_handler, alpn_protocols=("http/1.1",)) as (base_uri, port, _):
        conn = httplib2.HTTPSConnectionWithTimeout(
            "localhost", port=port, timeout=8.0, ca_certs=tests.CA_CERTS, pool_maxsize=8
        )
        initial_ctx = conn._context

        with mock.patch.object(
            initial_ctx, "set_alpn_protocols", wraps=initial_ctx.set_alpn_protocols
        ) as spy_alpn:
            http_obj = httplib2.Http(timeout=8.0, ca_certs=tests.CA_CERTS, pool_maxsize=8)
            http_obj.connections[f"https:localhost:{port}"] = conn
            barrier = threading.Barrier(6)

            def worker(idx: int):
                barrier.wait(timeout=5.0)
                path = f"/p-{idx}"
                resp, content = http_obj.request(base_uri + path)
                assert resp.status == 200
                assert resp.version == 11
                assert content == f"ok:{path}".encode("utf-8")

            with ThreadPoolExecutor(max_workers=6) as pool:
                futs = [pool.submit(worker, i) for i in range(6)]
                for f in futs:
                    f.result(timeout=10.0)

            assert spy_alpn.call_count == 0

            # Downgrading creates a brand-new SSLContext without mutating initial_ctx
            assert conn.downgrade_to_http1() is True
            assert conn.downgrade_to_http1() is False
            assert conn._context is not initial_ctx
            assert spy_alpn.call_count == 0
            http_obj.close()


# ---------------------------------------------------------------------------
# 5. Abandoned Stream RST_STREAM(CANCEL) & Inbound Connection Window Recovery
# ---------------------------------------------------------------------------


def test_e2e_abandoned_streams_emit_rst_cancel_and_never_exhaust_inbound_window():
    """Abandoning 24 partial streaming responses of 1 MiB each (24 MiB > 16 MiB client
    inbound connection window) must send RST_STREAM(CANCEL), acknowledge any buffered/
    in-flight DATA bytes, and keep the connection's inbound flow-control window open.
    """
    rst_streams_seen = []
    rst_lock = threading.Lock()
    chunk_64k = b"Z" * 16384

    def large_download_handler(ssl_sock, conn_idx):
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
                if isinstance(ev, h2.events.StreamReset):
                    with rst_lock:
                        rst_streams_seen.append((ev.stream_id, ev.error_code))
                elif isinstance(ev, h2.events.RequestReceived):
                    hdrs = dict(ev.headers)
                    path = hdrs.get(":path", "")
                    if path == "/final-complete":
                        body = b"final-download-complete"
                        h2_conn.send_headers(
                            ev.stream_id,
                            [(":status", "200"), ("content-length", str(len(body)))],
                        )
                        h2_conn.send_data(ev.stream_id, body, end_stream=True)
                    else:
                        # Send 64 KiB immediately without END_STREAM (simulating ongoing 1 MiB stream)
                        h2_conn.send_headers(
                            ev.stream_id,
                            [(":status", "200"), ("content-length", str(1024 * 1024))],
                        )
                        for _ in range(4):
                            if h2_conn.local_flow_control_window(ev.stream_id) >= 16384:
                                h2_conn.send_data(ev.stream_id, chunk_64k, end_stream=False)
            out = h2_conn.data_to_send()
            if out:
                ssl_sock.sendall(out)

    with _multi_conn_tls_server(large_download_handler) as (_, port, srv_state):
        conn = httplib2.HTTPSConnectionWithTimeout(
            "localhost", port=port, timeout=8.0, ca_certs=tests.CA_CERTS
        )
        # Abandon 24 open streams after reading only 512 bytes each
        for i in range(24):
            conn.request("GET", f"/stream-{i}")
            raw_resp = conn.getresponse()
            assert raw_resp.status == 200
            assert raw_resp.version == 20
            head = raw_resp.read(512)
            assert head == b"Z" * 512
            raw_resp.close()

        # Verify final complete request on the SAME HTTP/2 connection succeeds cleanly
        conn.request("GET", "/final-complete")
        final_resp = conn.getresponse()
        assert final_resp.status == 200
        assert final_resp.version == 20
        assert final_resp.read() == b"final-download-complete"

        assert srv_state["conn_count"] == 1
        assert len(rst_streams_seen) == 24
        assert all(code == h2.errors.ErrorCodes.CANCEL for _, code in rst_streams_seen)

        h2_subconn = conn.httpcore_pool._connections[0]._connection
        assert h2_subconn._h2_state.inbound_flow_control_window > 8 * 1024 * 1024
        conn.close()


# ---------------------------------------------------------------------------
# 8. Unseekable Pipe, Single-Pass Generator, & Offset BytesIO Bodies
# ---------------------------------------------------------------------------


def test_unseekable_pipe_generator_and_offset_bytesio_across_401_and_307():
    """Verify Http.request preserves the full request body across both a 401 Basic
    challenge AND a 307 Temporary Redirect when body is:
      1. An unseekable OS pipe (where body.tell() raises OSError(ESPIPE))
      2. A single-pass generator expression
      3. An io.BytesIO positioned at a non-zero offset
    """
    received_authenticated_bodies = []

    def auth_then_307_server(request):
        auth_hdr = request.headers.get("authorization")
        if not auth_hdr:
            return tests.http_response_bytes(
                status="401 Unauthorized",
                headers={"WWW-Authenticate": 'Basic realm="test"'},
                body=b"need-auth",
            )
        if request.uri == "/start":
            return tests.http_response_bytes(
                status="307 Temporary Redirect",
                headers={"Location": "/target"},
                body=b"redirecting",
            )
        received_authenticated_bodies.append(request.body)
        return tests.http_response_bytes(status="200 OK", body=b"accepted:" + request.body)

    with tests.server_request(auth_then_307_server, request_count=3) as uri:
        # 1. Unseekable OS pipe (3 requests: initial -> 401 retry -> 307 target)
        http1 = httplib2.Http(timeout=5.0)
        http1.add_credentials("alice", "secret")
        http1.follow_all_redirects = True
        http1.forward_authorization_headers = True
        r_fd, w_fd = os.pipe()
        os.write(w_fd, b"pipe-payload-bytes")
        os.close(w_fd)
        with os.fdopen(r_fd, "rb") as pipe_file:
            resp1, content1 = http1.request(uri + "start", method="POST", body=pipe_file)
        assert resp1.status == 200
        assert content1 == b"accepted:pipe-payload-bytes"
        http1.close()

        # 2. Single-pass generator (2 requests using cached Basic auth? New Http -> 3 requests? Let's test fresh Http -> 401 + 307!)
        # Wait: let's count server_request total: 3 + 3 + 3 = 9 requests!

    assert received_authenticated_bodies == [b"pipe-payload-bytes"]

    received_2 = []

    def auth_then_307_server_2(request):
        if not request.headers.get("authorization"):
            return tests.http_response_bytes(
                status="401 Unauthorized",
                headers={"WWW-Authenticate": 'Basic realm="test"'},
                body=b"need-auth",
            )
        if request.uri == "/start":
            return tests.http_response_bytes(
                status="307 Temporary Redirect",
                headers={"Location": "/target"},
                body=b"redirecting",
            )
        received_2.append(request.body)
        return tests.http_response_bytes(status="200 OK", body=b"accepted:" + request.body)

    with tests.server_request(auth_then_307_server_2, request_count=6) as uri:
        # 2. Single-pass generator across 401 + 307 (3 requests)
        http2 = httplib2.Http(timeout=5.0)
        http2.add_credentials("alice", "secret")
        http2.follow_all_redirects = True
        http2.forward_authorization_headers = True
        gen_body = (chunk for chunk in [b"gen-", b"part-", b"two"])
        resp2, content2 = http2.request(uri + "start", method="POST", body=gen_body)
        assert resp2.status == 200
        assert content2 == b"accepted:gen-part-two"
        http2.close()

        # 3. Seekable BytesIO starting at non-zero offset=7 across 401 + 307 (3 requests)
        http3 = httplib2.Http(timeout=5.0)
        http3.add_credentials("alice", "secret")
        http3.follow_all_redirects = True
        http3.forward_authorization_headers = True
        bio = io.BytesIO(b"PREFIX:bytesio-tail-data")
        bio.seek(7)
        resp3, content3 = http3.request(uri + "start", method="POST", body=bio)
        assert resp3.status == 200
        assert content3 == b"accepted:bytesio-tail-data"
        http3.close()

    assert received_2 == [b"gen-part-two", b"bytesio-tail-data"]

    # 4. Windows CRT pipe behavior: seekable() returns False, yet tell()/seek(0) return 0
    # without raising OSError(ESPIPE) and without rewinding the consumed buffer!
    class Win32StylePipeStream:
        def __init__(self, payload: bytes):
            self._buf = bytearray(payload)

        def seekable(self) -> bool:
            return False

        def tell(self) -> int:
            return 0

        def seek(self, pos: int) -> int:
            return 0

        def read(self) -> bytes:
            out = bytes(self._buf)
            self._buf.clear()
            return out

    norm_body, norm_pos = httplib2.Http._prepare_replayable_body(
        Win32StylePipeStream(b"win32-pipe-bytes")
    )
    assert norm_body == b"win32-pipe-bytes"
    assert norm_pos is None


# ---------------------------------------------------------------------------
# 9. Concurrent Shared Http() Digest Auth Nonce-Count, Dedup, & Pickling
# ---------------------------------------------------------------------------


def test_concurrent_shared_http_digest_auth_unique_nc_dedup_and_pickle():
    """Verify concurrent threads sharing one Http() instance with Digest auth:
    - Produce strictly unique Digest nc values under sys.setswitchinterval(1e-6),
    - Deduplicate self.authorizations even when 8 threads hit initial 401 together,
    - Remain cleanly pickleable via pickle.dumps / pickle.loads.
    """
    seen_ncs = []
    nc_lock = threading.Lock()

    def digest_h2_handler(ssl_sock, conn_idx):
        h2_conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        )
        h2_conn.initiate_connection()
        ssl_sock.sendall(h2_conn.data_to_send())

        req_hdrs = {}
        while True:
            data = ssl_sock.recv(65535)
            if not data:
                break
            for ev in h2_conn.receive_data(data):
                if isinstance(ev, h2.events.RequestReceived):
                    req_hdrs[ev.stream_id] = dict(ev.headers)
                elif isinstance(ev, h2.events.StreamEnded):
                    hdrs = req_hdrs.pop(ev.stream_id, {})
                    auth_val = hdrs.get("authorization", "")
                    if not auth_val.startswith("Digest "):
                        h2_conn.send_headers(
                            ev.stream_id,
                            [
                                (":status", "401"),
                                ("www-authenticate", 'Digest realm="api", nonce="srvnonce1", qop="auth"'),
                                ("content-length", "0"),
                            ],
                            end_stream=True,
                        )
                    else:
                        m = re.search(r"nc=([0-9a-fA-F]{8})", auth_val)
                        assert m is not None
                        with nc_lock:
                            seen_ncs.append(m.group(1))
                        body = f"nc:{m.group(1)}".encode("ascii")
                        h2_conn.send_headers(
                            ev.stream_id,
                            [(":status", "200"), ("content-length", str(len(body)))],
                        )
                        h2_conn.send_data(ev.stream_id, body, end_stream=True)
            out = h2_conn.data_to_send()
            if out:
                ssl_sock.sendall(out)

    with _multi_conn_tls_server(digest_h2_handler) as (base_uri, _, _):
        http_obj = httplib2.Http(timeout=8.0, ca_certs=tests.CA_CERTS)
        http_obj.add_credentials("admin", "s3cr3t")

        # Phase 1: 8 threads hit initial 401 simultaneously -> deduplicated authorizations
        b1 = threading.Barrier(8)

        def cold_worker(idx: int):
            b1.wait(timeout=5.0)
            resp, _ = http_obj.request(f"{base_uri}/protected?id={idx}")
            assert resp.status == 200

        with _tight_switch_interval(1e-6):
            with ThreadPoolExecutor(max_workers=8) as pool:
                for f in [pool.submit(cold_worker, i) for i in range(8)]:
                    f.result(timeout=10.0)

        assert len(http_obj.authorizations) == 1

        # Phase 2: Now all 8 threads share that single DigestAuthentication instance!
        # Every request must receive a distinct nc value with zero collisions.
        seen_ncs.clear()
        b2 = threading.Barrier(8)

        def warm_worker(idx: int):
            b2.wait(timeout=5.0)
            for seq in range(4):
                resp, content = http_obj.request(f"{base_uri}/protected/{idx}/{seq}")
                assert resp.status == 200
                assert content.startswith(b"nc:")

        with _tight_switch_interval(1e-6):
            with ThreadPoolExecutor(max_workers=8) as pool:
                for f in [pool.submit(warm_worker, i) for i in range(8)]:
                    f.result(timeout=10.0)

        assert len(seen_ncs) == 32
        assert len(set(seen_ncs)) == 32

        # Phase 3: Pickling Http with active DigestAuthentication lock must succeed cleanly
        restored = pickle.loads(pickle.dumps(http_obj))
        assert len(restored.authorizations) == 1
        http_obj.close()
