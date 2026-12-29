"""Unit and Real-TLS End-to-End tests for HTTP/2 outbound flow-control concurrency,
negative SETTINGS_INITIAL_WINDOW_SIZE windows, and mid-upload stream resets / early
responses (Issue #4).
"""

from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
import http.client
import socket
import ssl
import sys
import threading
import time

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.settings
import hyperframe.frame
import pytest

import httplib2
import modern_httplib2 as mh2
import tests


@pytest.fixture(autouse=True)
def _isolated_http2_globals():
    """Ensure global HTTP/2 flags, RETRIES, and host registries are isolated per test."""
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
    """Force frequent CPython thread switches to expose narrow TOCTOU lock races."""
    orig = sys.getswitchinterval()
    sys.setswitchinterval(interval)
    try:
        yield
    finally:
        sys.setswitchinterval(orig)


@contextlib.contextmanager
def _multi_conn_h2_tls_server(conn_handler, timeout=15.0):
    """Multi-threaded TLS server supporting concurrent HTTP/2 connections."""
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


# ---------------------------------------------------------------------------
# Layer 1: Deterministic In-Memory Unit Tests
# ---------------------------------------------------------------------------


def test_unit_concurrent_send_stream_data_shared_connection_window_toctou():
    """Deterministic regression test for Issue #4:
    4 concurrent streams contend on a single _Httplib2HTTP2Connection whose shared
    connection-level flow-control window starts with only 16,384 bytes remaining and
    is drip-fed in small 4,096-byte WINDOW_UPDATE frames. Zero FlowControlError
    exceptions may occur and every stream payload must arrive intact.
    """
    server_h2 = h2.connection.H2Connection(
        config=h2.config.H2Configuration(client_side=False)
    )
    server_h2.initiate_connection()

    pipe_lock = threading.Condition()
    to_client = bytearray(server_h2.data_to_send())
    received_by_stream: dict[int, bytearray] = {}
    unacked_conn_bytes = 0

    class DripWindowPipeStream(mh2._HttpcoreNetworkStream):
        def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
            with pipe_lock:
                deadline = time.monotonic() + (timeout or 5.0)
                while not to_client:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError("timed out waiting for WINDOW_UPDATE")
                    pipe_lock.wait(timeout=min(rem, 0.05))
                out = bytes(to_client[:max_bytes])
                del to_client[:max_bytes]
                return out

        def write(self, buffer: bytes, timeout: float | None = None) -> None:
            nonlocal unacked_conn_bytes
            if not buffer:
                return
            with pipe_lock:
                events = server_h2.receive_data(buffer)
                for ev in events:
                    if isinstance(ev, h2.events.RequestReceived):
                        received_by_stream.setdefault(ev.stream_id, bytearray())
                    elif isinstance(ev, h2.events.DataReceived):
                        received_by_stream[ev.stream_id].extend(ev.data)
                        if ev.flow_controlled_length:
                            # Replenish per-stream window immediately, but drip-feed the
                            # shared connection window (stream_id=0) in 4 KiB slices only
                            # once exhausted so sibling threads repeatedly wake and race.
                            server_h2.increment_flow_control_window(
                                ev.flow_controlled_length, stream_id=ev.stream_id
                            )
                            unacked_conn_bytes += ev.flow_controlled_length
                while unacked_conn_bytes >= 4096:
                    step = 4096
                    server_h2.increment_flow_control_window(step, stream_id=None)
                    unacked_conn_bytes -= step
                if unacked_conn_bytes > 0 and server_h2.inbound_flow_control_window < 4096:
                    server_h2.increment_flow_control_window(unacked_conn_bytes, stream_id=None)
                    unacked_conn_bytes = 0
                pending = server_h2.data_to_send()
                if pending:
                    to_client.extend(pending)
                    pipe_lock.notify_all()

        def close(self) -> None:
            pass

    origin = mh2._HttpcoreOrigin(b"https", b"gmail.googleapis.com", 443)
    h2_conn = mh2._Httplib2HTTP2Connection(
        origin=origin, stream=DripWindowPipeStream(), keepalive_expiry=30.0
    )
    req = mh2._HttpcoreRequest(
        method=b"POST",
        url=mh2._HttpcoreURL(scheme=b"https", host=b"gmail.googleapis.com", port=443, target=b"/upload"),
        headers=[(b"Host", b"gmail.googleapis.com")],
        content=b"",
        extensions={"timeout": {"read": 5.0, "write": 5.0}},
    )
    h2_conn._send_connection_init(req)
    h2_conn._state = mh2._HttpcoreHTTPConnectionState.ACTIVE

    stream_ids = [1, 3, 5, 7]
    for sid in stream_ids:
        h2_conn._events[sid] = []
        h2_conn._h2_state.send_headers(
            sid,
            [
                (b":method", b"POST"),
                (b":authority", b"gmail.googleapis.com"),
                (b":scheme", b"https"),
                (b":path", f"/s/{sid}".encode("ascii")),
            ],
            end_stream=False,
        )
    h2_conn._write_outgoing_data(req)

    # Artificially squeeze the shared connection-level outbound window down to 16,384 bytes
    # so 4 threads immediately collide on the exact 1-frame window described in Issue #4.
    h2_conn._h2_state.outbound_flow_control_window = 16384

    payloads = {
        sid: (f"stream-{sid}-".encode("ascii") * 9000)[:65536]
        for sid in stream_ids
    }
    barrier = threading.Barrier(len(stream_ids))

    def send_worker(sid: int) -> None:
        barrier.wait(timeout=5.0)
        h2_conn._send_stream_data(req, sid, payloads[sid])
        h2_conn._send_end_stream(req, sid)

    with _tight_switch_interval(1e-6):
        with ThreadPoolExecutor(max_workers=len(stream_ids)) as pool:
            futs = [pool.submit(send_worker, sid) for sid in stream_ids]
            for fut in futs:
                fut.result(timeout=10.0)

    for sid in stream_ids:
        assert bytes(received_by_stream[sid]) == payloads[sid]


def test_unit_negative_flow_control_window_blocks_without_busy_spin():
    """RFC 9113 §6.9.2: If the remote peer lowers SETTINGS_INITIAL_WINDOW_SIZE mid-stream,
    local_flow_control_window(stream_id) becomes negative. Verify _wait_for_outgoing_flow
    and _send_stream_data block cleanly on _receive_events (no busy-spin) until WINDOW_UPDATE
    restores a positive window.
    """
    server_h2 = h2.connection.H2Connection(
        config=h2.config.H2Configuration(client_side=False)
    )
    server_h2.initiate_connection()

    incoming_frames: list[bytes] = [server_h2.data_to_send()]
    received = bytearray()
    read_calls = 0

    class ScriptedStream(mh2._HttpcoreNetworkStream):
        def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
            nonlocal read_calls
            read_calls += 1
            assert read_calls <= 5, "Busy-spin or excessive read loop detected on negative window"
            return incoming_frames.pop(0)

        def write(self, buffer: bytes, timeout: float | None = None) -> None:
            for ev in server_h2.receive_data(buffer):
                if isinstance(ev, h2.events.DataReceived):
                    received.extend(ev.data)

        def close(self) -> None:
            pass

    origin = mh2._HttpcoreOrigin(b"https", b"gmail.googleapis.com", 443)
    h2_conn = mh2._Httplib2HTTP2Connection(origin=origin, stream=ScriptedStream(), keepalive_expiry=30.0)
    req = mh2._HttpcoreRequest(
        method=b"POST",
        url=mh2._HttpcoreURL(scheme=b"https", host=b"gmail.googleapis.com", port=443, target=b"/neg"),
        headers=[(b"Host", b"gmail.googleapis.com")],
        content=b"",
        extensions={"timeout": {"read": 5.0, "write": 5.0}},
    )
    h2_conn._send_connection_init(req)
    h2_conn._state = mh2._HttpcoreHTTPConnectionState.ACTIVE
    h2_conn._events[1] = []
    h2_conn._h2_state.send_headers(
        1,
        [(b":method", b"POST"), (b":authority", b"gmail.googleapis.com"), (b":scheme", b"https"), (b":path", b"/neg")],
        end_stream=False,
    )
    h2_conn._write_outgoing_data(req)

    # Consume initial server SETTINGS frame
    h2_conn._receive_events(req, stream_id=1, wait_for_flow=False)

    # Send 49,152 bytes (leaving 16,383 bytes in the 65,535 window)
    part1 = b"A" * 49152
    h2_conn._send_stream_data(req, 1, part1)
    assert h2_conn._h2_state.local_flow_control_window(1) == 16383

    # Peer shrinks INITIAL_WINDOW_SIZE from 65,535 -> 16,384, driving stream 1 window to -32,768!
    server_h2.update_settings({h2.settings.SettingCodes.INITIAL_WINDOW_SIZE: 16384})
    shrink_bytes = server_h2.data_to_send()
    h2_conn._parse_incoming_h2_data(shrink_bytes)
    h2_conn._write_outgoing_data(req)  # flush SETTINGS ACK to server_h2 so its inbound window reflects the shrink
    assert h2_conn._h2_state.local_flow_control_window(1) == -32768

    # Queue two WINDOW_UPDATE steps from server_h2:
    # 1) +16,384 on stream 1 brings window from -32,768 -> -16,384 (still negative!)
    # 2) +65,536 on stream 1 and connection brings window positive so the remaining 8,192 bytes finish.
    server_h2.increment_flow_control_window(16384, stream_id=1)
    incoming_frames.append(server_h2.data_to_send())
    server_h2.increment_flow_control_window(65536, stream_id=1)
    server_h2.increment_flow_control_window(65536, stream_id=None)
    incoming_frames.append(server_h2.data_to_send())

    part2 = b"B" * 8192
    h2_conn._send_stream_data(req, 1, part2)
    h2_conn._send_end_stream(req, 1)

    assert read_calls == 3  # 1 initial preface + 1 still-negative update + 1 positive update
    assert bytes(received) == part1 + part2


# ---------------------------------------------------------------------------
# Layer 2: Real-TLS End-to-End Concurrency & Mid-Upload Edge-Case Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("warm_first", [False, True])
def test_e2e_concurrent_multiframe_uploads_shared_connection_window_cold_and_warm(warm_first):
    """End-to-end reproduction of Issue #4 (both cold-start and warm-start):
    - 8 worker threads upload 16 x 256 KiB POST payloads (4 MiB total, >64x the initial
      65,535-byte HTTP/2 connection window) over a SINGLE multiplexed HTTP/2 connection.
    - Server keeps the default 65,535-byte initial connection window, withholds
      WINDOW_UPDATE until the initial connection window hits 0, and then drip-feeds
      8 KiB WINDOW_UPDATE increments so blocked threads repeatedly collide.
    - Runs with RETRIES=1 (zero silent internal retries allowed) and auto_downgrade_http2=True
      (verifying cold-start contention never triggers false HTTP/1.1 downgrade).
    """
    httplib2.RETRIES = 1
    num_workers = 8
    total_uploads = 16
    payload_size = 256 * 1024

    server_metrics = {
        "post_streams_opened": 0,
        "post_streams_completed": 0,
    }
    metrics_lock = threading.Lock()

    def bottleneck_h2_handler(ssl_sock, conn_idx):
        assert ssl_sock.selected_alpn_protocol() == "h2"
        h2_conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        )
        h2_conn.initiate_connection()
        ssl_sock.sendall(h2_conn.data_to_send())

        streams = {}
        held_conn_bytes = 0
        stalled_once = False

        while True:
            data = ssl_sock.recv(65535)
            if not data:
                break
            events = h2_conn.receive_data(data)
            for ev in events:
                if isinstance(ev, h2.events.RequestReceived):
                    hdrs = dict(ev.headers)
                    streams[ev.stream_id] = {
                        "method": hdrs.get(":method", ""),
                        "path": hdrs.get(":path", ""),
                        "hasher": hashlib.sha256(),
                        "length": 0,
                    }
                    if hdrs.get(":method") == "POST":
                        with metrics_lock:
                            server_metrics["post_streams_opened"] += 1
                elif isinstance(ev, h2.events.DataReceived):
                    st = streams[ev.stream_id]
                    st["hasher"].update(ev.data)
                    st["length"] += len(ev.data)
                    if ev.flow_controlled_length:
                        # Always open stream window so the SHARED connection window is the bottleneck!
                        h2_conn.increment_flow_control_window(
                            ev.flow_controlled_length, stream_id=ev.stream_id
                        )
                        held_conn_bytes += ev.flow_controlled_length
                        if not stalled_once:
                            # Hold all connection-level WINDOW_UPDATEs until the entire
                            # 65,535-byte initial connection window is 100% exhausted!
                            if held_conn_bytes >= 65535:
                                stalled_once = True
                        if stalled_once:
                            while held_conn_bytes >= 8192:
                                h2_conn.increment_flow_control_window(8192, stream_id=None)
                                held_conn_bytes -= 8192
                            if held_conn_bytes > 0 and h2_conn.inbound_flow_control_window < 8192:
                                h2_conn.increment_flow_control_window(held_conn_bytes, stream_id=None)
                                held_conn_bytes = 0
                elif isinstance(ev, h2.events.StreamEnded):
                    st = streams.pop(ev.stream_id)
                    if st["method"] == "POST":
                        with metrics_lock:
                            server_metrics["post_streams_completed"] += 1
                    reply = f"{st['length']}:{st['hasher'].hexdigest()}".encode("ascii")
                    h2_conn.send_headers(
                        ev.stream_id,
                        [
                            (":status", "200"),
                            ("content-length", str(len(reply))),
                            ("x-stream-id", str(ev.stream_id)),
                        ],
                    )
                    h2_conn.send_data(ev.stream_id, reply, end_stream=True)
            out = h2_conn.data_to_send()
            if out:
                ssl_sock.sendall(out)

    with _multi_conn_h2_tls_server(bottleneck_h2_handler, timeout=20.0) as (base_uri, port, srv_state):
        http_obj = httplib2.Http(
            timeout=15,
            ca_certs=tests.CA_CERTS,
            enable_http2=True,
            auto_downgrade_http2=True,
            pool_maxsize=16,
        )
        if warm_first:
            r_warm, _ = http_obj.request(base_uri + "/warm", method="GET")
            assert r_warm.status == 200 and r_warm.version == 20

        barrier = threading.Barrier(num_workers)

        def upload_item(idx: int):
            if idx < num_workers:
                barrier.wait(timeout=5.0)
            tag = f"msg-{idx:03d}-".encode("ascii")
            body = (tag * ((payload_size // len(tag)) + 1))[:payload_size]
            expected = f"{payload_size}:{hashlib.sha256(body).hexdigest()}".encode("ascii")
            resp, content = http_obj.request(
                f"{base_uri}/gmail/v1/users/me/messages/import?i={idx}",
                method="POST",
                body=body,
                headers={"Content-Type": "application/octet-stream"},
            )
            assert resp.status == 200
            assert resp.version == 20
            assert content == expected

        with _tight_switch_interval(1e-6):
            with ThreadPoolExecutor(max_workers=num_workers) as pool:
                futs = [pool.submit(upload_item, i) for i in range(total_uploads)]
                for fut in futs:
                    fut.result(timeout=25.0)

        assert not srv_state["errors"]
        assert srv_state["alpns"] == ["h2"]
        assert httplib2.DOWNGRADED_HOSTS == set()
        assert http_obj._http2_downgraded_hosts == set()
        assert server_metrics["post_streams_opened"] == total_uploads
        assert server_metrics["post_streams_completed"] == total_uploads

        conn_wrapper = http_obj.connections[f"https:localhost:{port}"]
        assert len(conn_wrapper.httpcore_pool.connections) == 1
        http_obj.close()


def test_e2e_rst_stream_while_blocked_on_zero_flow_window():
    """Verify that if a client stream blocks in _wait_for_outgoing_flow (window == 0)
    during a large POST upload and the server sends RST_STREAM instead of WINDOW_UPDATE:
    1. RST_STREAM(REFUSED_STREAM) immediately wakes the blocked uploader and replays
       cleanly on the next HTTP/2 stream without waiting for socket timeout.
    2. RST_STREAM(CANCEL) with RETRIES=1 immediately raises BadStatusLine (carrying the
       StreamReset event) in < 1s rather than hanging until the 8s socket read timeout.
    """
    payload = b"R" * (192 * 1024)  # 192 KiB > 65,535-byte initial window

    def rst_on_exhausted_window_handler(ssl_sock, conn_idx):
        h2_conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        )
        h2_conn.initiate_connection()
        ssl_sock.sendall(h2_conn.data_to_send())

        streams = {}
        while True:
            data = ssl_sock.recv(65535)
            if not data:
                break
            for ev in h2_conn.receive_data(data):
                if isinstance(ev, h2.events.RequestReceived):
                    hdrs = dict(ev.headers)
                    streams[ev.stream_id] = {
                        "path": hdrs.get(":path", ""),
                        "received": bytearray(),
                        "reset_sent": False,
                    }
                elif isinstance(ev, h2.events.DataReceived):
                    st = streams.get(ev.stream_id)
                    if st is None or st["reset_sent"]:
                        continue
                    st["received"].extend(ev.data)
                    # Once the client exhausts either the connection window or the stream window
                    # down to 0 bytes, send RST_STREAM without sending WINDOW_UPDATE!
                    window_exhausted = (
                        h2_conn.inbound_flow_control_window == 0
                        or h2_conn.streams[ev.stream_id].inbound_flow_control_window == 0
                    )
                    if st["path"] == "/refused-once" and ev.stream_id == 1:
                        if window_exhausted:
                            st["reset_sent"] = True
                            if h2_conn.inbound_flow_control_window < 65535:
                                h2_conn.increment_flow_control_window(
                                    65535 - h2_conn.inbound_flow_control_window, stream_id=None
                                )
                            h2_conn.reset_stream(
                                ev.stream_id, error_code=h2.errors.ErrorCodes.REFUSED_STREAM
                            )
                    elif st["path"] == "/cancel-mid-upload":
                        if window_exhausted:
                            st["reset_sent"] = True
                            if h2_conn.inbound_flow_control_window < 65535:
                                h2_conn.increment_flow_control_window(
                                    65535 - h2_conn.inbound_flow_control_window, stream_id=None
                                )
                            h2_conn.reset_stream(
                                ev.stream_id, error_code=h2.errors.ErrorCodes.CANCEL
                            )
                    else:
                        h2_conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, h2.events.StreamEnded):
                    st = streams.pop(ev.stream_id, None)
                    if st and not st["reset_sent"]:
                        reply = f"ok:{len(st['received'])}".encode("ascii")
                        h2_conn.send_headers(
                            ev.stream_id,
                            [(":status", "200"), ("content-length", str(len(reply)))],
                        )
                        h2_conn.send_data(ev.stream_id, reply, end_stream=True)
            out = h2_conn.data_to_send()
            if out:
                ssl_sock.sendall(out)

    with _multi_conn_h2_tls_server(rst_on_exhausted_window_handler, timeout=10.0) as (base_uri, _, _):
        http_obj = httplib2.Http(timeout=8.0, ca_certs=tests.CA_CERTS)

        # Case 1: REFUSED_STREAM while parked at window == 0 replays and succeeds fast
        t0 = time.monotonic()
        resp, body = http_obj.request(base_uri + "/refused-once", method="POST", body=payload)
        elapsed_refused = time.monotonic() - t0
        assert resp.status == 200
        assert resp.version == 20
        assert body == f"ok:{len(payload)}".encode("ascii")
        assert elapsed_refused < 3.0

        # Case 2: CANCEL while parked at window == 0 fails fast without waiting 8s for read timeout
        httplib2.RETRIES = 1
        t1 = time.monotonic()
        with pytest.raises(http.client.BadStatusLine) as exc_info:
            http_obj.request(base_uri + "/cancel-mid-upload", method="POST", body=payload)
        elapsed_cancel = time.monotonic() - t1
        assert elapsed_cancel < 3.0
        rst_ev = mh2._extract_h2_event(exc_info.value)
        assert isinstance(rst_ev, h2.events.StreamReset)
        assert rst_ev.error_code == h2.errors.ErrorCodes.CANCEL
        http_obj.close()


def test_e2e_early_401_response_with_rst_no_error_during_flow_blocked_upload():
    """RFC 9113 §8.1 + google_auth_httplib2.AuthorizedHttp:
    When uploading a 256 KiB payload with an expired Bearer token, the server rejects
    based on HEADERS after the initial 65,535-byte window is filled, sending:
      HEADERS(:status=401) + DATA('expired', END_STREAM) + RST_STREAM(NO_ERROR)
    without ever sending WINDOW_UPDATE. Verify the client stops uploading, returns the
    401 immediately, refreshes credentials, and completes the full 256 KiB retry!
    """
    pytest.importorskip("google.auth.credentials")
    pytest.importorskip("google_auth_httplib2")
    import google.auth.credentials
    import google_auth_httplib2

    class RefreshableCreds(google.auth.credentials.Credentials):
        def __init__(self):
            super().__init__()
            self.token = "expired-token"
            self.refreshes = 0

        def refresh(self, request):
            self.refreshes += 1
            self.token = "valid-token"

    payload = b"M" * (256 * 1024)

    def early_401_h2_handler(ssl_sock, conn_idx):
        h2_conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        )
        h2_conn.initiate_connection()
        ssl_sock.sendall(h2_conn.data_to_send())

        streams = {}
        while True:
            data = ssl_sock.recv(65535)
            if not data:
                break
            for ev in h2_conn.receive_data(data):
                if isinstance(ev, h2.events.RequestReceived):
                    hdrs = dict(ev.headers)
                    streams[ev.stream_id] = {
                        "auth": hdrs.get("authorization", ""),
                        "received": 0,
                        "rejected": False,
                    }
                elif isinstance(ev, h2.events.DataReceived):
                    st = streams.get(ev.stream_id)
                    if st is None or st["rejected"]:
                        continue
                    st["received"] += len(ev.data)
                    if st["auth"] != "Bearer valid-token":
                        if st["received"] >= 65535:
                            st["rejected"] = True
                            # Reopen connection window for subsequent streams, send 401 + END_STREAM + RST(NO_ERROR)
                            h2_conn.increment_flow_control_window(st["received"], stream_id=None)
                            err_body = b"token-expired"
                            h2_conn.send_headers(
                                ev.stream_id,
                                [(":status", "401"), ("content-length", str(len(err_body)))],
                            )
                            h2_conn.send_data(ev.stream_id, err_body, end_stream=True)
                            h2_conn.reset_stream(ev.stream_id, error_code=h2.errors.ErrorCodes.NO_ERROR)
                    else:
                        h2_conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, h2.events.StreamEnded):
                    st = streams.pop(ev.stream_id, None)
                    if st and not st["rejected"]:
                        ok_body = f"imported:{st['received']}".encode("ascii")
                        h2_conn.send_headers(
                            ev.stream_id,
                            [(":status", "200"), ("content-length", str(len(ok_body)))],
                        )
                        h2_conn.send_data(ev.stream_id, ok_body, end_stream=True)
            out = h2_conn.data_to_send()
            if out:
                ssl_sock.sendall(out)

    with _multi_conn_h2_tls_server(early_401_h2_handler, timeout=10.0) as (base_uri, _, _):
        creds = RefreshableCreds()
        raw_http = httplib2.Http(timeout=8.0, ca_certs=tests.CA_CERTS)
        authed_http = google_auth_httplib2.AuthorizedHttp(creds, http=raw_http)

        t0 = time.monotonic()
        resp, content = authed_http.request(
            base_uri + "/upload/gmail/v1/users/me/messages/import",
            method="POST",
            body=payload,
            headers={"Content-Type": "message/rfc822"},
        )
        elapsed = time.monotonic() - t0
        assert resp.status == 200
        assert resp.version == 20
        assert content == f"imported:{len(payload)}".encode("ascii")
        assert creds.refreshes == 1
        assert elapsed < 4.0
        raw_http.close()


def test_e2e_concurrent_flow_controlled_uploads_with_goaway_under_tight_switch_interval():
    """Combined stress test: 6 concurrent worker threads uploading 192 KiB POST bodies
    over default 65,535-byte connection flow control while the server rotates connections
    via graceful GOAWAY(NO_ERROR) mid-upload under sys.setswitchinterval(1e-6).
    """
    workers = 6
    uploads_per_worker = 4
    payload_size = 192 * 1024
    max_completed_per_conn = 3

    def rotating_flow_controlled_handler(ssl_sock, conn_idx):
        h2_conn = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
        )
        h2_conn.initiate_connection()
        ssl_sock.sendall(h2_conn.data_to_send())

        streams = {}
        completed = 0
        draining = False
        cutoff = None

        while True:
            data = ssl_sock.recv(65535)
            if not data:
                break
            out = []
            for ev in h2_conn.receive_data(data):
                if isinstance(ev, h2.events.RequestReceived):
                    if draining and ev.stream_id > cutoff:
                        continue
                    streams[ev.stream_id] = {"hasher": hashlib.sha256(), "len": 0}
                elif isinstance(ev, h2.events.DataReceived):
                    if draining and ev.stream_id > cutoff:
                        # Reopen connection window for draining streams <= cutoff
                        if ev.flow_controlled_length:
                            h2_conn.increment_flow_control_window(ev.flow_controlled_length, stream_id=None)
                        continue
                    st = streams.get(ev.stream_id)
                    if st is not None:
                        st["hasher"].update(ev.data)
                        st["len"] += len(ev.data)
                    if ev.flow_controlled_length:
                        h2_conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                elif isinstance(ev, h2.events.StreamEnded):
                    if draining and ev.stream_id > cutoff:
                        continue
                    st = streams.pop(ev.stream_id, None)
                    if st is None:
                        continue
                    reply = f"{st['len']}:{st['hasher'].hexdigest()}".encode("ascii")
                    h2_conn.send_headers(
                        ev.stream_id,
                        [(":status", "200"), ("content-length", str(len(reply)))],
                    )
                    h2_conn.send_data(ev.stream_id, reply, end_stream=True)
                    completed += 1
                    if not draining and completed >= max_completed_per_conn:
                        draining = True
                        cutoff = max([ev.stream_id, *streams.keys()])
                        streams = {sid: s for sid, s in streams.items() if sid <= cutoff}
                        out.append(h2_conn.data_to_send())
                        out.append(
                            hyperframe.frame.GoAwayFrame(0, last_stream_id=cutoff, error_code=0).serialize()
                        )
            pending = h2_conn.data_to_send()
            if pending:
                out.append(pending)
            if out:
                ssl_sock.sendall(b"".join(out))
            if draining and not streams:
                break

    with _multi_conn_h2_tls_server(rotating_flow_controlled_handler, timeout=20.0) as (base_uri, _, srv_state):
        http_obj = httplib2.Http(
            timeout=15.0,
            ca_certs=tests.CA_CERTS,
            enable_http2=True,
            auto_downgrade_http2=True,
        )

        def worker(wid: int):
            for seq in range(uploads_per_worker):
                chunk = f"w{wid}-s{seq}-".encode("ascii")
                body = (chunk * ((payload_size // len(chunk)) + 1))[:payload_size]
                expected = f"{payload_size}:{hashlib.sha256(body).hexdigest()}".encode("ascii")
                resp, content = http_obj.request(
                    f"{base_uri}/rotate-upload/{wid}/{seq}",
                    method="POST",
                    body=body,
                )
                assert resp.status == 200
                assert resp.version == 20
                assert content == expected

        with _tight_switch_interval(1e-6):
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [pool.submit(worker, w) for w in range(workers)]
                for f in futs:
                    f.result(timeout=30.0)

        assert not srv_state["errors"]
        assert srv_state["conn_count"] >= 2
        assert all(alpn == "h2" for alpn in srv_state["alpns"])
        assert httplib2.DOWNGRADED_HOSTS == set()
        http_obj.close()
