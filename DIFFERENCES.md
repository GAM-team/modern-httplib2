# Intentional Behavior Differences & Upstream Overrides

`modern-httplib2` is a 100% API-compatible drop-in replacement for legacy [`httplib2`](https://github.com/httplib2/httplib2) powered by [`httpcore`](https://github.com/encode/httpcore) and [`h2`](https://github.com/python-hyper/h2).

While all 526+ upstream `httplib2` unit and integration tests pass unmodified, `modern-httplib2` intentionally diverges from legacy `httplib2` where legacy behavior was single-threaded, HTTP/1.1-only, unsafe, or buggy — and intentionally overrides several `httpcore` connection internals to eliminate concurrency races and RFC 9113 HTTP/2 edge cases.

This document serves as the authoritative reference for both sets of divergences.

---

## 1. Intentional Differences vs. Legacy `httplib2`

### 1.1 Protocol Negotiation & HTTP/2 Multiplexing
- **HTTP/2 over TLS (`ALPN: h2`) by default:** Legacy `httplib2` wraps `http.client` directly and speaks HTTP/1.1 only (`Response.version == 11`). `modern-httplib2` advertises `["h2", "http/1.1"]` over TLS by default (`enable_http2=True`) and sets `Response.version = 20`, `Response.http_version = "HTTP/2"`, and `Response.stream_id = <int>` when HTTP/2 is negotiated.
- **Automatic firewall fallback (`auto_downgrade_http2=True`) & verified-host stickiness:**
  - Before HTTP/2 has succeeded on an authority, initial middlebox/DPI resets or HTTP/2 framing rejections automatically fall back to HTTP/1.1 (`DOWNGRADED_HOSTS`) and transparently retry the request.
  - Once an authority has completed at least one HTTP/2 response (or sent a valid `NO_ERROR` `GOAWAY`), routine mid-session `GOAWAY` connection rotations (e.g. Google Frontend) and operational stream resets (`REFUSED_STREAM`, `CANCEL`, `ENHANCE_YOUR_CALM`) **never** downgrade the host to HTTP/1.1; only an explicit RFC 9113 `HTTP_1_1_REQUIRED` error code triggers post-verification downgrade.
- **HTTP/2 header normalization (RFC 9113 §8.2.2):** Connection-specific HTTP/1.1 headers (`Connection`, `Keep-Alive`, `Proxy-Connection`, `Transfer-Encoding`, `Upgrade`, and `TE` values other than `trailers`) are stripped automatically when sending over HTTP/2, `Host` is mapped to `:authority`, and caller-supplied `:pseudo` headers are rejected with `http.client.HTTPException`.

### 1.2 Thread Safety & Connection Pooling
- **Thread-safe shared `Http()` instances:** Legacy `httplib2.Http` stores a single unpooled socket per `scheme:authority` in `self.connections` with no locking, corrupting state when shared across threads. `modern-httplib2` backs each `HTTPConnectionWithTimeout` / `HTTPSConnectionWithTimeout` with a thread-safe `httpcore` connection pool (`pool_maxsize=16` by default), isolates `request()`/`getresponse()` pairing in `threading.local()`, and multiplexes concurrent threads onto a single HTTP/2 connection (up to 100 streams per connection).
- **Per-stream error isolation:** In legacy `httplib2`, a `socket.timeout`, `BadStatusLine`, or `HTTPException` closes `conn` and pops `http.connections[conn_key]`. On pooled `modern-httplib2` connections, per-request errors never close the shared `httpcore_pool` or evict `http.connections[conn_key]`, preventing one failing/slow request from aborting sibling threads in flight.
- **Synchronized `DigestAuthentication` & `self.authorizations` deduplication:** Legacy `httplib2` mutates `DigestAuthentication.challenge["nc"]` and `self.authorizations` without synchronization. `modern-httplib2` guards Digest `nc` increments and `nextnonce`/`stale` updates with a pickle-safe per-authenticator lock and deduplicates concurrent `401` challenge insertions in `self.authorizations` under `_get_http_lock(self)` without rolling `nc` backward.

### 1.3 Replayable Stream & Iterator Request Bodies
- **Materialization for retries, `401` challenges, and `307`/`308` redirects (`Http._prepare_replayable_body`):**
  - Legacy `httplib2` passes file-like objects (`io.BytesIO`, open files, pipes) and iterators directly to `http.client`, leaving the stream at EOF after the initial transmit; any subsequent `BadStatusLine` retry, `401` Basic/Digest challenge retry, or `307`/`308` redirect silently sends an empty `0`-byte body.
  - Because `modern-httplib2` already buffers request content per `httpcore.Request` (and also replays unprocessed requests across HTTP/2 `GOAWAY` rotations, `RST_STREAM(REFUSED_STREAM)`, and `auto_downgrade_http2` fallbacks), `Http._prepare_replayable_body()` materializes `read()`-able streams (from their current offset) and single-pass iterators into `bytes` once upfront. This works uniformly across POSIX and Windows (including Windows anonymous pipes where UCRT `_lseeki64` reports `0` on `tell()`/`seek()` without rewinding).

### 1.4 Security Hardening
- **Redirect header hygiene (`Http._request`):**
  - `Authorization` is **always** stripped on `https://` -> `http://` scheme downgrades, even when `http.forward_authorization_headers = True` (preventing cleartext credential leakage; CVE-2018-20060 class).
  - Caller-supplied `Cookie` and `Host` headers are stripped on cross-origin redirects.
  - `Content-Length`, `Content-Type`, and `Transfer-Encoding` are stripped when a `302` or `303` redirect converts `POST` to `GET` (CVE-2023-45803 class).
- **Strict RFC 9110/9112 input validation without wasteful retries:**
  - Control characters, CR/LF/NUL bytes, and illegal token characters in HTTP methods, request targets, and header names/values fail immediately on attempt 1 (`_is_client_validation_error`) without burning `RETRIES` or triggering `auto_downgrade_http2`.
- **Dynamic TLS policy & stale pool invalidation:**
  - Mutating `disable_ssl_certificate_validation`, `ca_certs`, `tls_minimum_version`, `tls_maximum_version`, or `tls_groups` on an existing `Http()` instance automatically closes and replaces any cached `HTTPSConnectionWithTimeout` whose TLS configuration no longer matches.
  - Pre-connected TLS sockets validate `server_hostname` against the target host before reuse.
- **CA bundle resolution (`modern_httplib2.certs`):**
  - Legacy `httplib2` shipped a static package-bundled `cacerts.txt`. `modern-httplib2` delegates exclusively to `HTTPLIB2_CA_CERTS`, `ca_certs_locater`, or `certifi.where()` (`certifi>=2026.10.19`).

### 1.5 Python Runtime & Extensions
- **Python 3.11+ only:** Drops Python 2 / early Python 3 shims and supports `sys.set_lazy_imports("all")` on Python 3.15+.
- **Drop-in interception (`modern_httplib2.auto` / `patch()`):** Can mount itself into `sys.modules["httplib2"]` and `importlib.metadata.version("httplib2")` so `google-auth-httplib2`, `google-api-python-client`, and GAM/GYB use `modern-httplib2` with zero downstream code changes.
- **Post-quantum / custom TLS key-exchange groups (`tls_groups`):** Supports configuring TLS groups (e.g. `X25519MLKEM768`, `MLKEM1024`) per instance, globally (`set_tls_groups()`), or via `MODERN_HTTPLIB2_TLS_GROUPS` / `HTTPLIB2_TLS_GROUPS`.

---

## 2. Intentional Subclass Overrides vs. Upstream `httpcore`

`modern-httplib2` subclasses `httpcore`'s synchronous pool and connection classes in [`modern_httplib2/__init__.py`](modern_httplib2/__init__.py) and maintains full protocol ownership over the following behaviors across `httpcore>=1.0.9,<2.0.0`:

| Subclass / Method | Upstream `httpcore` Behavior | `modern-httplib2` Override & Rationale |
| :--- | :--- | :--- |
| `_Httplib2HTTP2Connection._send_stream_data` & `_wait_for_outgoing_flow` | Queries `local_flow_control_window(stream_id)` outside `_write_lock` before `send_data()` (TOCTOU `FlowControlError` across concurrent streams), slices `bytes` quadratically (`O(N^2)`), loops `while flow == 0:` (breaks when `SETTINGS_INITIAL_WINDOW_SIZE` shrinks window `< 0` per RFC 9113 §6.9.2), and blocks until read timeout if `RST_STREAM` arrives while `flow == 0`. | Atomically queries window, slices via zero-copy `memoryview`, calls `h2.send_data()`, and flushes `_write_outgoing_data()` inside a single `_write_lock` block; loops `while flow <= 0:`; wakes immediately on `StreamReset`; and honors RFC 9113 §8.1 early responses (`401`/`413` + `END_STREAM` + `RST_STREAM(NO_ERROR)`) without hanging (#4). |
| `_Httplib2HTTP2Connection._acquire_stream_slot` & `_receive_remote_settings_change` | Starts `_max_streams = 1` on cold start; uses `_max_streams_semaphore.acquire()` in a loop while holding `_read_lock` when `MAX_CONCURRENT_STREAMS` decreases (deadlocking permanently if `new_max < active_streams`); ignores `MAX_CONCURRENT_STREAMS = 0` (`if new_max_streams:` truthiness bug); and ignores pool timeout / `GOAWAY` while waiting on the semaphore. | Unlocks local `max_concurrent_streams` (`100`) on initial flight and replaces `_max_streams_semaphore` with a `threading.Condition` tracking `_active_streams` and `_max_streams`: settings updates are non-blocking (`O(1)`), `MAX_CONCURRENT_STREAMS = 0` marks `is_available() == False` for clean rotation, and slot waiters enforce pool timeouts and wake immediately on `GOAWAY` / close. |
| `_Httplib2HTTP2Connection._parse_incoming_h2_data` | Feeds raw bytes directly to `h2.receive_data()`, which transitions `h2` to `CLOSED` on the first `GOAWAY` frame and raises `ProtocolError` when servers (e.g. Google Frontend) send two-phase `GOAWAY` followed by `HEADERS`/`DATA` for draining streams (`<= last_stream_id`). | Parses 9-byte RFC 9113 frame boundaries to intercept graceful `NO_ERROR` `GOAWAY` frames while streams are active: marks `_connection_terminated` immediately (so `is_available() == False` and streams `> last_stream_id` replay on a new connection) while keeping `_h2_state` open so in-flight streams `<= last_stream_id` drain cleanly (#3). |
| `_Httplib2HTTP2Connection` lock hierarchy (`_read_lock`, `_write_lock`, `_state_lock`, `_stream_cond`) | `HTTP2Connection` in `httpcore._sync` leaves `h2` state mutations (`get_next_available_stream_id`, `send_headers`, `send_data`, `acknowledge_received_data`, `close`) unsynchronized across threads. | Enforces a strict acyclic lock DAG (`_read_lock -> _write_lock -> _stream_cond`, with `_state_lock` isolated as a leaf lock that never calls `close()` while held), preventing both `h2` state races and AB-BA deadlocks during `GOAWAY` teardown. |
| `_Httplib2HTTP2Connection._response_closed` & `_receive_events` | Deletes `_events[stream_id]` on early stream close without sending `RST_STREAM(CANCEL)` or acknowledging unread `DataReceived` bytes, leaking the `16 MiB` connection inbound flow-control window until `0`. | Acknowledges buffered and in-flight `DataReceived.flow_controlled_length` bytes for closed streams and emits `RST_STREAM(CANCEL)` whenever an open stream is closed before `StreamEnded`. |
| `_Httplib2HTTP2Connection._write_outgoing_data` | Calls `_network_stream.write(b"", timeout)` on every `_receive_events()` call even when `h2.data_to_send()` is empty, and caches `TimeoutError` permanently in `_write_exception`. | Short-circuits empty `data_to_send` writes under `_write_lock`, guards `CLOSED` state cleanly, and avoids caching transient timeouts in `_write_exception`. |
| `_Httplib2HttpcoreConnection._connect` & `_Httplib2HTTP11Connection` | Mutates the shared pool `ssl_context` via `ssl_context.set_alpn_protocols(["http/1.1", "h2"])` on every `_connect()` (preferring HTTP/1.1 and racing with concurrent `wrap_socket()` calls in OpenSSL). | Never mutates shared `SSLContext` instances after `_build_ssl_context()`, swaps in a fresh `SSLContext` on `downgrade_to_http1()`, and binds `_active_request` on HTTP/1.1 streams only after acquiring `_state_lock` (`ACTIVE`). |
| `_Httplib2SyncStream` | Default `SyncStream` blocks inside `SSLSocket.recv`/`send` (preventing concurrent HTTP/2 full-duplex read/write on one TLS socket and corrupting SSL state on read timeouts). | Uses non-blocking `SSLSocket` I/O guarded by `_ssl_lock` + `select`/`poll` readiness waits so concurrent reader/writer threads multiplex safely and read timeouts leave TLS state uncorrupted (with `SHUT_WR` half-close tracking on timed-out sockets). |

---

## 3. Test Suite Differences vs. Upstream `httplib2`

- **RFC 9525 `subjectAltName` on `tests/tls/server.crt` (OpenSSL 4.x compatibility):**
  - Upstream `httplib2`'s test fixture [`tests/tls/server.crt`](tests/tls/server.crt) (last regenerated in `httplib2@1a6ff78`) set `Subject: CN=localhost` without an X.509v3 `subjectAltName` extension. While OpenSSL 3.x and BoringSSL still fall back to legacy `CN` matching when `SAN` is absent, **OpenSSL 4.x (`>= 4.0` / `4.1.1`)** strictly enforces RFC 9525 and rejects certificates lacking a `subjectAltName` (`Hostname mismatch, certificate is not valid for 'localhost'`).
  - `modern-httplib2` re-signed `tests/tls/server.crt` (and refreshed `tests/tls/server.pem` and `tests/tls/server_chain.pem`) using the existing `tests/tls/ca.key` and `tests/tls/server.key` with `subjectAltName = DNS:localhost` (intentionally omitting `IP:127.0.0.1` so IP-mismatch security tests continue to fail verification as expected). These files are test-only fixtures and are not included in published distributions.
