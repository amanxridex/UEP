#!/usr/bin/env python3
"""Independent UEP Native Provider SDK for Python 3 (zero external dependencies).

Allows developers to expose capability-governed, typed read/write capabilities directly
over the native UEP\\x02 (UBFv2) binary wire protocol without MCP, JSON-RPC, or OpenAPI.
"""

from __future__ import annotations

import hashlib
import socket
import ssl
import struct
import threading
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

WIRE_MAGIC_V2 = b"UEP\x02"
MAX_WIRE_FRAME_BYTES = 16 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024

MODE_UBF_V2 = 0x00
FLAG_COMPRESSED = 0x04

MSG_PROVIDER_REGISTER = 0x03
MSG_PROVIDER_REGISTER_ACK = 0x04
MSG_PROVIDER_INVOKE = 0x0A
MSG_PROVIDER_INVOKE_RESULT = 0x0B
MSG_FLOW_CREDIT = 0x12
MSG_PING = 0x13
MSG_PONG = 0x14
MSG_CLOSE = 0x15
MSG_CONTROL_HEALTH = 0x21
MSG_CONTROL_ACK = 0x22
MSG_ERROR = 0xFF

VTAG_NULL = 0x00
VTAG_BOOL = 0x01
VTAG_INT = 0x02
VTAG_FLOAT = 0x03
VTAG_TEXT = 0x04
VTAG_BYTES = 0x05
VTAG_LIST = 0x06
VTAG_RECORD = 0x07
VTAG_TABLE_V2 = 0x08

COL_MIXED = 0x05


class UepProviderError(Exception):
    def __init__(self, code: str, message: str, retryable: bool = False):
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message
        self.retryable = retryable


@dataclass
class UepTable:
    columns: List[str]
    rows: List[List[Any]]


@dataclass
class ParamSpec:
    name: str
    ty: str  # "Text" | "Int" | "Float" | "Bool" | "Record" | "Table" | "Any"
    required: bool = True
    default: Any = None


@dataclass
class CapabilityDef:
    id: str
    version: str
    effect: str  # "read" | "write"
    required_scope: str
    params: List[ParamSpec]
    return_type: str
    idempotent: bool
    summary: str
    handler: Callable[["InvocationContext", Dict[str, Any]], Any]
    aliases: List[str] = field(default_factory=list)
    depends_on: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    requires_approval: bool = False


@dataclass
class ProviderProvenance:
    namespace: str
    cap_id: str
    cap_version: str
    locality: str
    source_uri: str
    input_sha384: str
    classification: str


@dataclass
class InvocationContext:
    cap_id: str
    cap_version: str
    effect: str
    principal_id: str
    deadline_ms: int
    max_rows: int
    locality: str
    cancelled: threading.Event
    chunks: List[Any] = field(default_factory=list)
    provenance: List[ProviderProvenance] = field(default_factory=list)

    def check_cancelled(self) -> None:
        if self.cancelled.is_set():
            raise UepProviderError("UEP-E402", f"Capability '{self.cap_id}' cancelled", retryable=True)

    def enforce_row_budget(self, rows: int) -> None:
        if rows > self.max_rows:
            raise UepProviderError("UEP-E401", f"Exceeded provider row budget ({rows} > {self.max_rows})")

    def emit_chunk(self, payload: Any) -> None:
        self.chunks.append(payload)

    def record_provenance(self, source_uri: str, classification: str, raw_args: Dict[str, Any]) -> None:
        digest = hashlib.sha384(repr(sorted(raw_args.items())).encode("utf-8")).hexdigest()
        self.provenance.append(
            ProviderProvenance(
                namespace=self.cap_id.split(".", 1)[0],
                cap_id=self.cap_id,
                cap_version=self.cap_version,
                locality=self.locality,
                source_uri=source_uri,
                input_sha384=digest,
                classification=classification,
            )
        )


def _write_varuint(buf: bytearray, v: int) -> None:
    if v < 0:
        raise ValueError("varuint expects non-negative int")
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            buf.append(b | 0x80)
        else:
            buf.append(b)
            break


def _zigzag_encode(n: int) -> int:
    return ((n << 1) ^ (n >> 63)) & 0xFFFFFFFFFFFFFFFF


def _zigzag_decode(u: int) -> int:
    return (u >> 1) ^ -(u & 1)


def _write_vstr(buf: bytearray, s: str) -> None:
    raw = s.encode("utf-8")
    _write_varuint(buf, len(raw))
    buf.extend(raw)


class _Cursor:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def read_u8(self) -> int:
        if self.pos >= len(self.data):
            raise UepProviderError("UEP-E100", "Unexpected EOF")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def read_bytes(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise UepProviderError("UEP-E100", "Unexpected EOF bytes")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def read_varuint(self) -> int:
        shift = 0
        res = 0
        while True:
            b = self.read_u8()
            res |= (b & 0x7F) << shift
            if not (b & 0x80):
                return res
            shift += 7
            if shift > 63:
                raise UepProviderError("UEP-E100", "Varuint overflow")

    def read_vstr(self) -> str:
        n = self.read_varuint()
        return self.read_bytes(n).decode("utf-8")

    def read_f64_be(self) -> float:
        return struct.unpack(">d", self.read_bytes(8))[0]


def encode_value_v2(buf: bytearray, val: Any) -> None:
    if val is None:
        buf.append(VTAG_NULL)
    elif isinstance(val, bool):
        buf.append(VTAG_BOOL)
        buf.append(1 if val else 0)
    elif isinstance(val, int):
        buf.append(VTAG_INT)
        _write_varuint(buf, _zigzag_encode(val))
    elif isinstance(val, float):
        buf.append(VTAG_FLOAT)
        buf.extend(struct.pack(">d", val))
    elif isinstance(val, str):
        buf.append(VTAG_TEXT)
        _write_vstr(buf, val)
    elif isinstance(val, (bytes, bytearray)):
        buf.append(VTAG_BYTES)
        _write_varuint(buf, len(val))
        buf.extend(val)
    elif isinstance(val, list):
        buf.append(VTAG_LIST)
        _write_varuint(buf, len(val))
        for item in val:
            encode_value_v2(buf, item)
    elif isinstance(val, dict):
        buf.append(VTAG_RECORD)
        _write_varuint(buf, len(val))
        for k, v in sorted(val.items(), key=lambda kv: kv[0]):
            _write_vstr(buf, str(k))
            encode_value_v2(buf, v)
    elif isinstance(val, UepTable):
        buf.append(VTAG_TABLE_V2)
        _write_varuint(buf, len(val.columns))
        for col in val.columns:
            _write_vstr(buf, col)
        _write_varuint(buf, len(val.rows))
        if val.rows:
            _write_varuint(buf, 0)  # empty string dict; encode columns as COL_MIXED cleanly
            for ci in range(len(val.columns)):
                buf.append(COL_MIXED)
                buf.append(0)  # no separate null bitmap needed when Null tag used cleanly
                for row in val.rows:
                    cell = row[ci] if ci < len(row) else None
                    encode_value_v2(buf, cell)
    else:
        raise UepProviderError("UEP-E202", f"Unsupported Python value type: {type(val).__name__}")


def decode_value_v2(cur: _Cursor, depth: int = 0) -> Any:
    if depth > 64:
        raise UepProviderError("UEP-E100", "Nesting depth exceeded")
    tag = cur.read_u8()
    if tag == VTAG_NULL:
        return None
    if tag == VTAG_BOOL:
        return cur.read_u8() != 0
    if tag == VTAG_INT:
        return _zigzag_decode(cur.read_varuint())
    if tag == VTAG_FLOAT:
        return cur.read_f64_be()
    if tag == VTAG_TEXT:
        return cur.read_vstr()
    if tag == VTAG_BYTES:
        return cur.read_bytes(cur.read_varuint())
    if tag == VTAG_LIST:
        return [decode_value_v2(cur, depth + 1) for _ in range(cur.read_varuint())]
    if tag == VTAG_RECORD:
        out = {}
        for _ in range(cur.read_varuint()):
            k = cur.read_vstr()
            out[k] = decode_value_v2(cur, depth + 1)
        return out
    raise UepProviderError("UEP-E100", f"Unsupported value tag 0x{tag:02x} in provider request")


def pack_frame(msg_type: int, body: bytes) -> bytes:
    flags = MODE_UBF_V2
    payload = body
    if len(body) > 256:
        comp = zlib.compress(body, level=1)
        if len(comp) < len(body):
            flags |= FLAG_COMPRESSED
            payload = comp
    return WIRE_MAGIC_V2 + struct.pack(">BBI", flags, msg_type, len(payload)) + payload


def recv_frame(sock: socket.socket) -> Optional[Tuple[int, bytes]]:
    hdr = _recv_exact(sock, 10)
    if hdr is None:
        return None
    if hdr[:4] != WIRE_MAGIC_V2:
        raise UepProviderError("UEP-E100", "Invalid wire magic")
    flags, msg_type, plen = struct.unpack(">BBI", hdr[4:10])
    if plen > MAX_WIRE_FRAME_BYTES:
        raise UepProviderError("UEP-E100", "Frame exceeds max size")
    payload = _recv_exact(sock, plen)
    if payload is None:
        raise UepProviderError("UEP-E100", "Truncated wire frame")
    if flags & FLAG_COMPRESSED:
        payload = zlib.decompress(payload)
        if len(payload) > MAX_DECOMPRESSED_BYTES:
            raise UepProviderError("UEP-E100", "Decompressed frame too large")
    return msg_type, payload


def _recv_exact(sock: socket.socket, n: int) -> Optional[bytes]:
    chunks = bytearray()
    while len(chunks) < n:
        part = sock.recv(n - len(chunks))
        if not part:
            if not chunks:
                return None
            raise UepProviderError("UEP-E100", "Unexpected EOF")
        chunks.extend(part)
    return bytes(chunks)


def _type_matches(val: Any, expected: str) -> bool:
    if expected in ("Any", ""):
        return True
    if val is None:
        return expected == "Null"
    if expected == "Bool":
        return isinstance(val, bool)
    if expected == "Int":
        return isinstance(val, int) and not isinstance(val, bool)
    if expected == "Float":
        return isinstance(val, (float, int)) and not isinstance(val, bool)
    if expected == "Text":
        return isinstance(val, str)
    if expected == "Bytes":
        return isinstance(val, (bytes, bytearray))
    if expected == "Record":
        return isinstance(val, dict)
    if expected == "Table":
        return isinstance(val, UepTable)
    if expected.startswith("List<"):
        return isinstance(val, list)
    return False


class UepProviderSdk:
    """Native UEP Provider builder, governance verifier, and wire server for Python."""

    def __init__(self, namespace: str, version: str = "1.0.0", locality: str = "local", max_rows: int = 10_000):
        self.namespace = namespace
        self.version = version
        self.locality = locality
        self.max_rows = max_rows
        self.capabilities: Dict[str, CapabilityDef] = {}
        self.cancelled = threading.Event()
        self.recent_provenance: List[ProviderProvenance] = []
        self._healthy = (True, "ok")
        self._server_sock: Optional[socket.socket] = None
        self._running = False

    def capability(
        self,
        cap_id: str,
        effect: str,
        params: List[ParamSpec],
        return_type: str,
        handler: Callable[[InvocationContext, Dict[str, Any]], Any],
        required_scope: str = "",
        version: Optional[str] = None,
        summary: str = "",
        idempotent: Optional[bool] = None,
        requires_approval: bool = False,
        tags: Optional[List[str]] = None,
    ) -> "UepProviderSdk":
        if not cap_id.startswith(f"{self.namespace}."):
            raise UepProviderError("UEP-E203", f"Capability '{cap_id}' must start with '{self.namespace}.'")
        if effect not in ("read", "write"):
            raise UepProviderError("UEP-E203", "Effect must be 'read' or 'write'")
        self.capabilities[cap_id] = CapabilityDef(
            id=cap_id,
            version=version or self.version,
            effect=effect,
            required_scope=required_scope,
            params=params,
            return_type=return_type,
            idempotent=(effect == "read") if idempotent is None else idempotent,
            summary=summary or f"{cap_id} capability",
            handler=handler,
            tags=tags or [],
            requires_approval=requires_approval,
        )
        return self

    def health(self) -> Dict[str, Any]:
        ok, msg = self._healthy
        return {
            "healthy": ok,
            "namespace": self.namespace,
            "version": self.version,
            "locality": self.locality,
            "detail": msg,
        }

    def invoke(
        self,
        cap_id: str,
        args: Dict[str, Any],
        principal_id: str = "anonymous",
        granted_scopes: Optional[List[str]] = None,
        deadline_ms: int = 5000,
    ) -> Any:
        if cap_id not in self.capabilities:
            raise UepProviderError("UEP-E203", f"Unknown capability '{cap_id}'")
        cap = self.capabilities[cap_id]

        if granted_scopes is not None and cap.required_scope:
            wild = f"{self.namespace}:*"
            if cap.required_scope not in granted_scopes and wild not in granted_scopes:
                raise UepProviderError("UEP-E301", f"Missing required scope '{cap.required_scope}'")

        norm_args = dict(args)
        for p in cap.params:
            if p.name in norm_args:
                if not _type_matches(norm_args[p.name], p.ty):
                    raise UepProviderError("UEP-E202", f"Parameter '{p.name}' expects {p.ty}")
            elif p.required:
                raise UepProviderError("UEP-E202", f"Missing required parameter '{p.name}'")
            elif p.default is not None:
                norm_args[p.name] = p.default

        ctx = InvocationContext(
            cap_id=cap.id,
            cap_version=cap.version,
            effect=cap.effect,
            principal_id=principal_id,
            deadline_ms=deadline_ms,
            max_rows=self.max_rows,
            locality=self.locality,
            cancelled=self.cancelled,
        )
        ctx.check_cancelled()
        out = cap.handler(ctx, norm_args)

        if not _type_matches(out, cap.return_type):
            raise UepProviderError("UEP-E202", f"Return value violates declared {cap.return_type}")
        if isinstance(out, UepTable):
            ctx.enforce_row_budget(len(out.rows))

        if not ctx.provenance:
            ctx.record_provenance(f"uep://{self.namespace}/{cap.id}", cap.effect, norm_args)
        self.recent_provenance.extend(ctx.provenance)
        return out

    def bind_and_start(self, host: str = "127.0.0.1", port: int = 0, ssl_ctx: Optional[ssl.SSLContext] = None) -> str:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        sock.listen(16)
        sock.settimeout(0.2)
        self._server_sock = sock
        self._running = True
        addr = f"{sock.getsockname()[0]}:{sock.getsockname()[1]}"

        def _loop() -> None:
            while self._running:
                try:
                    conn, _ = sock.accept()
                    if ssl_ctx is not None:
                        conn = ssl_ctx.wrap_socket(conn, server_side=True)
                    threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()
                except socket.timeout:
                    continue
                except OSError:
                    break

        threading.Thread(target=_loop, daemon=True).start()
        return addr

    def stop(self) -> None:
        self._running = False
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass

    def register_with_registry(self, registry_addr: str, provider_id: str, endpoint_addr: str, auth_token: str) -> int:
        host, port_s = registry_addr.split(":")
        body = bytearray()
        _write_varuint(body, 1)  # corr_id
        _write_vstr(body, provider_id)
        _write_vstr(body, self.namespace)
        _write_vstr(body, endpoint_addr)
        _write_vstr(body, auth_token)
        _write_varuint(body, len(self.capabilities))
        for cap in self.capabilities.values():
            _write_vstr(body, cap.id)
            _write_vstr(body, cap.version)
            body.append(0 if cap.effect == "read" else 1)
            _write_vstr(body, cap.required_scope)
            _write_varuint(body, len(cap.params))
            for p in cap.params:
                _write_vstr(body, p.name)
                _write_vstr(body, p.ty)
                body.append(1 if p.required else 0)
                if p.default is not None:
                    body.append(1)
                    encode_value_v2(body, p.default)
                else:
                    body.append(0)
            _write_vstr(body, cap.return_type)
            body.append(1 if cap.idempotent else 0)
            _write_vstr(body, cap.summary)
            _write_varuint(body, len(cap.aliases))
            for a in cap.aliases:
                _write_vstr(body, a)
            _write_varuint(body, len(cap.depends_on))
            for d in cap.depends_on:
                _write_vstr(body, d)
            _write_varuint(body, len(cap.tags))
            for t in cap.tags:
                _write_vstr(body, t)
            body.append(1 if cap.requires_approval else 0)

        with socket.create_connection((host, int(port_s)), timeout=10.0) as s:
            s.sendall(pack_frame(MSG_PROVIDER_REGISTER, bytes(body)))
            res = recv_frame(s)
            if res is None:
                raise UepProviderError("UEP-E100", "Registry closed without ack")
            mtype, payload = res
            if mtype != MSG_PROVIDER_REGISTER_ACK:
                raise UepProviderError("UEP-E100", f"Expected RegisterAck, got 0x{mtype:02x}")
            cur = _Cursor(payload)
            _ = cur.read_varuint()  # corr
            accepted = cur.read_u8() != 0
            rev = cur.read_varuint()
            msg = cur.read_vstr()
            if not accepted:
                raise UepProviderError("UEP-E301", msg)
            cbody = bytearray()
            _write_varuint(cbody, 2)
            _write_vstr(cbody, "registered")
            s.sendall(pack_frame(MSG_CLOSE, bytes(cbody)))
            return rev

    def _handle_conn(self, conn: socket.socket) -> None:
        with conn:
            while True:
                try:
                    pkt = recv_frame(conn)
                    if pkt is None:
                        break
                    mtype, payload = pkt
                    cur = _Cursor(payload)
                    corr = cur.read_varuint()
                    if mtype == MSG_PROVIDER_INVOKE:
                        cap_id = cur.read_vstr()
                        alen = cur.read_varuint()
                        args = {}
                        for _ in range(alen):
                            k = cur.read_vstr()
                            v = decode_value_v2(cur)
                            args[k] = v
                        deadline_ms = cur.read_varuint()
                        principal_id = cur.read_vstr()
                        out_buf = bytearray()
                        _write_varuint(out_buf, corr)
                        try:
                            val = self.invoke(cap_id, args, principal_id=principal_id, deadline_ms=deadline_ms)
                            out_buf.append(1)
                            out_buf.append(1)
                            encode_value_v2(out_buf, val)
                            out_buf.append(0)
                        except UepProviderError as err:
                            out_buf.append(0)
                            out_buf.append(0)
                            out_buf.append(1)
                            _write_vstr(out_buf, err.code)
                            _write_vstr(out_buf, err.message)
                            out_buf.append(1 if err.retryable else 0)
                        conn.sendall(pack_frame(MSG_PROVIDER_INVOKE_RESULT, bytes(out_buf)))
                    elif mtype == MSG_PING:
                        nonce = cur.read_varuint()
                        rb = bytearray()
                        _write_varuint(rb, corr)
                        _write_varuint(rb, nonce)
                        conn.sendall(pack_frame(MSG_PONG, bytes(rb)))
                    elif mtype == MSG_CONTROL_HEALTH:
                        h = self.health()
                        rb = bytearray()
                        _write_varuint(rb, corr)
                        rb.append(1 if h["healthy"] else 0)
                        _write_varuint(rb, 1)
                        _write_varuint(rb, 1)
                        _write_vstr(rb, h["detail"])
                        conn.sendall(pack_frame(MSG_CONTROL_ACK, bytes(rb)))
                    elif mtype == MSG_CLOSE:
                        break
                except Exception:
                    break


def verify_python_provider_conformance(sdk: UepProviderSdk) -> int:
    """Official Python Native Provider SDK conformance checker."""
    checks = 0
    assert sdk.health()["namespace"] == sdk.namespace
    checks += 1
    assert len(sdk.capabilities) > 0
    checks += 1

    try:
        sdk.invoke(f"{sdk.namespace}.__unknown__", {})
        raise AssertionError("Unknown capability should fail")
    except UepProviderError as err:
        assert err.code == "UEP-E203"
    checks += 1

    for cap in sdk.capabilities.values():
        req_p = next((p for p in cap.params if p.required), None)
        if req_p is not None:
            try:
                sdk.invoke(cap.id, {})
                raise AssertionError("Missing required param must fail")
            except UepProviderError as err:
                assert err.code == "UEP-E202"
            bad_val: Any = "bad_int" if req_p.ty == "Int" else -999
            try:
                sdk.invoke(cap.id, {req_p.name: bad_val})
                raise AssertionError("Type mismatch must fail")
            except UepProviderError as err:
                assert err.code == "UEP-E202"
        if cap.required_scope:
            try:
                sdk.invoke(cap.id, {}, granted_scopes=[])
                raise AssertionError("Unscoped call must fail")
            except UepProviderError as err:
                assert err.code == "UEP-E301"
    checks += 1

    sdk.cancelled.set()
    first = next(iter(sdk.capabilities.values()))
    dummy = {p.name: ("x" if p.ty == "Text" else 1) for p in first.params if p.required}
    try:
        sdk.invoke(first.id, dummy)
        raise AssertionError("Cancelled invocation must abort")
    except UepProviderError as err:
        assert err.code == "UEP-E402"
    finally:
        sdk.cancelled.clear()
    checks += 1
    return checks
