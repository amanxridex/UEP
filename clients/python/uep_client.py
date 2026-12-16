"""
Independent Python UEP Client (UEP Wire Specification v0.2).

Implements UEP's published binary frame protocol (UEP\\x02, LEB128 varints,
ZigZag signed integers, columnar dictionary-encoded tables with null bitmaps,
and optional zlib deflation) using only Python's standard library.
Zero Rust FFI or shared runtime code.
"""

from __future__ import annotations

import socket
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

WIRE_MAGIC_V2 = b"UEP\x02"
MAX_WIRE_FRAME_BYTES = 16 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024

MODE_UBF_V2 = 0x00
FLAG_COMPRESSED = 0x04

MSG_HANDSHAKE = 0x01
MSG_HANDSHAKE_ACK = 0x02
MSG_DISCOVER = 0x05
MSG_DISCOVER_RESP = 0x06
MSG_EXECUTE = 0x07
MSG_EXECUTE_RESP = 0x08
MSG_STREAM_CHUNK = 0x09
MSG_STATUS_REQ = 0x0C
MSG_CANCEL_REQ = 0x0D
MSG_CANCEL_ACK = 0x0E
MSG_REF_INSPECT = 0x0F
MSG_REF_DROP = 0x10
MSG_REF_ACK = 0x11
MSG_FLOW_CREDIT = 0x12
MSG_PING = 0x13
MSG_PONG = 0x14
MSG_CLOSE = 0x15
MSG_ERROR = 0xFF

VALID_MSG_TYPES = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
    0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0xFF,
}

VTAG_NULL = 0x00
VTAG_BOOL = 0x01
VTAG_INT = 0x02
VTAG_FLOAT = 0x03
VTAG_TEXT = 0x04
VTAG_BYTES = 0x05
VTAG_LIST = 0x06
VTAG_RECORD = 0x07
VTAG_TABLE_V2 = 0x08
VTAG_REF = 0x09

COL_INT_ZIGZAG = 0x01
COL_FLOAT_F64 = 0x02
COL_BOOL_BITMAP = 0x03
COL_TEXT_DICT = 0x04
COL_MIXED = 0x05


class UepWireError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


@dataclass
class UepTable:
    columns: List[str]
    rows: List[List[Any]]


@dataclass
class UepRef:
    id: str
    inner_type: str
    row_count: int
    byte_size: int
    expires_in_ms: int


def write_varuint(buf: bytearray, v: int) -> None:
    if v < 0:
        raise ValueError("varuint requires non-negative int")
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            buf.append(b | 0x80)
        else:
            buf.append(b)
            break


def zigzag_encode(n: int) -> int:
    return ((n << 1) ^ (n >> 63)) & 0xFFFFFFFFFFFFFFFF


def zigzag_decode(u: int) -> int:
    val = (u >> 1) ^ -(u & 1)
    return val


def write_vstr(buf: bytearray, s: str) -> None:
    raw = s.encode("utf-8")
    write_varuint(buf, len(raw))
    buf.extend(raw)


def write_opt_vstr(buf: bytearray, s: Optional[str]) -> None:
    if s is None:
        buf.append(0)
    else:
        buf.append(1)
        write_vstr(buf, s)


class Cursor:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def read_bytes(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise UepWireError("UEP-E100", "Unexpected EOF decoding UBFv2 frame")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def read_u8(self) -> int:
        return self.read_bytes(1)[0]

    def read_u64_be(self) -> int:
        return struct.unpack(">Q", self.read_bytes(8))[0]

    def read_f64_be(self) -> float:
        return struct.unpack(">d", self.read_bytes(8))[0]

    def read_varuint(self) -> int:
        res = 0
        shift = 0
        for _ in range(10):
            b = self.read_u8()
            res |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return res
            shift += 7
        raise UepWireError("UEP-E100", "Varint exceeded 10 bytes")

    def read_checked_count(self, min_bytes: int) -> int:
        cnt = self.read_varuint()
        if cnt * min_bytes > self.remaining():
            raise UepWireError("UEP-E100", "Collection length exceeds remaining bytes")
        return cnt

    def read_vstr(self) -> str:
        n = self.read_checked_count(1)
        try:
            return self.read_bytes(n).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise UepWireError("UEP-E100", f"Invalid UTF-8: {exc}") from exc

    def read_opt_vstr(self) -> Optional[str]:
        return None if self.read_u8() == 0 else self.read_vstr()


def encode_value_v2(buf: bytearray, val: Any) -> None:
    if val is None:
        buf.append(VTAG_NULL)
    elif isinstance(val, bool):
        buf.append(VTAG_BOOL)
        buf.append(1 if val else 0)
    elif isinstance(val, int):
        buf.append(VTAG_INT)
        write_varuint(buf, zigzag_encode(val))
    elif isinstance(val, float):
        buf.append(VTAG_FLOAT)
        buf.extend(struct.pack(">d", val))
    elif isinstance(val, str):
        buf.append(VTAG_TEXT)
        write_vstr(buf, val)
    elif isinstance(val, (bytes, bytearray)):
        buf.append(VTAG_BYTES)
        write_varuint(buf, len(val))
        buf.extend(val)
    elif isinstance(val, list):
        buf.append(VTAG_LIST)
        write_varuint(buf, len(val))
        for item in val:
            encode_value_v2(buf, item)
    elif isinstance(val, dict):
        buf.append(VTAG_RECORD)
        write_varuint(buf, len(val))
        for k, v in sorted(val.items()):
            write_vstr(buf, str(k))
            encode_value_v2(buf, v)
    elif isinstance(val, UepRef):
        buf.append(VTAG_REF)
        write_vstr(buf, val.id)
        write_vstr(buf, val.inner_type)
        write_varuint(buf, val.row_count)
        write_varuint(buf, val.byte_size)
        write_varuint(buf, val.expires_in_ms)
    else:
        raise ValueError(f"Unsupported value type: {type(val)}")


def decode_value_v2(cur: Cursor, depth: int = 0) -> Any:
    if depth >= 64:
        raise UepWireError("UEP-E100", "UBFv2 nesting exceeded max depth")
    tag = cur.read_u8()
    if tag == VTAG_NULL:
        return None
    if tag == VTAG_BOOL:
        return cur.read_u8() != 0
    if tag == VTAG_INT:
        return zigzag_decode(cur.read_varuint())
    if tag == VTAG_FLOAT:
        return cur.read_f64_be()
    if tag == VTAG_TEXT:
        return cur.read_vstr()
    if tag == VTAG_BYTES:
        n = cur.read_checked_count(1)
        return cur.read_bytes(n)
    if tag == VTAG_LIST:
        n = cur.read_checked_count(1)
        return [decode_value_v2(cur, depth + 1) for _ in range(n)]
    if tag == VTAG_RECORD:
        n = cur.read_checked_count(2)
        out: Dict[str, Any] = {}
        for _ in range(n):
            k = cur.read_vstr()
            out[k] = decode_value_v2(cur, depth + 1)
        return out
    if tag == VTAG_TABLE_V2:
        col_count = cur.read_checked_count(1)
        columns = [cur.read_vstr() for _ in range(col_count)]
        row_count = cur.read_varuint()
        if col_count == 0 or row_count == 0:
            return UepTable(columns=columns, rows=[[] for _ in range(row_count)])
        dict_len = cur.read_checked_count(1)
        sdict = [cur.read_vstr() for _ in range(dict_len)]
        nb_len = (row_count + 7) // 8
        cols_data: List[List[Any]] = []
        for _ in range(col_count):
            kind = cur.read_u8()
            has_nulls = cur.read_u8() != 0
            null_bm = cur.read_bytes(nb_len) if has_nulls else None

            def is_null(ri: int, bm=null_bm) -> bool:
                return bm is not None and ((bm[ri // 8] & (1 << (ri % 8))) != 0)

            col: List[Any] = []
            if kind == COL_INT_ZIGZAG:
                for ri in range(row_count):
                    col.append(None if is_null(ri) else zigzag_decode(cur.read_varuint()))
            elif kind == COL_FLOAT_F64:
                for ri in range(row_count):
                    col.append(None if is_null(ri) else cur.read_f64_be())
            elif kind == COL_BOOL_BITMAP:
                bits = cur.read_bytes(nb_len)
                for ri in range(row_count):
                    col.append(None if is_null(ri) else ((bits[ri // 8] & (1 << (ri % 8))) != 0))
            elif kind == COL_TEXT_DICT:
                for ri in range(row_count):
                    if is_null(ri):
                        col.append(None)
                    else:
                        idx = cur.read_varuint()
                        if idx >= len(sdict):
                            raise UepWireError("UEP-E100", "Dictionary index out of bounds")
                        col.append(sdict[idx])
            elif kind == COL_MIXED:
                for ri in range(row_count):
                    col.append(None if is_null(ri) else decode_value_v2(cur, depth + 1))
            else:
                raise UepWireError("UEP-E100", f"Unknown column encoding {kind}")
            cols_data.append(col)
        rows = [[cols_data[ci][ri] for ci in range(col_count)] for ri in range(row_count)]
        return UepTable(columns=columns, rows=rows)
    if tag == VTAG_REF:
        return UepRef(
            id=cur.read_vstr(),
            inner_type=cur.read_vstr(),
            row_count=cur.read_varuint(),
            byte_size=cur.read_varuint(),
            expires_in_ms=cur.read_varuint(),
        )
    raise UepWireError("UEP-E100", f"Unknown value tag 0x{tag:02x}")


def pack_frame(msg_type: int, body: bytes, compress: bool = True) -> bytes:
    flags = MODE_UBF_V2
    payload = body
    if compress and len(body) > 256:
        comp = zlib.compress(body, level=1)
        if len(comp) < len(body):
            flags |= FLAG_COMPRESSED
            payload = comp
    if len(payload) > MAX_WIRE_FRAME_BYTES:
        raise UepWireError("UEP-E100", "Frame exceeds max length")
    return WIRE_MAGIC_V2 + struct.pack(">BBI", flags, msg_type, len(payload)) + payload


def unpack_frame(raw: bytes) -> Tuple[int, bytes]:
    if len(raw) < 10 or raw[:4] != WIRE_MAGIC_V2:
        raise UepWireError("UEP-E100", "Invalid wire magic or truncated header")
    flags, msg_type, plen = struct.unpack(">BBI", raw[4:10])
    if msg_type not in VALID_MSG_TYPES:
        raise UepWireError("UEP-E100", f"Unknown UEP message type 0x{msg_type:02x}")
    if plen > MAX_WIRE_FRAME_BYTES or len(raw) != 10 + plen:
        raise UepWireError("UEP-E100", "Invalid wire frame length")
    payload = raw[10:]
    if flags & FLAG_COMPRESSED:
        d = zlib.decompressobj()
        payload = d.decompress(payload, MAX_DECOMPRESSED_BYTES + 1)
        if len(payload) > MAX_DECOMPRESSED_BYTES or d.unconsumed_tail:
            raise UepWireError("UEP-E100", "Decompressed frame exceeded safety limit")
    return msg_type, payload


class UepPythonClient:
    """Independent Python TCP client speaking UEP Wire v0.2."""

    def __init__(self, host: str, port: int, timeout: float = 10.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._corr = 0

    def _next_corr(self) -> int:
        self._corr += 1
        return self._corr

    def _recv_exact(self, n: int) -> bytes:
        chunks = []
        rem = n
        while rem > 0:
            chunk = self.sock.recv(rem)
            if not chunk:
                raise UepWireError("UEP-E100", "Connection closed by remote")
            chunks.append(chunk)
            rem -= len(chunk)
        return b"".join(chunks)

    def _recv_frame(self) -> Tuple[int, Cursor]:
        hdr = self._recv_exact(10)
        if hdr[:4] != WIRE_MAGIC_V2:
            raise UepWireError("UEP-E100", "Bad magic from server")
        _, _, plen = struct.unpack(">BBI", hdr[4:10])
        if plen > MAX_WIRE_FRAME_BYTES:
            raise UepWireError("UEP-E100", "Frame length exceeds max")
        payload = self._recv_exact(plen)
        msg_type, body = unpack_frame(hdr + payload)
        return msg_type, Cursor(body)

    def ping(self, nonce: int) -> int:
        corr = self._next_corr()
        body = bytearray()
        write_varuint(body, corr)
        write_varuint(body, nonce)
        self.sock.sendall(pack_frame(MSG_PING, bytes(body), compress=False))
        mtype, cur = self._recv_frame()
        if mtype != MSG_PONG:
            raise UepWireError("UEP-E100", f"Expected Pong, got {mtype}")
        _ = cur.read_varuint()
        return cur.read_varuint()

    def handshake(self, client_id: str, auth_token: str) -> Dict[str, Any]:
        corr = self._next_corr()
        body = bytearray()
        write_varuint(body, corr)
        write_vstr(body, client_id)
        write_varuint(body, 1)
        write_vstr(body, "0.1")
        write_vstr(body, auth_token)
        body.append(2)  # CodecKind::UbfV2
        write_varuint(body, 64)
        write_opt_vstr(body, None)
        self.sock.sendall(pack_frame(MSG_HANDSHAKE, bytes(body), compress=False))
        mtype, cur = self._recv_frame()
        _ = cur.read_varuint()
        if mtype == MSG_ERROR:
            raise UepWireError(cur.read_vstr(), cur.read_vstr())
        if mtype != MSG_HANDSHAKE_ACK:
            raise UepWireError("UEP-E100", f"Unexpected handshake reply {mtype}")
        session_id = cur.read_vstr()
        version = cur.read_vstr()
        _codec = cur.read_u8()
        principal_id = cur.read_vstr()
        sc_len = cur.read_checked_count(1)
        scopes = [cur.read_vstr() for _ in range(sc_len)]
        digest = cur.read_vstr()
        rev = cur.read_varuint()
        credits = cur.read_varuint()
        return {
            "session_id": session_id,
            "version": version,
            "principal_id": principal_id,
            "scopes": scopes,
            "manifest_digest": digest,
            "manifest_revision": rev,
            "credits": credits,
        }

    def discover(
        self,
        session_id: str,
        query: Optional[str] = None,
        known_digest: Optional[str] = None,
        disclosure: int = 1,
        limit: int = 50,
    ) -> Dict[str, Any]:
        corr = self._next_corr()
        body = bytearray()
        write_varuint(body, corr)
        write_vstr(body, session_id)
        write_opt_vstr(body, None)  # namespace
        write_opt_vstr(body, query)
        body.append(0)  # effect None
        write_opt_vstr(body, known_digest)
        body.append(disclosure)
        write_varuint(body, limit)
        body.append(0)  # include_dependencies
        self.sock.sendall(pack_frame(MSG_DISCOVER, bytes(body)))
        mtype, cur = self._recv_frame()
        _ = cur.read_varuint()
        if mtype == MSG_ERROR:
            raise UepWireError(cur.read_vstr(), cur.read_vstr())
        if mtype != MSG_DISCOVER_RESP:
            raise UepWireError("UEP-E100", f"Unexpected discover reply {mtype}")
        digest = cur.read_vstr()
        rev = cur.read_varuint()
        unchanged = cur.read_u8() != 0
        cap_len = cur.read_checked_count(4)
        caps = []
        for _ in range(cap_len):
            cid = cur.read_vstr()
            ver = cur.read_vstr()
            eff = "read" if cur.read_u8() == 0 else "write"
            cdig = cur.read_vstr()
            sig = cur.read_opt_vstr()
            summ = cur.read_opt_vstr()
            dlen = cur.read_checked_count(1)
            deps = [cur.read_vstr() for _ in range(dlen)]
            alen = cur.read_checked_count(1)
            aliases = [cur.read_vstr() for _ in range(alen)]
            req_app = cur.read_u8() != 0
            caps.append(
                {
                    "id": cid,
                    "version": ver,
                    "effect": eff,
                    "digest": cdig,
                    "signature": sig,
                    "summary": summ,
                    "depends_on": deps,
                    "aliases": aliases,
                    "requires_approval": req_app,
                }
            )
        return {
            "manifest_digest": digest,
            "manifest_revision": rev,
            "unchanged": unchanged,
            "capabilities": caps,
        }

    def execute(
        self,
        session_id: str,
        script: str,
        inputs: Optional[Dict[str, Any]] = None,
        stream_chunks: bool = False,
    ) -> Dict[str, Any]:
        corr = self._next_corr()
        body = bytearray()
        write_varuint(body, corr)
        write_vstr(body, f"py_req_{corr}")
        write_vstr(body, session_id)
        write_opt_vstr(body, None)
        write_vstr(body, script)
        inp = inputs or {}
        write_varuint(body, len(inp))
        for k, v in sorted(inp.items()):
            write_vstr(body, k)
            encode_value_v2(body, v)
        body.append(0)  # no budget override
        body.append(0)  # async_mode = false
        body.append(1 if stream_chunks else 0)
        self.sock.sendall(pack_frame(MSG_EXECUTE, bytes(body)))

        chunks = []
        while True:
            mtype, cur = self._recv_frame()
            _ = cur.read_varuint()
            if mtype == MSG_STREAM_CHUNK:
                exec_id = cur.read_vstr()
                seq = cur.read_varuint()
                kind = cur.read_vstr()
                payload = decode_value_v2(cur)
                is_final = cur.read_u8() != 0
                chunks.append({"exec_id": exec_id, "seq": seq, "kind": kind, "payload": payload, "is_final": is_final})
                continue
            if mtype == MSG_ERROR:
                raise UepWireError(cur.read_vstr(), cur.read_vstr())
            if mtype != MSG_EXECUTE_RESP:
                raise UepWireError("UEP-E100", f"Unexpected execute reply {mtype}")
            req_id = cur.read_vstr()
            exec_id = cur.read_vstr()
            status_code = cur.read_u8()
            status = {0: "Accepted", 1: "Completed", 2: "Failed", 3: "Cancelled"}.get(status_code, "Unknown")
            val = decode_value_v2(cur) if cur.read_u8() != 0 else None
            rlen = cur.read_checked_count(4)
            refs = [decode_value_v2(cur) for _ in range(rlen)]
            err = None
            if cur.read_u8() != 0:
                err = {
                    "code": cur.read_vstr(),
                    "message": cur.read_vstr(),
                    "retryable": cur.read_u8() != 0,
                }
            metrics = {
                "ops_executed": cur.read_varuint(),
                "parallel_waves": cur.read_varuint(),
                "max_parallel_width": cur.read_varuint(),
                "elapsed_ms": cur.read_varuint(),
                "bytes_out": cur.read_varuint(),
                "approx_tokens": cur.read_varuint(),
                "idempotent_replay": cur.read_u8() != 0,
            }
            return {
                "request_id": req_id,
                "execution_id": exec_id,
                "status": status,
                "value": val,
                "created_refs": refs,
                "error": err,
                "metrics": metrics,
                "stream_chunks": chunks,
            }

    def drop_ref(self, session_id: str, ref_id: str) -> bool:
        corr = self._next_corr()
        body = bytearray()
        write_varuint(body, corr)
        write_vstr(body, session_id)
        write_vstr(body, ref_id)
        self.sock.sendall(pack_frame(MSG_REF_DROP, bytes(body), compress=False))
        mtype, cur = self._recv_frame()
        _ = cur.read_varuint()
        if mtype == MSG_ERROR:
            raise UepWireError(cur.read_vstr(), cur.read_vstr())
        if mtype != MSG_REF_ACK:
            raise UepWireError("UEP-E100", f"Unexpected ref_drop reply {mtype}")
        _ok = cur.read_u8() != 0
        if cur.read_u8() != 0:
            _ = decode_value_v2(cur)
        return cur.read_u8() != 0

    def close(self) -> None:
        corr = self._next_corr()
        body = bytearray()
        write_varuint(body, corr)
        write_vstr(body, "python_close")
        try:
            self.sock.sendall(pack_frame(MSG_CLOSE, bytes(body), compress=False))
        finally:
            self.sock.close()
