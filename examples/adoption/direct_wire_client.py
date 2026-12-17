#!/usr/bin/env python3
"""Direct Raw Wire-Protocol UEP Implementation (~85 lines, ZERO UEP SDK/Client imports).

Demonstrates implementing UEP Wire v0.2 (`UEP\\x02`, LEB128 varints, `Handshake` 0x01,
`Execute` 0x07, `Ping` 0x13) directly over TCP sockets from published wire spec alone.
"""

import hashlib, hmac, socket, struct, sys, time


def varuint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def vstr(s: str) -> bytes:
    raw = s.encode("utf-8")
    return varuint(len(raw)) + raw


def r_varuint(buf: bytes, pos: int) -> tuple[int, int]:
    res = shift = 0
    while True:
        b = buf[pos]; pos += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            return res, pos
        shift += 7


def r_vstr(buf: bytes, pos: int) -> tuple[str, int]:
    ln, pos = r_varuint(buf, pos)
    return buf[pos:pos + ln].decode("utf-8"), pos + ln


def frame(mtype: int, body: bytes) -> bytes:
    return b"UEP\x02" + bytes([0, mtype]) + struct.pack(">I", len(body)) + body


def exchange(sock: socket.socket, mtype: int, body: bytes) -> tuple[int, bytes]:
    sock.sendall(frame(mtype, body))
    hdr = bytearray()
    while len(hdr) < 10:
        hdr.extend(sock.recv(10 - len(hdr)))
    assert hdr[:4] == b"UEP\x02"
    ln = struct.unpack(">I", hdr[6:10])[0]
    pay = bytearray()
    while len(pay) < ln:
        pay.extend(sock.recv(ln - len(pay)))
    return hdr[5], bytes(pay)


def main() -> None:
    host, port_s = sys.argv[1].split(":")
    tok = "tok_admin"

    with socket.create_connection((host, int(port_s)), timeout=5) as s:
        # 1. Raw Ping (0x13) -> Pong (0x14)
        mt, p = exchange(s, 0x13, varuint(1) + varuint(99))
        assert mt == 0x14, f"Expected Pong, got 0x{mt:02x}"
        _, pos = r_varuint(p, 0)
        nonce, _ = r_varuint(p, pos)
        assert nonce == 99

        # 2. Raw Handshake (0x01) -> HandshakeAck (0x02) (UbfV2=2, credits=64, session_id=None)
        hs_body = varuint(2) + vstr("raw-wire-cli") + varuint(1) + vstr("0.1") + vstr(tok) + bytes([2]) + varuint(64) + bytes([0])
        mt, p = exchange(s, 0x01, hs_body)
        assert mt == 0x02, f"Expected HandshakeAck, got 0x{mt:02x}"
        _, pos = r_varuint(p, 0)
        sid, _ = r_vstr(p, pos)

        # 3. Raw Execute (0x07) -> ExecuteResponse (0x08) (no idempotency/inputs/budget/async/stream)
        ex_body = varuint(3) + vstr("r1") + vstr(sid) + bytes([0]) + vstr("return 40 + 2") + varuint(0) + bytes([0, 0, 0])
        mt, p = exchange(s, 0x07, ex_body)
        assert mt == 0x08, f"Expected ExecuteResp, got 0x{mt:02x}"
        print(f"@raw-wire PASS session={sid} reply_msg=0x{mt:02x} payload_bytes={len(p)}")


if __name__ == "__main__":
    main()
