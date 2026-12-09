#!/usr/bin/env python3
"""A loopback WebSocket peer for tests/test-net.ps1 (stdlib only).

Accepts ONE connection, plays the server's side of a fixed conversation with the agent's
WebSocket client, and writes what it saw as JSON:

    python wspeer.py <port> <result-file>

The conversation:
  1. the opening handshake - the path, the HTTP version and the headers are recorded and
     Sec-WebSocket-Accept is computed the RFC 6455 way
  2. reads the client's first binary message (must be "hello")
  3. answers with a FRAGMENTED message: he | ll | o! (binary, continuation, continuation)
  4. sends a Ping ("ping!") in the middle of traffic, then a 70,000-byte binary message
     (byte i = (i * 7 + 3) % 251)
  5. expects a Pong carrying "ping!" and the 70,000-byte message echoed back
  6. sends Close(1000) and expects the echo

A "<result-file>.ready" file appears once the listener is up and holds the port number:
pass 0 as the port and the operating system picks a free one (a fixed one can be reserved
or taken on any given machine).
"""
import base64
import hashlib
import json
import socket
import struct
import sys

BIG = 70000


def big_message():
    return bytes((i * 7 + 3) % 251 for i in range(BIG))


def read_frame(conn):
    """One frame → (fin, opcode, payload)."""
    h = recv_exact(conn, 2)
    b1, b2 = h[0], h[1]
    assert not (b1 & 0x70), 'RSV bits set'
    ln = b2 & 0x7F
    if ln == 126:
        ln = struct.unpack('>H', recv_exact(conn, 2))[0]
    elif ln == 127:
        ln = struct.unpack('>Q', recv_exact(conn, 8))[0]
    mask = recv_exact(conn, 4) if (b2 & 0x80) else None
    data = bytearray(recv_exact(conn, ln))
    if mask:
        for i in range(ln):
            data[i] ^= mask[i & 3]
    return (bool(b1 & 0x80), b1 & 0x0F, bytes(data))


def recv_exact(conn, n):
    out = b''
    while len(out) < n:
        chunk = conn.recv(n - len(out))
        if not chunk:
            raise EOFError('peer closed')
        out += chunk
    return out


def send_frame(conn, opcode, payload, fin=True):
    b1 = (0x80 if fin else 0) | opcode
    n = len(payload)
    hdr = bytes([b1])
    if n <= 125:
        hdr += bytes([n])
    elif n <= 0xFFFF:
        hdr += bytes([126]) + struct.pack('>H', n)
    else:
        hdr += bytes([127]) + struct.pack('>Q', n)
    conn.sendall(hdr + payload)


def main():
    port, result = int(sys.argv[1]), sys.argv[2]
    res = {'errors': []}

    def fail(msg):
        res['errors'].append(msg)

    def finish():
        with open(result, 'w') as f:
            json.dump(res, f, indent=1)
        sys.exit(0)

    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(('127.0.0.1', port))
    ls.listen(1)
    ls.settimeout(60)
    port = ls.getsockname()[1]                     # the caller may ask for 0 = any free port
    with open(result + '.ready', 'w') as f:
        f.write(str(port))
    try:
        conn, _ = ls.accept()
        conn.settimeout(120)
    except Exception as e:                       # noqa: BLE001 - reported to the caller
        fail('accept: %s' % (e,))
        finish()
    try:
        # ── opening handshake ──
        req = b''
        while b'\r\n\r\n' not in req and len(req) < 16384:
            req += recv_exact(conn, 1)
        head = req.decode('iso-8859-1')
        lines = head.split('\r\n')
        method, path, version = lines[0].split(' ')
        headers = {}
        for ln in lines[1:]:
            if ':' in ln:
                k, v = ln.split(':', 1)
                headers[k.strip().lower()] = v.strip()
        res['method'] = method
        res['path'] = path
        res['version'] = version
        res['device'] = headers.get('x-device-id')
        res['host'] = headers.get('host')
        res['origin'] = headers.get('origin')
        if method != 'GET':
            fail('method %s' % method)
        if version not in ('HTTP/1.1',):
            fail('version %s' % version)
        if 'websocket' not in headers.get('upgrade', '').lower():
            fail('upgrade %r' % headers.get('upgrade'))
        if 'upgrade' not in headers.get('connection', '').lower():
            fail('connection %r' % headers.get('connection'))
        if headers.get('sec-websocket-version') != '13':
            fail('version header %r' % headers.get('sec-websocket-version'))
        key = headers.get('sec-websocket-key', '')
        accept = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
        conn.sendall(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                      'Sec-WebSocket-Accept: %s\r\n\r\n' % accept).encode())

        # ── the client's masked "hello" ──
        fin, op, data = read_frame(conn)
        assert fin and op == 2, 'first frame fin=%s opcode=%s' % (fin, op)
        res['m1'] = data.decode()
        if res['m1'] != 'hello':
            fail('m1 %r' % res['m1'])

        # ── a fragmented reply, a ping, a big message ──
        send_frame(conn, 2, b'he', fin=False)
        send_frame(conn, 0, b'll', fin=False)
        send_frame(conn, 0, b'o!', fin=True)
        send_frame(conn, 9, b'ping!')
        big = big_message()
        send_frame(conn, 2, big)

        # ── a Pong, then the echo ──
        fin, op, data = read_frame(conn)
        res['pong'] = '%s:%s' % (op, data.decode('iso-8859-1'))
        if not (op == 10 and data == b'ping!'):
            fail('expected the pong, got opcode %s %r' % (op, data[:20]))
        echo = b''
        while True:
            fin, op, data = read_frame(conn)
            assert op in (2, 0), 'expected data, got opcode %s' % op
            echo += data
            if fin:
                break
        res['m2len'] = len(echo)
        res['m2same'] = (echo == big)
        if echo != big:
            fail('echo differs (%d bytes)' % len(echo))

        # ── Close in, Close out ──
        send_frame(conn, 8, struct.pack('>H', 1000))
        fin, op, data = read_frame(conn)
        res['close'] = '%s:%s' % (op, data.hex())
        if op != 8:
            fail('expected the Close echo, got opcode %s' % op)
    except Exception as e:                       # noqa: BLE001 - reported to the caller
        fail('%s: %s' % (type(e).__name__, e))
    finally:
        try:
            conn.close()
        except Exception:                        # noqa: BLE001
            pass
        ls.close()
        finish()


if __name__ == '__main__':
    main()
