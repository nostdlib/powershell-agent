#!/usr/bin/env python3
"""A loopback stand-in for the panel's agent hub, for tests/test-agent.ps1 (stdlib only).

    python hubpeer.py <port> <workdir> <scenario> <report-file>

It accepts the agent's WebSocket upgrades (plain ws://), checks the identity headers,
sends commands the way the panel builds them ([opcode][corrId u32le][payload]) and checks
the replies ([status u32][corrId u32][body]). What it saw lands in the report file as JSON
with an "errors" list - empty means the scenario passed. A "<report-file>.ready" file
appears once the listener is up and holds the port number: pass 0 as the port and the
operating system picks a free one (a fixed one can be reserved or taken on any given
machine).

Scenarios:
  commands   the command battery (list - whole, page by page, CLOSE, malformed - / read /
             hash / shell / unknown opcode), then the server closes the socket TWICE: the
             agent must re-dial exactly once (same session id) - the listing the first
             session left open must be gone - and, after the second close, end on its own
  exit        one Exit command: the agent must acknowledge and the process must end
  refuse      answer the upgrade with a bare 404: the agent must give up at once
  handover    one UpgradeNative (0x0C) whose image is two bytes, jmp to itself: the agent must
             answer status 0 and hand its thread to it - the next command gets no answer
             (the caller ends the agent process; it never comes back on its own)

Listings go out the way the panel sends them (its AgentWire.BuildListCommand): the path,
then its block - OPEN [1][maxEntries u32], NEXT [2][cursor u64], CLOSE [3][cursor u64].
"""
import base64
import hashlib
import json
import os
import socket
import struct
import sys
import time

BIG_SIZE = 3 * 1024 * 1024 + 777
MARK = 'hub-echo-' + 'x' * 40
WIDE_COUNT = 3000      # files in the directory the battery lists page by page


def big_file_bytes():
    # deterministic without a 3 MiB bytearray in the source
    blk = bytes((i * 31 + 7) % 256 for i in range(4096))
    out = bytearray()
    while len(out) < BIG_SIZE:
        out += blk
    return bytes(out[:BIG_SIZE])


def recv_exact(conn, n):
    out = b''
    while len(out) < n:
        chunk = conn.recv(n - len(out))
        if not chunk:
            raise EOFError('peer closed')
        out += chunk
    return out


def read_frame(conn):
    """One (masked or not) frame → (fin, opcode, payload)."""
    h = recv_exact(conn, 2)
    b1, b2 = h[0], h[1]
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


def handshake(conn):
    """The opening handshake → the request headers; answers 101."""
    req = b''
    while b'\r\n\r\n' not in req and len(req) < 16384:
        req += recv_exact(conn, 1)
    lines = req.decode('iso-8859-1').split('\r\n')
    headers = {}
    for ln in lines[1:]:
        if ':' in ln:
            k, v = ln.split(':', 1)
            headers[k.strip().lower()] = v.strip()
    accept = base64.b64encode(hashlib.sha1((headers.get('sec-websocket-key', '') +
                                            '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
    conn.sendall(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                  'Sec-WebSocket-Accept: %s\r\n\r\n' % accept).encode())
    return lines[0], headers


def u16le(s):
    return s.encode('utf-16le') + b'\0\0'


def cmd(opcode, corr, payload=b''):
    return bytes([opcode]) + struct.pack('<I', corr) + payload


def list_cmd(path, cursor=0, max_entries=32768):
    """A ListDirectory payload: the path (slashes as the panel sends them), then OPEN or NEXT."""
    p = u16le(path.replace('\\', '/'))
    if cursor == 0:
        return p + b'\x01' + struct.pack('<I', max_entries)
    return p + b'\x02' + struct.pack('<Q', cursor)


def list_close(path, cursor):
    """A ListDirectory payload that releases a listing: the path, then CLOSE."""
    return u16le(path.replace('\\', '/')) + b'\x03' + struct.pack('<Q', cursor)


def cause_of(body):
    """The cause word of a [status != 0][cause u32] reply body (0 when there is none)."""
    return struct.unpack('<I', body[:4])[0] if len(body) >= 4 else 0


def read_message(conn):
    """Frames until a whole data message → (opcode, payload), or None after a Close."""
    parts = []
    while True:
        fin, op, data = read_frame(conn)
        if op == 8:
            return None
        if op == 9:
            send_frame(conn, 10, data)
            continue
        if op == 10:
            continue
        parts.append(data)
        if fin:
            return (op, b''.join(parts))


class Hub(object):
    def __init__(self, errors, conn, t0):
        self.errors = errors
        self.conn = conn
        self.corr = 1000
        self.t0 = t0
        self.log = []

    def check(self, cond, what):
        self.log.append(('ok  ' if cond else 'FAIL') + ' ' + what)
        if not cond:
            self.errors.append(what)

    def call(self, opcode, payload=b''):
        """One command → (status, body, echoed corr) - None when the agent went away."""
        self.corr += 1
        send_frame(self.conn, 2, cmd(opcode, self.corr, payload))
        m = read_message(self.conn)
        if m is None:
            return None
        if len(m[1]) < 8:
            self.errors.append('reply shorter than [status][corrId] for opcode 0x%02x' % opcode)
            return (-1, b'', 0)
        status, corr = struct.unpack('<II', m[1][:8])
        if corr != self.corr:
            self.errors.append('reply for opcode 0x%02x echoed corrId %d, expected %d' % (opcode, corr, self.corr))
        if m[0] != 2:
            self.errors.append('reply came on opcode %d (expected binary)' % m[0])
        return (status, m[1][8:], corr)

    def listing(self, path, cursor=0, max_entries=32768):
        """One ListDirectory, parsed the way the panel reads it.

        kind 'whole' (format word 3: entries), 'page' (format word 4: entries, cursor,
        more) or 'refused' (status, cause); None when the agent went away.
        """
        r = self.call(5, list_cmd(path, cursor, max_entries))
        if r is None:
            return None
        status, body = r[0], r[1]
        if status != 0:
            return dict(kind='refused', status=status, cause=cause_of(body))
        fmt = struct.unpack('<I', body[4:8])[0]
        if fmt == 4:
            cursor, flags = struct.unpack('<QI', body[8:20])
            return dict(kind='page', entries=parse_entries(body, 20), cursor=cursor, more=bool(flags & 1))
        if fmt != 3:
            raise ValueError('format word %d' % fmt)
        return dict(kind='whole', entries=parse_entries(body, 8))


def make_work(workdir):
    """The files the battery reads: directories and a big file with known bytes."""
    alpha = os.path.join(workdir, 'dir alpha')
    sub = os.path.join(alpha, 'sub')
    os.makedirs(sub)
    with open(os.path.join(alpha, 'a.txt'), 'wb') as f:
        f.write(b'alpha file contents\n')
    with open(os.path.join(sub, 'nested.bin'), 'wb') as f:
        f.write(bytes(range(256)))
    big = os.path.join(workdir, 'big.bin')
    data = big_file_bytes()
    with open(big, 'wb') as f:
        f.write(data)
    # nine files (four to a page makes three pages) and a wide directory
    paged = os.path.join(workdir, 'paged')
    os.makedirs(paged)
    for i in range(9):
        with open(os.path.join(paged, 'f%d.txt' % i), 'wb') as f:
            f.write(b'p')
    wide = os.path.join(workdir, 'wide')
    os.makedirs(wide)
    for i in range(WIDE_COUNT):
        with open(os.path.join(wide, 'f%05d.txt' % i), 'wb') as f:
            f.write(b'w')
    return alpha, big, data, paged, wide


def parse_entries(body, o):
    """The panel's DirEntry.ParseEntries, transliterated: entries from offset o."""
    count = struct.unpack('<I', body[:4])[0]
    out = []
    for _ in range(count):
        attrs = body[o]
        o += 1
        size = 0
        shift = 0
        while True:
            b = body[o]
            o += 1
            size |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        ct, mt = struct.unpack('<II', body[o:o + 8])
        o += 8
        serial = 0
        if attrs & 2:
            serial = struct.unpack('<I', body[o:o + 4])[0]
            o += 4
        nl = struct.unpack('<H', body[o:o + 2])[0]
        o += 2
        name = body[o:o + nl]
        o += nl
        out.append(dict(name=name, dir=bool(attrs & 1), drive=bool(attrs & 2), hidden=bool(attrs & 4),
                        system=bool(attrs & 8), readonly=bool(attrs & 16), type=(attrs >> 5) & 7,
                        size=size, ctime=ct, mtime=mt, serial=serial))
    if o != len(body):
        raise ValueError('trailing bytes after %d entries' % count)
    return out


def refused(r, cause):
    """A [status 1][cause] answer."""
    return r is not None and r[0] == 1 and cause_of(r[1]) == cause


def battery(hub, workdir, res):
    alpha, big, data, paged, wide = make_work(workdir)
    # ── roots (an OPEN: the empty path is the roots) ──
    r = hub.call(5, list_cmd(''))
    hub.check(r is not None and r[0] == 0, 'ListDirectory of the roots: status 0')
    if r and r[0] == 0:
        roots = parse_entries(r[1], 8)
        hub.check(struct.unpack('<I', r[1][4:8])[0] == 3, 'the roots answer as the whole listing (format word 3)')
        names = [e['name'].decode('utf-8', 'replace') for e in roots]
        hub.check(all(e['drive'] and e['dir'] for e in roots), 'every root entry is a drive and a directory')
        hub.check(any(n.lower().startswith('c:') for n in names), 'the roots include C: (%s)' % ', '.join(names))
        c = [e for e in roots if e['name'].decode('utf-8', 'replace').lower().startswith('c:')][0]
        hub.check(c['type'] == 3 and c['serial'] != 0, 'C: is a fixed drive with a volume serial')
    # ── a directory (the panel sends forward slashes and a NUL-terminated UTF-16 path) ──
    r = hub.call(5, list_cmd(alpha))
    hub.check(r is not None and r[0] == 0, 'ListDirectory of a directory: status 0')
    if r and r[0] == 0:
        ents = parse_entries(r[1], 8)
        hub.check(struct.unpack('<I', r[1][4:8])[0] == 3, 'a directory that fits one page answers as the whole listing - nothing streams')
        names = sorted(e['name'].decode('utf-8') for e in ents)
        hub.check(names == ['a.txt', 'sub'], 'the listing names a.txt and sub (%s)' % names)
        a = [e for e in ents if e['name'] == b'a.txt'][0]
        hub.check(a['size'] == 20 and not a['dir'], 'a.txt: a 20-byte file')
        hub.check([e for e in ents if e['name'] == b'sub'][0]['dir'], 'sub: a directory')
    r = hub.call(5, list_cmd('Z:/no/such/dir'))
    hub.check(r is not None and r[0] == 1 and cause_of(r[1]) == 68,
              'ListDirectory of a missing path: status 1, cause 68 (path not found)')
    # ── pages: nine files, four to a page ──
    p1 = hub.listing(paged, 0, 4)
    hub.check(p1 is not None and p1['kind'] == 'page' and len(p1['entries']) == 4 and p1['more'] and p1['cursor'] != 0,
              'an OPEN of nine files at four a page: a page of four entries, its cursor, more to follow')
    if p1 and p1['kind'] == 'page':
        cursor = p1['cursor']
        p2 = hub.listing(paged, cursor)
        hub.check(p2 is not None and p2['kind'] == 'page' and len(p2['entries']) == 4 and p2['more'] and p2['cursor'] == cursor,
                  'NEXT answers the second page under the same cursor')
        p3 = hub.listing(paged, cursor)
        hub.check(p3 is not None and p3['kind'] == 'page' and len(p3['entries']) == 1 and not p3['more'],
                  'the third page holds the last entry and says the directory ended')
        whole = hub.listing(paged)
        walked = [e['name'] for page in (p1, p2, p3) if page and 'entries' in page for e in page['entries']]
        hub.check(whole is not None and whole['kind'] == 'whole' and [e['name'] for e in whole['entries']] == walked,
                  'the pages, in order, are the whole listing')
        hub.check(refused(hub.call(5, list_cmd(paged, cursor)), 66),
                  'a NEXT after the last page: status 1, cause 66 (the listing closed with it)')
    hub.check(refused(hub.call(5, list_cmd(paged, 0xDEADBEEFCAFEBABE)), 66),
              'a NEXT for a cursor that was never issued: status 1, cause 66')
    # ── CLOSE ──
    r = hub.call(5, list_cmd(alpha, 0, 1))
    hub.check(r is not None and r[0] == 0, 'an OPEN the panel will leave before the end: status 0')
    if r and r[0] == 0:
        cursor_a = struct.unpack('<Q', r[1][8:16])[0]
        before = hub.corr
        r = hub.call(5, list_close(alpha, cursor_a))
        hub.check(r is not None and r[0] == 0 and r[2] == before + 1 and r[1] == b'',
                  'CLOSE answers [status 0][corrId] and nothing else (the bare status word)')
        hub.check(refused(hub.call(5, list_cmd(alpha, cursor_a)), 66), 'a NEXT for the closed listing: status 1, cause 66')
        r = hub.call(5, list_close(alpha, cursor_a))
        hub.check(r is not None and r[0] == 0, 'a CLOSE for a listing already closed is acknowledged')
    # ── malformed requests ──
    for what, payload in (('without a block', u16le(alpha)),
                          ('an OPEN block a byte short', u16le(alpha) + b'\x01\x00\x00\x00'),
                          ('an unknown block tag', u16le(alpha) + b'\x09\x00\x00\x00\x00')):
        hub.check(refused(hub.call(5, payload), 66),
                  'a listing request %s: status 1, cause 66 (malformed command)' % what)
    # ── a wide directory: the pages the agent cuts itself ──
    t = time.time()
    counts = []
    cursor, more = 0, True
    clean = True
    while more and len(counts) < 64:
        w = hub.listing(wide, cursor, 1024)
        if w is None or w['kind'] not in ('page', 'whole'):
            clean = False
            break
        counts.append(len(w['entries']))
        more = w['kind'] == 'page' and w['more']
        cursor = w.get('cursor', 0)
    took = time.time() - t
    total = sum(counts)
    hub.check(clean and total == WIDE_COUNT and all(0 < c <= 1024 for c in counts),
              '%d files reach the panel in %d page(s) of at most 1024 (%s) in %.1f s - about %d entries/s'
              % (WIDE_COUNT, len(counts), '+'.join(str(c) for c in counts) or 'nothing', took,
                 int(total / took) if took > 0 else 0))
    # one listing stays open: the session is about to be dropped under it
    r = hub.call(5, list_cmd(paged, 0, 1))
    if r and r[0] == 0:
        res['open_cursor'] = struct.unpack('<Q', r[1][8:16])[0]
        res['open_path'] = paged
    hub.check(r is not None and r[0] == 0 and 'open_cursor' in res, 'a listing is left open for the dropped session')
    # ── read ──
    r = hub.call(6, struct.pack('<QQ', 4096, 1000) + u16le(big.replace('\\', '/')))
    hub.check(r is not None and r[0] == 0, 'ReadFile: status 0')
    if r and r[0] == 0:
        n = struct.unpack('<Q', r[1][:8])[0]
        hub.check(n == 4096 and r[1][8:] == data[1000:1000 + 4096], 'ReadFile returns the 4096 bytes at offset 1000')
    r = hub.call(6, struct.pack('<QQ', 16 * 1024 * 1024, 0) + u16le(big.replace('\\', '/')))
    if r and r[0] == 0:
        n = struct.unpack('<Q', r[1][:8])[0]
        hub.check(n == BIG_SIZE and r[1][8:] == data, 'a whole-file read above the 16 MiB cap is capped by EOF here and byte-identical')
    else:
        hub.check(False, 'ReadFile of the whole big file: status 0')
    r = hub.call(6, struct.pack('<QQ', 100, 10 ** 9) + u16le(big.replace('\\', '/')))
    hub.check(r is not None and r[0] == 0 and struct.unpack('<Q', r[1][:8])[0] == 0, 'ReadFile from beyond the end: 0 bytes')
    # ── hash ──
    t = time.time()
    r = hub.call(7, struct.pack('<QQ', 0, 0) + u16le(big.replace('\\', '/')))
    hub.check(r is not None and r[0] == 0 and r[1][:32] == hashlib.sha256(data).digest(),
              'HashFile is the whole-file SHA-256 (%d bytes)' % BIG_SIZE)
    if r and r[0] == 0:
        hub.log[-1] += ' in %.2f s' % (time.time() - t)
    # ── shell ──
    r = hub.call(1)
    hub.check(r is not None and r[0] == 0 and len(r[1]) == 8, 'OpenShell: status 0 and an 8-byte id')
    if r and r[0] == 0:
        sid = r[1][:8]
        r = hub.call(2, sid + MARK.encode() + b'\r\n\0')
        hub.check(r is not None and r[0] == 0, 'WriteShell: status 0')
        got = ''
        deadline = time.time() + 60
        while time.time() < deadline:
            r = hub.call(3, sid)
            if r is None or r[0] != 0:
                break
            got += r[1].decode('utf-8', 'replace')
            if got.count(MARK) >= 2:      # the console echoes the command, then its output
                break
            time.sleep(0.3)
        hub.check(got.count(MARK) >= 2, 'ReadShell brings back the echoed command and its output')
        hub.check('Microsoft Windows [Version' in got, 'the hidden console prints its banner')
        hub.check('Not enough memory' not in got, 'and no console error line')
        hub.check(not [c for c in got if ord(c) == 0], 'no NUL bytes in the output')
        r = hub.call(4, sid)
        hub.check(r is not None and r[0] == 0, 'CloseShell: status 0')
        r = hub.call(3, sid)
        hub.check(r is not None and r[0] == 1, 'ReadShell on the closed id: status 1')
    r = hub.call(0x63)
    hub.check(r is not None and r[0] == 2, 'an unknown opcode answers status 2')


def main():
    port, workdir, scenario, report = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
    os.makedirs(workdir)
    errors = []
    res = {'scenario': scenario, 'errors': errors, 'connections': 0, 'log': []}

    def finish():
        with open(report, 'w') as f:
            json.dump(res, f, indent=1)
        sys.exit(0)

    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(('127.0.0.1', port))
    ls.listen(8)
    ls.settimeout(240)
    port = ls.getsockname()[1]                     # the caller may ask for 0 = any free port
    with open(report + '.ready', 'w') as f:
        f.write(str(port))
    t_listen = time.time()
    try:
        if scenario == 'refuse':
            conn, _ = ls.accept()
            req = b''
            while b'\r\n\r\n' not in req and len(req) < 16384:
                req += recv_exact(conn, 1)
            res['connections'] = 1
            conn.sendall(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n')
            conn.close()
            # one more accept inside a short window: a re-dial here would be wrong
            ls.settimeout(25)
            try:
                conn2, _ = ls.accept()
                res['connections'] = 2
                errors.append('the agent dialed again after a refused upgrade (the first dial must be final)')
                conn2.close()
            except socket.timeout:
                pass
            res['seconds'] = round(time.time() - t_listen, 1)
            finish()

        while True:
            conn, _ = ls.accept()
            res['connections'] += 1
            conn.settimeout(240)
            first, headers = handshake(conn)
            res.setdefault('requests', []).append(first)
            res.setdefault('identity', []).append(headers)
            if first.split(' ')[0] != 'GET' or 'websocket' not in headers.get('upgrade', '').lower():
                errors.append('not a WebSocket upgrade: %r' % first)
                conn.close()
                continue
            if 'sec-websocket-key' not in headers or headers.get('sec-websocket-version') != '13':
                errors.append('the upgrade lacks Sec-WebSocket-Key / Version 13')
            need = {'x-api-version': '1', 'x-platform': 'Windows', 'x-client-id': '3',
                    'x-client-features': '1b00000000000000'}
            for k, v in need.items():
                if headers.get(k) != v:
                    errors.append('header %s is %r, expected %r' % (k, headers.get(k), v))
            for k in ('x-device-id', 'x-session-id', 'x-os-version', 'x-app-arch', 'x-device-arch'):
                if not headers.get(k):
                    errors.append('header %s is missing' % k)
            for k in ('x-device-id', 'x-session-id'):
                v = headers.get(k, '')
                if len(v) != 36 or v != v.lower() or v.count('-') != 4:
                    errors.append('header %s is not a lowercase dashed GUID: %r' % (k, v))
            for k, v in headers.items():
                if k.startswith('x-') and any(ord(c) < 32 or ord(c) > 126 for c in v):
                    errors.append('header %s carries a non-ASCII byte' % k)
            if res['connections'] == 1:
                res['seconds_to_connect'] = round(time.time() - t_listen, 1)
                hub = Hub(errors, conn, time.time())
                hub.t_last = time.time()
                if scenario == 'handover':
                    # The image is two bytes, jmp to itself (EB FE): the thread that enters it
                    # never comes back. A live agent answers the unknown opcode at once; the
                    # agent must stage the image, answer status 0, call its entry, and from
                    # then on answer nothing. An agent that still answers staged the image and
                    # never called it.
                    hub = Hub(errors, conn, time.time())
                    r = hub.call(0x63)
                    hub.check(r is not None and r[0] == 2, 'before the upgrade the agent answers a command at once (status 2)')
                    t = time.time()
                    r = hub.call(0x0C, struct.pack('<I', 2) + b'\xEB\xFE')
                    hub.check(r is not None and r[0] == 0, 'UpgradeNative: status 0 (the image is staged), %.1f s' % (time.time() - t))
                    t = time.time()
                    conn.settimeout(5)
                    hub.corr += 1
                    send_frame(conn, 2, cmd(0x63, hub.corr))
                    try:
                        m = read_message(conn)
                        if m is None:
                            errors.append('the agent closed the socket after its UpgradeNative reply instead of running the staged image')
                        else:
                            st = struct.unpack('<I', m[1][:4])[0] if len(m[1]) >= 4 else -1
                            errors.append('the agent answered a command %.1f s after its UpgradeNative reply (status %d): the staged image was never called' % (time.time() - t, st))
                    except socket.timeout:
                        res['log'].append('ok   no answer within 5 s after the UpgradeNative reply: the thread belongs to the staged image')
                    except (EOFError, OSError) as e:
                        errors.append('the agent went away after its UpgradeNative reply (%s): the staged image did not get to run' % type(e).__name__)
                    res['handover'] = True
                    conn.close()
                    finish()
                if scenario == 'commands':
                    battery(hub, workdir, res)
                    res['log'] = hub.log
                    # the server closes: the agent must come back exactly once
                    send_frame(conn, 8, struct.pack('>H', 1000))
                    try:
                        conn.settimeout(20)
                        m = read_message(conn)          # the echoed Close
                    except Exception:
                        m = 'no close echo'
                        errors.append('no Close frame echoed back')
                    conn.close()
                    res['closed_at'] = time.time()
                    continue
                if scenario == 'exit':
                    t = time.time()
                    send_frame(conn, 2, cmd(10, 4242))
                    m = read_message(conn)
                    if m is None:
                        errors.append('Exit: the agent closed without acknowledging')
                    elif len(m[1]) < 8 or struct.unpack('<II', m[1][:8]) != (0, 4242):
                        errors.append('Exit: the reply is not [status 0][corrId 4242]: %r' % m[1][:16])
                    else:
                        res['log'].append('ok   Exit acknowledged with status 0 and the echoed id')
                    # the socket must go away by itself: the process ends
                    try:
                        conn.settimeout(30)
                        while True:
                            if not conn.recv(4096):
                                break
                        res['log'].append('ok   the agent closed the socket after Exit (%.1f s)' % (time.time() - t))
                    except socket.timeout:
                        errors.append('the socket stayed open after Exit')
                    conn.close()
                    finish()
                conn.close()
                finish()
            elif res['connections'] == 2:
                ids = res['identity']
                if ids[0].get('x-session-id') != ids[1].get('x-session-id'):
                    errors.append('the re-dial changed the session id')
                if ids[0].get('x-device-id') != ids[1].get('x-device-id'):
                    errors.append('the re-dial changed the device id')
                res['redial_after_s'] = round(time.time() - res.get('closed_at', time.time()), 1)
                hub = Hub(errors, conn, time.time())
                r = hub.call(5, list_cmd(''))
                hub.check(r is not None and r[0] == 0, 'the re-dialed session answers commands')
                if res.get('open_cursor'):
                    # the listing the dropped session left open died with it (the panel
                    # restarts a listing after a reconnect, it never resumes one)
                    r = hub.call(5, list_cmd(res['open_path'], res['open_cursor']))
                    hub.check(refused(r, 66), 'the listing the dropped session left open died with it: its cursor answers status 1, cause 66')
                res['log'] += hub.log
                send_frame(conn, 8, struct.pack('>H', 1000))
                try:
                    m = read_message(conn)
                except Exception:
                    m = None
                conn.close()
                # a third dial would break the "exactly one re-dial" contract
                ls.settimeout(40)
                try:
                    conn3, _ = ls.accept()
                    res['connections'] = 3
                    errors.append('the agent dialed a third time (it must end after the one re-dial)')
                    conn3.close()
                except socket.timeout:
                    res['log'].append('ok   no third dial within 40 s')
                finish()
            else:
                conn.close()
    except socket.timeout:
        if scenario == 'commands' and res['connections'] == 1:
            errors.append('the agent never re-dialed after the server closed the socket')
        elif res['connections'] == 0:
            errors.append('the agent never connected')
        finish()
    except Exception as e:                   # noqa: BLE001 - reported to the caller
        errors.append('%s: %s' % (type(e).__name__, e))
        finish()


if __name__ == '__main__':
    main()
