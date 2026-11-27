import asyncio
import hashlib
import os
import socket
import struct
import time

import oqs


PAYLOAD = 1193
COOKIE_SECRET = b"turbodns-cookie-secret"

TC_MARKER = b"TC"


class HandshakeRefused(Exception):
    pass


Q_STANDARD, R_TRUNCATED = 1, 2
Q_ARRF_FIRST, R_ARRF_FIRST = 3, 4
Q_ARRF_FRAG, R_ARRF_FRAG = 5, 6
Q_QBF, R_QBF = 7, 8
Q_TURBO, R_TURBO = 9, 10
Q_FULL, R_FULL = 11, 12


def frame(kind, *fields):
    out = bytes([kind])
    for f in fields:
        out += struct.pack(">I", len(f)) + f
    return out


def unframe(blob):
    kind, at, fields = blob[0], 1, []
    while at < len(blob):
        (n,) = struct.unpack(">I", blob[at:at + 4])
        at += 4
        fields.append(blob[at:at + n])
        at += n
    return kind, fields


def cookie_for(addr):
    host = addr[0] if isinstance(addr, tuple) else addr
    return hashlib.sha256(COOKIE_SECRET + str(host).encode()).digest()[:8]


ARRF_HEADER = 19


QBF_QUERY_LABEL = 12
QBF_HEADER = 12

TURBO_COOKIE = 8


def fragment_count(total, header, size=PAYLOAD):
    usable = size - header
    return (total + usable - 1) // usable


def split(blob, header, size=PAYLOAD):
    usable = size - header
    return [blob[i:i + usable] for i in range(0, len(blob), usable)] or [b""]


class BaselineServer(asyncio.DatagramProtocol):
    def __init__(self, objects):
        self.objects = objects
        self.transport = None
        self.bytes_out = 0
        self.datagrams_out = 0
    def connection_made(self, transport):
        self.transport = transport
    def send(self, data, addr):
        self.bytes_out += len(data)
        self.datagrams_out += 1
        self.transport.sendto(data, addr)

    def blob(self, fields):
        return self.objects[fields[0]]
    def datagram_received(self, data, addr):
        kind, fields = unframe(data)
        if kind == Q_STANDARD:
            self.send(frame(R_TRUNCATED, b""), addr)
        elif kind == Q_ARRF_FIRST:
            blob = self.blob(fields)
            frags = split(blob, ARRF_HEADER)
            head = struct.pack(">IH", len(blob), len(frags))
            self.send(frame(R_ARRF_FIRST, head + frags[0]), addr)
        elif kind == Q_ARRF_FRAG:
            frags = split(self.blob(fields), ARRF_HEADER)
            (idx,) = struct.unpack(">H", fields[1])
            if idx < len(frags):
                self.send(frame(R_ARRF_FRAG,
                                struct.pack(">H", idx) + frags[idx]), addr)
        elif kind == Q_QBF:
            frags = split(self.blob(fields), QBF_HEADER)
            (idx,) = struct.unpack(">H", fields[1])
            if idx < len(frags):
                self.send(frame(R_QBF,
                                struct.pack(">H", idx) + frags[idx]), addr)

        elif kind == Q_TURBO:
            if len(fields) > 1 and fields[1] == cookie_for(addr):
                self.send(frame(R_TURBO, TC_MARKER), addr)
            else:
                self.send(frame(R_TURBO, cookie_for(addr)), addr)


async def serve_stream(record, reader, writer):
    try:
        await reader.readexactly(1)
        writer.write(struct.pack(">I", len(record.blob)) + record.blob)
        await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


class Client(asyncio.DatagramProtocol):
    def __init__(self):
        self.transport = None
        self.inbox = asyncio.Queue()
        self.bytes_up = 0
        self.bytes_down = 0
        self.stream_up = 0
        self.stream_down = 0
        self.up = 0
        self.down = 0

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.bytes_down += len(data)
        self.down += 1
        self.inbox.put_nowait(data)
    def send(self, data, addr):
        self.bytes_up += len(data)
        self.up += 1
        self.transport.sendto(data, addr)

    async def expect(self, n, timeout):
        out = []
        for _ in range(n):
            out.append(await asyncio.wait_for(self.inbox.get(), timeout))
        return out
    async def drain(self, n, timeout):
        out = []
        for _ in range(n):
            try:
                out.append(await asyncio.wait_for(self.inbox.get(), timeout))
            except asyncio.TimeoutError:
                break
        return out

    def counters(self, retries=0):
        return {"bytes_up": self.bytes_up, "bytes_down": self.bytes_down,
                "stream_up": self.stream_up, "stream_down": self.stream_down,
                "datagrams_up": self.up, "datagrams_down": self.down,
                "retries": retries}


async def collect(c, addr, want, build, timeout, tries=4):
    parts, retries = {}, 0
    for attempt in range(tries):
        missing = [i for i in want if i not in parts]
        if not missing:
            break
        if attempt:
            retries += len(missing)
        for i in missing:
            c.send(build(i), addr)
        for reply in await c.drain(len(missing), timeout):
            _, f = unframe(reply)
            (idx,) = struct.unpack(">H", f[0][:2])
            parts[idx] = f[0][2:]
    if any(i not in parts for i in want):
        raise asyncio.TimeoutError("fragments still missing after %d tries"
                                   % tries)
    return parts, retries


SOCKBUF = 8 << 20


def widen(transport):
    sock = transport.get_extra_info("socket")
    if sock is None:
        return
    for opt in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, SOCKBUF)
        except OSError:
            pass

async def open_client(addr):
    loop = asyncio.get_event_loop()
    transport, proto = await loop.create_datagram_endpoint(
        Client, remote_addr=None, local_addr=("0.0.0.0", 0))
    widen(transport)
    return transport, proto


async def fetch_standard(sel, addr, host, port, timeout=5.0):
    transport, c = await open_client(addr)
    try:
        c.send(frame(Q_STANDARD, sel), addr)
        await c.expect(1, timeout)
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout)
        writer.write(sel)
        await writer.drain()
        c.stream_up += 1
        head = await asyncio.wait_for(reader.readexactly(4), timeout)
        (n,) = struct.unpack(">I", head)
        blob = await asyncio.wait_for(reader.readexactly(n), timeout)
        c.stream_down += 4 + n
        writer.close()
        return blob, c.counters()
    finally:
        transport.close()


async def fetch_arrf(sel, addr, timeout=1.0):
    transport, c = await open_client(addr)
    try:
        c.send(frame(Q_ARRF_FIRST, sel), addr)
        (first,) = await c.expect(1, timeout * 4)
        _, fields = unframe(first)
        total, count = struct.unpack(">IH", fields[0][:6])
        parts = {0: fields[0][6:]}
        retries = 0
        if count > 1:
            rest, retries = await collect(
                c, addr, list(range(1, count)),
                lambda i: frame(Q_ARRF_FRAG, sel, struct.pack(">H", i)),
                timeout)
            parts.update(rest)
        blob = b"".join(parts[i] for i in sorted(parts))
        return blob[:total], c.counters(retries)
    finally:
        transport.close()


async def fetch_qbf(sel, addr, count, timeout=1.0):
    transport, c = await open_client(addr)
    try:
        parts, retries = await collect(
            c, addr, list(range(count)),
            lambda i: frame(Q_QBF, sel, struct.pack(">H", i)), timeout)
        return b"".join(parts[i] for i in sorted(parts)), c.counters(retries)
    finally:
        transport.close()


async def fetch_turbodns(sel, addr, host, port, cookie, timeout=5.0):
    transport, c = await open_client(addr)
    stream = None
    try:
        async def query():
            nonlocal cookie
            for attempt in range(3):
                c.send(frame(Q_TURBO, sel, cookie), addr)
                (reply,) = await c.expect(1, timeout)
                _, f = unframe(reply)
                if f[0] == TC_MARKER:
                    return attempt
                cookie = f[0]
            raise HandshakeRefused("cookie never accepted")

        opened = asyncio.open_connection(host, port)
        retries, (reader, writer) = await asyncio.gather(
            asyncio.wait_for(query(), timeout * 4),
            asyncio.wait_for(opened, timeout))
        stream = writer
        writer.write(sel)
        await writer.drain()
        c.stream_up += 1
        head = await asyncio.wait_for(reader.readexactly(4), timeout)
        (n,) = struct.unpack(">I", head)
        blob = await asyncio.wait_for(reader.readexactly(n), timeout)
        c.stream_down += 4 + n
        return blob, c.counters(retries)
    finally:
        if stream is not None:
            try:
                stream.close()
            except Exception:
                pass
        transport.close()


async def turbodns_cookie(addr, timeout=5.0):
    transport, c = await open_client(addr)
    try:
        c.send(frame(Q_TURBO, b"\x00"), addr)
        (reply,) = await c.expect(1, timeout)
        _, f = unframe(reply)
        return f[0], c.counters()
    finally:
        transport.close()
