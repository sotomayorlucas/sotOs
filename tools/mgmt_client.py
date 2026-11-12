#!/usr/bin/env python3
"""Cliente minimo del canal de control, para las pruebas del guest (tools/mgmt-gate.py).

Reusa el codificador/decodificador de tools/mgmt_vectors.py -- la implementacion INDEPENDIENTE del protocolo (la del guest esta
en C, la del daemon en Rust) -- para que lo que el gate lee del cable lo interprete un tercer parser.
"""
import os
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mgmt_vectors as mv  # noqa: E402

T_HELLO, T_ACK, T_REQ, T_RSP, T_ERR = 0, 1, 2, 3, 4
OK, BADVER, BADOP, DENIED, BADARGS, BUSY, INTERNAL, TOO_LARGE, NOHELLO, BADMSG, CONFLICT, REFUSED, NOTFOUND, STATE = range(14)
STATUS = ["OK", "BADVER", "BADOP", "DENIED", "BADARGS", "BUSY", "INTERNAL", "TOO_LARGE", "NOHELLO", "BADMSG", "CONFLICT", "REFUSED", "NOTFOUND", "STATE"]
OP = dict(PING=0, HEALTH=1, SESSIONS=2, PROCESSES=3, OVERLAY=4, ANOMALY=5, TRACE=6, WAL=7, STOS=32, CHAIN=33, CHAIN_DAVE=34,
          CFG_GET=40, CFG_HISTORY=41, CFG_TXN=42, CFG_PREPARE=48, CFG_COMMIT=49, CFG_ROLLBACK=50, CFG_REVERT=51)


class Link:
    def __init__(self, path, timeout=8.0):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.connect(path)
        self.buf = bytearray()
        self.timeout = timeout
        self.next_id = 1
        self.resyncs = 0

    def close(self):
        self.s.close()

    def send_raw(self, b: bytes):
        self.s.sendall(b)

    def send_msg(self, type_, id_, op=None, status=None, body=None, ver=1):
        m = {0: ver, 1: type_, 2: id_}
        if op is not None: m[3] = op
        if status is not None: m[4] = status
        if body is not None: m[5] = body
        self.send_raw(mv.frame(mv.enc(dict(sorted(m.items())))))

    def recv_frame(self, timeout=None):
        """Una trama valida (payload decodificado) o None al vencer el plazo.  Resincroniza igual que el receptor real."""
        deadline = time.time() + (self.timeout if timeout is None else timeout)
        while True:
            while True:
                i = self.buf.find(b"\x5e\xa7")
                if i < 0:
                    del self.buf[:max(0, len(self.buf) - 1)]
                    break
                if i:
                    del self.buf[:i]
                if len(self.buf) < 4:
                    break
                (n,) = struct.unpack(">H", self.buf[2:4])
                if n > 8192:
                    del self.buf[:1]; self.resyncs += 1
                    continue
                if len(self.buf) < 8 + n:
                    break
                body = bytes(self.buf[2:4 + n])
                (crc,) = struct.unpack(">I", self.buf[4 + n:8 + n])
                if mv.crc32c(body) != crc:
                    del self.buf[:1]; self.resyncs += 1
                    continue
                payload = bytes(self.buf[4:4 + n])
                del self.buf[:8 + n]
                return mv.decode(payload)
            left = deadline - time.time()
            if left <= 0:
                return None
            self.s.settimeout(left)
            try:
                d = self.s.recv(4096)
            except socket.timeout:
                return None
            if not d:
                return None
            self.buf += d

    def request(self, op, body=None, id_=None, ver=1, timeout=None):
        id_ = id_ if id_ is not None else self.next_id
        self.next_id = id_ + 1
        self.send_msg(T_REQ, id_, op=op, body=body, ver=ver)
        r = self.recv_frame(timeout)
        return id_, r

    def hello(self, vmin=1, vmax=1):
        self.send_msg(T_HELLO, 0, body={0: vmin, 1: vmax, 2: "mgmt-gate/1", 3: []})
        return self.recv_frame()
