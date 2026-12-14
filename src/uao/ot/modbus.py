"""Minimal Modbus/TCP (holding registers + coils) client and server - stdlib only.

Supported function codes: 0x01 read coils, 0x03 read holding registers, 0x05 write single
coil, 0x06 write single register, plus a vendor function 0x41 ("unlock writes for this
connection") carrying a device password - the OT secret the gateway must never log.
Exception responses use standard codes (1 illegal function, 2 illegal address, 3 illegal
value, 4 device failure) and a vendor code 0x0B ("writes locked").
"""
from __future__ import annotations

import socket
import socketserver
import struct
import threading
from typing import Any, Callable

FC_READ_COILS, FC_READ_HR, FC_WRITE_COIL, FC_WRITE_HR, FC_UNLOCK = 0x01, 0x03, 0x05, 0x06, 0x41
EXC_NAMES = {1: "illegal_function", 2: "illegal_address", 3: "illegal_value", 4: "device_failure", 0x0B: "locked"}


class ModbusError(Exception):
    def __init__(self, code: int):
        super().__init__(EXC_NAMES.get(code, f"exception_{code}"))
        self.code = code


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


class Client:
    def __init__(self, host: str, port: int, unit: int = 1, timeout: float = 2.0):
        self.host, self.port, self.unit, self.timeout = host, port, unit, timeout
        self._sock: socket.socket | None = None
        self._tid = 0
        self._lock = threading.Lock()

    def close(self) -> None:
        if self._sock:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def _call(self, pdu: bytes) -> bytes:
        with self._lock:
            for attempt in (0, 1):  # one transparent reconnect; never more (writes are not blindly repeated)
                try:
                    if self._sock is None:
                        self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
                    self._tid = (self._tid + 1) & 0xFFFF
                    self._sock.sendall(struct.pack(">HHHB", self._tid, 0, len(pdu) + 1, self.unit) + pdu)
                    tid, _, ln, _ = struct.unpack(">HHHB", _recv_exact(self._sock, 7))
                    body = _recv_exact(self._sock, ln - 1)
                    if tid != self._tid:
                        raise ConnectionError("transaction id mismatch")
                    break
                except (OSError, ConnectionError):
                    self.close()
                    if attempt or pdu[0] in (FC_WRITE_COIL, FC_WRITE_HR):
                        raise
            if body[0] & 0x80:
                raise ModbusError(body[1])
            return body

    def read_holding(self, addr: int, count: int = 1) -> list[int]:
        body = self._call(struct.pack(">BHH", FC_READ_HR, addr, count))
        return list(struct.unpack(f">{body[1] // 2}H", body[2:2 + body[1]]))

    def read_coils(self, addr: int, count: int = 1) -> list[bool]:
        body = self._call(struct.pack(">BHH", FC_READ_COILS, addr, count))
        bits = int.from_bytes(body[2:2 + body[1]], "little")
        return [bool(bits >> i & 1) for i in range(count)]

    def write_register(self, addr: int, value: int) -> None:
        self._call(struct.pack(">BHH", FC_WRITE_HR, addr, value & 0xFFFF))

    def write_coil(self, addr: int, value: bool) -> None:
        self._call(struct.pack(">BHH", FC_WRITE_COIL, addr, 0xFF00 if value else 0))

    def unlock(self, password: str) -> None:
        pw = password.encode()
        self._call(struct.pack(">BB", FC_UNLOCK, len(pw)) + pw)


class Server:
    """Threaded Modbus/TCP server over a device model exposing ``read_hr/read_coil/write_hr/write_coil``."""

    def __init__(self, device: Any, host: str = "127.0.0.1", port: int = 0, password: str | None = None,
                 on_request: Callable[[str], None] | None = None):
        self.device, self.password = device, password
        outer = self

        class H(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                unlocked = outer.password is None
                sock = self.request
                while True:
                    try:
                        tid, proto, ln, unit = struct.unpack(">HHHB", _recv_exact(sock, 7))
                        pdu = _recv_exact(sock, ln - 1)
                    except (ConnectionError, OSError, struct.error):
                        return
                    fc = pdu[0]
                    try:
                        if on_request:
                            on_request(f"fc={fc}")
                        if fc == FC_UNLOCK:
                            n = pdu[1]
                            if outer.password is None or pdu[2:2 + n].decode(errors="replace") != outer.password:
                                raise ModbusError(0x0B)
                            unlocked = True
                            resp = bytes([fc, 1])
                        elif fc in (FC_READ_HR, FC_READ_COILS):
                            addr, count = struct.unpack(">HH", pdu[1:5])
                            if not 1 <= count <= 125:
                                raise ModbusError(3)
                            if fc == FC_READ_HR:
                                vals = [outer.device.read_hr(addr + i) for i in range(count)]
                                resp = struct.pack(">BB", fc, 2 * count) + struct.pack(f">{count}H", *vals)
                            else:
                                bits = sum(1 << i for i in range(count) if outer.device.read_coil(addr + i))
                                nb = (count + 7) // 8
                                resp = struct.pack(">BB", fc, nb) + bits.to_bytes(nb, "little")
                        elif fc in (FC_WRITE_HR, FC_WRITE_COIL):
                            if not unlocked:
                                raise ModbusError(0x0B)
                            addr, val = struct.unpack(">HH", pdu[1:5])
                            if fc == FC_WRITE_HR:
                                outer.device.write_hr(addr, val)
                            else:
                                if val not in (0, 0xFF00):
                                    raise ModbusError(3)
                                outer.device.write_coil(addr, val == 0xFF00)
                            resp = pdu[:5]
                        else:
                            raise ModbusError(1)
                    except ModbusError as e:
                        resp = bytes([fc | 0x80, e.code])
                    except (KeyError, IndexError):
                        resp = bytes([fc | 0x80, 2])
                    except ValueError:
                        resp = bytes([fc | 0x80, 3])
                    try:
                        sock.sendall(struct.pack(">HHHB", tid, proto, len(resp) + 1, unit) + resp)
                    except OSError:
                        return

        class S(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.srv = S((host, port), H)
        self.port = self.srv.server_address[1]
        self._t: threading.Thread | None = None

    def start(self) -> "Server":
        self._t = threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._t.start()
        return self

    def stop(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
