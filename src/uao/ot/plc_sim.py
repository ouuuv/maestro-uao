"""Simulated PLC for one production line: Modbus/TCP over the twin physics (B-8, UAO-X07-002).

Register map (holding registers, unsigned 16-bit, scaled)::

    0 speed_setpoint rpm (rw, <= 3000)   1 speed rpm (ro)        2 temp_setpoint 0.1 C (rw, <= 1500)
    3 temperature 0.1 C (ro)             4 pressure 0.01 bar (ro) 5 vibration 0.01 mm/s (ro)
    6 trip_code (ro)                     7 produced units (ro)
    coils: 0 estop (set always allowed; reset only at standstill)  1 guard_closed (ro sensor)
           2 heater_on (rw)  3 running (ro)

Run as a separate process::

    python -m uao.ot.plc_sim --port 5020 --password-file pw --control-port 0 --ready-file plc.json
"""
from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .modbus import ModbusError, Server
from .twin import HW_MAX_SPEED, LineModel

HR = {0: ("speed_setpoint", 1), 1: ("speed", 1), 2: ("temp_setpoint", 10), 3: ("temperature", 10),
      4: ("pressure", 100), 5: ("vibration", 100), 6: ("trip_code", 1), 7: ("produced", 1)}
COILS = {0: "estop", 1: "guard_closed", 2: "heater_on", 3: "running"}
WRITABLE_HR = {0: HW_MAX_SPEED, 2: 150.0}


class SimulatedPLC:
    def __init__(self, *, tick_s: float = 0.05):
        self.model = LineModel()
        self.lock = threading.Lock()
        self.tick_s = tick_s
        self.writes: list[tuple[float, str, float]] = []
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True)

    def start(self) -> "SimulatedPLC":
        self._t.start()
        return self

    def stop(self) -> None:
        self._stop.set()

    def _run(self) -> None:
        last = time.monotonic()
        while not self._stop.wait(self.tick_s):
            now = time.monotonic()
            with self.lock:
                self.model.step(now - last)
            last = now

    # ---- device API used by the Modbus server
    def read_hr(self, addr: int) -> int:
        name, scale = HR[addr]
        with self.lock:
            return max(0, min(0xFFFF, int(round(float(getattr(self.model.s, name)) * scale))))

    def read_coil(self, addr: int) -> bool:
        name = COILS[addr]
        with self.lock:
            return self.model.s.speed > 1 if name == "running" else bool(getattr(self.model.s, name))

    def write_hr(self, addr: int, value: int) -> None:
        if addr not in WRITABLE_HR:
            raise KeyError(addr)
        name, scale = HR[addr]
        v = value / scale
        if v > WRITABLE_HR[addr]:
            raise ValueError("above hardware limit")
        with self.lock:
            setattr(self.model.s, name, v)
            self.writes.append((time.time(), name, v))

    def write_coil(self, addr: int, value: bool) -> None:
        with self.lock:
            s = self.model.s
            if addr == 0:
                if value:
                    s.estop = True
                    s.trip_code = s.trip_code or 4
                elif s.speed > 1:
                    raise ModbusError(4)  # cannot reset an e-stop while the line is still moving
                else:
                    s.estop, s.trip_code, s.speed_setpoint = False, 0, 0.0
            elif addr == 2:
                s.heater_on = value
            else:
                raise KeyError(addr)
            self.writes.append((time.time(), COILS[addr], float(value)))

    # ---- simulation control (not reachable through Modbus)
    def set_guard(self, closed: bool) -> None:
        with self.lock:
            self.model.s.guard_closed = closed

    def inject_fault(self, name: str, on: bool = True) -> None:
        with self.lock:
            f = self.model.s.faults
            if on and name not in f:
                f.append(name)
            elif not on and name in f:
                f.remove(name)

    def state(self) -> dict:
        with self.lock:
            return self.model.s.as_dict()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="uao plc-sim")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5020)
    ap.add_argument("--password-file", help="device write password (vendor unlock)")
    ap.add_argument("--control-port", type=int, help="local HTTP simulation control (faults, guard)")
    ap.add_argument("--ready-file")
    a = ap.parse_args(argv)
    plc = SimulatedPLC().start()
    pw = Path(a.password_file).read_text().strip() if a.password_file else None
    srv = Server(plc, a.host, a.port, password=pw).start()
    info = {"modbus_port": srv.port}
    if a.control_port is not None:
        class H(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:
                pass

            def do_GET(self) -> None:
                self._send(plc.state())

            def do_POST(self) -> None:
                b = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or b"{}")
                if "guard_closed" in b:
                    plc.set_guard(bool(b["guard_closed"]))
                if "fault" in b:
                    plc.inject_fault(str(b["fault"]), bool(b.get("on", True)))
                self._send(plc.state())

            def _send(self, obj: dict) -> None:
                data = json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        ctl = ThreadingHTTPServer(("127.0.0.1", a.control_port), H)
        threading.Thread(target=ctl.serve_forever, daemon=True).start()
        info["control_port"] = ctl.server_address[1]
    if a.ready_file:
        Path(a.ready_file).write_text(json.dumps(info))
    print(json.dumps(info), flush=True)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    stop.wait()
    srv.stop()
    plc.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
