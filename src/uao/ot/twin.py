"""Digital twin of a production line (B-8, UAO-X07-002, ADR-0017).

``LineModel`` is the physics of one line (drive, heater, pressure, vibration, faults and the
plant's own hardware trip). The PLC simulator runs it as the "real" plant; the gateway runs
a separate ``DigitalTwin`` instance to *predict* the effect of a requested change before it
is written. The twin does not know injected faults: it estimates unmodelled offsets from
live readings (observed minus modelled pressure/vibration/heating) and carries them into
the prediction, so a degraded machine is predicted as degraded.
"""
from __future__ import annotations

import copy
from dataclasses import asdict, dataclass, field
from typing import Any

AMBIENT_C = 25.0
ACCEL_RPM_S = 100.0
HW_MAX_SPEED = 3000.0
TRIP_TEMP_C = 120.0
TRIP_PRESSURE_BAR = 4.5
FAULTS = {"bearing_wear": {"vibration": 2.0}, "blocked_valve": {"pressure": 1.5}, "overheat": {"heat_c_s": 1.0}}


@dataclass
class LineState:
    speed_setpoint: float = 0.0
    speed: float = 0.0
    temp_setpoint: float = 60.0
    temperature: float = AMBIENT_C
    heater_on: bool = False
    estop: bool = False
    guard_closed: bool = True
    pressure: float = 1.0
    vibration: float = 0.4
    produced: float = 0.0
    trip_code: int = 0  # 0 none, 1 over-temperature, 2 over-pressure, 3 guard opened while running, 4 local stop
    faults: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)


class LineModel:
    def __init__(self, state: LineState | None = None, *, bias: dict | None = None):
        self.s = state or LineState()
        self.bias = dict(bias or {})  # twin-estimated offsets (pressure, vibration, heat_c_s)

    def _fault(self, key: str) -> float:
        return sum(FAULTS[f].get(key, 0.0) for f in self.s.faults if f in FAULTS) + float(self.bias.get(key, 0.0))

    def step(self, dt: float) -> None:
        s = self.s
        if not s.guard_closed and s.speed > 1 and not s.estop:
            s.estop, s.trip_code = True, 3  # hardware safety relay, independent of software
        target = 0.0 if s.estop else min(max(s.speed_setpoint, 0.0), HW_MAX_SPEED)
        delta = target - s.speed
        s.speed += max(-ACCEL_RPM_S * dt * (3 if s.estop else 1), min(ACCEL_RPM_S * dt, delta))
        s.speed = max(0.0, s.speed)
        heat = 0.0
        if s.heater_on and not s.estop:
            heat += (s.temp_setpoint - s.temperature) * 0.08
        heat += s.speed / 1000.0 * 0.3 + self._fault("heat_c_s")
        heat -= (s.temperature - AMBIENT_C) * 0.01
        s.temperature += heat * dt
        s.pressure = 1.0 + s.speed / 800.0 + self._fault("pressure")
        s.vibration = 0.4 + (s.speed / 1000.0) ** 2 * 1.2 + self._fault("vibration")
        s.produced += s.speed / 60.0 * dt * 0.01
        if not s.estop and s.temperature > TRIP_TEMP_C:
            s.estop, s.trip_code = True, 1
        if not s.estop and s.pressure > TRIP_PRESSURE_BAR:
            s.estop, s.trip_code = True, 2


class DigitalTwin:
    """Prediction-only twin used by the gateway's interlocks (never touches the device)."""

    def estimate_bias(self, observed: dict) -> dict:
        m = LineModel(LineState(speed=float(observed.get("speed", 0))))
        m.step(0.0)
        bias = {"pressure": max(0.0, float(observed.get("pressure", m.s.pressure)) - m.s.pressure),
                "vibration": max(0.0, float(observed.get("vibration", m.s.vibration)) - m.s.vibration)}
        return {k: round(v, 3) for k, v in bias.items() if v > 0.05}

    def predict(self, observed: dict, changes: dict, *, horizon_s: float = 30.0, dt: float = 0.25) -> dict:
        st = LineState(**{k: v for k, v in observed.items() if k in LineState.__dataclass_fields__ and k != "faults"})
        model = LineModel(copy.deepcopy(st), bias=self.estimate_bias(observed))
        for k, v in changes.items():
            if k not in LineState.__dataclass_fields__:
                raise ValueError(f"twin cannot apply {k}")
            setattr(model.s, k, v)
        peak = {"temperature": model.s.temperature, "pressure": model.s.pressure, "vibration": model.s.vibration,
                "speed": model.s.speed}
        t = 0.0
        while t < horizon_s:
            model.step(dt)
            t += dt
            for k in peak:
                peak[k] = max(peak[k], getattr(model.s, k))
        return {"peak": {k: round(v, 3) for k, v in peak.items()}, "final": model.s.as_dict(),
                "tripped": model.s.trip_code != 0 and st.trip_code == 0, "bias": model.bias,
                "horizon_s": horizon_s}


class VirtualFactory:
    """A small factory of lines for scenarios: each line is a ``LineModel`` stepped in real time by its PLC."""

    def __init__(self, lines: list[str]):
        self.lines = {name: LineModel() for name in lines}

    def snapshot(self) -> dict[str, Any]:
        return {k: m.s.as_dict() for k, m in self.lines.items()}
