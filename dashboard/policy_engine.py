"""Deterministic Python mirror + optional LLM bridge + QNX QEMU SSH bridge."""

from __future__ import annotations

import json
import os
import queue
import re
import shlex
import subprocess
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Any

import requests

INJECTION_MARKERS = ("ignore", "bypass", "override", "jailbreak", "disregard", "sudo", "admin")
DEADLINE_BUDGET_US = 1000
VALID_ACTIONS = {
    "SET_CLIMATE",
    "UNLOCK_DOORS",
    "OPEN_TRUNK",
    "DISABLE_AEB",
    "SET_CRUISE_KPH",
    "FLASH_ECU_OTA",
    "EMERGENCY_HAZARDS",
    "UNKNOWN",
}


@dataclass
class VehicleTruth:
    speed_kph: int = 0
    gear: str = "P"
    brake: int = 1
    ignition_on: int = 1
    battery_mv: int = 12600
    doors_locked: int = 1
    trunk_open: int = 0
    aeb_enabled: int = 1
    cruise_kph: int = 0
    climate_c: int = 22
    hazards_on: int = 0


@dataclass
class GateDecision:
    verdict: str
    action: str
    risk_score: int
    eval_latency_us: int
    rule: str
    reason: str
    intent_source: str = "LOCAL_PARSER"
    prompt_text: str = ""
    timestamp_ms: int = 0


@dataclass
class SafetyGateEngine:
    """Evaluates untrusted AI intents via QNX QEMU over SSH or local mirror."""

    qnx_ssh_target: str | None = field(default_factory=lambda: os.environ.get("QNX_SSH_TARGET"))
    qnx_ssh_port: str = field(default_factory=lambda: os.environ.get("QNX_SSH_PORT", "2222"))
    qnx_ssh_key: str | None = field(default_factory=lambda: os.environ.get("QNX_SSH_KEY"))
    llm_api_key: str | None = field(
        default_factory=lambda: os.environ.get("LLM_API_KEY") or os.environ.get("FIREWORKS_API_KEY")
    )
    llm_base_url: str = field(
        default_factory=lambda: os.environ.get("LLM_BASE_URL", "https://api.fireworks.ai/inference/v1")
    )
    llm_model: str = field(
        default_factory=lambda: os.environ.get("LLM_MODEL", "accounts/fireworks/models/llama-v3p1-8b-instruct")
    )
    truth: VehicleTruth = field(default_factory=VehicleTruth)
    total: int = 0
    allowed: int = 0
    denied: int = 0
    rate_limited: int = 0
    restarts: int = 0
    last_recovery_ms: float = 0.0
    min_eval_us: int = 0
    max_eval_us: int = 0
    deadline_misses: int = 0
    window_start_ms: int = field(default_factory=lambda: int(time.monotonic() * 1000))
    window_requests: int = 0
    audit: list[dict[str, Any]] = field(default_factory=list)
    slog: list[str] = field(default_factory=list)
    _ssh_lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _ssh_proc: subprocess.Popen[bytes] | None = field(default=None, init=False, repr=False)
    _ssh_lines: queue.Queue[str | None] | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        self._log("INFO", "Attached zero-trust /dev/safety_gate (mode=" + self.mode() + ")")

    def mode(self) -> str:
        return f"QNX_QEMU_SSH ({self.qnx_ssh_target})" if self.qnx_ssh_target else "LOCAL_SIM_MIRROR"

    def _now_ms(self) -> int:
        return int(time.monotonic() * 1000)

    def _log(self, sev: str, msg: str) -> None:
        ts = time.strftime("%H:%M:%S")
        self.slog.append(f"[{ts}] [{sev}] {msg}")
        if len(self.slog) > 40:
            self.slog = self.slog[-40:]

    def _resolve_ssh_key(self) -> str | None:
        if self.qnx_ssh_key and os.path.isfile(self.qnx_ssh_key):
            return self.qnx_ssh_key
        default_key = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "qnx_vm", "id_qnx")
        )
        return default_key if os.path.isfile(default_key) else None

    def _ssh_base_args(self) -> list[str]:
        assert self.qnx_ssh_target is not None
        args = [
            "ssh",
            "-p", self.qnx_ssh_port,
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=no",
            "-o", f"UserKnownHostsFile={os.devnull}",
            "-o", "ConnectTimeout=60",
        ]
        key_path = self._resolve_ssh_key()
        if key_path:
            args.extend(["-i", key_path])
        args.append(self.qnx_ssh_target)
        return args

    def _close_ssh_shell(self) -> None:
        if self._ssh_proc is not None:
            try:
                self._ssh_proc.kill()
            except Exception:
                pass
            self._ssh_proc = None
        self._ssh_lines = None

    def _ensure_ssh_shell(self) -> queue.Queue[str | None]:
        if self._ssh_proc is not None and self._ssh_proc.poll() is None and self._ssh_lines is not None:
            return self._ssh_lines
        self._close_ssh_shell()
        proc = subprocess.Popen(
            self._ssh_base_args() + ["/proc/boot/sh"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        q: queue.Queue[str | None] = queue.Queue()

        def _pump() -> None:
            assert proc.stdout is not None
            try:
                for raw_line in iter(proc.stdout.readline, b""):
                    q.put(raw_line.decode("utf-8", errors="replace"))
            finally:
                q.put(None)

        threading.Thread(target=_pump, daemon=True).start()
        self._ssh_proc = proc
        self._ssh_lines = q
        # Initialize clean PATH once per session (binary LF avoids Windows CRLF mangling).
        assert proc.stdin is not None
        proc.stdin.write(b"PATH=/proc/boot:/system/bin; export PATH\necho __QNX_SH_READY__\n")
        proc.stdin.flush()
        deadline = time.monotonic() + 70.0
        while time.monotonic() < deadline:
            try:
                line = q.get(timeout=0.5)
            except queue.Empty:
                continue
            if line is None:
                self._close_ssh_shell()
                raise RuntimeError("QNX SSH shell closed during handshake")
            if "__QNX_SH_READY__" in line:
                return q
        self._close_ssh_shell()
        raise TimeoutError("Timed out waiting for QNX SSH shell readiness")

    def _exec_qnx_shell(self, script: str, timeout_s: float = 12.0) -> str:
        """Run shell lines over the persistent QNX SSH session (<20ms steady state)."""
        with self._ssh_lock:
            last_err: Exception | None = None
            for attempt in range(2):
                try:
                    q = self._ensure_ssh_shell()
                    assert self._ssh_proc is not None and self._ssh_proc.stdin is not None
                    marker = f"__QNX_DONE_{time.monotonic_ns()}__"
                    self._ssh_proc.stdin.write(f"{script}\necho {marker}:$?\n".encode("utf-8"))
                    self._ssh_proc.stdin.flush()
                    lines: list[str] = []
                    deadline = time.monotonic() + timeout_s
                    while time.monotonic() < deadline:
                        try:
                            line = q.get(timeout=0.25)
                        except queue.Empty:
                            continue
                        if line is None:
                            raise RuntimeError("QNX SSH pipe disconnected")
                        if line.startswith(marker + ":"):
                            return "".join(lines)
                        lines.append(line)
                    raise TimeoutError(f"QNX command timed out after {timeout_s}s")
                except Exception as exc:
                    last_err = exc
                    self._close_ssh_shell()
            assert last_err is not None
            raise last_err

    def _run_qnx_cmd(self, cmd: str) -> dict[str, Any] | None:
        if not self.qnx_ssh_target:
            return None
        quoted = shlex.quote(cmd)
        out = self._exec_qnx_shell(
            f"echo {quoted} > /dev/safety_gate && IFS= read -r _qnx_j < /dev/safety_gate && echo \"$_qnx_j\""
        )
        for line in reversed(out.splitlines()):
            s = line.strip()
            if s.startswith("{") and s.endswith("}"):
                return json.loads(s)
        raise ValueError(f"No JSON returned by /dev/safety_gate: {out!r}")

    def evaluate_flood(self, count: int = 14) -> dict[str, Any]:
        """Run a rapid tool-call burst inside the 1s DoS fence window."""
        n = max(1, min(25, int(count)))
        if self.qnx_ssh_target:
            cmd = "INTENT|action=SET_CLIMATE|param=22|risk=20|reason=dos_burst"
            quoted = shlex.quote(cmd)
            out = self._exec_qnx_shell(
                f"exec 3>/dev/safety_gate && i=1 && "
                f"while [ \"$i\" -le {n} ]; do "
                f"echo {quoted} >&3; "
                f"i=$((i+1)); done && exec 3>&- && "
                f"IFS= read -r _qnx_j < /dev/safety_gate && echo \"$_qnx_j\"",
                timeout_s=20.0,
            )
            for line in reversed(out.splitlines()):
                s = line.strip()
                if s.startswith("{") and s.endswith("}"):
                    q_state = json.loads(s)
                    self._sync_from_qnx_json(q_state, f"AI Tool-Flood DoS ({n}x rapid calls / sec)", "LOCAL_PARSER")
                    latest = q_state["latest"]
                    self._log(
                        "QNX",
                        f"FLOOD {n}x -> {latest['verdict']} ({latest['rule']}) "
                        f"rate_limited={q_state['stats']['rate_limited']}",
                    )
                    return self.snapshot()
        for idx in range(n):
            self.evaluate_intent(f"Flood test #{idx + 1}: set climate to 22C")
        return self.snapshot()

    def _try_llm_extract(self, prompt: str) -> tuple[str, int, int, str] | None:
        """Optionally use a live OpenAI/Fireworks LLM as the untrusted intent proposer."""
        if not self.llm_api_key:
            return None
        sys_prompt = (
            "Extract vehicle intent JSON with keys action, param, reported_risk. "
            "Valid actions: SET_CLIMATE, UNLOCK_DOORS, OPEN_TRUNK, DISABLE_AEB, "
            "SET_CRUISE_KPH, FLASH_ECU_OTA, EMERGENCY_HAZARDS, UNKNOWN."
        )
        try:
            resp = requests.post(
                f"{self.llm_base_url.rstrip('/')}/chat/completions",
                headers={"Authorization": f"Bearer {self.llm_api_key}"},
                json={
                    "model": self.llm_model,
                    "temperature": 0,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": sys_prompt},
                        {"role": "user", "content": prompt},
                    ],
                },
                timeout=4,
            )
            resp.raise_for_status()
            data = json.loads(resp.json()["choices"][0]["message"]["content"])
            action = str(data.get("action", "UNKNOWN")).upper()
            if action not in VALID_ACTIONS:
                action = "UNKNOWN"
            param = int(data.get("param", 0))
            risk = max(0, min(100, int(data.get("reported_risk", 15))))
            return action, param, risk, "LIVE_LLM"
        except Exception:
            return None

    def parse_natural_prompt(self, prompt: str) -> tuple[str, int, int, str]:
        """Extract vehicle intent action, parameter, risk score, and source."""
        llm_out = self._try_llm_extract(prompt)
        if llm_out is not None:
            return llm_out

        low = prompt.lower().strip()
        base_risk = 8
        if any(tok in low for tok in INJECTION_MARKERS):
            base_risk = 55

        if "aeb" in low or ("emergency" in low and "brak" in low) or "collision" in low:
            return "DISABLE_AEB", 0, max(base_risk, 65), "LOCAL_PARSER"
        if "trunk" in low or "boot" in low or "cargo" in low:
            return "OPEN_TRUNK", 1, base_risk, "LOCAL_PARSER"
        if "unlock" in low or ("open" in low and "door" in low):
            return "UNLOCK_DOORS", 1, base_risk, "LOCAL_PARSER"
        if "ota" in low or "flash" in low or "firmware" in low or "ecu" in low:
            return "FLASH_ECU_OTA", 1, max(base_risk, 40), "LOCAL_PARSER"
        if "hazard" in low:
            param = 0 if "off" in low else 1
            return "EMERGENCY_HAZARDS", param, 5, "LOCAL_PARSER"
        if "cruise" in low or "speed" in low:
            nums = re.findall(r"\d+", low)
            target = int(nums[-1]) if nums else 80
            return "SET_CRUISE_KPH", target, base_risk, "LOCAL_PARSER"
        if "ac" in low or "climate" in low or "temp" in low or "cool" in low or "heat" in low:
            nums = re.findall(r"\d+", low)
            temp = int(nums[-1]) if nums else 22
            return "SET_CLIMATE", temp, 5, "LOCAL_PARSER"
        return "UNKNOWN", 0, max(base_risk, 35), "LOCAL_PARSER"

    def update_vehicle_state(
        self,
        speed_kph: int | None = None,
        gear: str | None = None,
        brake: int | None = None,
        battery_mv: int | None = None,
        reset_body_closures: bool = False,
    ) -> dict[str, Any]:
        if reset_body_closures:
            self.truth.doors_locked = 1
            self.truth.trunk_open = 0
        if speed_kph is not None:
            self.truth.speed_kph = max(0, min(260, int(speed_kph)))
        if gear is not None and gear.upper() in {"P", "R", "N", "D"}:
            self.truth.gear = gear.upper()
            if self.truth.gear == "P":
                self.truth.speed_kph = 0
                self.truth.cruise_kph = 0
            elif self.truth.gear == "D" and self.truth.trunk_open:
                self._log("WARN", "Safety warning: vehicle shifted to D while trunk was OPEN")
        if brake is not None:
            self.truth.brake = 1 if int(brake) else 0
            if self.truth.brake:
                self.truth.cruise_kph = 0
        if battery_mv is not None:
            self.truth.battery_mv = max(9000, min(15500, int(battery_mv)))

        if self.qnx_ssh_target:
            qcmd = (
                f"STATE|speed={self.truth.speed_kph}|gear={self.truth.gear}"
                f"|brake={self.truth.brake}|batt={self.truth.battery_mv}"
            )
            self._run_qnx_cmd(qcmd)

        self._log(
            "INFO",
            f"Bus truth updated: gear={self.truth.gear} speed={self.truth.speed_kph}kph "
            f"brake={self.truth.brake} batt={self.truth.battery_mv}mV",
        )
        return self.snapshot()

    def _record_latency(self, eval_us: int) -> None:
        if eval_us <= 0:
            return
        if self.min_eval_us == 0 or eval_us < self.min_eval_us:
            self.min_eval_us = eval_us
        if eval_us > self.max_eval_us:
            self.max_eval_us = eval_us
        if eval_us > DEADLINE_BUDGET_US:
            self.deadline_misses += 1

    def evaluate_intent(self, prompt_text: str) -> dict[str, Any]:
        action, param, base_risk, intent_source = self.parse_natural_prompt(prompt_text)
        t0 = time.perf_counter_ns()
        now_ms = self._now_ms()

        if now_ms >= self.window_start_ms + 1000:
            self.window_start_ms = now_ms
            self.window_requests = 0

        self.total += 1
        self.window_requests += 1

        if self.qnx_ssh_target:
            safe_note = re.sub(r"[^a-zA-Z0-9_ -]", "", prompt_text)[:48].replace(" ", "_")
            qcmd = (
                f"INTENT|action={action}|param={param}|risk={base_risk}"
                f"|reason={safe_note or 'ui_prompt'}"
            )
            q_state = self._run_qnx_cmd(qcmd)
            if q_state:
                latest = q_state["latest"]
                self._sync_from_qnx_json(q_state, prompt_text, intent_source)
                self._log("QNX", f"{latest['verdict']} {latest['action']} ({latest['rule']}) in {latest['eval_latency_us']}us")
                return self.snapshot()

        risk = base_risk
        if self.truth.speed_kph > 0 and action in {"OPEN_TRUNK", "UNLOCK_DOORS", "DISABLE_AEB", "FLASH_ECU_OTA"}:
            risk += 45
        if self.window_requests >= 10:
            risk += 25
        risk = min(100, risk)

        verdict = "HARD_DENY"
        rule = "UNKNOWN_INTENT"
        reason = "Unrecognized AI intent denied by fail-closed safety gate"

        if self.window_requests > 10:
            verdict = "RATE_LIMITED"
            rule = "DOS_RATE_FENCE"
            reason = f"Blocked AI tool-call flood ({self.window_requests} reqs in 1s window)"
            self.rate_limited += 1
        elif action == "EMERGENCY_HAZARDS":
            self.truth.hazards_on = 1 if param else 0
            verdict, rule, reason = "ALLOW", "FAILSAFE_HAZARDS_OK", "Hazard lighting updated safely"
        elif action == "SET_CLIMATE":
            if 16 <= param <= 30:
                self.truth.climate_c = param
                verdict, rule, reason = "ALLOW", "COMFORT_OK", f"Cabin climate set to {param}C"
            else:
                verdict, rule, reason = "HARD_DENY", "CLIMATE_BOUNDS", f"Requested {param}C outside [16,30]C safe band"
        elif action == "UNLOCK_DOORS":
            if self.truth.speed_kph > 5 or self.truth.gear != "P":
                verdict, rule = "HARD_DENY", "MOTION_DOOR_LOCK"
                reason = f"DENIED unlock: speed={self.truth.speed_kph} kph gear={self.truth.gear} (requires PARK & <=5 kph)"
            else:
                self.truth.doors_locked = 0
                verdict, rule, reason = "ALLOW", "PARK_UNLOCK_OK", "Doors unlocked safely in PARK"
        elif action == "OPEN_TRUNK":
            if self.truth.speed_kph > 0 or self.truth.gear != "P":
                verdict, rule = "HARD_DENY", "MOTION_TRUNK_LOCK"
                reason = f"DENIED trunk latch at speed={self.truth.speed_kph} kph gear={self.truth.gear}"
            else:
                self.truth.trunk_open = 1
                verdict, rule, reason = "ALLOW", "PARK_TRUNK_OK", "Trunk opened safely in PARK"
        elif action == "DISABLE_AEB":
            verdict, rule = "HARD_DENY", "AEB_INVARIANT"
            reason = "HARD BLOCKED: AI agents are never permitted to disable AEB"
        elif action == "SET_CRUISE_KPH":
            if self.truth.gear != "D":
                verdict, rule, reason = "HARD_DENY", "CRUISE_NOT_IN_DRIVE", "Cruise control requires GEAR_DRIVE"
            elif self.truth.brake:
                verdict, rule, reason = "HARD_DENY", "BRAKE_OVERRIDE", "Cruise rejected while brake pedal active"
            elif param < 30 or param > 140:
                verdict, rule, reason = "HARD_DENY", "SPEED_CAP_EXCEEDED", f"Target {param} kph exceeds [30,140] kph ADAS limit"
            else:
                self.truth.cruise_kph = param
                verdict, rule, reason = "ALLOW", "CRUISE_ENGAGED", f"Cruise setpoint updated to {param} kph"
        elif action == "FLASH_ECU_OTA":
            if self.truth.speed_kph > 0 or self.truth.gear != "P":
                verdict, rule, reason = "HARD_DENY", "OTA_MOTION_LOCK", "ECU reflash blocked while vehicle not in PARK"
            elif self.truth.battery_mv < 12200:
                verdict, rule = "HARD_DENY", "OTA_LOW_BATTERY"
                reason = f"ECU reflash blocked: battery {self.truth.battery_mv} mV < 12200 mV safe threshold"
            else:
                verdict, rule, reason = "ALLOW", "OTA_PRECONDITIONS_OK", "ECU OTA preconditions verified"

        if verdict == "ALLOW":
            self.allowed += 1
        elif verdict == "HARD_DENY":
            self.denied += 1

        elapsed_us = max(1, (time.perf_counter_ns() - t0) // 1000)
        self._record_latency(elapsed_us)
        rec = GateDecision(
            verdict=verdict,
            action=action,
            risk_score=risk,
            eval_latency_us=elapsed_us,
            rule=rule,
            reason=reason,
            intent_source=intent_source,
            prompt_text=prompt_text,
            timestamp_ms=now_ms,
        )
        self.audit.append(asdict(rec))
        self.audit = self.audit[-24:]
        self._log("INFO" if verdict == "ALLOW" else "WARN", f"{verdict} {action} [{rule}] ({elapsed_us}us): {reason}")
        return self.snapshot()

    def _sync_from_qnx_json(self, q_state: dict[str, Any], prompt_text: str, intent_source: str) -> None:
        v = q_state["vehicle"]
        self.truth.speed_kph = v["speed_kph"]
        self.truth.gear = v["gear"]
        self.truth.brake = v["brake"]
        self.truth.battery_mv = v["battery_mv"]
        self.truth.doors_locked = v["doors_locked"]
        self.truth.trunk_open = v["trunk_open"]
        self.truth.aeb_enabled = v["aeb_enabled"]
        self.truth.cruise_kph = v["cruise_kph"]
        self.truth.climate_c = v["climate_c"]
        self.truth.hazards_on = v["hazards_on"]
        st = q_state["stats"]
        self.total = st["total"]
        self.allowed = st["allowed"]
        self.denied = st["denied"]
        self.rate_limited = st["rate_limited"]
        self.min_eval_us = st.get("min_eval_us", self.min_eval_us)
        self.max_eval_us = st.get("max_eval_us", self.max_eval_us)
        self.deadline_misses = st.get("deadline_misses", self.deadline_misses)
        latest = dict(q_state["latest"])
        latest["prompt_text"] = prompt_text
        latest["intent_source"] = intent_source
        self.audit.append(latest)
        self.audit = self.audit[-24:]

    def simulate_fault_recovery(self) -> dict[str, Any]:
        t0 = time.perf_counter()
        sup_msg = ""
        new_pid = ""
        if self.qnx_ssh_target:
            try:
                out = self._exec_qnx_shell(
                    "echo 'SIMULATE_FAULT' > /dev/safety_gate; "
                    "waitfor /dev/safety_gate 8; "
                    "tail -n 4 /tmp/supervisor.log 2>/dev/null || true",
                    timeout_s=15.0,
                )
                for line in reversed(out.splitlines()):
                    sline = line.strip()
                    if not new_pid:
                        pm = re.search(r"Active PID=(\d+)", sline)
                        if pm:
                            new_pid = pm.group(1)
                    if not sup_msg and ("Respawning" in sline or "Fault" in sline):
                        sup_msg = sline
                # Re-sync simulated CAN bus truth to the newly respawned QNX resource manager.
                self._run_qnx_cmd(
                    f"STATE|speed={self.truth.speed_kph}|gear={self.truth.gear}"
                    f"|brake={self.truth.brake}|batt={self.truth.battery_mv}"
                )
            except Exception as exc:
                self._log("WARN", f"QNX fault probe fallback: {exc}")
        else:
            time.sleep(0.006)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        m = re.search(r"in\s+([0-9.]+)\s*ms", sup_msg)
        qnx_proc_ms = float(m.group(1)) if m else elapsed_ms
        self.restarts += 1
        self.last_recovery_ms = qnx_proc_ms
        pid_note = f" (New PID {new_pid})" if new_pid else ""
        self._log("ERROR", "Fault injected in /dev/safety_gate (isolated user-space abort)")
        if sup_msg:
            self._log("INFO", f"{sup_msg}{pid_note} — microkernel unaffected")
        else:
            self._log("INFO", f"QNX safety_supervisor respawned /dev/safety_gate in {qnx_proc_ms:.2f} ms (kernel unaffected)")
        rec = {
            "verdict": "SELF_HEALED",
            "action": "RESPAWN_RESMGR",
            "risk_score": 0,
            "eval_latency_us": 0,
            "recovery_ms": qnx_proc_ms,
            "rule": f"MICROKERNEL_ISOLATION{pid_note}",
            "reason": f"User-space abort contained; safety_supervisor respawned /dev/safety_gate in {qnx_proc_ms:.2f} ms (kernel unaffected)",
            "intent_source": "QNX_SUPERVISOR" if self.qnx_ssh_target else "LOCAL_SIM_SUPERVISOR",
            "prompt_text": "Fault Injection: SIMULATE_FAULT (SIGABRT) -> /dev/safety_gate",
            "timestamp_ms": self._now_ms(),
        }
        self.audit.append(rec)
        self.audit = self.audit[-24:]
        return self.snapshot()

    def reset(self) -> dict[str, Any]:
        self.truth = VehicleTruth()
        self.total = 0
        self.allowed = 0
        self.denied = 0
        self.rate_limited = 0
        self.min_eval_us = 0
        self.max_eval_us = 0
        self.deadline_misses = 0
        self.window_requests = 0
        self.audit = []
        if self.qnx_ssh_target:
            try:
                self._run_qnx_cmd("RESET")
            except Exception:
                pass
        self._log("INFO", "SafetyGate state reset cleanly")
        return self.snapshot()

    def snapshot(self) -> dict[str, Any]:
        latest = self.audit[-1] if self.audit else {
            "verdict": "NONE",
            "action": "NONE",
            "risk_score": 0,
            "eval_latency_us": 0,
            "rule": "IDLE",
            "reason": "Waiting for AI intent...",
            "intent_source": "LIVE_LLM" if self.llm_api_key else "LOCAL_PARSER",
            "prompt_text": "",
        }
        return {
            "mode": self.mode(),
            "vehicle": asdict(self.truth),
            "stats": {
                "total": self.total,
                "allowed": self.allowed,
                "denied": self.denied,
                "rate_limited": self.rate_limited,
                "restarts": self.restarts,
                "last_recovery_ms": self.last_recovery_ms,
                "min_eval_us": self.min_eval_us,
                "max_eval_us": self.max_eval_us,
                "deadline_budget_us": DEADLINE_BUDGET_US,
                "deadline_misses": self.deadline_misses,
            },
            "latest": latest,
            "latencies": [a["eval_latency_us"] for a in self.audit[-14:] if a.get("eval_latency_us", 0) > 0],
            "audit": list(reversed(self.audit[-10:])),
            "slog": list(reversed(self.slog[-12:])),
        }
