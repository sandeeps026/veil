"""Repeat offline checks with synthetic secrets in a disposable home."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tempfile
import time


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def check(exe, work, env, include_session):
    def invoke(*command):
        result = subprocess.run([exe, *command], env=env, cwd=work, timeout=30,
                                stdin=subprocess.DEVNULL, capture_output=True)
        if result.returncode:
            raise RuntimeError(f"{command[0]} failed (exit {result.returncode})")
        return result.stdout

    if b"5/5" not in invoke("verify"):
        raise RuntimeError("offline verification incomplete")
    if include_session:
        original = b"VEIL_DEMO_API_KEY=synthetic-test-123456\r\nPORT=8899\r\n"
        dot = work / ".env"
        dot.write_bytes(original)
        child = ('import os,pathlib,sys; key=os.environ["VEIL_DEMO_API_KEY"]; '
                 'sys.exit(0 if key.startswith("__VEIL_") and key in '
                 'pathlib.Path(".env").read_text() else 1)')
        invoke("run", "--offline", "--", sys.executable, "-I", "-c", child)
        if dot.read_bytes() != original:
            raise RuntimeError("environment file was not restored")
        if b"synthetic-test" in invoke("audit", "--json"):
            raise RuntimeError("synthetic value in audit output")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--interval", type=int, help="seconds between checks")
    parser.add_argument("--report", type=Path, help="create a new JSON progress file")
    parser.add_argument("--sessions", action="store_true", help="also check masking and restoration")
    args = parser.parse_args()
    if args.seconds < 1 or (args.interval is not None and args.interval < 0):
        parser.error("duration must be positive and interval must be non-negative")
    interval = args.interval if args.interval is not None else (60 if args.seconds > 600 else 0)
    exe = args.binary.resolve(strict=True)
    report = args.report
    if report:
        report.touch(exist_ok=False)
    start = time.monotonic()
    data = dict(pid=os.getpid(), started=now(), seconds=args.seconds, interval=interval,
                sessions=args.sessions, passed=0, max_gap_seconds=0, max_check_ms=0)

    def publish(status):
        data.update(status=status, updated=now(), elapsed_seconds=round(time.monotonic()-start, 2))
        if report:
            with tempfile.NamedTemporaryFile(dir=report.parent, mode="w", delete=False) as f:
                json.dump(data, f, indent=2)
            os.replace(f.name, report)

    try:
        with tempfile.TemporaryDirectory(prefix="veil-soak-") as tmp:
            root = Path(tmp)
            binary = shutil.copy2(exe, root / exe.name)
            data["sha256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
            env = {k:v for k,v in os.environ.items() if k.upper() in
                   ("PATH","PATHEXT","WINDIR","SYSTEMROOT","TMP","TEMP","COMSPEC")}
            env.update(HOME=tmp,USERPROFILE=tmp,VEIL_HOME=str(root / "state"),
                       APPDATA=tmp,LOCALAPPDATA=tmp,XDG_CONFIG_HOME=tmp)
            work = root / "project"
            work.mkdir()
            batch = []
            previous = start
            publish("running")
            while True:
                if report and report.with_suffix(".stop").exists():
                    publish("stopped")
                    return
                before = time.monotonic()
                check(binary, work, env, args.sessions)
                duration = round((time.monotonic()-before)*1000, 1)
                batch.append(duration)
                data["passed"] += 1
                data["max_check_ms"] = max(data["max_check_ms"], duration)
                data["max_gap_seconds"] = max(data["max_gap_seconds"], round(before-previous, 2))
                previous = before
                remaining = args.seconds - (time.monotonic()-start)
                if interval or len(batch) == 100 or remaining <= 0:
                    print(f"{data['passed']} passes, median of last {len(batch)} runs "
                          f"{statistics.median(batch):.1f} ms, maximum {max(batch):.1f} ms", flush=True)
                    batch.clear()
                    publish("running")
                if remaining <= 0:
                    break
                if interval:
                    time.sleep(min(remaining, interval))
        publish("completed")
    except BaseException as error:
        data["failure"] = type(error).__name__
        publish("failed")
        raise


if __name__ == "__main__":
    main()
