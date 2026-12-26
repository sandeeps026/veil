"""Smoke test installed command-line entry points without using any accounts."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("binary", type=Path)
args = parser.parse_args()
exe = args.binary.resolve(strict=True)
for agent in ("codex", "claude", "cursor", "code"):
    program = shutil.which(agent)
    if not program:
        print(agent, "not installed, skipped")
        continue
    with tempfile.TemporaryDirectory(prefix="veil-cli-") as tmp:
        root = Path(tmp)
        work = root / "test project"
        work.mkdir()
        env = {k:v for k,v in os.environ.items() if k.upper() in
               ("PATH","PATHEXT","WINDIR","SYSTEMROOT","TMP","TEMP","COMSPEC")}
        env.update(HOME=tmp,USERPROFILE=tmp,VEIL_HOME=str(root / "state"),APPDATA=tmp,
                   XDG_CONFIG_HOME=tmp,LOCALAPPDATA=tmp,CODEX_HOME=tmp,CLAUDE_CONFIG_DIR=tmp,
                   DISABLE_TELEMETRY="1",CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
                   DISABLE_AUTOUPDATER="1",VSCODE_PORTABLE=tmp)
        dot = work / ".env"
        original = b"VEIL_FIXTURE_API_KEY=synthetic-123456\r\n"
        dot.write_bytes(original)
        result = subprocess.run([exe, "run", "--offline", "--", program, "--version"],
                                cwd=work, env=env, timeout=40, capture_output=True,
                                stdin=subprocess.DEVNULL)
        if dot.read_bytes() != original:
            raise RuntimeError(f"{agent}: environment file changed")
        audit = subprocess.run([exe,"audit","--json"], cwd=work, env=env, timeout=10,
                               check=True, capture_output=True)
        if b"synthetic-123456" in audit.stdout + result.stderr + result.stdout:
            raise RuntimeError(f"{agent}: unexpected sample credential in output")
        if result.returncode != 0 or not result.stdout.strip():
            raise RuntimeError(f"{agent}: version check failed (exit {result.returncode})")
        print(agent, result.stdout.decode(errors="replace").strip().splitlines()[0])
