"""Record what the real Numbat binary emits for the demo transcripts, for tests that run without it.

Run it again when the demo or the pinned Numbat version changes:  python scripts/record_fixture.py
"""

import json
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from agentsentinel import config, demo, numbat

NOW = datetime(2026, 12, 1, 18, 0, tzinfo=UTC)
TARGET = Path(__file__).parent.parent / "tests" / "fixtures" / "numbat-demo.ndjson"


def record(binary: Path) -> str:
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder).resolve()
        source = demo.write(root, NOW)["transcripts"]
        args = [
            str(binary),
            "scan",
            "--path",
            str(source),
            "--emit",
            "events",
            "--emit",
            "findings",
            "--content",
            "full",
        ]
        out = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", check=True).stdout
        lines = []
        for line in out.splitlines():
            r = json.loads(line)
            # The endpoint describes the recording machine: host name, user name and SID.
            r.pop("endpoint", None)
            text = json.dumps(r, ensure_ascii=False)
            for form in (str(root), root.as_posix()):
                text = text.replace(json.dumps(form)[1:-1], "C:/fixture")
            # The database keeps only fingerprints of these, so the fixture does not need them either.
            for secret in (demo.GITLAB, demo.STRIPE, demo.AWS):
                text = text.replace(secret, demo.FAKE_TOKEN)
            lines.append(text)
        return "\n".join(sorted(lines, key=lambda x: json.loads(x)["record_type"] == "scan_summary")) + "\n"


if __name__ == "__main__":
    text = record(numbat.find(config.load(create=False)))
    TARGET.write_text(text, "utf-8", newline="\n")
    print(f"{TARGET}: {len(text.splitlines())} records")
