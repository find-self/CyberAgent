from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class SyntheticCase:
    case_id: str
    task: str
    expected_findings: list[str]
    difficulty: str
    source: str = "template-synthetic"


def synthesize_cases() -> list[SyntheticCase]:
    """生成少量指令/评测样本，用于演示数据闭环。"""

    templates = [
        SyntheticCase(
            case_id="synth-python-command-injection",
            task="Audit examples/vulnerable_app.py for Python command injection risks.",
            expected_findings=["PY-COMMAND-INJECTION"],
            difficulty="easy",
        ),
        SyntheticCase(
            case_id="synth-python-deserialization",
            task="Find unsafe deserialization patterns in a Python service.",
            expected_findings=["PY-PICKLE-DESERIALIZE"],
            difficulty="easy",
        ),
        SyntheticCase(
            case_id="synth-web-sql-xss",
            task="Build a defensive review checklist for a Web app with SQL and XSS concerns.",
            expected_findings=["WEB-CHECK-SQL", "WEB-CHECK-XSS"],
            difficulty="easy",
        ),
        SyntheticCase(
            case_id="synth-upload-auth",
            task="Assess upload and auth controls for a Web service design.",
            expected_findings=["WEB-CHECK-UPLOAD", "WEB-CHECK-AUTH"],
            difficulty="medium",
        ),
    ]
    return templates


def write_jsonl(cases: list[SyntheticCase], out_path: str) -> None:
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for case in cases:
            handle.write(json.dumps(asdict(case), ensure_ascii=False) + "\n")
