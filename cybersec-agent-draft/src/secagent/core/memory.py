from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import AgentReport


@dataclass(frozen=True)
class MemoryRecord:
    session_id: str
    role: str
    content: str
    created_at: str
    metadata: dict[str, Any] = field(default_factory=dict)


class SessionMemoryStore:
    # 记忆分两类角色：user 用户输入、assistant AI 输出报告。
    def __init__(self, path: str = "generated/session_memory.jsonl", max_messages_per_session: int = 80) -> None:
        self.path = Path(path)
        self.max_messages_per_session = max_messages_per_session

    def append_user(self, session_id: str, content: str, metadata: dict[str, Any] | None = None) -> None:
        self._append(MemoryRecord(session_id, "user", content, _now(), metadata or {}))

    def append_report(self, report: AgentReport) -> None:
        if not report.allowed:
            return
        self._append(
            MemoryRecord(
                session_id=report.session_id,
                role="assistant",
                content=report.final_answer[:4000],
                created_at=_now(),
                metadata={"backend": report.backend, "rule_ids": sorted({finding.rule_id for finding in report.findings})},
            )
        )

    def recall(self, session_id: str, limit: int = 8) -> list[MemoryRecord]:
        return [record for record in self._read_all() if record.session_id == session_id][-limit:]

    def _append(self, record: MemoryRecord) -> None:
        records = self._read_all()
        records.append(record)
        scoped = [item for item in records if item.session_id == record.session_id]
        if len(scoped) > self.max_messages_per_session:
            overflow = len(scoped) - self.max_messages_per_session
            kept: list[MemoryRecord] = []
            removed = 0
            for item in records:
                if item.session_id == record.session_id and removed < overflow:
                    removed += 1
                    continue
                kept.append(item)
            records = kept
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("w", encoding="utf-8") as handle:
            for item in records:
                handle.write(json.dumps(asdict(item), ensure_ascii=False) + "\n")

    def _read_all(self) -> list[MemoryRecord]:
        if not self.path.exists():
            return []
        records: list[MemoryRecord] = []
        with self.path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    item = json.loads(line)
                    records.append(
                        MemoryRecord(
                            session_id=item["session_id"],
                            role=item["role"],
                            content=item["content"],
                            created_at=item.get("created_at", ""),
                            metadata=dict(item.get("metadata", {})),
                        )
                    )
                except (json.JSONDecodeError, KeyError, TypeError):
                    continue
        return records


JsonlMemoryStore = SessionMemoryStore


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

