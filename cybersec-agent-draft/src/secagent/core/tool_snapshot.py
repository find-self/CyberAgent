from __future__ import annotations

from dataclasses import dataclass

# 单次任务会话的沙箱权限快照结构体
@dataclass(frozen=True, slots=True)
class AgentToolSnapshot:
    has_file_sandbox: bool = True
    has_network_sandbox: bool = True
    session_id: str = "default"

