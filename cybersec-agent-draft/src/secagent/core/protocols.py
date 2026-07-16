from __future__ import annotations

from typing import Protocol

from .agent_specs import AgentSpec
from .tool_snapshot import AgentToolSnapshot


class AgentRegistryProtocol(Protocol):
    def get(self, agent_code: str) -> AgentSpec:
        ...

    def bind(self, snapshot: AgentToolSnapshot) -> "SessionAgentGraphProtocol":
        ...


class SessionAgentGraphProtocol(Protocol):
    def get(self, agent_code: str) -> AgentSpec:
        ...

