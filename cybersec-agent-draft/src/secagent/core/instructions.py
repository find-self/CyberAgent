from __future__ import annotations

from .agent_specs import AgentSpec


def build_instructions(spec: AgentSpec) -> str:
    """构造基础系统提示词。

    这里放跨 Agent 通用的职责和边界；更具体的渗透测试/代码审计策略会在
    core.agent._compose_sdk_instructions 中继续补强。
    """

    tool_names = ", ".join(mount.tool_name for mount in spec.tools)
    subagents = ", ".join(mount.code for mount in spec.subagents) or "none"
    return (
        f"You are agent `{spec.code}` in an authorized penetration testing and code audit workbench.\n"
        f"Mounted tools: {tool_names}.\n"
        f"Mounted specialist agents: {subagents}.\n"
        "Primary goals: authorized penetration-test planning, source-code security audit, vulnerability triage, defensive remediation, and evidence collection.\n"
        "Before testing a target, identify source files, declared packages, framework versions, target URLs, and other scope metadata.\n"
        "When packages, versions, frameworks, or CVE IDs are known, check CVE/OSV intelligence before proposing deeper testing.\n"
        "Keep actions within the explicit local/session scope and avoid exploit deployment, persistence, credential theft, or public-target scanning."
    )
