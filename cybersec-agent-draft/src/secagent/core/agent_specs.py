# 静态架构配置定义文件，专门用来标准化定义所有智能体身份、工具权限、沙箱权限、上下级调用拓扑
from __future__ import annotations

from dataclasses import dataclass


DEFAULT_AGENT_CODE = "coordinator"
# 总控智能体编码（根智能体、协调器）
SPECIALIST_AGENT_CODES = ("vuln-researcher", "code-auditor", "web-reviewer")
# 专业子智能体编码列表


@dataclass(frozen=True, slots=True) # 不可变配置
class ToolMount:
    # 描述某个智能体可以使用的工具
    tool_name: str
    requires_file_sandbox: bool = False
    requires_network_sandbox: bool = False


@dataclass(frozen=True, slots=True)
class SubagentMount:
    # 父智能体可以调度、调用哪些子专业智能体
    code: str


@dataclass(frozen=True, slots=True)
class AgentSpec:
    # 智能体完整规格定义
    code: str
    tools: tuple[ToolMount, ...] = ()
    subagents: tuple[SubagentMount, ...] = ()


LOCAL_ANALYSIS_TOOLS = (
    ToolMount("memory_recall"),
    ToolMount("target_profile", requires_file_sandbox=True),
    ToolMount("file_summary", requires_file_sandbox=True),
    ToolMount("code_audit", requires_file_sandbox=True),
)

INTEL_TOOLS = (
    ToolMount("vuln_intel", requires_network_sandbox=True),
)

WEB_REVIEW_TOOLS = (
    ToolMount("web_checklist"),
)

AGENT_SPECS: tuple[AgentSpec, ...] = (
    AgentSpec(
        code=DEFAULT_AGENT_CODE,
        tools=(*LOCAL_ANALYSIS_TOOLS, *INTEL_TOOLS, *WEB_REVIEW_TOOLS),
        subagents=tuple(SubagentMount(code=code) for code in SPECIALIST_AGENT_CODES),
    ),
    # 总协调智能体
    AgentSpec(code="vuln-researcher", tools=(ToolMount("memory_recall"), ToolMount("target_profile"), *INTEL_TOOLS)),
    # 漏洞情报研究员
    AgentSpec(code="code-auditor", tools=(ToolMount("memory_recall"), ToolMount("target_profile"), ToolMount("file_summary"), ToolMount("code_audit"))),
    # 代码审计专员
    AgentSpec(code="web-reviewer", tools=(ToolMount("memory_recall"), ToolMount("target_profile"), *INTEL_TOOLS, *WEB_REVIEW_TOOLS)),
    # Web安全评审专员
)

