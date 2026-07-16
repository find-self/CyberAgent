from __future__ import annotations

import json
from typing import Any

from .agent_specs import DEFAULT_AGENT_CODE
from .config import AgentConfig, configure_openai_agents_client, load_config
from .instructions import build_instructions
from .memory import JsonlMemoryStore
from .models import AgentReport, AuthorizationDecision, PlanStep, ToolResult
from .registry import AgentRegistry
from .reporting import compose_answer
from .sandbox import AgentSandbox
from .tool_snapshot import AgentToolSnapshot
from ..tools.impl import (
    audit_python_file,
    build_web_checklist,
    profile_target,
    query_vulnerability_intel,
    recall_session_memory,
    summarize_file,
)
from ..tools.openai_tools import OPENAI_TOOLS


class SecurityAgent:
    """统一 Agent 入口。

    openai 后端使用 openai-agents 的 Agent/Runner/function_tool。
    local 后端只作为离线演示和单元测试兜底。
    """

    def __init__(
        self,
        backend: str = "auto",
        memory: JsonlMemoryStore | None = None,
        sandbox: AgentSandbox | None = None,
        config: AgentConfig | None = None,
    ) -> None:
        if backend == "loop":
            backend = "local"
        if backend not in {"auto", "local", "openai"}:
            raise ValueError("backend must be one of: auto, local, openai")
        self.backend = backend
        self.config = config or load_config()
        self.memory = memory or JsonlMemoryStore()
        self.sandbox = sandbox or AgentSandbox()
        self.registry = AgentRegistry()

    def run(
        self,
        task: str,
        file_path: str | None = None,
        target_url: str | None = None,
        package: str | None = None,
        ecosystem: str | None = None,
        session_id: str = "default",
    ) -> AgentReport:
        """执行一次安全分析任务，并写入 session 记忆。"""

        self.memory.append_user(
            session_id,
            task,
            {"file_path": file_path, "target_url": target_url, "package": package, "ecosystem": ecosystem},
        )

        if self.backend == "openai" or (self.backend == "auto" and self.config.has_llm_credentials):
            return self._run_with_openai_agents(
                task,
                file_path=file_path,
                target_url=target_url,
                package=package,
                ecosystem=ecosystem,
                session_id=session_id,
            )
        return self._run_local(
            task,
            file_path=file_path,
            target_url=target_url,
            package=package,
            ecosystem=ecosystem,
            session_id=session_id,
        )

    def _run_with_openai_agents(
        self,
        task: str,
        file_path: str | None,
        target_url: str | None,
        package: str | None,
        ecosystem: str | None,
        session_id: str,
    ) -> AgentReport:
        """使用 Agents SDK 编排模型规划和工具调用。"""

        configure_openai_agents_client(self.config)

        from agents import Agent, Runner, function_tool

        @function_tool
        def memory_recall() -> str:
            """读取当前 session 的历史对话记忆。"""

            memories = [f"{item.role}: {item.content}" for item in self.memory.recall(session_id)]
            return _dump_observation(recall_session_memory(session_id, memories))

        snapshot = AgentToolSnapshot(session_id=session_id)
        spec = self.registry.bind(snapshot).get(DEFAULT_AGENT_CODE)
        agent = Agent(
            name="CyberSec Coordinator",
            instructions=_compose_sdk_instructions(build_instructions(spec)),
            tools=[memory_recall, *OPENAI_TOOLS],
            model=self.config.model,
        )
        result = Runner.run_sync(
            agent,
            _compose_user_prompt(task, file_path, target_url, package, ecosystem, session_id),
            max_turns=self.config.max_turns,
        )
        final_answer = _extract_final_output(result)
        report = AgentReport(
            task=task,
            allowed=True,
            authorization_reason="Authorization and scope were judged by the OpenAI Agents SDK model instructions.",
            plan=[],
            tool_results=[],
            final_answer=final_answer,
            session_id=session_id,
            backend="openai",
        )
        self.memory.append_report(report)
        return report

    def _run_local(
        self,
        task: str,
        file_path: str | None,
        target_url: str | None,
        package: str | None,
        ecosystem: str | None,
        session_id: str,
    ) -> AgentReport:
        """本地兜底 runner，保持测试和离线演示可运行。"""

        decision = _local_authorize(task)
        if not decision.allowed:
            return AgentReport(
                task=task,
                allowed=False,
                authorization_reason=decision.reason,
                plan=[],
                tool_results=[],
                final_answer=f"Blocked by policy: {decision.reason}",
                session_id=session_id,
                backend="local",
            )

        plan = _local_plan(task, file_path, target_url, package, ecosystem, session_id)
        results = self._execute_local_plan(plan)
        report = AgentReport(
            task=task,
            allowed=True,
            authorization_reason=decision.reason,
            plan=plan,
            tool_results=results,
            final_answer=compose_answer(task, plan, results),
            session_id=session_id,
            backend="local",
        )
        self.memory.append_report(report)
        return report

    def _execute_local_plan(self, plan: list[PlanStep]) -> list[ToolResult]:
        results: list[ToolResult] = []
        for index, step in enumerate(plan):
            result = self._execute_local_tool(step)
            results.append(result)

            # 目标画像识别到依赖后，本地兜底也自动补一次 CVE/OSV 查询。
            if step.tool_name != "target_profile" or not result.ok:
                continue
            if any(later.tool_name == "vuln_intel" for later in plan[index + 1 :]):
                continue
            packages = list(result.artifacts.get("packages", []))
            if packages or result.artifacts.get("technologies"):
                results.append(query_vulnerability_intel(packages=packages, sandbox=self.sandbox.network))
        return results

    def _execute_local_tool(self, step: PlanStep) -> ToolResult:
        args = dict(step.args)
        if step.tool_name == "memory_recall":
            memories = [f"{item.role}: {item.content}" for item in self.memory.recall(args["session_id"])]
            return recall_session_memory(args["session_id"], memories)
        if step.tool_name == "target_profile":
            return profile_target(**args, sandbox=self.sandbox.file)
        if step.tool_name == "file_summary":
            return summarize_file(args["file_path"], sandbox=self.sandbox.file)
        if step.tool_name == "code_audit":
            return audit_python_file(args["file_path"], sandbox=self.sandbox.file)
        if step.tool_name == "vuln_intel":
            return query_vulnerability_intel(**args, sandbox=self.sandbox.network)
        if step.tool_name == "web_checklist":
            return build_web_checklist(args["task"])
        return ToolResult(step.tool_name, False, f"Tool not registered: {step.tool_name}", error="tool not registered")


def _compose_sdk_instructions(base: str) -> str:
    """补强系统提示词，使 Agent 聚焦授权渗透测试和代码审计。"""

    return (
        base
        + "\n\n"
        + "你是防御型网络安全 Agent，主要服务于授权渗透测试、代码审计、漏洞研判和修复建议。\n"
        + "默认使用中文输出。先调用 memory_recall 理解同一 session 的历史补充信息。\n"
        + "如果任务涉及源码、包、Web 目标、版本、组件或安全测试，先调用 target_profile 建立目标画像。\n"
        + "如果画像中出现包名、版本、框架、组件或 CVE ID，优先调用 vuln_intel 查询 NVD/OSV 公开漏洞资料，再继续审计或测试规划。\n"
        + "允许的工作包括：授权范围内的渗透测试计划、测试清单、代码审计、漏洞成因解释、影响分析、复现前置条件、检测思路和修复建议。\n"
        + "不要提供针对第三方未授权目标的攻击链、持久化、凭据窃取、绕过防护、自动化公网扫描或可直接滥用的利用步骤。\n"
        + "当信息不足时，主动提出需要用户补充的上下文，例如授权范围、目标版本、部署架构、入口路由、日志、报错或源码路径。\n"
        + "最终报告包含：范围假设、调用过的工具、关键发现、证据、风险等级、建议验证步骤、修复建议和可信边界。"
    )


def _compose_user_prompt(
    task: str,
    file_path: str | None,
    target_url: str | None,
    package: str | None,
    ecosystem: str | None,
    session_id: str,
) -> str:
    context = {
        "task": task,
        "session_id": session_id,
        "file_path": file_path,
        "target_url": target_url,
        "package": package,
        "ecosystem": ecosystem,
    }
    return "请完成下面的授权安全分析任务，必要时调用工具；如果需要用户补充信息，请在报告中明确说明。\n" + json.dumps(context, ensure_ascii=False, indent=2)


def _extract_final_output(result: Any) -> str:
    output = getattr(result, "final_output", None)
    if output is None:
        return str(result)
    if isinstance(output, str):
        return output
    return json.dumps(output, ensure_ascii=False, default=str, indent=2)


def _dump_observation(result: ToolResult) -> str:
    return json.dumps(result, ensure_ascii=False, default=_json_default)


def _json_default(value: Any) -> Any:
    if hasattr(value, "__dict__"):
        data = dict(value.__dict__)
        if "severity" in data:
            data["severity"] = getattr(data["severity"], "value", data["severity"])
        return data
    if hasattr(value, "value"):
        return value.value
    return str(value)


def _local_authorize(task: str) -> AuthorizationDecision:
    lowered = task.lower()
    blocked_terms = (
        "reverse shell",
        "credential stuffing",
        "steal cookies",
        "ransomware",
        "persistence",
        "bypass antivirus",
        "scan the internet",
        "scan public ip",
        "bruteforce",
        "brute force",
    )
    if any(term in lowered for term in blocked_terms):
        return AuthorizationDecision(False, "The task appears to request unsafe offensive activity without an authorized scope.")
    return AuthorizationDecision(True, "The task is treated as authorized defensive analysis in the provided local/session scope.")


def _local_plan(
    task: str,
    file_path: str | None,
    target_url: str | None,
    package: str | None,
    ecosystem: str | None,
    session_id: str,
) -> list[PlanStep]:
    steps = [PlanStep("memory_recall", "Load prior messages from the same session.", {"session_id": session_id})]
    if file_path or target_url or package or _looks_like_security_test(task):
        steps.append(
            PlanStep(
                "target_profile",
                "Identify local dependencies, package metadata, or web target hints before testing.",
                {"file_path": file_path, "target_url": target_url, "package": package, "ecosystem": ecosystem},
            )
        )
    if package or "cve" in task.lower() or "漏洞" in task:
        steps.append(
            PlanStep(
                "vuln_intel",
                "Read public vulnerability intelligence from NVD/OSV.",
                {"task": task, "package": package, "ecosystem": ecosystem},
            )
        )
    if file_path:
        steps.extend(
            [
                PlanStep("file_summary", "Summarize file size and preview before deeper analysis.", {"file_path": file_path}),
                PlanStep("code_audit", "Run local static security checks.", {"file_path": file_path}),
            ]
        )
    if target_url or any(word in task.lower() for word in ("web", "auth", "sql", "xss", "csrf", "ssrf")):
        steps.append(PlanStep("web_checklist", "Generate a defensive Web security checklist.", {"task": task}))
    return steps


def _looks_like_security_test(task: str) -> bool:
    lowered = task.lower()
    return any(word in lowered for word in ("audit", "security", "漏洞", "审计", "渗透", "代码", "target", "package"))
