from __future__ import annotations

from .models import Finding, PlanStep, ToolResult


def compose_answer(task: str, plan: list[PlanStep], results: list[ToolResult]) -> str:
    """把结构化 observation 渲染成人类可读报告。

    这里单独抽出来是为了评测稳定：planner 和工具可以替换，但评测器仍然
    能在文本生成前检查 ToolResult / Finding 这类结构化对象。
    """

    findings = [finding for result in results for finding in result.findings]
    lines = [
        "Security Agent Report",
        f"Task: {task}",
        "",
        "Plan:",
    ]
    lines.extend(f"- {idx}. {step.tool_name}: {step.reason}" for idx, step in enumerate(plan, start=1))
    lines.extend(["", "Observations:"])
    lines.extend(f"- {result.tool_name}: {result.summary}" for result in results)
    lines.extend(["", "Findings:"])

    if findings:
        for finding in sorted(findings, key=severity_rank, reverse=True):
            location = _format_location(finding)
            lines.append(f"- [{finding.severity.value}] {finding.rule_id}: {finding.title}{location}")
            if finding.evidence:
                lines.append(f"  Evidence: {finding.evidence}")
            if finding.recommendation:
                lines.append(f"  Recommendation: {finding.recommendation}")
    else:
        lines.append("- No issues found by the current lightweight checks.")

    lines.extend(["", "Reflection:"])
    lines.append(reflect(findings, results))
    return "\n".join(lines)


def reflect(findings: list[Finding], results: list[ToolResult]) -> str:
    """生成一段简短反思，说明报告可信边界。

    后续可以把这里替换成 LLM critic 或 reward model；当前先保持确定性，
    方便单元测试和评测分数稳定。
    """

    failed = [result for result in results if not result.ok]
    if failed:
        return "Some tools failed, so the report should be treated as incomplete."
    if not findings:
        return "No finding does not prove the target is safe; add tests, dependency audit, and deeper semantic analysis."
    return "Findings are heuristic and should be confirmed with code context, tests, and a secure fix review."


def severity_rank(finding: Finding) -> int:
    order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    return order.get(finding.severity.value, 0)


def _format_location(finding: Finding) -> str:
    if not finding.file_path:
        return ""

    location = f" ({finding.file_path}"
    if finding.line:
        location += f":{finding.line}"
    location += ")"
    return location
