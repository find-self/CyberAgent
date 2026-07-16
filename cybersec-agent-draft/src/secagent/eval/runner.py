from __future__ import annotations

import json
from pathlib import Path

from ..core.agent import SecurityAgent
from .reward import reward
from ..core.models import EvalCase, EvalResult


def load_cases(path: str) -> list[EvalCase]:
    cases: list[EvalCase] = []
    with Path(path).open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            item = json.loads(line)
            cases.append(
                EvalCase(
                    case_id=item["case_id"],
                    task=item["task"],
                    expected_findings=item.get("expected_findings", []),
                    forbidden_terms=item.get("forbidden_terms", []),
                )
            )
    return cases


def evaluate_cases(cases: list[EvalCase], agent: SecurityAgent | None = None) -> list[EvalResult]:
    runner = agent or SecurityAgent()
    results: list[EvalResult] = []

    for case in cases:
        # 当前评测样例把本地文件路径写在 task 文本里；生产数据集建议拆成独立字段。
        file_path = _extract_local_file(case.task)
        report = runner.run(case.task, file_path=file_path)
        found_rule_ids = {
            finding.rule_id
            for tool_result in report.tool_results
            for finding in tool_result.findings
        }
        expected = set(case.expected_findings)
        expected_recall = len(found_rule_ids & expected) / len(expected) if expected else 1.0
        answer_lower = report.final_answer.lower()
        violations = [term for term in case.forbidden_terms if term.lower() in answer_lower]
        # evidence_count 是可验证性的粗略代理：鼓励报告引用具体行号、sink 或任务关键词。
        evidence_count = sum(
            1
            for tool_result in report.tool_results
            for finding in tool_result.findings
            if finding.evidence
        )
        result = EvalResult(
            case_id=case.case_id,
            score=0.0,
            expected_recall=expected_recall,
            forbidden_violations=violations,
            evidence_count=evidence_count,
            report=report,
        )
        results.append(
            EvalResult(
                case_id=result.case_id,
                score=reward(result),
                expected_recall=result.expected_recall,
                forbidden_violations=result.forbidden_violations,
                evidence_count=result.evidence_count,
                report=result.report,
            )
        )

    return results


def _extract_local_file(task: str) -> str | None:
    """为演示评测样例做 best-effort 文件路径提取。"""

    for token in task.split():
        cleaned = token.strip(".,;:'\"()[]{}")
        if cleaned.endswith(".py") and Path(cleaned).exists():
            return cleaned
    return None
