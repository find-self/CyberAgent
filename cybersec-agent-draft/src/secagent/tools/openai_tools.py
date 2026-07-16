from __future__ import annotations

import json

from agents import function_tool

from .impl import audit_python_file, build_web_checklist, profile_target, query_vulnerability_intel, summarize_file


@function_tool
def file_summary(file_path: str) -> str:
    """在深入分析前总结本地源码文件。"""
    return json.dumps(summarize_file(file_path), default=_json_default, ensure_ascii=False)


@function_tool
def code_audit(file_path: str) -> str:
    """运行本地 Python 静态安全检查。"""
    return json.dumps(audit_python_file(file_path), default=_json_default, ensure_ascii=False)


@function_tool
def target_profile(file_path: str | None = None, target_url: str | None = None, package: str | None = None, ecosystem: str | None = None) -> str:
    """在安全测试前识别依赖包、包生态或 Web 目标线索。"""
    return json.dumps(profile_target(file_path=file_path, target_url=target_url, package=package, ecosystem=ecosystem), default=_json_default, ensure_ascii=False)


@function_tool
def vuln_intel(task: str = "", cve_id: str | None = None, package: str | None = None, ecosystem: str | None = None) -> str:
    """从 NVD 和 OSV 读取 CVE/开源漏洞资料。"""
    return json.dumps(query_vulnerability_intel(task=task, cve_id=cve_id, package=package, ecosystem=ecosystem), default=_json_default, ensure_ascii=False)


@function_tool
def web_checklist(task: str) -> str:
    """生成防御型 Web 安全检查清单。"""
    return json.dumps(build_web_checklist(task), default=_json_default, ensure_ascii=False)


OPENAI_TOOLS = [target_profile, vuln_intel, file_summary, code_audit, web_checklist]


def _json_default(value):
    if hasattr(value, "__dict__"):
        data = dict(value.__dict__)
        if "severity" in data:
            data["severity"] = getattr(data["severity"], "value", data["severity"])
        return data
    if hasattr(value, "value"):
        return value.value
    return str(value)
