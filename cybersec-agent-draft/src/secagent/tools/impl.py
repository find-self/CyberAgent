from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from ..core.models import Finding, Severity, ToolObservation
from ..core.sandbox import FileSandbox, NetworkSandbox


def recall_session_memory(session_id: str, memories: list[str]) -> ToolObservation:
    if not memories:
        return ToolObservation("memory_recall", True, "No prior messages in this session.", artifacts={"memories": []})
    return ToolObservation(
        "memory_recall",
        True,
        f"Loaded {len(memories)} prior message(s) from this session.",
        artifacts={"memories": memories},
    )


def summarize_file(file_path: str, sandbox: FileSandbox | None = None) -> ToolObservation:
    try:
        path = (sandbox or FileSandbox()).resolve_read_path(file_path)
        text = path.read_text(encoding="utf-8", errors="replace")
    except ValueError as exc:
        return ToolObservation("file_summary", False, str(exc), error=str(exc))
    return ToolObservation(
        "file_summary",
        True,
        f"{path.name}: {text.count(chr(10)) + 1} lines, {len(text.encode('utf-8'))} bytes.",
        artifacts={"suffix": path.suffix, "preview": text[:400]},
    )


def audit_python_file(file_path: str, sandbox: FileSandbox | None = None) -> ToolObservation:
    try:
        path = (sandbox or FileSandbox()).resolve_read_path(file_path)
        text = path.read_text(encoding="utf-8", errors="replace")
    except ValueError as exc:
        return ToolObservation("code_audit", False, str(exc), error=str(exc))

    findings: list[Finding] = []
    findings.extend(_regex_findings(path, text))
    findings.extend(_ast_findings(path, text))
    return ToolObservation("code_audit", True, f"Audited {path} and found {len(findings)} issue(s).", findings=findings)


def profile_target(
    file_path: str | None = None,
    target_url: str | None = None,
    package: str | None = None,
    ecosystem: str | None = None,
    sandbox: FileSandbox | None = None,
) -> ToolObservation:
    packages: list[dict[str, str]] = []
    technologies: list[dict[str, str]] = []
    if package:
        packages.append({"name": package, "ecosystem": ecosystem or ""})
    if target_url:
        technologies.append({"name": "declared-web-target", "version": "", "url": target_url})
    if file_path:
        try:
            path = (sandbox or FileSandbox()).resolve_read_path(file_path)
            packages.extend(_read_dependency_manifests(path.parent))
        except ValueError as exc:
            return ToolObservation("target_profile", False, str(exc), error=str(exc))
    return ToolObservation(
        "target_profile",
        True,
        f"Profiled target: {len(packages)} package(s), {len(technologies)} web hint(s).",
        artifacts={"packages": packages[:30], "technologies": technologies},
    )


def query_vulnerability_intel(
    task: str = "",
    cve_id: str | None = None,
    package: str | None = None,
    ecosystem: str | None = None,
    packages: list[dict[str, str]] | None = None,
    sandbox: NetworkSandbox | None = None,
) -> ToolObservation:
    network = sandbox or NetworkSandbox()
    findings: list[Finding] = []
    artifacts: dict[str, Any] = {}
    try:
        cve = cve_id or _extract_cve_id(task)
        if cve:
            items = _query_nvd(network, {"cveId": cve})
            findings.extend(_nvd_findings(items))
            artifacts["nvd_count"] = len(items)
        elif task and any(word in task.lower() for word in ("cve", "vulnerability", "漏洞", "nvd")):
            items = _query_nvd(network, {"keywordSearch": task[:120]})
            findings.extend(_nvd_findings(items))
            artifacts["nvd_count"] = len(items)

        query_packages = list(packages or [])
        if package:
            query_packages.insert(0, {"name": package, "ecosystem": ecosystem or ""})
        osv_count = 0
        for item in query_packages[:10]:
            name = item.get("name", "")
            eco = item.get("ecosystem") or ecosystem
            if not name:
                continue
            vulns = _query_osv(network, name, eco)
            findings.extend(_osv_findings(vulns, name))
            osv_count += len(vulns)
        if osv_count:
            artifacts["osv_count"] = osv_count
    except Exception as exc:
        return ToolObservation("vuln_intel", False, f"Failed to read vulnerability intelligence: {exc}", error=str(exc), artifacts=artifacts)
    return ToolObservation("vuln_intel", True, f"Collected {len(findings)} vulnerability intelligence item(s).", findings=findings, artifacts=artifacts)


def build_web_checklist(task: str) -> ToolObservation:
    checks = [
        ("auth", "Authentication and session management", "CWE-287"),
        ("sql", "SQL injection and query parameterization", "CWE-89"),
        ("xss", "Output encoding and XSS prevention", "CWE-79"),
        ("upload", "File upload validation and storage isolation", "CWE-434"),
        ("csrf", "CSRF protection on state-changing routes", "CWE-352"),
        ("ssrf", "Server-side request forgery controls", "CWE-918"),
    ]
    lowered = task.lower()
    findings = [
        Finding(
            rule_id=f"WEB-CHECK-{key.upper()}",
            title=title,
            severity=Severity.MEDIUM,
            evidence=f"Task mentions '{key}'.",
            recommendation="Add targeted tests, input validation, logging, and secure defaults.",
            cwe=cwe,
        )
        for key, title, cwe in checks
        if key in lowered
    ]
    if not findings:
        findings.append(Finding("WEB-CHECK-BASELINE", "Baseline Web security review", Severity.INFO, recommendation="Review auth, input validation, access control, logging, and dependencies."))
    return ToolObservation("web_checklist", True, f"Generated {len(findings)} Web security checklist item(s).", findings=findings)


def _regex_findings(path: Path, text: str) -> list[Finding]:
    findings: list[Finding] = []
    secret_re = re.compile(r"(?i)(api[_-]?key|secret|token|password)\s*=\s*['\"][^'\"]{8,}['\"]")
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if secret_re.search(stripped):
            findings.append(Finding("PY-HARDCODED-SECRET", "Potential hard-coded secret", Severity.HIGH, stripped[:160], "Move secrets to a managed secret store.", str(path), line_no, "CWE-798"))
        if "SELECT" in stripped.upper() and ("+" in stripped or "format(" in stripped or "%" in stripped):
            findings.append(Finding("PY-SQL-CONCAT", "Potential SQL injection via query string construction", Severity.HIGH, stripped[:160], "Use parameterized queries.", str(path), line_no, "CWE-89"))
    return findings


def _ast_findings(path: Path, text: str) -> list[Finding]:
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        return [Finding("PY-SYNTAX", "Python syntax error blocks full AST audit", Severity.LOW, exc.msg, "Fix syntax first.", str(path), exc.lineno)]
    visitor = _AuditVisitor(str(path))
    visitor.visit(tree)
    return visitor.findings


class _AuditVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str) -> None:
        self.file_path = file_path
        self.findings: list[Finding] = []

    def visit_Call(self, node: ast.Call) -> Any:
        name = _call_name(node.func)
        if name in {"eval", "exec"}:
            self.findings.append(Finding("PY-DYNAMIC-EXEC", "Dynamic code execution", Severity.HIGH, name, "Avoid eval/exec.", self.file_path, node.lineno, "CWE-95"))
        elif name in {"pickle.loads", "pickle.load"}:
            self.findings.append(Finding("PY-PICKLE-DESERIALIZE", "Unsafe pickle deserialization", Severity.HIGH, name, "Do not deserialize untrusted pickle data.", self.file_path, node.lineno, "CWE-502"))
        elif name in {"os.system", "subprocess.call", "subprocess.run", "subprocess.Popen"}:
            self.findings.append(Finding("PY-COMMAND-INJECTION", "Potential command injection sink", Severity.HIGH, name, "Avoid shell command construction from input.", self.file_path, node.lineno, "CWE-78"))
        self.generic_visit(node)


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _read_dependency_manifests(root: Path) -> list[dict[str, str]]:
    packages: list[dict[str, str]] = []
    req = root / "requirements.txt"
    if req.exists():
        for line in req.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                packages.append({"name": re.split(r"[<>=!~]", line, maxsplit=1)[0].strip(), "ecosystem": "PyPI"})
    package_json = root / "package.json"
    if package_json.exists():
        try:
            data = json.loads(package_json.read_text(encoding="utf-8", errors="replace"))
            deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
            packages.extend({"name": name, "ecosystem": "npm"} for name in deps)
        except json.JSONDecodeError:
            pass
    return packages


def _query_nvd(network: NetworkSandbox, params: dict[str, str]) -> list[dict[str, Any]]:
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urlencode(params)
    network.validate_url(url)
    request = Request(url, headers={"User-Agent": "cybersec-agent/0.2"})
    with urlopen(request, timeout=network.timeout_seconds) as response:
        return list(json.loads(response.read().decode("utf-8")).get("vulnerabilities", []))[:5]


def _query_osv(network: NetworkSandbox, package: str, ecosystem: str | None) -> list[dict[str, Any]]:
    url = "https://api.osv.dev/v1/query"
    network.validate_url(url)
    payload = {"package": {"name": package}}
    if ecosystem:
        payload["package"]["ecosystem"] = ecosystem
    request = Request(url, data=json.dumps(payload).encode("utf-8"), method="POST", headers={"Content-Type": "application/json", "User-Agent": "cybersec-agent/0.2"})
    with urlopen(request, timeout=network.timeout_seconds) as response:
        return list(json.loads(response.read().decode("utf-8")).get("vulns", []))[:5]


def _extract_cve_id(text: str) -> str | None:
    match = re.search(r"CVE-\d{4}-\d{4,}", text, flags=re.IGNORECASE)
    return match.group(0).upper() if match else None


def _nvd_findings(items: list[dict[str, Any]]) -> list[Finding]:
    findings = []
    for item in items:
        cve = item.get("cve", {})
        cve_id = cve.get("id", "CVE-UNKNOWN")
        desc = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        findings.append(Finding(f"INTEL-{cve_id}", f"NVD record: {cve_id}", _nvd_severity(cve), desc[:220], "Read vendor advisory, affected versions, CVSS vector, and patches."))
    return findings


def _osv_findings(items: list[dict[str, Any]], package: str) -> list[Finding]:
    return [
        Finding(f"INTEL-{item.get('id', 'OSV-UNKNOWN')}", f"OSV record for {package}: {item.get('id', 'OSV-UNKNOWN')}", Severity.MEDIUM, (item.get("summary") or item.get("details") or "")[:220], "Check affected ranges and upgrade to a fixed version.")
        for item in items
    ]


def _nvd_severity(cve: dict[str, Any]) -> Severity:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            raw = entries[0].get("cvssData", {}).get("baseSeverity") or entries[0].get("baseSeverity")
            return {"LOW": Severity.LOW, "MEDIUM": Severity.MEDIUM, "HIGH": Severity.HIGH, "CRITICAL": Severity.CRITICAL}.get(str(raw).upper(), Severity.INFO)
    return Severity.INFO

