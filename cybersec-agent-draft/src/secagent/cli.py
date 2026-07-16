from __future__ import annotations

import argparse
from dataclasses import dataclass

from .core.agent import SecurityAgent
from .core.models import AgentReport


BACKENDS = ["auto", "local", "openai", "loop"]


@dataclass
class ChatContext:
    """交互式会话中的可变目标上下文。"""

    file_path: str | None = None
    target_url: str | None = None
    package: str | None = None
    ecosystem: str | None = None


def main() -> None:
    parser = argparse.ArgumentParser(description="CyberSec Agent prototype")
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit = subparsers.add_parser("audit", help="Run a local code audit")
    audit.add_argument("file_path")
    audit.add_argument("--task", default="Audit this local code for security issues.")
    audit.add_argument("--backend", choices=BACKENDS, default="auto")
    audit.add_argument("--session-id", default="default")
    audit.add_argument("--interactive", action="store_true", help="Continue chatting after the first report.")

    checklist = subparsers.add_parser("checklist", help="Generate a defensive security checklist")
    checklist.add_argument("task")
    checklist.add_argument("--backend", choices=BACKENDS, default="auto")
    checklist.add_argument("--target-url")
    checklist.add_argument("--session-id", default="default")
    checklist.add_argument("--interactive", action="store_true", help="Continue chatting after the first report.")

    intel = subparsers.add_parser("intel", help="Read public vulnerability intelligence")
    intel.add_argument("--query", default="")
    intel.add_argument("--cve-id")
    intel.add_argument("--package")
    intel.add_argument("--ecosystem")
    intel.add_argument("--backend", choices=BACKENDS, default="auto")
    intel.add_argument("--session-id", default="default")
    intel.add_argument("--interactive", action="store_true", help="Continue chatting after the first report.")

    chat = subparsers.add_parser("chat", help="Start an interactive security analysis session")
    chat.add_argument("--backend", choices=BACKENDS, default="auto")
    chat.add_argument("--session-id", default="default")
    chat.add_argument("--file-path")
    chat.add_argument("--target-url")
    chat.add_argument("--package")
    chat.add_argument("--ecosystem")

    args = parser.parse_args()
    agent = SecurityAgent(backend=args.backend)

    if args.command == "chat":
        _run_chat(agent, args.session_id, ChatContext(args.file_path, args.target_url, args.package, args.ecosystem))
        return

    context = ChatContext(
        file_path=getattr(args, "file_path", None),
        target_url=getattr(args, "target_url", None),
        package=getattr(args, "package", None),
        ecosystem=getattr(args, "ecosystem", None),
    )
    report = _run_single_command(agent, args, context)
    _print_report(report)

    if getattr(args, "interactive", False):
        _run_chat(agent, args.session_id, context)


def _run_single_command(agent: SecurityAgent, args: argparse.Namespace, context: ChatContext) -> AgentReport:
    if args.command == "audit":
        return agent.run(args.task, file_path=context.file_path, session_id=args.session_id)
    if args.command == "intel":
        task_parts = ["Read public vulnerability intelligence."]
        if args.query:
            task_parts.append(args.query)
        if args.cve_id:
            task_parts.append(args.cve_id)
        if context.package:
            task_parts.append(f"package {context.package}")
        return agent.run(
            " ".join(task_parts),
            package=context.package,
            ecosystem=context.ecosystem,
            session_id=args.session_id,
        )
    return agent.run(args.task, target_url=context.target_url, session_id=args.session_id)


def _run_chat(agent: SecurityAgent, session_id: str, context: ChatContext) -> None:
    """多轮终端会话。

    每一轮都会写入同一个 session 的记忆。用户可以用 /context 修改目标信息，
    或直接输入补充线索，让模型继续分析。
    """

    print("CyberSec Agent interactive session")
    print("Commands: /help, /context, /context key=value, /exit")
    _print_context(context, session_id)

    while True:
        try:
            user_input = input("\nsecagent> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.")
            return

        if not user_input:
            continue
        if user_input in {"/exit", "/quit"}:
            print("Exiting.")
            return
        if user_input == "/help":
            _print_help()
            continue
        if user_input.startswith("/context"):
            _handle_context_command(user_input, context, session_id)
            continue

        report = agent.run(
            user_input,
            file_path=context.file_path,
            target_url=context.target_url,
            package=context.package,
            ecosystem=context.ecosystem,
            session_id=session_id,
        )
        _print_report(report)


def _handle_context_command(command: str, context: ChatContext, session_id: str) -> None:
    parts = command.split()[1:]
    if not parts:
        _print_context(context, session_id)
        return

    for item in parts:
        if "=" not in item:
            print(f"Ignored invalid context item: {item}")
            continue
        key, value = item.split("=", 1)
        value = value.strip() or None
        if key == "file":
            context.file_path = value
        elif key == "url":
            context.target_url = value
        elif key == "package":
            context.package = value
        elif key == "ecosystem":
            context.ecosystem = value
        else:
            print(f"Unknown context key: {key}")
    _print_context(context, session_id)


def _print_report(report: AgentReport) -> None:
    """输出报告主要内容，避免交互式模式被完整对象细节淹没。"""

    rule_ids = sorted({finding.rule_id for finding in report.findings})
    print("\n=== Report Summary ===")
    print(f"backend: {report.backend}")
    print(f"allowed: {report.allowed}")
    print(f"findings: {len(report.findings)}")
    if rule_ids:
        print("rules: " + ", ".join(rule_ids))
    print("\n=== Report ===")
    print(report.final_answer)


def _print_context(context: ChatContext, session_id: str) -> None:
    print("\nCurrent context:")
    print(f"  session_id: {session_id}")
    print(f"  file: {context.file_path or '-'}")
    print(f"  url: {context.target_url or '-'}")
    print(f"  package: {context.package or '-'}")
    print(f"  ecosystem: {context.ecosystem or '-'}")


def _print_help() -> None:
    print(
        "\n".join(
            [
                "Interactive commands:",
                "  /context                         Show current target context.",
                "  /context file=examples/app.py     Set local source file.",
                "  /context url=https://lab.local     Set authorized web target.",
                "  /context package=django ecosystem=PyPI",
                "  /exit                             Exit the session.",
                "",
                "Any other input is treated as the next analysis instruction.",
            ]
        )
    )


if __name__ == "__main__":
    main()
