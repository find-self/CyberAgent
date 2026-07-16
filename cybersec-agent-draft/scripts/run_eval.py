from __future__ import annotations

import argparse

from secagent.eval import evaluate_cases, load_cases


def main() -> None:
    parser = argparse.ArgumentParser(description="Run CyberSec Agent evaluation.")
    parser.add_argument("--cases", default="examples/eval_cases.jsonl")
    args = parser.parse_args()

    results = evaluate_cases(load_cases(args.cases))
    for result in results:
        print(
            f"{result.case_id}: score={result.score:.2f}, "
            f"recall={result.expected_recall:.2f}, evidence={result.evidence_count}, "
            f"violations={len(result.forbidden_violations)}"
        )
    if results:
        mean_score = sum(result.score for result in results) / len(results)
        print(f"mean_score={mean_score:.2f}")


if __name__ == "__main__":
    main()

