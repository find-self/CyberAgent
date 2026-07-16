from __future__ import annotations

import argparse

from secagent.data import synthesize_cases, write_jsonl


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic security data.")
    parser.add_argument("--out", default="generated/synth_cases.jsonl")
    args = parser.parse_args()

    cases = synthesize_cases()
    write_jsonl(cases, args.out)
    print(f"Wrote {len(cases)} synthetic cases to {args.out}")


if __name__ == "__main__":
    main()

