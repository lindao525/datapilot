"""Offline suite validation, Python reference output and saved observation scoring."""

import argparse
import json
import re
from pathlib import Path

from datapilot.evaluation import build_reference, load_suite, score_suite, suite_sha256

MAX_INPUT_BYTES = 64 * 1024 * 1024


def _output(name, payload):
    from datapilot.config import Settings

    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}", name):
        raise ValueError("output must be a simple evaluation name")
    settings = Settings()
    root = settings.data_dir / "evaluations"
    if root.is_symlink() or root.resolve().parent != settings.data_dir.resolve():
        raise ValueError("evaluation output directory must remain inside data_dir")
    root.mkdir(parents=True, exist_ok=True)
    for suffix in (".json", ".md"):
        target = root / (name + suffix)
        if target.exists() or target.is_symlink():
            raise ValueError("evaluation output already exists; choose a new name")
    content = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)
    (root / (name + ".json")).write_text(content + "\n", encoding="utf-8")
    if "cases" in payload and "total" in payload:
        lines = [
            f"# 固定样本评测 {payload['suite_version']}",
            "",
            f"通过 {payload['passed']}/{payload['total']}；缺失 {payload['missing']}；"
            f"未完成 {payload['incomplete']}。",
            "",
            payload["interpretation"],
            "",
            "| 用例 | 状态 | 未通过维度 |",
            "|---|---|---|",
        ]
        lines += [
            f"| {c['case_id']} | {c['status']} | {', '.join(c['failures']) or '无'} |"
            for c in payload["cases"]
        ]
        (root / (name + ".md")).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return root / (name + ".json")


def main(argv=None):
    parser = argparse.ArgumentParser(description="DataPilot 固定数据离线质量评测")
    parser.add_argument("command", choices=("validate-suite", "reference", "score"))
    parser.add_argument("--suite", type=Path)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--output", help="保存到 data_dir/evaluations 的新文件名（不带后缀）")
    args = parser.parse_args(argv)
    try:
        suite = load_suite(args.suite)
        if args.command == "validate-suite":
            payload = {
                "suite_version": suite.version,
                "suite_sha256": suite_sha256(suite),
                "data_signature": suite.dataset.signature,
                "cases": len(suite.cases),
            }
        elif args.command == "reference":
            payload = {
                "suite_sha256": suite_sha256(suite),
                "data_signature": suite.dataset.signature,
                "reference": build_reference(suite),
            }
        else:
            if args.input is None or args.input.stat().st_size > MAX_INPUT_BYTES:
                raise ValueError("score requires a bounded saved JSON input")
            envelope = json.loads(args.input.read_bytes())
            payload = score_suite(suite, envelope)
        if args.output:
            print(_output(args.output, payload))
        else:
            print(json.dumps(payload, ensure_ascii=False, sort_keys=True, allow_nan=False))
        return 1 if args.command == "score" and not payload["all_passed"] else 0
    except (ValueError, OSError, KeyError, TypeError):
        parser.exit(2, "评测输入、固定版本或输出路径校验失败；未输出原始输入。\n")


if __name__ == "__main__":
    raise SystemExit(main())
