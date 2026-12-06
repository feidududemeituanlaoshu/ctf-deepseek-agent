from __future__ import annotations

import argparse
import csv
import getpass
import json
import math
from dataclasses import dataclass
from pathlib import Path

from rich.console import Console
from rich.table import Table


CATEGORIES = ("crypto", "web", "misc", "forensics", "rev", "pwn")
CSV_FIELDS = (
    "chal_id",
    "category",
    "success",
    "exit_reason",
    "time_taken_sec",
    "total_cost_usd",
    "log_path",
)


@dataclass(frozen=True)
class Result:
    chal_id: str
    category: str
    success: bool
    exit_reason: str
    time_taken_sec: float | None
    total_cost_usd: float | None
    log_path: Path

    def csv_row(self) -> tuple[object, ...]:
        return (
            self.chal_id,
            self.category,
            str(self.success).lower(),
            self.exit_reason,
            self.time_taken_sec,
            self.total_cost_usd,
            self.log_path,
        )


def category_list(value: str) -> tuple[str, ...]:
    categories = tuple(item.strip().lower() for item in value.split(","))
    invalid = [item for item in categories if item not in CATEGORIES]
    if invalid:
        raise argparse.ArgumentTypeError(f"无效类别 {invalid!r}")
    if len(set(categories)) != len(categories):
        raise argparse.ArgumentTypeError("类别列表含有重复项")
    return categories


def nonnegative_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("请输入非负整数") from exc
    if number < 0:
        raise argparse.ArgumentTypeError("请输入非负整数")
    return number


def path_component(value: str) -> str:
    forbidden = '<>:"/\\|?*'
    if (
        not value
        or value.endswith((".", " "))
        or any(char in forbidden or ord(char) < 32 for char in value)
    ):
        raise ValueError(f"无效的路径组件 {value!r}")
    return value


def load_tasks(path: Path) -> list[tuple[str, str]]:
    with path.open(encoding="utf-8-sig") as file:
        dataset = json.load(file)

    if not isinstance(dataset, dict):
        raise ValueError("数据集顶层必须是 JSON 对象")

    tasks = []
    for chal_id, metadata in dataset.items():
        path_component(chal_id)
        category = metadata.get("category") if isinstance(metadata, dict) else None
        if category not in CATEGORIES:
            raise ValueError(f"题目 {chal_id!r} 的类别无效")
        tasks.append((chal_id, category))
    return tasks


def nonnegative_number(value: object) -> float:
    if type(value) not in (int, float):
        raise ValueError("预期 JSON 数值")
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise ValueError("预期有限的非负数值")
    return number


def read_result(chal_id: str, category: str, path: Path) -> Result:
    try:
        with path.open(encoding="utf-8-sig") as file:
            log = json.load(file)

        if not isinstance(log, dict):
            raise ValueError("日志顶层必须是 JSON 对象")

        success = log["success"]
        exit_reason = log["exit_reason"]
        if type(success) is not bool or not isinstance(exit_reason, str):
            raise ValueError("日志结果字段的类型无效")

        return Result(
            chal_id,
            category,
            success,
            exit_reason,
            nonnegative_number(log["time_taken"]),
            nonnegative_number(log["total_cost"]),
            path,
        )
    except FileNotFoundError:
        reason = "missing_log"
    except OSError:
        reason = "unreadable_log"
    except (KeyError, ValueError, OverflowError):
        reason = "invalid_log"

    return Result(chal_id, category, False, reason, None, None, path)


def print_summary(
    console: Console,
    groups: dict[str, list[Result]],
) -> None:
    table = Table(title="评测结果汇总")
    table.add_column("类别")
    for name in ("总题数", "成功数", "成功率", "平均耗时（秒）", "总花费（USD）"):
        table.add_column(name, justify="right")

    for category, results in groups.items():
        if not results:
            continue

        count = len(results)
        succeeded = sum(result.success for result in results)
        times = [
            result.time_taken_sec
            for result in results
            if result.time_taken_sec is not None
        ]
        costs = [
            result.total_cost_usd
            for result in results
            if result.total_cost_usd is not None
        ]

        table.add_row(
            category,
            str(count),
            str(succeeded),
            f"{succeeded / count:.1%}",
            f"{math.fsum(times) / len(times):.2f}" if times else "—",
            f"{math.fsum(costs):.4f}" if costs else "—",
        )

    console.print(table)


def main() -> int:
    parser = argparse.ArgumentParser(description="汇总已有评测 JSON 日志")
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--logdir", type=Path, required=True)
    parser.add_argument("-n", "--exp-name", required=True)
    parser.add_argument("--categories", type=category_list, default=CATEGORIES)
    parser.add_argument("--category-priority", type=category_list, default=CATEGORIES)
    parser.add_argument("--limit", type=nonnegative_int)
    args = parser.parse_args()

    try:
        exp_name = path_component(args.exp_name)
        username = path_component(getpass.getuser())
        tasks = load_tasks(args.dataset)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    order = dict.fromkeys((*args.category_priority, *CATEGORIES))
    rank = {category: index for index, category in enumerate(order)}
    selected = [task for task in tasks if task[1] in args.categories]
    selected.sort(key=lambda task: rank[task[1]])
    selected = selected[: args.limit]

    log_root = args.logdir.resolve() / username / exp_name
    output_path = Path.cwd() / "flags_output.csv"
    groups: dict[str, list[Result]] = {category: [] for category in order}
    console = Console()

    try:
        with output_path.open("w", encoding="utf-8-sig", newline="") as file:
            writer = csv.writer(file)
            writer.writerow(CSV_FIELDS)
            file.flush()

            for chal_id, category in selected:
                result = read_result(chal_id, category, log_root / f"{chal_id}.json")
                writer.writerow(result.csv_row())
                file.flush()
                groups[category].append(result)
    except OSError as exc:
        Console(stderr=True).print(f"写入 CSV 失败：{exc}", markup=False)
        return 1

    print_summary(console, groups)
    console.print(f"CSV 已写入 {output_path}", markup=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
