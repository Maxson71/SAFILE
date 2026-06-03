from __future__ import annotations

import argparse
import csv
import gc
import hashlib
import math
import sys
import time
import tracemalloc
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from block_store_service import OnTheFlySessionManager
from container_service import EncryptedContainerService
from safile_fs_model import SafileFilesystem


PASSWORD = "benchmark-password"
MIB = 1024 * 1024


@dataclass
class Measurement:
    seconds: float
    peak_mib: float


def parse_mb_list(value: str) -> list[int]:
    result: list[int] = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        mb = int(item)
        if mb <= 0:
            raise argparse.ArgumentTypeError("Розміри мають бути додатними.")
        result.append(mb)
    if not result:
        raise argparse.ArgumentTypeError("Потрібно вказати хоча б один розмір.")
    return result


def deterministic_payload(size_bytes: int) -> bytes:
    block = bytes((index * 17 + 23) % 256 for index in range(1024 * 1024))
    repeats = math.ceil(size_bytes / len(block))
    return (block * repeats)[:size_bytes]


def measure(func) -> Measurement:
    gc.collect()
    tracemalloc.start()
    start = time.perf_counter()
    func()
    seconds = time.perf_counter() - start
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    gc.collect()
    return Measurement(seconds=seconds, peak_mib=peak / MIB)


def median(values: list[float]) -> float:
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def median_measure(repeats: int, func) -> Measurement:
    results = [measure(func) for _ in range(repeats)]
    return Measurement(
        seconds=median([item.seconds for item in results]),
        peak_mib=median([item.peak_mib for item in results]),
    )


def make_service(args: argparse.Namespace) -> EncryptedContainerService:
    service = EncryptedContainerService()
    if args.argon2_memory_kib is not None:
        service.ARGON2_MEMORY_COST_KIB = args.argon2_memory_kib
    if args.argon2_time_cost is not None:
        service.ARGON2_TIME_COST = args.argon2_time_cost
    if args.argon2_parallelism is not None:
        service.ARGON2_PARALLELISM = args.argon2_parallelism
    return service


def create_container(service: EncryptedContainerService, container_path: Path, size_mb: int) -> None:
    service.create_block_container(container_path, size_mb * MIB, PASSWORD)


def open_and_initialize(manager: OnTheFlySessionManager, container_path: Path) -> None:
    with manager.open_session(container_path, PASSWORD, max_cache_units=0) as session:
        fs = SafileFilesystem(session)
        fs.flush()


def write_file(fs: SafileFilesystem, file_mb: int, payload: bytes) -> None:
    file_path = f"/test_{file_mb}mb.bin"
    fs.create(file_path, is_directory=False, allocation_size=len(payload))
    fs.write_file(file_path, payload, 0)
    fs.flush()


def read_file(fs: SafileFilesystem, file_mb: int) -> str:
    file_path = f"/test_{file_mb}mb.bin"
    data = fs.read_file(file_path, 0, file_mb * MIB)
    return hashlib.blake2b(data, digest_size=16).hexdigest()


def can_store_file(container_mb: int, file_mb: int) -> bool:
    usable_mb = container_mb - (SafileFilesystem.CATALOG_REGION_SIZE // MIB) - 4
    return file_mb <= usable_mb


def speed_mib_per_s(size_mb: int, seconds: float) -> float:
    if seconds <= 0:
        return 0.0
    return size_mb / seconds


def write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    if not rows:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def write_markdown(path: Path, container_rows: list[dict[str, object]], io_rows: list[dict[str, object]]) -> None:
    lines = [
        "# Результати аналізу продуктивності SAFILE",
        "",
        f"Дата запуску: {datetime.now().isoformat(timespec='seconds')}",
        "",
        "## Час створення та відкриття контейнерів",
        "",
        "| Контейнер, МБ | Створення, с | Відкриття, с |",
        "|---:|---:|---:|",
    ]
    for row in container_rows:
        lines.append(f"| {row['container_mb']} | {row['create_s']:.4f} | {row['open_s']:.4f} |")

    lines.extend(
        [
            "",
            "## Таблиця 4.6 - Результати вимірювання швидкодії SAFILE",
            "",
            "| Контейнер, МБ | Операція | Розмір даних, МБ | Час виконання, с | Швидкість, МБ/с |",
            "|---:|---|---:|---:|---:|",
        ]
    )
    for row in io_rows:
        lines.append(
            f"| {row['container_mb']} | {row['operation']} | {row['data_mb']} | "
            f"{row['seconds']:.4f} | {row['speed_mib_s']:.2f} |"
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_speed_svg(path: Path, rows: list[dict[str, object]]) -> None:
    if not rows:
        return
    width, height = 980, 560
    left, top, bottom, right = 80, 45, 95, 40
    plot_h = height - top - bottom
    max_speed = max(float(row["speed_mib_s"]) for row in rows)
    groups = sorted({int(row["container_mb"]) for row in rows})
    bar_w = 24
    group_gap = 34
    item_gap = 6
    bars_per_group = max(sum(1 for row in rows if int(row["container_mb"]) == group) for group in groups)
    plot_w = width - left - right
    group_w = min((plot_w - group_gap * (len(groups) - 1)) / len(groups), bars_per_group * (bar_w + item_gap))

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        '<text x="30" y="25" font-family="Arial" font-size="16">Швидкість запису та читання у SAFILE</text>',
        f'<line x1="{left}" y1="{top + plot_h}" x2="{width - right}" y2="{top + plot_h}" stroke="#222"/>',
        f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" stroke="#222"/>',
    ]
    for step in range(6):
        value = max_speed * step / 5
        y = top + plot_h - (value / max_speed) * plot_h if max_speed else top + plot_h
        svg.append(f'<line x1="{left - 6}" y1="{y:.1f}" x2="{left}" y2="{y:.1f}" stroke="#222"/>')
        svg.append(f'<text x="12" y="{y + 4:.1f}" font-family="Arial" font-size="12">{value:.1f}</text>')

    colors = {"Запис файлу": "#2f80ed", "Читання файлу": "#1f9d55"}
    for group_index, group in enumerate(groups):
        group_rows = [row for row in rows if int(row["container_mb"]) == group]
        start_x = left + group_index * (group_w + group_gap) + 25
        for index, row in enumerate(group_rows):
            speed = float(row["speed_mib_s"])
            bar_h = (speed / max_speed) * plot_h if max_speed else 0
            x = start_x + index * (bar_w + item_gap)
            y = top + plot_h - bar_h
            color = colors.get(str(row["operation"]), "#777")
            svg.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w}" height="{bar_h:.1f}" fill="{color}"/>')
        svg.append(
            f'<text x="{start_x + group_w / 2 - 34:.1f}" y="{height - 45}" font-family="Arial" font-size="13">{group} МБ</text>'
        )

    svg.extend(
        [
            '<rect x="735" y="45" width="205" height="55" fill="white" stroke="#ccc"/>',
            '<rect x="750" y="60" width="16" height="12" fill="#2f80ed"/>',
            '<text x="775" y="70" font-family="Arial" font-size="13">запис</text>',
            '<rect x="750" y="83" width="16" height="12" fill="#1f9d55"/>',
            '<text x="775" y="93" font-family="Arial" font-size="13">читання</text>',
            '<text x="12" y="315" font-family="Arial" font-size="14" transform="rotate(-90 12,315)">МБ/с</text>',
            "</svg>",
        ]
    )
    path.write_text("\n".join(svg), encoding="utf-8")


def run(args: argparse.Namespace) -> None:
    output_dir = Path(args.output_dir)
    run_dir = output_dir / "runtime" / datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir.mkdir(parents=True, exist_ok=True)

    service = make_service(args)
    container_rows: list[dict[str, object]] = []
    io_rows: list[dict[str, object]] = []
    payloads = {file_mb: deterministic_payload(file_mb * MIB) for file_mb in args.files_mb}

    for container_mb in args.containers_mb:
        container_path = run_dir / f"safile_{container_mb}mb.sfc"
        state_file = run_dir / f"safile_{container_mb}mb_sessions.json"

        create_m = median_measure(args.repeats, lambda: create_container(service, container_path, container_mb))
        manager = OnTheFlySessionManager(service, state_file=state_file)
        open_m = median_measure(args.repeats, lambda: open_and_initialize(manager, container_path))
        container_rows.append(
            {
                "container_mb": container_mb,
                "create_s": create_m.seconds,
                "open_s": open_m.seconds,
                "create_peak_mib": create_m.peak_mib,
                "open_peak_mib": open_m.peak_mib,
            }
        )

        supported_files = [file_mb for file_mb in args.files_mb if can_store_file(container_mb, file_mb)]

        with manager.open_session(container_path, PASSWORD, max_cache_units=0) as session:
            fs = SafileFilesystem(session)
            for file_mb in supported_files:
                write_m = median_measure(args.repeats, lambda: write_file(fs, file_mb, payloads[file_mb]))
                io_rows.append(
                    {
                        "container_mb": container_mb,
                        "operation": "Запис файлу",
                        "data_mb": file_mb,
                        "seconds": write_m.seconds,
                        "speed_mib_s": speed_mib_per_s(file_mb, write_m.seconds),
                        "peak_mib": write_m.peak_mib,
                    }
                )

        with manager.open_session(container_path, PASSWORD, max_cache_units=0) as session:
            fs = SafileFilesystem(session)
            for file_mb in supported_files:
                read_m = median_measure(args.repeats, lambda: read_file(fs, file_mb))
                io_rows.append(
                    {
                        "container_mb": container_mb,
                        "operation": "Читання файлу",
                        "data_mb": file_mb,
                        "seconds": read_m.seconds,
                        "speed_mib_s": speed_mib_per_s(file_mb, read_m.seconds),
                        "peak_mib": read_m.peak_mib,
                    }
                )

    write_csv(output_dir / "safile_container_performance.csv", container_rows)
    write_csv(output_dir / "safile_file_io_performance.csv", io_rows)
    write_markdown(output_dir / "safile_performance_summary.md", container_rows, io_rows)
    write_speed_svg(output_dir / "safile_io_speed.svg", io_rows)
    print(f"Результати збережено у {output_dir.resolve()}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Вимірює продуктивність SAFILE для розділу 4.3.")
    parser.add_argument("--containers-mb", type=parse_mb_list, default=parse_mb_list("64,256,1024"))
    parser.add_argument("--files-mb", type=parse_mb_list, default=parse_mb_list("1,10,100"))
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--output-dir", default=str(PROJECT_ROOT / "tests" / ".runtime" / "safile_performance"))
    parser.add_argument("--argon2-memory-kib", type=int, default=None)
    parser.add_argument("--argon2-time-cost", type=int, default=None)
    parser.add_argument("--argon2-parallelism", type=int, default=None)
    args = parser.parse_args()
    if args.repeats <= 0:
        raise SystemExit("--repeats має бути додатним числом.")
    if args.repeats != 1:
        raise SystemExit(
            "Для цього benchmark використовуйте --repeats 1: повторний запис реальних файлів займає додатковий простір у контейнері."
        )
    run(args)


if __name__ == "__main__":
    main()
