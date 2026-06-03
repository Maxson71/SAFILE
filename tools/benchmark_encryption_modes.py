from __future__ import annotations

import argparse
import csv
import gc
import hashlib
import math
import os
import sys
import time
import tracemalloc
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from crypto_wrapper import CryptoWrapper


DATA_UNIT_SIZE = 4096
XTS_KEY = hashlib.sha512(b"safile-benchmark-xts-key").digest()
BLOCK_TEMPLATE = bytes((index * 31 + 17) % 256 for index in range(DATA_UNIT_SIZE))


@dataclass
class Measurement:
    seconds: float
    peak_mib: float


def parse_sizes(value: str) -> list[int]:
    sizes: list[int] = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        size_mb = int(item)
        if size_mb <= 0:
            raise argparse.ArgumentTypeError("Розмір тестових даних має бути додатним.")
        sizes.append(size_mb * 1024 * 1024)
    if not sizes:
        raise argparse.ArgumentTypeError("Потрібно вказати хоча б один розмір.")
    return sizes


def format_seconds(value: float) -> str:
    return f"{value:.4f}"


def format_mib(value: float) -> str:
    return f"{value:.2f}"


def unit_count(size_bytes: int, data_unit_size: int) -> int:
    return math.ceil(size_bytes / data_unit_size)


def benchmark_unit(index: int, data_unit_size: int) -> bytes:
    unit = bytearray(BLOCK_TEMPLATE[:data_unit_size])
    unit[:8] = index.to_bytes(8, "little", signed=False)
    return bytes(unit)


def make_plaintext(size_bytes: int, data_unit_size: int) -> bytes:
    result = bytearray()
    remaining = size_bytes
    for index in range(unit_count(size_bytes, data_unit_size)):
        unit = benchmark_unit(index, data_unit_size)
        take = min(remaining, data_unit_size)
        result.extend(unit[:take])
        remaining -= take
    return bytes(result)


def measure(func) -> Measurement:
    gc.collect()
    tracemalloc.start()
    start = time.perf_counter()
    func()
    seconds = time.perf_counter() - start
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    gc.collect()
    return Measurement(seconds=seconds, peak_mib=peak / (1024 * 1024))


def encrypt_full_buffer(crypto: CryptoWrapper, plaintext: bytes, data_unit_size: int) -> bytes:
    encrypted = bytearray()
    for index in range(unit_count(len(plaintext), data_unit_size)):
        offset = index * data_unit_size
        chunk = plaintext[offset : offset + data_unit_size]
        if len(chunk) < data_unit_size:
            chunk = chunk + b"\x00" * (data_unit_size - len(chunk))
        encrypted.extend(crypto.encrypt_xts_unit(chunk, XTS_KEY, index, data_unit_size))
    return bytes(encrypted)


def decrypt_full_buffer(crypto: CryptoWrapper, ciphertext: bytes, logical_size: int, data_unit_size: int) -> bytes:
    decrypted = bytearray()
    for index in range(unit_count(logical_size, data_unit_size)):
        offset = index * data_unit_size
        chunk = ciphertext[offset : offset + data_unit_size]
        decrypted.extend(crypto.decrypt_xts_unit(chunk, XTS_KEY, index, data_unit_size))
    return bytes(decrypted[:logical_size])


def full_write(crypto: CryptoWrapper, path: Path, size_bytes: int, data_unit_size: int) -> None:
    plaintext = make_plaintext(size_bytes, data_unit_size)
    ciphertext = encrypt_full_buffer(crypto, plaintext, data_unit_size)
    path.write_bytes(ciphertext)


def full_read(crypto: CryptoWrapper, path: Path, size_bytes: int, data_unit_size: int) -> str:
    ciphertext = path.read_bytes()
    plaintext = decrypt_full_buffer(crypto, ciphertext, size_bytes, data_unit_size)
    return hashlib.blake2b(plaintext, digest_size=16).hexdigest()


def onthefly_write(crypto: CryptoWrapper, path: Path, size_bytes: int, data_unit_size: int) -> None:
    remaining = size_bytes
    with path.open("wb") as target:
        for index in range(unit_count(size_bytes, data_unit_size)):
            unit = benchmark_unit(index, data_unit_size)
            if remaining < data_unit_size:
                unit = unit[:remaining] + b"\x00" * (data_unit_size - remaining)
            target.write(crypto.encrypt_xts_unit(unit, XTS_KEY, index, data_unit_size))
            remaining -= min(remaining, data_unit_size)


def onthefly_read(crypto: CryptoWrapper, path: Path, size_bytes: int, data_unit_size: int) -> str:
    remaining = size_bytes
    digest = hashlib.blake2b(digest_size=16)
    with path.open("rb") as source:
        for index in range(unit_count(size_bytes, data_unit_size)):
            ciphertext = source.read(data_unit_size)
            plaintext = crypto.decrypt_xts_unit(ciphertext, XTS_KEY, index, data_unit_size)
            take = min(remaining, data_unit_size)
            digest.update(plaintext[:take])
            remaining -= take
    return digest.hexdigest()


def sparse_create(path: Path, logical_size: int) -> None:
    with path.open("wb") as target:
        target.write(b"SAF2-BENCHMARK\n")
        target.seek(logical_size - 1)
        target.write(b"\x00")


def full_small_access(crypto: CryptoWrapper, path: Path, logical_size: int, read_size: int, data_unit_size: int) -> bytes:
    ciphertext = path.read_bytes()
    plaintext = decrypt_full_buffer(crypto, ciphertext, logical_size, data_unit_size)
    offset = max(0, logical_size // 2 - read_size // 2)
    return plaintext[offset : offset + read_size]


def onthefly_small_access(
    crypto: CryptoWrapper,
    path: Path,
    logical_size: int,
    read_size: int,
    data_unit_size: int,
) -> bytes:
    offset = max(0, logical_size // 2 - read_size // 2)
    first_unit = offset // data_unit_size
    last_unit = (offset + read_size - 1) // data_unit_size
    result = bytearray()
    with path.open("rb") as source:
        for index in range(first_unit, last_unit + 1):
            source.seek(index * data_unit_size)
            ciphertext = source.read(data_unit_size)
            plaintext = crypto.decrypt_xts_unit(ciphertext, XTS_KEY, index, data_unit_size)
            start = offset - index * data_unit_size if index == first_unit else 0
            end = offset + read_size - index * data_unit_size if index == last_unit else data_unit_size
            result.extend(plaintext[start:end])
    return bytes(result)


def median_measure(repeats: int, func) -> Measurement:
    measurements = [measure(func) for _ in range(repeats)]
    return Measurement(
        seconds=statistics_median(item.seconds for item in measurements),
        peak_mib=statistics_median(item.peak_mib for item in measurements),
    )


def statistics_median(values) -> float:
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def write_csv(rows: list[dict[str, object]], path: Path) -> None:
    if not rows:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def write_markdown(rows: list[dict[str, object]], small_access: list[dict[str, object]], path: Path) -> None:
    lines = [
        "# Результати порівняння повного та on-the-fly шифрування",
        "",
        f"Дата запуску: {datetime.now().isoformat(timespec='seconds')}",
        "",
        "## Таблиця 4.3 - Порівняння часу запису даних",
        "",
        "| Розмір, МБ | Повне шифрування, с | On-the-fly, с |",
        "|---:|---:|---:|",
    ]
    for row in rows:
        lines.append(
            f"| {row['size_mb']} | {format_seconds(row['full_write_s'])} | {format_seconds(row['onthefly_write_s'])} |"
        )

    lines.extend(
        [
            "",
            "## Таблиця 4.4 - Порівняння часу читання даних",
            "",
            "| Розмір, МБ | Повне розшифрування, с | On-the-fly читання, с |",
            "|---:|---:|---:|",
        ]
    )
    for row in rows:
        lines.append(
            f"| {row['size_mb']} | {format_seconds(row['full_read_s'])} | {format_seconds(row['onthefly_read_s'])} |"
        )

    lines.extend(
        [
            "",
            "## Таблиця 4.5 - Порівняння пікового споживання пам'яті",
            "",
            "| Розмір, МБ | Повний запис, МБ | On-the-fly запис, МБ | Повне читання, МБ | On-the-fly читання, МБ |",
            "|---:|---:|---:|---:|---:|",
        ]
    )
    for row in rows:
        lines.append(
            "| "
            f"{row['size_mb']} | {format_mib(row['full_write_peak_mib'])} | "
            f"{format_mib(row['onthefly_write_peak_mib'])} | {format_mib(row['full_read_peak_mib'])} | "
            f"{format_mib(row['onthefly_read_peak_mib'])} |"
        )

    if small_access:
        lines.extend(
            [
                "",
                "## Доступ до малого фрагмента у великому контейнері",
                "",
                "| Режим | Логічний розмір, МБ | Розмір читання, КБ | Час, с | Пам'ять, МБ |",
                "|---|---:|---:|---:|---:|",
            ]
        )
        for row in small_access:
            lines.append(
                f"| {row['mode']} | {row['logical_size_mb']} | {row['read_kb']} | "
                f"{format_seconds(row['seconds'])} | {format_mib(row['peak_mib'])} |"
            )

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_svg(rows: list[dict[str, object]], path: Path) -> None:
    if len(rows) < 2:
        return
    width, height = 920, 520
    left, right, top, bottom = 80, 30, 35, 70
    plot_w = width - left - right
    plot_h = height - top - bottom
    x_values = [float(row["size_mb"]) for row in rows]
    full_values = [float(row["full_write_s"]) + float(row["full_read_s"]) for row in rows]
    fly_values = [float(row["onthefly_write_s"]) + float(row["onthefly_read_s"]) for row in rows]
    max_x = max(x_values)
    max_y = max(full_values + fly_values)

    def point(x_value: float, y_value: float) -> tuple[float, float]:
        x = left + (x_value / max_x) * plot_w
        y = top + plot_h - (y_value / max_y) * plot_h
        return x, y

    def polyline(values: list[float], color: str) -> str:
        points = " ".join(f"{x:.1f},{y:.1f}" for x, y in (point(xv, yv) for xv, yv in zip(x_values, values)))
        return f'<polyline points="{points}" fill="none" stroke="{color}" stroke-width="3"/>'

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        f'<line x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" y2="{top + plot_h}" stroke="#222"/>',
        f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" stroke="#222"/>',
        '<text x="30" y="25" font-family="Arial" font-size="16">Час обробки залежно від розміру даних</text>',
        polyline(full_values, "#d13f31"),
        polyline(fly_values, "#1f7a4d"),
    ]
    for x_value in x_values:
        x, _y = point(x_value, 0)
        svg.append(f'<line x1="{x:.1f}" y1="{top + plot_h}" x2="{x:.1f}" y2="{top + plot_h + 6}" stroke="#222"/>')
        svg.append(f'<text x="{x - 12:.1f}" y="{top + plot_h + 25}" font-family="Arial" font-size="12">{int(x_value)}</text>')
    for step in range(6):
        value = max_y * step / 5
        _x, y = point(0, value)
        svg.append(f'<line x1="{left - 6}" y1="{y:.1f}" x2="{left}" y2="{y:.1f}" stroke="#222"/>')
        svg.append(f'<text x="10" y="{y + 4:.1f}" font-family="Arial" font-size="12">{value:.2f}</text>')
    svg.extend(
        [
            f'<text x="{left + plot_w / 2 - 55:.1f}" y="{height - 25}" font-family="Arial" font-size="14">Розмір даних, МБ</text>',
            '<text x="12" y="270" font-family="Arial" font-size="14" transform="rotate(-90 12,270)">Час, с</text>',
            '<rect x="650" y="45" width="220" height="55" fill="white" stroke="#ccc"/>',
            '<line x1="665" y1="65" x2="705" y2="65" stroke="#d13f31" stroke-width="3"/>',
            '<text x="715" y="69" font-family="Arial" font-size="13">повна обробка</text>',
            '<line x1="665" y1="88" x2="705" y2="88" stroke="#1f7a4d" stroke-width="3"/>',
            '<text x="715" y="92" font-family="Arial" font-size="13">on-the-fly</text>',
            "</svg>",
        ]
    )
    path.write_text("\n".join(svg), encoding="utf-8")


def write_memory_svg(rows: list[dict[str, object]], path: Path) -> None:
    if len(rows) < 2:
        return
    width, height = 920, 520
    left, right, top, bottom = 80, 30, 35, 70
    plot_w = width - left - right
    plot_h = height - top - bottom
    x_values = [float(row["size_mb"]) for row in rows]
    full_values = [float(row["full_read_peak_mib"]) for row in rows]
    fly_values = [float(row["onthefly_read_peak_mib"]) for row in rows]
    max_x = max(x_values)
    max_y = max(full_values + fly_values)

    def point(x_value: float, y_value: float) -> tuple[float, float]:
        x = left + (x_value / max_x) * plot_w
        y = top + plot_h - (y_value / max_y) * plot_h
        return x, y

    def polyline(values: list[float], color: str) -> str:
        points = " ".join(f"{x:.1f},{y:.1f}" for x, y in (point(xv, yv) for xv, yv in zip(x_values, values)))
        return f'<polyline points="{points}" fill="none" stroke="{color}" stroke-width="3"/>'

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        f'<line x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" y2="{top + plot_h}" stroke="#222"/>',
        f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" stroke="#222"/>',
        '<text x="30" y="25" font-family="Arial" font-size="16">Пікове споживання пам\'яті під час читання</text>',
        polyline(full_values, "#d13f31"),
        polyline(fly_values, "#1f7a4d"),
    ]
    for x_value in x_values:
        x, _y = point(x_value, 0)
        svg.append(f'<line x1="{x:.1f}" y1="{top + plot_h}" x2="{x:.1f}" y2="{top + plot_h + 6}" stroke="#222"/>')
        svg.append(f'<text x="{x - 12:.1f}" y="{top + plot_h + 25}" font-family="Arial" font-size="12">{int(x_value)}</text>')
    for step in range(6):
        value = max_y * step / 5
        _x, y = point(0, value)
        svg.append(f'<line x1="{left - 6}" y1="{y:.1f}" x2="{left}" y2="{y:.1f}" stroke="#222"/>')
        svg.append(f'<text x="8" y="{y + 4:.1f}" font-family="Arial" font-size="12">{value:.0f}</text>')
    svg.extend(
        [
            f'<text x="{left + plot_w / 2 - 55:.1f}" y="{height - 25}" font-family="Arial" font-size="14">Розмір даних, МБ</text>',
            '<text x="12" y="285" font-family="Arial" font-size="14" transform="rotate(-90 12,285)">Пам\'ять, МБ</text>',
            '<rect x="650" y="45" width="220" height="55" fill="white" stroke="#ccc"/>',
            '<line x1="665" y1="65" x2="705" y2="65" stroke="#d13f31" stroke-width="3"/>',
            '<text x="715" y="69" font-family="Arial" font-size="13">повна обробка</text>',
            '<line x1="665" y1="88" x2="705" y2="88" stroke="#1f7a4d" stroke-width="3"/>',
            '<text x="715" y="92" font-family="Arial" font-size="13">on-the-fly</text>',
            "</svg>",
        ]
    )
    path.write_text("\n".join(svg), encoding="utf-8")


def write_small_access_svg(rows: list[dict[str, object]], path: Path) -> None:
    if len(rows) != 2:
        return
    width, height = 760, 420
    left, top, bottom = 90, 45, 70
    plot_h = height - top - bottom
    bar_w = 95
    gap = 95
    max_seconds = max(float(row["seconds"]) for row in rows)

    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        '<text x="30" y="25" font-family="Arial" font-size="16">Доступ до 4 КБ у великому контейнері</text>',
        f'<line x1="{left}" y1="{top + plot_h}" x2="{width - 45}" y2="{top + plot_h}" stroke="#222"/>',
        f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" stroke="#222"/>',
    ]
    for index, row in enumerate(rows):
        seconds = float(row["seconds"])
        bar_h = (seconds / max_seconds) * plot_h if max_seconds else 0
        x = left + gap + index * (bar_w + gap)
        y = top + plot_h - bar_h
        color = "#d13f31" if index == 0 else "#1f7a4d"
        label = str(row["mode"])
        svg.append(f'<rect x="{x}" y="{y:.1f}" width="{bar_w}" height="{bar_h:.1f}" fill="{color}"/>')
        svg.append(f'<text x="{x - 12}" y="{top + plot_h + 25}" font-family="Arial" font-size="13">{label}</text>')
        svg.append(f'<text x="{x + 7}" y="{y - 8:.1f}" font-family="Arial" font-size="13">{seconds:.4f} с</text>')
    for step in range(6):
        value = max_seconds * step / 5
        y = top + plot_h - (value / max_seconds) * plot_h if max_seconds else top + plot_h
        svg.append(f'<line x1="{left - 6}" y1="{y:.1f}" x2="{left}" y2="{y:.1f}" stroke="#222"/>')
        svg.append(f'<text x="18" y="{y + 4:.1f}" font-family="Arial" font-size="12">{value:.2f}</text>')
    svg.extend(
        [
            '<text x="12" y="245" font-family="Arial" font-size="14" transform="rotate(-90 12,245)">Час, с</text>',
            "</svg>",
        ]
    )
    path.write_text("\n".join(svg), encoding="utf-8")


def run(args: argparse.Namespace) -> None:
    output_dir = Path(args.output_dir)
    runtime_dir = output_dir / "runtime"
    runtime_dir.mkdir(parents=True, exist_ok=True)

    crypto = CryptoWrapper(args.library_path)
    rows: list[dict[str, object]] = []

    for size_bytes in args.sizes:
        size_mb = size_bytes // (1024 * 1024)
        full_path = runtime_dir / f"full_{size_mb}mb.bin"
        fly_path = runtime_dir / f"onthefly_{size_mb}mb.bin"
        sparse_path = runtime_dir / f"onthefly_sparse_{size_mb}mb.bin"

        full_write_m = median_measure(args.repeats, lambda: full_write(crypto, full_path, size_bytes, args.data_unit_size))
        full_read_m = median_measure(args.repeats, lambda: full_read(crypto, full_path, size_bytes, args.data_unit_size))
        fly_write_m = median_measure(args.repeats, lambda: onthefly_write(crypto, fly_path, size_bytes, args.data_unit_size))
        fly_read_m = median_measure(args.repeats, lambda: onthefly_read(crypto, fly_path, size_bytes, args.data_unit_size))
        sparse_create_m = median_measure(args.repeats, lambda: sparse_create(sparse_path, size_bytes))

        rows.append(
            {
                "size_mb": size_mb,
                "full_write_s": full_write_m.seconds,
                "full_read_s": full_read_m.seconds,
                "onthefly_write_s": fly_write_m.seconds,
                "onthefly_read_s": fly_read_m.seconds,
                "onthefly_sparse_create_s": sparse_create_m.seconds,
                "full_write_peak_mib": full_write_m.peak_mib,
                "full_read_peak_mib": full_read_m.peak_mib,
                "onthefly_write_peak_mib": fly_write_m.peak_mib,
                "onthefly_read_peak_mib": fly_read_m.peak_mib,
            }
        )

    large_size = args.large_container_mb * 1024 * 1024
    full_large = runtime_dir / f"full_{args.large_container_mb}mb.bin"
    fly_large = runtime_dir / f"onthefly_{args.large_container_mb}mb.bin"
    if not full_large.exists():
        full_write(crypto, full_large, large_size, args.data_unit_size)
    if not fly_large.exists():
        onthefly_write(crypto, fly_large, large_size, args.data_unit_size)

    read_size = args.small_read_kb * 1024
    small_access = [
        {
            "mode": "повна обробка",
            "logical_size_mb": args.large_container_mb,
            "read_kb": args.small_read_kb,
            **median_measure(args.repeats, lambda: full_small_access(crypto, full_large, large_size, read_size, args.data_unit_size)).__dict__,
        },
        {
            "mode": "on-the-fly",
            "logical_size_mb": args.large_container_mb,
            "read_kb": args.small_read_kb,
            **median_measure(args.repeats, lambda: onthefly_small_access(crypto, fly_large, large_size, read_size, args.data_unit_size)).__dict__,
        },
    ]

    write_csv(rows, output_dir / "benchmark_encryption_modes.csv")
    write_csv(small_access, output_dir / "benchmark_small_access.csv")
    write_markdown(rows, small_access, output_dir / "benchmark_summary.md")
    write_svg(rows, output_dir / "benchmark_processing_time.svg")
    write_memory_svg(rows, output_dir / "benchmark_memory_peak.svg")
    write_small_access_svg(small_access, output_dir / "benchmark_small_access.svg")
    print(f"Результати збережено у {output_dir.resolve()}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Порівнює повне та on-the-fly шифрування для розділу 4 дипломного проєкту."
    )
    parser.add_argument("--sizes-mb", dest="sizes", type=parse_sizes, default=parse_sizes("1,8,32,128"))
    parser.add_argument("--large-container-mb", type=int, default=128)
    parser.add_argument("--small-read-kb", type=int, default=4)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--data-unit-size", type=int, default=DATA_UNIT_SIZE)
    parser.add_argument("--output-dir", default=str(PROJECT_ROOT / "tests" / ".runtime" / "benchmarks"))
    parser.add_argument("--library-path", default=None)
    args = parser.parse_args()
    if args.repeats <= 0:
        raise SystemExit("--repeats має бути додатним числом.")
    if args.large_container_mb <= 0 or args.small_read_kb <= 0:
        raise SystemExit("Розміри для small-access тесту мають бути додатними.")
    run(args)


if __name__ == "__main__":
    main()
