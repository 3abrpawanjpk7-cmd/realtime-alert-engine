from pathlib import Path
from typing import Iterator


def iter_lines(path: str | Path) -> Iterator[str]:
    file_path = Path(path)
    with file_path.open("r", encoding="utf-8-sig") as handle:
        for raw_line in handle:
            cleaned = raw_line.strip()
            if cleaned:
                yield cleaned
