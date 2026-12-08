"""Telegram Desktop: filtered tdata copy.

A full tdata can be several hundred MB (caches). The session lives in
`key_datas` plus the per-account hex folders (`map*` + small `*-*` blobs), so
those are what we keep.
"""

from pathlib import Path

from .util import APPDATA, copy_file, copy_tree, log

TDATA = APPDATA / "Telegram Desktop/tdata"
SMALL = 4 * 1024 * 1024
CACHE_SKIP = ["cache", "*cache*", "emoji", "*.tmp", "*.log"]


def extract(out_dir: Path):
    if not TDATA.is_dir():
        return 0
    dest = out_dir / "Telegram"
    total = 0
    total += copy_file(TDATA / "key_datas", dest / "key_datas")
    total += copy_file(TDATA / "settingss", dest / "settingss")
    total += copy_file(TDATA / "user_data#2", dest / "user_data#2")
    for entry in TDATA.iterdir():
        try:
            is_file, name, size = entry.is_file(), entry.name, entry.stat().st_size
        except OSError:
            continue
        if is_file:
            if name.startswith(("key_", "map", "settingss", "user_data")) and size < SMALL:
                total += copy_file(entry, dest / name)
            continue
        if entry.name.isupper() or entry.name.startswith("user_data"):
            total += copy_tree(
                entry, dest / entry.name,
                exclude=CACHE_SKIP, max_bytes=SMALL,
            )
    if total:
        log.info("telegram: %d bytes", total)
    return total
