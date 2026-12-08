"""Shared browser helpers."""

from pathlib import Path


def profile_dirs(user_data: Path):
    """Yield profile directories of a Chromium-style user data root."""
    default = user_data / "Default"
    if default.is_dir():
        yield default
        index = 1
        while (candidate := user_data / f"Profile {index}").is_dir():
            yield candidate
            index += 1
        for candidate in user_data.glob("Profile *"):
            if candidate.is_dir() and candidate.name not in {
                f"Profile {i}" for i in range(1, index)
            }:
                yield candidate
        return
    # Opera keeps everything in the root profile
    if any((user_data / n).exists() for n in ("Cookies", "Network", "Login Data")):
        yield user_data
