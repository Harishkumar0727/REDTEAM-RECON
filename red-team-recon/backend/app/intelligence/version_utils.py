import re

_VALID_VERSION_RE = re.compile(r"^v?\d+(?:\.\d+){0,4}(?:[a-zA-Z]+\d*)?(?:-[a-zA-Z0-9.]+)?$")


def is_valid_version_format(ver: str | None) -> bool:
    """Return True if version string begins with a numeric version core and uses a supported format."""
    if not ver:
        return False
    cleaned = ver.strip()
    if cleaned.lower() in {"unknown", "n/a", "na", "none", "null", "latest", "dev", "snapshot"}:
        return False
    return bool(_VALID_VERSION_RE.match(cleaned))


def _tokenize_version(ver: str) -> list[tuple[int, str]]:
    """Split version string like '8.9p1' or '3.0.14' into comparable (int, str) tuples."""
    cleaned = ver.strip()
    if cleaned.lower().startswith("v") and len(cleaned) > 1 and cleaned[1].isdigit():
        cleaned = cleaned[1:]

    tokens: list[tuple[int, str]] = []
    for part in re.split(r"[.\-_+]", cleaned):
        if not part:
            continue
        m = re.match(r"^(\d+)([a-zA-Z]*\d*)$", part)
        if m:
            tokens.append((int(m.group(1)), m.group(2).lower()))
        else:
            sub = re.findall(r"(\d+|[a-zA-Z]+)", part)
            for s in sub:
                if s.isdigit():
                    tokens.append((int(s), ""))
                else:
                    tokens.append((0, s.lower()))
    return tokens


def compare_versions(a: str, b: str) -> int:
    """Return -1 if a < b, 0 if a == b, 1 if a > b."""
    ta = _tokenize_version(a)
    tb = _tokenize_version(b)
    max_len = max(len(ta), len(tb))
    ta.extend([(0, "")] * (max_len - len(ta)))
    tb.extend([(0, "")] * (max_len - len(tb)))
    for va, vb in zip(ta, tb):
        if va[0] != vb[0]:
            return -1 if va[0] < vb[0] else 1
        if va[1] != vb[1]:
            return -1 if va[1] < vb[1] else 1
    return 0


def is_version_in_range(version: str, min_inclusive: str, max_inclusive: str) -> bool:
    if not (
        is_valid_version_format(version)
        and is_valid_version_format(min_inclusive)
        and is_valid_version_format(max_inclusive)
    ):
        return False
    return (
        compare_versions(version, min_inclusive) >= 0
        and compare_versions(version, max_inclusive) <= 0
    )
