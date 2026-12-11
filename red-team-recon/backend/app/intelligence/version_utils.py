"""Version parsing and comparison with epochs, prereleases, distro suffixes, and branch trains."""

import re

_VALID_VERSION_RE = re.compile(
    r"^(?:\d+:)?v?\d+(?:\.\d+){0,4}(?:[a-zA-Z]+\d*)?(?:[~+\-][a-zA-Z0-9.+_~:-]+)?$"
)
_PRERELEASE_TAGS = ("dev", "alpha", "a", "beta", "b", "rc", "pre", "preview")


def is_valid_version_format(ver: str | None) -> bool:
    """Return True if version string begins with a numeric/epoch core and uses a supported format."""
    if not ver:
        return False
    cleaned = ver.strip()
    if cleaned.lower() in {"unknown", "n/a", "na", "none", "null", "latest", "dev", "snapshot"}:
        return False
    return bool(_VALID_VERSION_RE.match(cleaned))


def split_epoch_and_distro(ver: str) -> tuple[int, str, str]:
    """Return (epoch, upstream_core, distro_revision)."""
    cleaned = ver.strip()
    epoch = 0
    if ":" in cleaned:
        ep_part, rest = cleaned.split(":", 1)
        if ep_part.isdigit():
            epoch = int(ep_part)
            cleaned = rest
    if cleaned.lower().startswith("v") and len(cleaned) > 1 and cleaned[1].isdigit():
        cleaned = cleaned[1:]

    # Separate Debian/Ubuntu/RPM distro revision suffix if present after upstream version
    # e.g. '9.6p1-3ubuntu13.3', '9.2p1-2+deb12u3', '3.0.7-24.el9_4'
    m_distro = re.match(r"^([0-9]+(?:\.[0-9a-zA-Z]+)*)-([0-9]+(?:\+[a-zA-Z0-9.]+|ubuntu[0-9.]+|\.el[0-9_]+.*)?)$", cleaned)
    if m_distro:
        return epoch, m_distro.group(1), m_distro.group(2)
    return epoch, cleaned, ""


def _tokenize_core(ver: str) -> tuple[list[tuple[int, str]], tuple[int, str] | None]:
    """Split upstream version core into numeric/alpha tokens and optional prerelease tag."""
    pre_part: str | None = None
    core = ver
    # Tilde (~rc1) or hyphen prerelease (-rc1, -alpha.2, -beta) sorts BEFORE final release
    m_tilde = re.split(r"~", core, maxsplit=1)
    if len(m_tilde) == 2:
        core, pre_part = m_tilde[0], m_tilde[1]
    else:
        m_pre = re.match(r"^(.+?)-((?:alpha|beta|rc|pre|dev|a|b)[0-9.]*)$", core, flags=re.IGNORECASE)
        if m_pre:
            core, pre_part = m_pre.group(1), m_pre.group(2)

    tokens: list[tuple[int, str]] = []
    for part in re.split(r"[.\-_+]", core):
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

    if pre_part is None:
        return tokens, None

    low_pre = pre_part.lower()
    rank = len(_PRERELEASE_TAGS)
    for idx, tag in enumerate(_PRERELEASE_TAGS):
        if low_pre.startswith(tag):
            rank = idx
            break
    nums = re.findall(r"\d+", low_pre)
    pre_num = int(nums[0]) if nums else 0
    return tokens, (rank, f"{pre_num:06d}:{low_pre}")


def compare_versions(a: str, b: str, *, include_epoch: bool = True) -> int:
    """Return -1 if a < b, 0 if a == b, 1 if a > b."""
    ea, core_a, rev_a = split_epoch_and_distro(a)
    eb, core_b, rev_b = split_epoch_and_distro(b)
    if include_epoch and ea != eb:
        return -1 if ea < eb else 1

    ta, pre_a = _tokenize_core(core_a)
    tb, pre_b = _tokenize_core(core_b)
    max_len = max(len(ta), len(tb))
    ta.extend([(0, "")] * (max_len - len(ta)))
    tb.extend([(0, "")] * (max_len - len(tb)))
    for va, vb in zip(ta, tb):
        if va[0] != vb[0]:
            return -1 if va[0] < vb[0] else 1
        if va[1] != vb[1]:
            return -1 if va[1] < vb[1] else 1

    # Prerelease sorts strictly BEFORE final release (1.0.0-rc1 < 1.0.0)
    if pre_a is not None and pre_b is None:
        return -1
    if pre_a is None and pre_b is not None:
        return 1
    if pre_a is not None and pre_b is not None and pre_a != pre_b:
        return -1 if pre_a < pre_b else 1

    # Compare distro revisions only when both share the same upstream core and both have revisions
    if rev_a and rev_b:
        ra, _ = _tokenize_core(rev_a)
        rb, _ = _tokenize_core(rev_b)
        mlen = max(len(ra), len(rb))
        ra.extend([(0, "")] * (mlen - len(ra)))
        rb.extend([(0, "")] * (mlen - len(rb)))
        for va, vb in zip(ra, rb):
            if va[0] != vb[0]:
                return -1 if va[0] < vb[0] else 1
            if va[1] != vb[1]:
                return -1 if va[1] < vb[1] else 1
    return 0


def compare_upstream_versions(a: str, b: str) -> int:
    """Compare upstream software core ignoring packaging epochs/revisions."""
    _, core_a, _ = split_epoch_and_distro(a)
    _, core_b, _ = split_epoch_and_distro(b)
    return compare_versions(core_a, core_b, include_epoch=False)


def is_version_in_range(version: str, min_inclusive: str, max_inclusive: str) -> bool:
    if not (
        is_valid_version_format(version)
        and is_valid_version_format(min_inclusive)
        and is_valid_version_format(max_inclusive)
    ):
        return False
    return (
        compare_upstream_versions(version, min_inclusive) >= 0
        and compare_upstream_versions(version, max_inclusive) <= 0
    )


def has_distro_suffix(version: str) -> bool:
    _, _, rev = split_epoch_and_distro(version)
    return bool(rev)
