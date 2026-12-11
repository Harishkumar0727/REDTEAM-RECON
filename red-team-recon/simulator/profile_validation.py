from __future__ import annotations

import sys
from typing import Callable, Literal, TextIO

RiskProfile = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]

RISK_PROFILES: tuple[RiskProfile, ...] = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

_NUMERIC_CHOICES: dict[str, RiskProfile] = {
    "1": "LOW",
    "2": "MEDIUM",
    "3": "HIGH",
    "4": "CRITICAL",
}

_NAME_CHOICES: dict[str, RiskProfile] = {
    "low": "LOW",
    "medium": "MEDIUM",
    "high": "HIGH",
    "critical": "CRITICAL",
}

_EXIT_CHOICES = {"0", "exit", "quit", "q"}


def parse_risk_flag(value: str) -> RiskProfile:
    """Validate CLI --risk flag value strictly against supported profiles."""
    cleaned = (value or "").strip().lower()
    if cleaned in _NAME_CHOICES:
        return _NAME_CHOICES[cleaned]
    raise ValueError(
        f"Unsupported risk profile '{value}'. Expected one of: low, medium, high, critical."
    )


def normalize_profile_selection(raw: str) -> RiskProfile | Literal["EXIT"]:
    """Parse an interactive menu selection (numeric 0..4 or case-insensitive name)."""
    cleaned = (raw or "").strip().lower()
    if cleaned in _EXIT_CHOICES:
        return "EXIT"
    if cleaned in _NUMERIC_CHOICES:
        return _NUMERIC_CHOICES[cleaned]
    if cleaned in _NAME_CHOICES:
        return _NAME_CHOICES[cleaned]
    raise ValueError(
        f"Invalid selection '{raw}'. Enter 1-4 (LOW/MEDIUM/HIGH/CRITICAL) or 0 to exit."
    )


def prompt_profile_interactively(
    *,
    input_fn: Callable[[str], str] | None = None,
    stdin: TextIO | None = None,
    out: TextIO | None = None,
) -> RiskProfile | None:
    """Display interactive risk profile selection menu and return chosen profile or None on exit.

    Raises RuntimeError if no interactive stream is available and no custom input_fn is supplied.
    """
    stream_in = stdin or sys.stdin
    stream_out = out or sys.stdout

    if input_fn is None:
        if stream_in is None or stream_in.closed:
            raise RuntimeError(
                "No interactive input available. Pass --risk {low,medium,high,critical}."
            )
        if not stream_in.isatty():
            # Allow piped scripted stdin if lines are actually present; fail cleanly if empty EOF
            pass

    def _read(prompt_text: str) -> str:
        if input_fn is not None:
            return input_fn(prompt_text)
        stream_out.write(prompt_text)
        stream_out.flush()
        line = stream_in.readline()
        if line == "":
            raise EOFError("End of input reached.")
        return line.rstrip("\r\n")

    menu_text = (
        "\nSELECT ENDPOINT RISK PROFILE\n\n"
        "  [1] LOW\n"
        "  [2] MEDIUM\n"
        "  [3] HIGH\n"
        "  [4] CRITICAL\n\n"
        "  [0] EXIT\n"
    )
    stream_out.write(menu_text + "\n")
    stream_out.flush()

    first_attempt = True
    while True:
        try:
            raw = _read("Enter your choice: ")
        except EOFError as exc:
            if first_attempt and (input_fn is None and not getattr(stream_in, "isatty", lambda: False)()):
                raise RuntimeError(
                    "Interactive input unavailable (EOF). Pass --risk {low,medium,high,critical}."
                ) from exc
            stream_out.write("\nInput closed. Exiting without submitting an endpoint.\n")
            stream_out.flush()
            return None

        first_attempt = False
        try:
            parsed = normalize_profile_selection(raw)
        except ValueError as err:
            stream_out.write(f"[!] {err}\n")
            stream_out.flush()
            continue

        if parsed == "EXIT":
            stream_out.write("Exiting without registering an endpoint.\n")
            stream_out.flush()
            return None
        return parsed
