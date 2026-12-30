"""Turn the findings into one number, so that a person knows which file to look at first.

The number is only a sum, and every report shows its parts. I chose the points by hand, and then I
measured honest files with them, see the README. So 70 does not mean "70% malware".
"""

from __future__ import annotations

from dataclasses import dataclass

from peek.capabilities import Capability
from peek.disguise import Finding

MAXIMUM = 100
HIGH = 60
MEDIUM = 30

# No finding alone reaches HIGH, because every rule can be wrong. That needs two reasons.
FINDINGS = {
    # The name or the format is a lie.
    "reversed_name": 50,
    "hidden_extension": 40,
    "two_formats": 15,
    "wrong_extension": 15,
    # The program hides something. The first four are often one trick: a packer does all of them,
    # and there are honest packed programs. So together, they are only MEDIUM.
    "packed": 15,
    "writable_code": 10,
    "few_imports": 10,
    "upx": 5,
    "strange_start": 15,
    "no_sections": 15,
    "bad_signature": 40,
    "hidden_in_signature": 40,
    "false_header": 40,
    "false_sections": 40,
    # It has texts that are common in malware.
    "delete_backups": 50,
    "dump_passwords": 50,
    "ransom_note": 50,
    "web_shell": 50,
    "clear_logs": 40,
    "crypto_miner": 40,
    "disable_defender": 40,
    "hidden_powershell": 40,
    "memory_loader": 40,
    "network_shell": 40,
    "saved_passwords": 40,
    "skip_question": 40,
    "chat_key": 30,
    "encoded_program": 30,
    "sandbox_check": 20,
}

# What a program can do is only a hint, so it has few points. An action that is not here has none,
# because too many honest programs do it. An example is to start another program.
HINTS = {
    "write code into another process and start it": 15,
    "go through folders and encrypt data": 10,
    "read saved passwords": 10,
    "write the memory of a process into a file": 10,
    "act as another user": 5,
    "download a file": 5,
    "notice a debugger": 5,
    "read the clipboard": 5,
    "connect another program to the network": 10,
    "load a part of the kernel": 10,
    "read the passwords of all users": 10,
    "run a program that is only in the memory": 10,
    "write into the memory of another process": 10,
    "read and change another process": 5,
    "read the keyboard, also for other windows": 5,
    "read the traffic of the network": 5,
}
# Only the heaviest ones count. A large honest program can do many things, and hints alone must
# never be MEDIUM.
MOST_HINTS = 2


@dataclass(frozen=True, slots=True)
class Reason:
    points: int
    name: str  # the rule of a finding, or what the program can do


@dataclass(frozen=True, slots=True)
class Score:
    points: int
    level: str  # "nothing found", "low", "medium", "high" or "unknown"
    complete: bool  # if not, a part of the file was not read, and the number can be too small
    reasons: list[Reason]  # the heaviest first


def rate(findings: list[Finding], capabilities: list[Capability], *, complete: bool) -> Score:
    # A dict, because a rule counts only once, also if it found two places.
    rules = dict.fromkeys(found.rule for found in findings)
    # A rule without points must be an error here. With 0, nobody would notice it.
    reasons = [Reason(FINDINGS[rule], rule) for rule in rules]
    hints = [Reason(HINTS[can.action], can.action) for can in capabilities if can.action in HINTS]
    reasons += _heaviest_first(hints)[:MOST_HINTS]
    points = min(sum(reason.points for reason in reasons), MAXIMUM)
    return Score(points, _find_level(points, complete), complete, _heaviest_first(reasons))


def _find_level(points: int, complete: bool) -> str:
    if points >= HIGH:
        return "high"
    # What is missing can only make it more. So "low" would be a promise that nobody can give.
    if not complete:
        return "unknown"
    if points >= MEDIUM:
        return "medium"
    return "low" if points else "nothing found"


def _heaviest_first(reasons: list[Reason]) -> list[Reason]:
    return sorted(reasons, key=lambda reason: reason.points, reverse=True)
