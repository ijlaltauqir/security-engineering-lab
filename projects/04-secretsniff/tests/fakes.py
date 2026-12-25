"""Fake secrets, made at run time.

No fake secret is written in a file of this repo. GitHub blocks a push with a token in it,
and later secretsniff will scan its own repo. It must not find its own tests there.
"""

from __future__ import annotations

from collections.abc import Callable
from random import Random
from string import ascii_letters, ascii_uppercase, digits

ALNUM = ascii_letters + digits
UPPER = ascii_uppercase + digits
HEX = digits + "abcdef"
BASE64 = ALNUM + "+/"
BASE64URL = ALNUM + "-_"


def seeded(number: int) -> Random:
    return Random(number)  # noqa: S311  the same fake secrets in every run


def pick(rng: Random, alphabet: str, length: int) -> str:
    return "".join(rng.choices(alphabet, k=length))


def key_line(
    rng: Random, name: str = "RSA PRIVATE KEY", between: str = "\n"
) -> tuple[str, str, str]:
    dashes = "-" * 5
    head = f"{dashes}BEGIN {name}{dashes}{between}"
    return head, pick(rng, BASE64, 64), f"\n{dashes}END {name}{dashes}"


def generic_value(rng: Random, length: int = 20) -> str:
    # The rule wants a digit, and one of 30 random values has none. See Limits in the README.
    return pick(rng, ALNUM, length - 1) + pick(rng, digits, 1)


# For each kind of secret: what comes before it, the secret, and what comes after it.
Fake = Callable[[Random], tuple[str, str, str]]
FAKES: dict[str, list[Fake]] = {
    "aws-access-key-id": [
        lambda rng: ("aws_access_key_id = ", "AKIA" + pick(rng, UPPER, 16), ""),
        lambda rng: ('"AccessKeyId": "', "ASIA" + pick(rng, UPPER, 16), '",'),
    ],
    "aws-secret-access-key": [
        lambda rng: ("aws_secret_access_key = ", pick(rng, BASE64, 40), ""),
        lambda rng: ('"SecretAccessKey": "', pick(rng, BASE64, 40), '",'),
        lambda rng: ("export AWS_SECRET_KEY='", pick(rng, BASE64, 40), "'"),
        lambda rng: ("ENV AWS_SECRET_ACCESS_KEY ", pick(rng, BASE64, 40), ""),
        lambda rng: ("<secretAccessKey>", pick(rng, BASE64, 40), "</secretAccessKey>"),
    ],
    "github-token": [
        lambda rng: ("token: ", f"gh{rng.choice('pousr')}_" + pick(rng, ALNUM, 36), ""),
        lambda rng: (
            "https://",
            "github_pat_" + pick(rng, ALNUM, 22) + "_" + pick(rng, ALNUM, 59),
            "@github.com/example/example.git",
        ),
        lambda rng: (
            "GH_TOKEN=",
            f"ghs_{pick(rng, digits, 7)}_{pick(rng, BASE64URL, 36)}"
            f".{pick(rng, BASE64URL, 120)}.{pick(rng, BASE64URL, 342)}",
            "",
        ),
    ],
    "gitlab-token": [
        lambda rng: ("PRIVATE-TOKEN: ", "glpat-" + pick(rng, BASE64URL, 20), ""),
        lambda rng: (
            "GITLAB_TOKEN=",
            f"glpat-{pick(rng, BASE64URL, 40)}.01.{pick(rng, digits + 'abcxyz', 9)}",
            "",
        ),
        lambda rng: ("runner ", "glrt-" + pick(rng, BASE64URL, 20), " registered"),
    ],
    "slack-token": [
        lambda rng: (
            "slack(",
            f"xoxb-{pick(rng, digits, 12)}-{pick(rng, digits, 12)}-{pick(rng, ALNUM, 24)}",
            ")",
        ),
        lambda rng: (
            "SLACK_APP=",
            f"xapp-1-A{pick(rng, UPPER, 10)}-{pick(rng, digits, 13)}-{pick(rng, HEX, 64)}",
            "",
        ),
    ],
    "stripe-live-key": [
        lambda rng: ('stripe.api_key = "', "sk_live_" + pick(rng, ALNUM, 24), '"'),
        lambda rng: ("STRIPE=", "rk_live_" + pick(rng, ALNUM, 99), ""),
    ],
    "google-api-key": [
        lambda rng: ("/maps/api/js?key=", "AIza" + pick(rng, BASE64URL, 35), "&v=3"),
        lambda rng: ("GEMINI_API_KEY=", "AQ.Ab" + pick(rng, BASE64URL, 48), ""),
    ],
    "private-key": [
        key_line,
        lambda rng: key_line(rng, name="PRIVATE KEY"),
        lambda rng: key_line(rng, name="OPENSSH PRIVATE KEY", between="\r\n    "),
        lambda rng: key_line(rng, name="PGP PRIVATE KEY BLOCK", between="\n\n"),
        lambda rng: key_line(
            rng,
            between=f"\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,{pick(rng, HEX, 32)}\n\n",
        ),
    ],
    "url-password": [
        lambda rng: ("DATABASE=postgres://app:", pick(rng, ALNUM, 14), "@db.example.com/app"),
        lambda rng: ("redis://:", pick(rng, ALNUM, 16), "@192.0.2.10:6379"),
        lambda rng: ('git clone "https://me:', pick(rng, ALNUM, 12), '@example.com/x.git"'),
    ],
    "generic-secret": [
        lambda rng: ("DB_PASSWORD=", generic_value(rng), ""),
        lambda rng: ('password = "', generic_value(rng, 16), '"'),
        lambda rng: ('{"client_secret": "', generic_value(rng, 32), '"}'),
        lambda rng: ("  apiKey: '", generic_value(rng, 24), "',"),
        lambda rng: ("'token' => \"", generic_value(rng), '"'),
        lambda rng: ("passphrase := `", generic_value(rng), "`"),
        lambda rng: ("SECRET_KEY_BASE: ", generic_value(rng, 128), ""),
        lambda rng: ("curl example.com/?access_token=", generic_value(rng), ""),
        lambda rng: ('{"access_token": "', generic_value(rng, 900), '"}'),  # as long as a JWT
    ],
}

# One line for each way to write a secret, with the rule that should find it.
CASES = [
    (rule_id, number, fake)
    for rule_id, fakes in FAKES.items()
    for number, fake in enumerate(fakes, start=1)
]
CASE_IDS = [f"{rule_id}-{number}" for rule_id, number, _ in CASES]
