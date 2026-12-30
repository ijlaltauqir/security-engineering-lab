"""Find addresses, paths and registry keys in a file. They show what a program can do, and where.

A scan sees everything as small letters, because ignoring the case in the pattern is 8 times slower.
The report shows the original letters.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from ipaddress import ip_address, ip_network

from peek.strings import LETTER, find_utf16

MOST = 20_000  # of each kind. The most in an honest file were 5,280 URLs

# Windows does not allow these in a name. A space is allowed, so nobody knows where a path ends in
# "C:\a.exe was not found". It is better to show too much than too little.
NAME = r'[^\0-\x1f"*/:<>?|\x7f-\xff]'

# The first folders of Linux, macOS and Android.
FOLDERS = (
    "applications|bin|boot|data|dev|etc|home|lib|lib32|lib64|library|media|mnt|opt|private|proc|"
    "root|run|sbin|srv|sys|system|tmp|users|usr|var"
)

PATTERNS = {
    # Go keeps all its texts without a space between them. So the word in front of "http" can be
    # anything, and a URL ends where the next one begins.
    "url": r"""
        (?:https?|ftps?|sftp|wss?|tcp|udp|ldaps?|smb|file|ssh|telnet|irc)://(?=/?[\w%$\[{])
        (?: (?!https?://) [^\0-\x20"'<>\\^`|\x7f-\xff] )++
    """,
    "ip": r"""
        (?<![\w.]) (?:\d{1,3}\.){3} \d{1,3} (?: :\d{1,5}(?!\d) )? (?!\w|\.\w)
        # Every public IPv6 address begins with 2 or 3. And std::set is none.
        | (?<![\w:.]) [23][\da-f]{3}: [\da-f:]{3,34} (?![\w:])
    """,
    "path": rf"""
        # C:\Users\a.exe. The next drive begins another path, but not if a letter is in front of it.
        (?<![a-z\d]) [a-z]:\\ (?: (?! (?<![a-z\d]) [a-z]:\\ ) (?: {NAME} | :\\ ) ){{4,}}+
        # \\server\folder, \\.\PhysicalDrive0 (a whole disk) and \\.\pipe\name
        | \\\\ (?: [.?] | [\w-][\w.-]+ ) \\ \w {NAME}{{2,}}+
        # %TEMP%\a.exe
        | (?: %[\w()]{{2,30}}% | \$env:\w{{2,30}} ) \\ {NAME}++
        # /etc/passwd, but not the end of src/etc/passwd. And ~/.ssh, but not ~/ in random bytes
        | (?<! [\w.%}}~$*)/-] )
          (?: /(?:{FOLDERS}) | \$home | ~(?=/(?:\.\w\w|library/)) )
          (?: / [\w.%+@~$*{{}}=,:-]+ )++
    """,
    # A program normally names HKEY_CURRENT_USER with a number, and only the rest is a text.
    # {4,30}: without the 30, a file full of "hkey_" needs weeks.
    "registry": rf"""
        (?: hkey_[a-z_]{{4,30}} :? \\ | hk(?:lm|cu|cr|cc|u) :? \\ | \\registry\\(?:machine|user)\\
        | software\\ | system\\(?:currentcontrolset|controlset\d) ) {NAME}{{3,}}+
    """,
}
KINDS = {kind: re.compile(text.encode(), re.VERBOSE) for kind, text in PATTERNS.items()}

# In a certificate, names for its parts look like addresses, for example 2.5.4.3 for the owner.
CERTIFICATE_PARTS = [ip_network(net) for net in ("2.5.4.0/24", "2.5.29.0/24", "1.3.101.0/24")]
# And the byte in front of a URL there is its length, and the byte before that is one of these.
CERTIFICATE_TEXTS = b"\x16\x80\x86"


@dataclass(frozen=True, slots=True)
class Indicator:
    kind: str
    value: str
    offset: int
    encoding: str  # "ascii" or "utf-16"


# For each kind, its final kind and value. A dict, so that the same value is there only once.
Found = dict[str, dict[tuple[str, str], Indicator]]


def find_indicators(data: bytes) -> tuple[list[Indicator], list[str]]:
    """Return each value once, in the order of the file, and what is missing in the list."""
    found: Found = {kind: {} for kind in KINDS}
    _search(data, 0, "ascii", found)
    for offset, text in find_utf16(data):
        _search(text, offset, "utf-16", found)
        if offset and LETTER.match(data, offset - 1):
            # An ASCII text ends here. Its last letter and the zero behind it look like UTF-16 too,
            # and "eC:\a.exe" or "7192.0.2.7" would not be found.
            _search(text[1:], offset + 2, "utf-16", found)

    problems = [
        f"there are more than {MOST:,} indicators of the kind {kind}, and the others are missing"
        for kind, values in found.items()
        if len(values) > MOST
    ]
    indicators = [it for values in found.values() for it in list(values.values())[:MOST]]
    return sorted(indicators, key=lambda indicator: indicator.offset), problems


def _search(text: bytes, offset: int, encoding: str, found: Found) -> None:
    small = text.lower()
    step = 2 if encoding == "utf-16" else 1
    for kind, pattern in KINDS.items():
        values = found[kind]
        for match in pattern.finditer(small):
            if len(values) > MOST:  # one more than allowed, to know that something is missing
                break
            start, end = match.span()
            name, value = _clean(kind, text, start, text[start:end].decode("ascii"))
            if value and (name, value) not in values:
                values[name, value] = Indicator(name, value, offset + start * step, encoding)


def _clean(kind: str, text: bytes, start: int, value: str) -> tuple[str, str]:
    """Return the final kind and value. An empty value means that this is no indicator."""
    if kind == "ip":
        return kind, value if _is_computer(value) else ""
    if kind == "url" and (size := _size_in_certificate(text, start, len(value))):
        return "certificate_url", value[:size]
    if kind == "url" and "(" not in value:
        value = value.rstrip(").,:;")  # (see http://example.com/a).
    return kind, value.rstrip(" .,:;'")


def _is_computer(value: str) -> bool:
    """Most numbers such as 4.0.0.0 in a program are versions, and no addresses."""
    host, port = value, ""
    if "." in value:
        host, _, port = value.partition(":")
    try:
        address = ip_address(host)
    except ValueError:  # 300.1.1.1
        return False
    if port or address.version == 6:
        return True  # nobody writes a version with a port
    first, *_, last = address.packed
    return (
        first not in (0, 127)
        and first < 224  # no single computer has such an address
        and last != 0
        and not any(address in net for net in CERTIFICATE_PARTS)
    )


def _size_in_certificate(text: bytes, start: int, size: int) -> int:
    """Return the length of a URL that is part of a certificate, or 0 if it is not.

    There, no zero comes after a text. The next part begins at once, and often with the letter 0.
    So the program strings shows http://ocsp.example.com0C, and this address does not exist.
    """
    if (
        start < 2
        or text[start - 2] not in CERTIFICATE_TEXTS
        or text.startswith(b"\0", start + size)
    ):
        return 0
    real = text[start - 1]
    # Not more than these two letters. Or an attacker could write a small number in front of his
    # URL, and the report would show only the beginning of it.
    return real if real == size or (0 < size - real <= 2 and text[start + real] == ord("0")) else 0


# In a report, also a URL of an unknown kind must not work. So this is less exact than the search.
LINK = re.compile(r"://\S*")
WEB = re.compile(r"http(?=s?\[://\])", re.IGNORECASE)
IP = re.compile(PATTERNS["ip"], re.VERBOSE | re.ASCII | re.IGNORECASE)
SHARE = re.compile(r"\\\\\w[\w.-]*")


def defang(text: str) -> str:
    """Change all addresses in a text, so that nobody opens one by accident with a click.

    http://example.com becomes hxxp[://]example[.]com. Many analysts write it in this way.
    """
    text = LINK.sub(lambda link: _dots(link[0].replace("://", "[://]")), text)
    text = WEB.sub("hxxp", text)
    text = IP.sub(lambda ip: _dots(ip[0]) if "." in ip[0] else ip[0].replace(":", "[:]"), text)
    # Windows opens \\example.com\a like a link too, and it tries to log in there.
    return SHARE.sub(lambda share: _dots(share[0]), text)


def _dots(text: str) -> str:
    return text.replace(".", "[.]")
