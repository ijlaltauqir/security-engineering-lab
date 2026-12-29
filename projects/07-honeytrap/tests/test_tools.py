import time

import pytest

from honeytrap.tools import NAMES, tools_in


def http(agent, target="/"):
    return f"GET {target} HTTP/1.1\r\nHost: 192.0.2.1\r\nUser-Agent: {agent}\r\nAccept: */*\r\n\r\n"


# What the real programs sent to this honeypot.
EXAMPLES = [
    ("curl", http("curl/8.5.0")),
    ("ffuf", http("Fuzz Faster U Fool v2.1.0-dev")),
    ("go", http("Go-http-client/1.1")),
    ("go", "SSH-2.0-Go\r\n\x00\x00"),
    ("gobuster", http("gobuster/3.6")),
    ("hydra", http("Mozilla/4.0 (Hydra)")),
    ("hydra", http("Mozilla/5.0 (Hydra)")),
    ("libssh", "SSH-2.0-libssh_0.10.6\r\n\x00\x00"),
    ("libssh2", "SSH-2.0-libssh2_1.11.0\r\n\x00\x00"),
    ("medusa", "SSH-2.0-MEDUSA_1.0\r\n\x00\x00"),
    ("nikto", http("Mozilla/5.00 (Nikto/2.1.5) (Evasions:None) (Test:map_codes)")),
    ("nmap", http("Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/x)")),
    ("nmap", "SSH-2.0-Nmap-SSH2-Hostkey\r\n"),
    ("nmap", "SSH-2.0-Nmap_SSH2_Enum_Algos\r\n"),
    ("nmap", "SSH-1.5-NmapNSE_1.0\n"),
    ("openssh", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20\r\n\x00"),
    ("paramiko", "SSH-2.0-paramiko_5.1.0\r\n"),
    ("putty", "SSH-2.0-PuTTY_Release_0.81\r\n"),
    ("python", http("python-requests/2.34.2")),
    ("python", http("Python-urllib/3.13")),
    ("python", http("python-httpx/0.29.0")),
    ("python", http("Python/3.13 aiohttp/3.14.5")),
    ("sqlmap", "GET / HTTP/1.1\r\nUser-agent: sqlmap/1.10.12#pip (https://sqlmap.org)\r\n\r\n"),
    ("wget", http("Wget/1.21.4")),
    # The questions of nmap -sV. It does not say its name there.
    ("nmap", "GET /nice%20ports%2C/Tri%6Eity.txt%2ebak HTTP/1.0\r\n\r\n"),
    ("nmap", "\x03\x00\x00*%\xe0\x00\x00\x00\x00\x00Cookie: mstshash=nmap\r\n\x01\x00\x08"),
    ("nmap", "OPTIONS sip:nm SIP/2.0\r\nVia: SIP/2.0/TCP nm;branch=foo\r\nFrom"),
    ("nmap", "\x16\x03\x00\x00i\x01\x00\x00e\x03\x03U\x1c\xa7\xe4random1random2random3random4"),
]


@pytest.mark.parametrize(("tool", "data"), EXAMPLES)
def test_a_real_program(tool, data):
    assert tools_in(data) == {tool}


def test_every_tool_has_a_real_example():
    # A tag that nobody has ever seen would only be a hope.
    assert {tool for tool, _ in EXAMPLES} == set(NAMES)


@pytest.mark.parametrize(
    "data",
    [
        "",
        "\x00\xff",
        "hello\r\n",
        "GET / HTTP/1.0\r\n\r\n",
        http(""),
        http("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"),
        # The word is there, but this is not where a client says its name.
        http("Mozilla/5.0", target="/nmap/sqlmap/curl/wget/(hydra)"),
        "GET / HTTP/1.1\r\nReferer: https://example.com/gobuster/\r\n\r\n",
        "SSH-2.0-GoAnywhere7.4\r\n",
        "SSH-2.0-libsshfoo\r\n",
        "hello SSH-2.0-paramiko_5.1.0\r\n",
    ],
)
def test_no_tool(data):
    assert tools_in(data) == set()


def test_a_client_can_look_like_two_tools():
    data = http("curl/8.5.0", target="/nice%20ports%2C/Tri%6Eity.txt%2ebak")
    assert tools_in(data) == {"curl", "nmap"}


def test_only_the_first_introduction_counts():
    data = "GET / HTTP/1.1\r\nUser-Agent: curl/8.5.0\r\nUser-Agent: sqlmap/1.10\r\n\r\n"
    assert tools_in(data) == {"curl"}


def test_a_client_can_lie():
    # This is a limit, and the README says so. ncrack really sends this.
    assert tools_in("SSH-2.0-OpenSSH_7.1\r\n") == {"openssh"}


def test_much_data_is_no_problem():
    # 1 MB is the maximum of --max-bytes. An expression that goes back again and again would need
    # minutes for it, and not less than a second.
    start = time.monotonic()
    for piece in ("\nuser-agent:", "\nuser-agent", "SSH-", "\r", "A"):
        tools_in((piece * 1_048_576)[:1_048_576])
    assert time.monotonic() - start < 10
