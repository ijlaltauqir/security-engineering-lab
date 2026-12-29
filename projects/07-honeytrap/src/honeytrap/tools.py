"""Recognise common tools by what they send.

Everything here is a claim of the client. A tag says "this looks like nmap", and never "this is
nmap". Every word below comes from the real program, which I ran against this honeypot.
"""

from __future__ import annotations

import re

# SSH clients say their name in the first line, and HTTP clients in the header User-Agent.
INTRODUCTION = re.compile(r"\A(SSH-[^\r\n]*)|\nuser-agent:([^\r\n]*)", re.IGNORECASE)

# In small letters. The character after a name is important: without the "_", "libssh" would also
# be in "libssh2", and this is another program.
NAMES = {
    "curl": ("curl/",),
    "ffuf": ("fuzz faster u fool",),
    # "\n" is the end of the introduction. Without it, GoAnywhere would be Go too.
    "go": ("go-http-client/", "ssh-2.0-go\n"),
    "gobuster": ("gobuster/",),
    "hydra": ("(hydra)",),
    "libssh": ("libssh_",),
    "libssh2": ("libssh2_",),
    "medusa": ("medusa_",),
    "nikto": ("(nikto/",),
    "nmap": ("nmap",),
    "openssh": ("openssh_",),
    "paramiko": ("paramiko_",),
    "putty": ("putty_",),
    "python": ("python-requests/", "python-urllib/", "python-httpx/", "aiohttp/"),
    "sqlmap": ("sqlmap/",),
    "wget": ("wget/",),
}

# "nmap -sV" does not say its name when it asks "what are you?" in many languages. But some of
# the questions have words in them that nobody else would write.
NMAP_QUESTIONS = (
    "nice%20ports%2c/tri%6eity.txt%2ebak",
    "cookie: mstshash=nmap",
    "options sip:nm sip/2.0",
    "random1random2random3random4",
)


def tools_in(data: str) -> set[str]:
    """Name the tools that fit to the bytes of one connection (the event "data")."""
    match = INTRODUCTION.search(data)
    introduction = f"{match[1] or match[2]}\n".lower() if match else ""
    tools = {tool for tool, names in NAMES.items() if any(name in introduction for name in names)}
    if any(question in data.lower() for question in NMAP_QUESTIONS):
        tools.add("nmap")
    return tools
