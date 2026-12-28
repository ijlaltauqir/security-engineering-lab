"""The answers of the false shell. There is no real one behind it.

As in decoys.py, all answers are written before the first attacker comes. A command is only a
key in a table: nothing is started, no file is opened, and no text of the client comes back.
"""

from __future__ import annotations

import re

# One account with one password, like on a real computer. If every password was right, or every
# third one, a program that tries a few of them would see at once that this is a trap.
USERNAME = "root"
PASSWORD = "123456"  # noqa: S105 - false on purpose. It opens only this table

WELCOME = "Welcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-45-generic x86_64)\n\n"
PROMPT = "root@web01:~# "

_KERNEL = "6.8.0-45-generic #45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024 x86_64"

# The questions that programs ask first: who am I, what computer is this, and is it a good one?
REPLIES = {
    "whoami": "root\n",
    "id": "uid=0(root) gid=0(root) groups=0(root)\n",
    "pwd": "/root\n",
    "hostname": "web01\n",
    "uname": "Linux\n",
    "uname -m": "x86_64\n",
    "uname -r": "6.8.0-45-generic\n",
    "uname -a": f"Linux web01 {_KERNEL} x86_64 x86_64 GNU/Linux\n",
    "uname -s -v -n -r -m": f"Linux web01 {_KERNEL}\n",
    "nproc": "2\n",
    "cat /proc/cpuinfo | grep name | wc -l": "2\n",
    "cat /etc/issue": "Ubuntu 24.04.1 LTS \\n \\l\n\n",
    "cat /etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "sshd:x:101:65534::/run/sshd:/usr/sbin/nologin\n"
    ),
    "free -m": (
        "               total        used        free      shared  buff/cache   available\n"
        "Mem:            3915         611        2290           2        1287        3304\n"
        "Swap:              0           0           0\n"
    ),
}

# Attackers send many commands in one line: "cd /tmp; wget ...; chmod 777 x; ./x".
SEPARATOR = re.compile(r"&&|[;\n]")
# "id;id;id;..." is small, but the answer is not.
LONGEST_REPLY = 4096


def reply_to(command: str) -> str:
    """Look up the answer. For everything that is not in the table, there is none.

    No answer looks like success, as for "cd" or "chmod". So a program goes on, and shows its
    next step. "command not found" would end it, and it would have to repeat the attacker's text.
    """
    parts = (" ".join(part.split()) for part in SEPARATOR.split(command))
    return "".join(REPLIES.get(part, "") for part in parts)[:LONGEST_REPLY]
