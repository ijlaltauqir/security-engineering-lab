"""A false SSH server. It records logins and commands, and answers with the table in shell.py.

asyncssh does the protocol and the encryption, but it never gets the socket of the client. It
talks to one end of a socket pair, and this file copies the bytes between the other end and the
Connection. So the limits of the Connection hold here too.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket

import asyncssh
from asyncssh.packet import PacketDecodeError

from honeytrap.connection import READ_SIZE, Connection, Ended
from honeytrap.eventlog import LogFailed
from honeytrap.shell import PASSWORD, PROMPT, USERNAME, WELCOME, reply_to

OPTIONS = {
    # New at each start, so that no secret is on the disk.
    "server_host_keys": [
        asyncssh.generate_private_key(name) for name in ("ssh-ed25519", "ecdsa-sha2-nistp256")
    ],
    # Or asyncssh says its own name, and everybody knows that this is no normal server.
    "server_version": "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
    # Without the slow ones, such as group 18. While one client gets its key, all others wait.
    "kex_algs": [
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group14-sha256",
    ],
    # Compressed, 16 KB can be 16 MB of commands. Then no limit for the network would help.
    "compression_algs": None,
    # If we say nothing, asyncssh allows this, and opens a socket on this computer.
    "agent_forwarding": False,
    "gss_host": None,  # no Kerberos
    "login_timeout": 0,  # none, because Limits.total_seconds is enough
    # The editor of asyncssh keeps a line until it is finished, and loses it if the client leaves.
    "line_editor": False,
    # Normally, bytes that are not UTF-8 end the connection. Here they are interesting.
    "errors": "backslashreplace",
}

# One key that somebody presses is 1 byte for us, but a packet of at least 36 bytes. So the
# network may bring more than the log takes.
NETWORK_FACTOR = 4
# What a line in the log costs, also if there is nearly nothing in it.
LINE_COST = 50

# A client that breaks the rules of SSH is normal here, and so is a name that is not text. Every
# other error is a bug, and the log must show it.
CLIENT_ERRORS = (asyncssh.DisconnectError, PacketDecodeError, UnicodeDecodeError, OSError)

NEWKEYS = 21  # the type of the last packet that is not encrypted


async def ssh(connection: Connection) -> None:
    visitor = Visitor(connection)
    ours, theirs = socket.socketpair()
    ours.setblocking(False)
    server = asyncio.create_task(_serve(theirs, visitor))
    from_client = asyncio.create_task(_copy_from_client(connection, visitor, ours))
    try:
        await _copy_to_client(connection, ours)  # until asyncssh closes its end
    finally:
        from_client.cancel()
        ours.close()
        # Now asyncssh ends too, and gives us the last line. It must be in the log before the
        # event "disconnect".
        await asyncio.wait([server, from_client])
        # Still in "finally", because the client can be gone, and then we do not come further.
        # An error that nobody looks at is not in our log. asyncio prints it, and that is all.
        for error in (visitor.failure, server.exception()):
            if error and not isinstance(error, CLIENT_ERRORS):
                raise error

    if not from_client.cancelled():
        from_client.result()  # raises Ended if the client left, or was too slow


async def _serve(sock: socket.socket, visitor: Visitor) -> None:
    with sock:
        server = await asyncssh.run_server(sock, server_factory=lambda: visitor, **OPTIONS)
        await server.wait_closed()


async def _copy_from_client(connection: Connection, visitor: Visitor, ours: socket.socket) -> None:
    loop = asyncio.get_running_loop()
    # An OSError is from our own socket pair here. asyncssh can close its end at any time.
    with contextlib.suppress(OSError):
        try:
            while connection.received < connection.limits.received_bytes * NETWORK_FACTOR:
                data = await connection.read()
                if visitor.has_keys():
                    # Nobody can read the rest later, because the keys are never written down.
                    # So it is no evidence, and it would only fill the log.
                    del connection.data[length_in_clear(connection.data) :]
                await loop.sock_sendall(ours, data)
            raise Ended("size")
        finally:
            ours.shutdown(socket.SHUT_WR)  # tells asyncssh that this is the end


async def _copy_to_client(connection: Connection, ours: socket.socket) -> None:
    loop = asyncio.get_running_loop()
    with contextlib.suppress(OSError):
        while data := await loop.sock_recv(ours, READ_SIZE):
            await connection.send(data)


def length_in_clear(data: bytes) -> int:
    """How many bytes came before the encryption.

    First there is a line with the version of the client, and then packets: 4 bytes for the
    length, 1 for the padding, 1 for the type, and the rest. The lists of algorithms in them are
    different for each program, so they are good evidence.
    """
    end = data.find(b"\n") + 1
    while len(data) >= end + 6:
        packet_type = data[end + 5]
        end += 4 + int.from_bytes(data[end : end + 4])
        if packet_type == NEWKEYS:
            return end
    return len(data)


def visible(key: str) -> str:
    """Show control characters as ^[ and so on, as Linux does it."""
    return key if key.isprintable() else f"^{chr(ord(key) % 32 + 64)}"


class Visitor(asyncssh.SSHServer):
    """One client. asyncssh asks this class what is allowed.

    The class above says no to everything that is not written here, for example to a tunnel.
    """

    def __init__(self, connection: Connection) -> None:
        self.failure: Exception | None = None
        self.room = connection.limits.received_bytes
        self._connection = connection
        self._ssh: asyncssh.SSHServerConnection | None = None

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self._ssh = conn

    def connection_lost(self, exc: Exception | None) -> None:
        # asyncssh catches every error in this file, also our own, and closes the connection.
        # Only here it says why.
        self.failure = self.failure or exc

    def has_keys(self) -> bool:
        return self._ssh is not None and self._ssh.get_extra_info("recv_cipher") is not None

    def record(self, event: str, **fields: object) -> None:
        # A password can have 60 KB. The beginning is enough, because after it there is no room.
        longest = self._connection.limits.received_bytes
        texts = {name: text[:longest] for name, text in fields.items() if isinstance(text, str)}
        try:
            self._connection.record(event, **fields | texts)
        except LogFailed as error:
            # In connection_lost() of a Session, asyncssh forgets the error. But without a log,
            # the honeypot must stop. So it is kept here, and ssh() raises it again.
            self.failure = error
            raise
        self.spend(LINE_COST + sum(map(len, texts.values())))

    def spend(self, characters: int) -> None:
        """One budget for all that the client writes, and for all that we answer."""
        self.room -= characters
        if self.room < 0:
            raise Ended("size")

    # --- the login

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        accepted = (username, password) == (USERNAME, PASSWORD)
        self._record_login(username, accepted, password=password)
        return accepted

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        # Never the right one. But the same key from two addresses is the same person.
        self._record_login(username, False, key=key.get_fingerprint())
        return False

    def _record_login(
        self, username: str, accepted: bool, password: str | None = None, key: str | None = None
    ) -> None:
        self.record(
            "login",
            username=username,
            password=password,
            key=key,
            accepted=accepted,
            agent=self._ssh.get_extra_info("client_version"),
        )

    # --- after the login

    def session_requested(self) -> Session:
        return Session(self)

    def connection_requested(
        self, dest_host: str, dest_port: int, orig_host: str, orig_port: int
    ) -> bool:
        # "Connect me to example.com, please." The victim there would see our address.
        self.record("forward", kind="connect", host=dest_host, port=dest_port)
        return False

    def server_requested(self, listen_host: str, listen_port: int) -> bool:
        self.record("forward", kind="listen", host=listen_host, port=listen_port)
        return False


class Session(asyncssh.SSHServerSession):
    """One command ("ssh host id"), or a shell that gets one command in each line."""

    def __init__(self, visitor: Visitor) -> None:
        self._visitor = visitor
        self._chan: asyncssh.SSHServerChannel | None = None
        self._command: str | None = None
        self._line = ""  # the one that is not finished
        self._answer = ""  # not sent yet
        self._has_terminal = False
        self._is_over = False

    def connection_made(self, chan: asyncssh.SSHServerChannel) -> None:
        self._chan = chan

    def pty_requested(self, term_type: str, term_size: object, term_modes: object) -> bool:
        self._has_terminal = True
        return True

    def exec_requested(self, command: str) -> bool:
        self._visitor.record("command", kind="exec", command=command)
        self._command = command
        return True

    def subsystem_requested(self, subsystem: str) -> bool:
        self._visitor.record("command", kind="subsystem", command=subsystem)
        return False  # nearly always "sftp", to bring a file

    def shell_requested(self) -> bool:
        return True

    def session_started(self) -> None:
        if self._command is not None:
            self._write(reply_to(self._command))
            self._exit()
        elif self._has_terminal:
            self._write(WELCOME + PROMPT)
            self._send()

    def data_received(self, data: str, datatype: int | None) -> None:
        # Not more than there is room for, because spend() ends the connection then.
        for character in data[: self._visitor.room]:
            if self._is_over:
                return
            if self._has_terminal:
                self._press(character)
            elif character == "\n":
                self._finish_line()
            else:
                self._line += character
        self._visitor.spend(len(data))
        self._send()

    def _press(self, key: str) -> None:
        """Do what a terminal does: show each key. This is the only text that ever goes back."""
        if key in "\r\n":
            self._write("\n")
            self._finish_line()
        elif key in "\b\x7f":
            if self._line:
                self._write("\b \b" * len(visible(self._line[-1])))
                self._line = self._line[:-1]
        elif key == "\x03":  # Ctrl+C. What somebody nearly did is interesting too
            if self._line:
                self._record_line(self._line + key)
            self._line = ""
            self._write("^C\n" + PROMPT)
        elif key == "\x04" and not self._line:  # Ctrl+D
            self._exit()
        else:
            self._line += key
            self._write(visible(key))

    def _finish_line(self) -> None:
        line, self._line = self._line, ""
        self._record_line(line)
        if line.strip() in ("exit", "logout"):
            self._exit()
        else:
            self._write(reply_to(line) + (PROMPT if self._has_terminal else ""))

    def _record_line(self, line: str) -> None:
        if line.strip():
            self._visitor.record("command", kind="shell", command=line)

    def _write(self, text: str) -> None:
        self._visitor.spend(len(text))
        self._answer += text

    def _send(self) -> None:
        # Once for all that came together, and not for each key. Each packet has to be encrypted,
        # and 15,000 of them stopped all other clients for 8 seconds.
        if self._answer:
            newline = "\r\n" if self._has_terminal else "\n"
            self._chan.write(self._answer.replace("\n", newline))
            self._answer = ""

    def _exit(self) -> None:
        self._send()
        self._is_over = True
        self._chan.exit(0)

    def eof_received(self) -> bool:
        if self._line:  # a real shell also runs a last line without a newline
            self._finish_line()
        self._exit()
        return False

    def connection_lost(self, exc: Exception | None) -> None:
        self._record_line(self._line)  # what the client wanted to do next
