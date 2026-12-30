"""Say what a program can do, from the names of the functions that it takes from the system.

A program that wants to read the clipboard must ask Windows for it, and this needs GetClipboardData.
This is only a hint. Honest programs do most of these things too, and it does not say if and when
the function is used. So a capability is no finding.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from itertools import chain


@dataclass(frozen=True, slots=True)
class Capability:
    action: str
    technique: str  # the number in MITRE ATT&CK
    functions: list[str]  # the evidence


# The action, the technique, and the functions. The program must have one function of every word,
# and "|" is between functions that do the same. So "listen accept|AcceptEx" needs two functions.
Table = tuple[tuple[str, str, str], ...]

# Windows has two versions of most functions with a text, for example CreateProcessA and
# CreateProcessW. And NtX and ZwX are the same function. Here, there is only CreateProcess and NtX.
WINDOWS: Table = (
    (
        "write code into another process and start it",
        "T1055",
        "WriteProcessMemory|NtWriteVirtualMemory|NtMapViewOfSection "
        "CreateRemoteThread|CreateRemoteThreadEx|NtCreateThreadEx|RtlCreateUserThread|"
        "QueueUserAPC|NtQueueApcThread|SetThreadContext|NtSetContextThread",
    ),
    ("write the memory of a process into a file", "T1003.001", "MiniDumpWriteDump"),
    ("change its own rights", "T1134", "AdjustTokenPrivileges"),
    (
        "act as another user",
        "T1134",
        "ImpersonateLoggedOnUser|SetThreadToken|CreateProcessAsUser|CreateProcessWithToken",
    ),
    (
        "notice a debugger",
        "T1622",
        "CheckRemoteDebuggerPresent|NtQueryInformationProcess|NtSetInformationThread",
    ),
    ("list the programs that are running", "T1057", "Process32Next|EnumProcesses"),
    ("start other programs", "T1106", "CreateProcess|ShellExecute|ShellExecuteEx|WinExec"),
    ("run commands of the command line", "T1059.003", "system|_wsystem|_popen|_wpopen"),
    ("add or change a service", "T1543.003", "CreateService|ChangeServiceConfig"),
    ("change the registry", "T1112", "RegSetValue|RegSetValueEx|RegSetKeyValue|NtSetValueKey"),
    ("change the time of a file", "T1070.006", "SetFileTime"),
    (
        "read the keyboard, also for other windows",
        "T1056.001",
        "GetAsyncKeyState|SetWindowsHookEx|RegisterRawInputDevices",
    ),
    ("read the clipboard", "T1115", "GetClipboardData"),
    (
        "take a picture of the screen",
        "T1113",
        "GetDC|GetDCEx|GetWindowDC|CreateDC BitBlt|StretchBlt CreateCompatibleBitmap|"
        "CreateDIBSection",
    ),
    ("record sound", "T1123", "waveInOpen|mciSendString"),
    ("read saved passwords", "T1555", "CryptUnprotectData|CredEnumerate|CredRead|VaultGetItem"),
    ("download a file", "T1105", "URLDownloadToFile|URLDownloadToCacheFile"),
    (
        "talk to a web server",
        "T1071.001",
        "InternetOpenUrl|HttpSendRequest|HttpSendRequestEx|WinHttpSendRequest",
    ),
    ("connect to another computer", "T1095", "connect|WSAConnect|sendto|WSASendTo"),
    ("wait for connections", "T1095", "listen accept|WSAAccept|AcceptEx"),
    ("go through folders and encrypt data", "T1486", "FindNextFile CryptEncrypt|BCryptEncrypt"),
    ("shut down the computer", "T1529", "ExitWindowsEx|InitiateSystemShutdownEx|NtShutdownSystem"),
)

_EXECUTE = "execve|execv|execvp|execvpe|execl|execlp|execle|fexecve"
LINUX: Table = (
    (
        "connect another program to the network",
        "T1059.004",
        f"connect|accept|accept4 dup2|dup3 {_EXECUTE}|posix_spawn|posix_spawnp",
    ),
    ("start other programs", "T1106", f"{_EXECUTE}|posix_spawn|posix_spawnp"),
    ("run commands of the shell", "T1059.004", "system|popen"),
    ("run a program that is only in the memory", "T1620", f"memfd_create {_EXECUTE}"),
    ("read and change another process", "T1055.008", "ptrace"),
    ("write into the memory of another process", "T1055", "process_vm_writev"),
    ("load a part of the kernel", "T1547.006", "init_module"),
    ("become another user", "T1548.001", "setuid|setreuid|setresuid|seteuid"),
    ("read the passwords of all users", "T1003.008", "getspnam|getspnam_r|getspent"),
    ("change the time of a file", "T1070.006", "utime|utimes|utimensat|futimens|futimes"),
    ("read the traffic of the network", "T1040", "pcap_open_live|pcap_create"),
    ("read the keyboard, also for other windows", "T1056.001", "XQueryKeymap|XGrabKeyboard"),
    ("take a picture of the screen", "T1113", "XGetImage|XShmGetImage"),
    # The same functions also connect two programs on one computer.
    ("connect to another computer or program", "T1095", "connect|sendto"),
    ("wait for connections", "T1095", "listen accept|accept4"),
    ("shut down the computer", "T1529", "reboot"),
)


def find_capabilities(functions: Iterable[str], table: Table) -> list[Capability]:
    names: dict[str, list[str]] = {}
    for function in dict.fromkeys(functions):
        for name in _general_names(function):
            names.setdefault(name, []).append(function)

    capabilities = []
    for action, technique, words in table:
        # For each word, the functions of the program that fit.
        found = [
            [function for name in word.split("|") for function in names.get(name, [])]
            for word in words.split()
        ]
        if all(found):
            capabilities.append(Capability(action, technique, list(chain(*found))))
    return capabilities


def _general_names(function: str) -> list[str]:
    """Return the names under which a function can be in the table."""
    names = [function]
    if function.startswith("Zw"):
        names.append("Nt" + function[2:])
    if function.endswith(("A", "W")):
        names.append(function[:-1])
    return names
