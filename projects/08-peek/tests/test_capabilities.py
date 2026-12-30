import re
from pathlib import Path

import pytest

from peek.capabilities import LINUX, WINDOWS, Capability, find_capabilities

README = Path(__file__).parents[1] / "README.md"


def can(functions, table):
    return [found.action for found in find_capabilities(functions.split(), table)]


@pytest.mark.parametrize(
    ("functions", "action"),
    [
        ("WriteProcessMemory CreateRemoteThread", "write code into another process and start it"),
        ("ZwMapViewOfSection NtQueueApcThread", "write code into another process and start it"),
        ("ZwWriteVirtualMemory SetThreadContext", "write code into another process and start it"),
        ("MiniDumpWriteDump", "write the memory of a process into a file"),
        ("AdjustTokenPrivileges", "change its own rights"),
        ("CreateProcessAsUserW", "act as another user"),
        ("CheckRemoteDebuggerPresent", "notice a debugger"),
        ("ZwQueryInformationProcess", "notice a debugger"),
        ("Process32NextW", "list the programs that are running"),
        ("CreateProcessA", "start other programs"),
        ("ShellExecuteExW", "start other programs"),
        ("_wsystem", "run commands of the command line"),
        ("CreateServiceA", "add or change a service"),
        ("RegSetValueExA", "change the registry"),
        ("SetFileTime", "change the time of a file"),
        ("GetAsyncKeyState", "read the keyboard, also for other windows"),
        ("SetWindowsHookExW", "read the keyboard, also for other windows"),
        ("GetClipboardData", "read the clipboard"),
        ("GetDC CreateCompatibleBitmap BitBlt", "take a picture of the screen"),
        ("GetWindowDC CreateDIBSection StretchBlt", "take a picture of the screen"),
        ("waveInOpen", "record sound"),
        ("CryptUnprotectData", "read saved passwords"),
        ("CredEnumerateW", "read saved passwords"),
        ("URLDownloadToFileA", "download a file"),
        ("InternetOpenUrlA", "talk to a web server"),
        ("WinHttpSendRequest", "talk to a web server"),
        ("WSAConnect", "connect to another computer"),
        ("sendto", "connect to another computer"),
        ("listen WSAAccept", "wait for connections"),
        ("FindNextFileW BCryptEncrypt", "go through folders and encrypt data"),
        ("ExitWindowsEx", "shut down the computer"),
    ],
)
def test_windows(functions, action):
    assert can(functions, WINDOWS) == [action]


@pytest.mark.parametrize(
    ("functions", "actions"),
    [
        (
            "socket connect dup2 execve",
            [
                "connect another program to the network",
                "start other programs",
                "connect to another computer or program",
            ],
        ),
        ("popen", ["run commands of the shell"]),
        (
            "fexecve memfd_create",
            ["start other programs", "run a program that is only in the memory"],
        ),
        ("ptrace", ["read and change another process"]),
        ("process_vm_writev", ["write into the memory of another process"]),
        ("init_module", ["load a part of the kernel"]),
        ("setuid", ["become another user"]),
        ("getspnam", ["read the passwords of all users"]),
        ("utimensat", ["change the time of a file"]),
        ("pcap_open_live", ["read the traffic of the network"]),
        ("XQueryKeymap", ["read the keyboard, also for other windows"]),
        ("XGetImage", ["take a picture of the screen"]),
        ("bind listen accept4", ["wait for connections"]),
        ("reboot", ["shut down the computer"]),
    ],
)
def test_linux(functions, actions):
    assert can(functions, LINUX) == actions


@pytest.mark.parametrize(
    "functions",
    [
        "",
        "OpenProcess WriteProcessMemory",  # a debugger writes, but starts nothing there
        "CreateRemoteThread",
        "GetDC BitBlt",
        "GetDC CreateCompatibleBitmap",
        "BitBlt CreateCompatibleBitmap",
        "accept",
        "listen",
        "FindNextFileW",
        "BCryptEncrypt",
        "IsDebuggerPresent GetProcAddress LoadLibraryA",  # nearly every honest program has them
        "createprocessa CreateProcessB CreateProcessWW XCreateProcess",
        "ZwCreateProcess Zw",
        "A W",
    ],
)
def test_no_capability(functions):
    assert can(functions, WINDOWS) == []


def test_linux_names_are_not_windows_names():
    assert can("connect listen", LINUX) == ["connect to another computer or program"]
    assert can("execve ptrace setuid", WINDOWS) == []
    assert can("CreateProcessA RegSetValueExW", LINUX) == []


def test_the_evidence_has_every_function_that_fits_and_its_real_name():
    functions = ["a", "CreateRemoteThread", "ZwWriteVirtualMemory", "WriteProcessMemory", "a"]
    assert find_capabilities(functions, WINDOWS) == [
        Capability(
            action="write code into another process and start it",
            technique="T1055",
            functions=["WriteProcessMemory", "ZwWriteVirtualMemory", "CreateRemoteThread"],
        )
    ]
    (found,) = find_capabilities(["CreateProcessW", "CreateProcessA", "CreateProcessW"], WINDOWS)
    assert found.functions == ["CreateProcessW", "CreateProcessA"]


# A name with a spelling mistake is never found, and there is no error. So every name is here for a
# second time. I compared them with the lists of MinGW, glibc and X11, but not the two of libpcap.
REAL_NAMES = {
    "Windows": """
    _popen _wpopen _wsystem accept AcceptEx AdjustTokenPrivileges BCryptEncrypt BitBlt
    ChangeServiceConfigW CheckRemoteDebuggerPresent connect CreateCompatibleBitmap CreateDCW
    CreateDIBSection CreateProcessAsUserW CreateProcessW CreateProcessWithTokenW
    CreateRemoteThread CreateRemoteThreadEx CreateServiceW CredEnumerateW CredReadW CryptEncrypt
    CryptUnprotectData EnumProcesses ExitWindowsEx FindNextFileW GetAsyncKeyState GetClipboardData
    GetDC GetDCEx GetWindowDC HttpSendRequestExW HttpSendRequestW ImpersonateLoggedOnUser
    InitiateSystemShutdownExW InternetOpenUrlW listen mciSendStringW MiniDumpWriteDump
    NtCreateThreadEx NtMapViewOfSection NtQueryInformationProcess NtQueueApcThread
    NtSetContextThread NtSetInformationThread NtSetValueKey NtShutdownSystem NtWriteVirtualMemory
    Process32Next QueueUserAPC RegisterRawInputDevices RegSetKeyValueW RegSetValueExW RegSetValueW
    RtlCreateUserThread sendto SetFileTime SetThreadContext SetThreadToken SetWindowsHookExW
    ShellExecuteEx ShellExecuteW StretchBlt system URLDownloadToCacheFileW URLDownloadToFileW
    VaultGetItem waveInOpen WinExec WinHttpSendRequest WriteProcessMemory WSAAccept WSAConnect
    WSASendTo
    """,
    "Linux": """
    accept accept4 connect dup2 dup3 execl execle execlp execv execve execvp execvpe fexecve
    futimens futimes getspent getspnam getspnam_r init_module listen memfd_create pcap_create
    pcap_open_live popen posix_spawn posix_spawnp process_vm_writev ptrace reboot sendto seteuid
    setresuid setreuid setuid system utime utimensat utimes XGetImage XGrabKeyboard XQueryKeymap
    XShmGetImage
    """,
}


@pytest.mark.parametrize(("system", "table"), [("Windows", WINDOWS), ("Linux", LINUX)])
def test_every_name_in_the_table_is_real(system, table):
    known = set(REAL_NAMES[system].split())
    used = {name for _, _, words in table for name in re.split("[ |]", words)}
    assert used == {name if name in used else name.removesuffix("W") for name in known}


@pytest.mark.parametrize(("system", "table"), [("Windows", WINDOWS), ("Linux", LINUX)])
def test_the_table(system, table):
    readme = README.read_text()
    actions = [action for action, _, _ in table]
    assert len(set(actions)) == len(actions)
    for action, technique, words in table:
        assert f"| {system} | {action[0].upper()}{action[1:]} | {technique} |" in readme
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", technique)
        # A name with a mistake, such as an empty one from "a||b", would never be found.
        assert re.fullmatch(r"\w+(\|\w+)*( \w+(\|\w+)*)*", words)
        # And here are only the general names.
        assert not re.search(r"\bZw|[a-z][AW]\b", words)
