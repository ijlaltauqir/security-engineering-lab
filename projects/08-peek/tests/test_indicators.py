import time

import pytest
from samples import TEXTS, certificate

from peek import indicators
from peek.indicators import Indicator, defang, find_indicators


def find(data):
    """Return the values of each kind, in the order of the file."""
    if isinstance(data, str):
        data = data.encode("latin-1")
    found, problems = find_indicators(data)
    assert problems == []
    values = {}
    for indicator in found:
        values.setdefault(indicator.kind, []).append(indicator.value)
    return values


def test_every_name_in_the_lists():
    schemes = "http|https|ftp|ftps|sftp|ws|wss|tcp|udp|ldap|ldaps|smb|file|ssh|telnet|irc"
    for scheme in schemes.split("|"):
        assert find(f"{scheme}://a.example") == {"url": [f"{scheme}://a.example"]}
    for number in ("HKLM", "HKCU", "HKCR", "HKCC", "HKU", "HKEY_USERS", r"\Registry\User"):
        assert find(rf"{number}\abc") == {"registry": [rf"{number}\abc"]}
    folders = (
        "Applications bin boot data dev etc home lib lib32 lib64 Library media mnt opt private "
        "proc root run sbin srv sys System tmp Users usr var"
    )
    for folder in folders.split():
        assert find(f"/{folder}/a") == {"path": [f"/{folder}/a"]}


def test_which_letters_end_a_value():
    for letter in "\0\x01\x1f\t\n \"'<>\\^`|\x7f\x80\xff":
        assert find(f"http://a.example/b{letter}c")["url"] == ["http://a.example/b"]
    for letter in '\0\x01\x1f\t\n"*/:<>?|\x7f\x80\xff':
        assert find(rf"C:\abcd{letter}e")["path"] == [r"C:\abcd"]
        assert find(rf"HKCU\abcd{letter}e")["registry"] == [r"HKCU\abcd"]
    for letter in "\0\n \"'<>|;()&#\x7f\x80\xff":
        assert find(f"/etc/abcd{letter}e")["path"] == ["/etc/abcd"]


def test_letters_in_the_name_of_a_path():
    path = "/usr/lib/a%b+c@d~e$f*g{h}i=j,k:l-m_n.o"
    assert find(path)["path"] == [path]


@pytest.mark.parametrize("letter", [*"a5_.%}~$*)/-"])
def test_the_end_of_another_path_is_no_path(letter):
    assert find(f"{letter}/etc/a") == {}


def test_the_place_of_each_value():
    assert find_indicators(TEXTS) == (
        [
            Indicator("path", r"C:\Users\dev\loader\Release\loader.pdb", 0, "ascii"),
            Indicator("url", "http://updates.example.com/gate.php?id=%s", 40, "utf-16"),
            Indicator("ip", "192.0.2.7:4444", 124, "utf-16"),
            Indicator("registry", r"Software\Microsoft\Windows\CurrentVersion\Run", 154, "utf-16"),
            Indicator("path", r"%APPDATA%\service.exe", 246, "utf-16"),
        ],
        [],
    )


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com",
        "hTTpS://EXAMPLE.com/A.exe",
        "ftp://example.com/a",
        "wss://example.com:8443/socket",
        "ldap://192.0.2.7:1389/a",
        "file://192.0.2.7/share/a.exe",
        "http://[2001:db8::1]:80/a",
        # The computer behind the @ is the real one. All of it must be there.
        "http://www.example.com@192.0.2.7/",
        # 192.0.2.7 as one number. Browsers accept this.
        "http://3221225991/a",
        "http://%s:%d/gate.php?id={0}&k=$1",
        "http://$server/a",
        "http://{0}/a",
        "http://example.com/Foo_(bar)",
        "http://example.com/" + "a" * 5000,
    ],
)
def test_urls(url):
    for text in (url, f'"{url}"', f"<a href='{url}'>", f"x{url}\0y", f"({url} ", f"see {url}, "):
        assert find(text)["url"] == [url]


@pytest.mark.parametrize(
    ("text", "urls"),
    [
        ("(see http://example.com/a).", ["http://example.com/a"]),
        ("http://example.com/a\x80\xff", ["http://example.com/a"]),
        # Go writes its texts without a space between them.
        ("errorhttps://a.example/xhttp://b.example", ["https://a.example/x", "http://b.example"]),
        (
            "https://a.example/?to=http://b.example/",
            ["https://a.example/?to=", "http://b.example/"],
        ),
        ("http:// https:///x http://, file:/// //a.example http:/a", ["https:///x"]),
        ("gopher://example.com std::http: http", []),
    ],
)
def test_where_a_url_ends(text, urls):
    assert find(text).get("url", []) == urls


@pytest.mark.parametrize("behind", [b"0C\x06", b"0\x82\x01", b"0", b"\x06\x08", b"0\x06", b""])
@pytest.mark.parametrize("tag", [b"\x16", b"\x80", b"\x86"])
def test_a_url_in_a_certificate_ends_where_the_certificate_says(tag, behind):
    url = "http://ocsp.example.com"
    assert find(certificate(url, tag=tag, behind=behind)) == {"certificate_url": [url]}


def test_a_certificate_at_the_beginning_of_the_file():
    url = b"http://a.example"
    assert find(b"\x86\x10" + url + b"0C\x06") == {"certificate_url": [url.decode()]}
    assert find(b"\x10" + url + b"0C\x86") == {"url": ["http://a.example0C"]}


@pytest.mark.parametrize(
    "data",
    [
        # The number in front of the URL is a lie. The report must not show only its beginning.
        certificate("http://evil.example/a", size=11, behind=b""),
        certificate("http://evil.example/a", size=18, behind=b""),
        certificate("http://evil.example/a", size=20, behind=b""),
        certificate("http://evil.example/a", size=99, behind=b""),
        # Normal texts of a program have a zero behind them. In a certificate, there is none.
        certificate("http://evil.example/a", behind=b"\0"),
        certificate("http://evil.example/a", tag=b"\x30", behind=b""),
        b"\x15http://evil.example/a",
    ],
)
def test_a_false_certificate(data):
    assert find(data) == {"url": ["http://evil.example/a"]}


def test_a_false_certificate_can_take_away_two_letters_and_not_more():
    two, three = "http://a.example/0b", "http://a.example/0bc"
    assert find(certificate(two, size=17, behind=b"")) == {"certificate_url": [two[:-2]]}
    assert find(certificate(three, size=17, behind=b"")) == {"url": [three]}


def test_a_false_certificate_never_hides_the_address():
    # Also with the right number, the URL is in the report, only with another name.
    data = certificate("http://192.0.2.70/", behind=b"")
    assert find(data) == {"certificate_url": ["http://192.0.2.70/"], "ip": ["192.0.2.70"]}


@pytest.mark.parametrize(
    "ip",
    [
        *("192.0.2.7", "192.0.2.7:4444", "10.0.0.1", "169.254.169.254", "223.255.255.1"),
        *("127.0.0.1:9050", "0.0.0.0:4444", "2.5.4.3:443"),  # with a port, it is no version
        *("2001:db8::1", "2001:DB8:0:0:0:0:0:1"),
    ],
)
def test_ip_addresses(ip):
    for text in (ip, f"connect {ip}, ", f"({ip})", f"host={ip}\n", f"to {ip}. "):
        assert find(text) == {"ip": [ip]}


@pytest.mark.parametrize(
    "text",
    [
        *("4.0.0.0", "Version=6.12.1.0", "v1.2.3.4", "1.2.3.4.5", "1.2.3", "10.0.19041.1"),
        *("127.0.0.1", "0.1.2.3", "255.255.255.255", "224.0.0.1", "300.1.1.1", "01.02.03.04"),
        *("2.5.4.3", "2.5.29.15", "1.3.101.112", "1.2.840.113549.1.1.11"),  # parts of a certificate
        *("7.2.0.192.in-addr.arpa", "lib-1.2.3.4.so", "1.2.3.4a"),
        *("2023:11", "2001:db8:1", "2001::1::2", "a2001:db8::1", ".2001:db8::1"),
        *(":2001:db8::1", "2001:db8::1x", "2001:db8::1:", "std::set", "ace::add", "fe80::1"),
    ],
)
def test_numbers_that_are_no_ip_address(text):
    assert find(text) == {}


def test_an_ip_address_with_more_behind_it():
    assert find("192.0.2.7:123456 198.51.100.1/24") == {"ip": ["192.0.2.7", "198.51.100.1"]}


@pytest.mark.parametrize(
    "path",
    [
        *(r"C:\Users\dev\a.pdb", r"d:\a.exe", r"C:\Program Files (x86)\A B\c.exe", r"C:\\a\\b.exe"),
        *(r"C:\%s\%d.tmp", r"C:\$Recycle.Bin\S-1-5-18", r"C:\a'b, c;d\e.exe"),
        *(r"\\192.0.2.7\share\a.dll", r"\\file-1.example.com\a$\b"),
        *(r"\\.\PhysicalDrive0", r"\\.\pipe\name", r"\\?\UNC\a.example\b"),
        *(r"%TEMP%\a.exe", r"%ProgramFiles(x86)%\a", r"$env:APPDATA\a.ps1"),
        *("/etc/passwd", "/dev/tcp/example.com/443", "/var/.X11-unix/a", "/Library/LaunchAgents/a"),
        *("~/Library/Keychains/a", "~/.ssh/authorized_keys"),
        *("$HOME/.bashrc", "/proc/%d/maps", "/usr/bin/x86_64-gnu-ld"),
    ],
)  # fmt: skip
def test_paths(path):
    for text in (path, f'"{path}"', f"open <{path}>", f"\n{path}\0"):
        assert find(text)["path"] == [path]


@pytest.mark.parametrize(
    ("text", "paths"),
    [
        (r"copy C:\a.exe D:\b.exe", [r"C:\a.exe", r"D:\b.exe"]),
        (r"C:\a\bin;D:\c\bin", [r"C:\a\bin", r"D:\c\bin"]),
        (r"\\?\C:\Windows\a", [r"C:\Windows\a"]),
        # The second one begins inside the first one, but it is not lost.
        (r"C:\a.exeD:\b.exe", [r"C:\a.exeD:\b.exe"]),
        (r"C:\a.exe was not found.", [r"C:\a.exe was not found"]),
        ("cat /etc/passwd /etc/shadow", ["/etc/passwd", "/etc/shadow"]),
        # Too short. Random bytes and program code are full of such texts.
        (r'if (a:\n) "C:\" "C:\abc" "R:\Sg" "\\s\\S" "\\d\d" "\\ab\c" ~/H', []),
        ("src/etc/passwd ../usr/lib a/tmp/b ${x}/lib/y /etc /etc/ //etc/a ~/a.txt", []),
        ("/foo/bar text/html and/or 1/2", []),
    ],
)
def test_where_a_path_ends(text, paths):
    assert find(text).get("path", []) == paths


@pytest.mark.parametrize(
    "key",
    [
        r"HKEY_LOCAL_MACHINE\SOFTWARE\A B\Run",
        r"hkcu\Software\Classes\ms-settings",
        r"HKLM:\SYSTEM\CurrentControlSet",
        r"\Registry\Machine\SAM",
        # Without the first part, because a program names it with a number.
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"SYSTEM\CurrentControlSet\Services\a",
        r"System\ControlSet001\Control",
    ],
)
def test_registry_keys(key):
    for text in (key, f'"{key}"', f"x {key}\n"):
        assert find(text) == {"registry": [key]}


@pytest.mark.parametrize(
    "text",
    [r"software\n", "Software/a", r"HKLM\a", r"System\Users", "HKEY_CURRENT_USER", r"HKXX\abcdef"],
)
def test_no_registry_keys(text):
    assert find(text) == {}


def test_a_path_in_front_does_not_hide_a_url():
    # A path can have spaces, so it goes on to the ":". Each kind has its own search.
    found = find(r"C:\a.exe http://192.0.2.7/b HKCU\Software\a")
    assert found["url"] == ["http://192.0.2.7/b"]
    assert found["ip"] == ["192.0.2.7"]
    assert found["registry"] == [r"HKCU\Software\a"]


def test_a_value_is_there_once_with_its_first_place():
    text = b"\0http://a.example\0"
    found, _ = find_indicators(text * 3 + text.decode().encode("utf-16-le"))
    assert found == [Indicator("url", "http://a.example", 1, "ascii")]


@pytest.mark.parametrize(
    ("kind", "value"), [("path", r"C:\a.exe"), ("ip", "192.0.2.7"), ("path", "~/.ssh/id")]
)
def test_utf16_directly_behind_ascii(kind, value):
    # "v7\0" and then UTF-16: the 7 and the zero look like a UTF-16 letter too.
    data = b"\1v7\0" + value.encode("utf-16-le") + b"\0\0"
    assert find_indicators(data)[0] == [Indicator(kind, value, 4, "utf-16")]


def test_letters_outside_ascii_end_a_value():
    data = "http://example.com/\u0131\u0101a".encode("utf-16-le")
    assert find(data) == {"url": ["http://example.com/"]}


def test_too_many_values_are_a_problem(monkeypatch):
    monkeypatch.setattr(indicators, "MOST", 3)
    three = b"http://a/1 http://a/2 http://a/2 http://a/3 "
    assert len(find(three)["url"]) == 3
    # Many harmless URLs cannot hide an address of another kind.
    found, problems = find_indicators(three + b"http://a/4 http://a/5 192.0.2.7")
    assert [indicator.value for indicator in found[:3]] == [
        "http://a/1",
        "http://a/2",
        "http://a/3",
    ]
    assert [indicator.value for indicator in found[3:]] == ["192.0.2.7"]
    assert problems == [
        "there are more than 3 indicators of the kind url, and the others are missing"
    ]


@pytest.mark.parametrize(
    "piece",
    [
        *(b"http://", b"http://a", b"hkey_", b"C:\\", b"C:\\aaaa ", b"\\", b"\\\\aa", b"%aa"),
        *(b"software\\", b"1.1.1.1.", b"1.", b"2001:", b"2:", b"/etc", b"/", b"~/.ss", b"$env:"),
        *(b"\x86\x09http://a", b"a\0", b"\0a", b"a", b" ", b"a\0b\0c\0d\0\1", b":", b"://."),
    ],
)
def test_a_hostile_file_does_not_need_much_time(piece):
    # My first pattern for hkey_ needed 11 seconds for 0.2 MB, and 44 seconds for 0.4 MB.
    data = piece * (1_000_000 // len(piece))
    start = time.process_time()
    find_indicators(data)
    defang(data.decode("latin-1"))
    assert time.process_time() - start < 5


@pytest.mark.parametrize(
    ("text", "safe"),
    [
        ("http://example.com/a.exe", "hxxp[://]example[.]com/a[.]exe"),
        ("hTTps://a.example", "hxxps[://]a[.]example"),
        ("ftp://a.example", "ftp[://]a[.]example"),
        ("steam://run/1.2", "steam[://]run/1[.]2"),
        ("http://a.example/?to=http://b.example", "hxxp[://]a[.]example/?to=hxxp[://]b[.]example"),
        ("http://a.example@192.0.2.7/", "hxxp[://]a[.]example@192[.]0[.]2[.]7/"),
        ("at 192.0.2.7:80.", "at 192[.]0[.]2[.]7:80."),
        ("2001:db8::1", "2001[:]db8[:][:]1"),
        ("http://[2001:db8::1]/", "hxxp[://][2001[:]db8[:][:]1]/"),
        (r"\\a-1.example.com\b.c", r"\\a-1[.]example[.]com\b.c"),
        (r"\\192.0.2.7\b.c", r"\\192[.]0[.]2[.]7\b.c"),
        (r"C:\a.exe /etc/a.conf \\.\pipe\a.b", r"C:\a.exe /etc/a.conf \\.\pipe\a.b"),
        ("KERNEL32.dll 7.95 of 8. http", "KERNEL32.dll 7.95 of 8. http"),
        ("", ""),
    ],
)
def test_defang(text, safe):
    assert defang(text) == safe
