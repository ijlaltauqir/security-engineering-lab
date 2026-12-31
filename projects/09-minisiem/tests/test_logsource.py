import pytest
from samples import NOON, raw

from minisiem.detection import RuleError, read_search
from minisiem.logsource import CATEGORIES, SERVICES, read_logsource
from minisiem.schema import find_field, parse_event


def looks_at(logsource, **fields):
    test, _ = read_logsource(logsource)
    return test(parse_event(raw(**fields), NOON))


def test_a_category():
    start = {"category": "process_creation"}
    assert looks_at(start, event_category="process", event_type="start")
    assert looks_at(start, event_category=["host", "process"], event_type=["start", "info"])
    assert not looks_at(start, event_category="process", event_type="end")
    assert not looks_at(start, event_category="file", event_type="start")
    assert not looks_at(start)


@pytest.mark.parametrize("name", CATEGORIES)
def test_every_category(name):
    category = CATEGORIES[name]
    _, names = read_logsource({"category": name})
    assert names == category.names
    for ours in names.values():
        find_field(ours)
    read_search(category.where, {})


def test_source_and_destination_are_not_mixed_up():
    _, names = read_logsource({"category": "network_connection"})
    ours = {
        "SourceIp": "192.0.2.1",
        "SourcePort": "40101",
        "DestinationIp": "198.51.100.7",
        "DestinationPort": "443",
        "DestinationHostname": "example.com",
    }
    event = raw(
        source_ip="192.0.2.1",
        source_port=40101,
        destination_ip="198.51.100.7",
        destination_port=443,
        destination_domain="example.com",
    )
    assert read_search(ours, names)(parse_event(event, NOON))


def test_parent_and_child_are_not_mixed_up():
    _, names = read_logsource({"category": "process_creation"})
    search = {
        "Image": "/bin/sh",
        "CommandLine": "sh -c id",
        "ProcessId": "7",
        "ParentImage": "/usr/sbin/nginx",
        "ParentCommandLine": "nginx: worker",
    }
    event = {
        "@timestamp": NOON.isoformat(),
        "process.executable": "/bin/sh",
        "process.command_line": "sh -c id",
        "process.pid": 7,
        "process.parent.executable": "/usr/sbin/nginx",
        "process.parent.command_line": "nginx: worker",
    }
    assert read_search(search, names)(parse_event(event, NOON))


def test_dns():
    for name in ("dns", "dns_query"):
        assert looks_at({"category": name}, **{"dns.question.name": "example.com"})
        assert not looks_at({"category": name}, event_category="network")


def test_a_product():
    linux = {"product": "linux"}
    assert looks_at(linux, **{"host.os.type": "linux"})
    assert not looks_at(linux, **{"host.os.type": "windows"})
    # Syslog never says which system it is. These events must not disappear.
    assert looks_at(linux, message="hello")


def test_a_service():
    ssh = {"service": "sshd"}
    assert looks_at(ssh, event_module="sshd")
    for name in ("sshd", "sshd-session", "sshd-auth"):
        assert looks_at(ssh, process_name=name)
    for name in ("CRON", "crond"):
        assert looks_at({"service": "cron"}, process_name=name)
    assert not looks_at(ssh, process_name="sshd2")
    assert not looks_at(ssh, message="sshd")


@pytest.mark.parametrize("name", SERVICES)
def test_every_service(name):
    assert looks_at({"service": name}, event_module=name)


def test_all_parts_must_fit():
    source = {"category": "process_creation", "product": "linux", "service": "auditd"}
    fields = {"event_category": "process", "event_type": "start", "event_module": "auditd"}
    assert looks_at(source, **fields)
    assert not looks_at(source, **fields, **{"host.os.type": "macos"})
    assert not looks_at(source, **{**fields, "event_module": "sudo"})
    assert not looks_at(source, **{**fields, "event_type": "end"})


def test_the_definition_is_for_people():
    assert looks_at({"product": "linux", "definition": "Install auditd first."})


@pytest.mark.parametrize("nothing", [None, {}, "linux", [], {"definition": "only a text"}])
def test_no_logsource(nothing):
    with pytest.raises(RuleError, match="needs a category, a product or a service"):
        read_logsource(nothing)


@pytest.mark.parametrize(
    ("logsource", "reason"),
    [
        ({"category": "ps_script"}, "'ps_script' is not supported. Supported: authentication, "),
        ({"product": "windows", "service": "security"}, "'security' is not supported"),
        ({"product": "Linux"}, "'Linux' is not supported. Supported: linux, macos, windows"),
        ({"product": None}, "'None' is not supported"),
        ({"product": ["linux"]}, "is not supported"),
        ({"category": {"a": "b"}}, "is not supported"),
        ({"product": "linux", "index": "x"}, "'index' is not supported"),
        ({"product": "\x1b[2J"}, r"'\x1b[2J' is not supported"),
    ],
)
def test_a_logsource_that_is_not_supported(logsource, reason):
    # Ignoring it would be worse: the rule would look at the wrong events.
    with pytest.raises(RuleError) as error:
        read_logsource(logsource)
    assert reason in str(error.value)
