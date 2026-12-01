import json
import logging
import sys
from unittest.mock import Mock
from xml.etree import ElementTree as ET

import pytest

from src.ad_dns_manager_adws import _pull_with_referral_follow
from src.adws import ADWSConnect, ADWSError, ADWSReferralError
from src.soa import run_cli
from src.soap_templates import NAMESPACES


DN = "CN=TEST,DC=example,DC=com"
OBJECT_REFERENCE = "00112233-4455-6677-8899-aabbccddeeff"


def response(attributes="", empty=False):
    items = "" if empty else (
        '<addata:computer><addata:distinguishedName LdapSyntax="DirectoryString">'
        f"<ad:value>{DN}</ad:value></addata:distinguishedName>"
        f"{attributes}</addata:computer>"
    )
    return ET.fromstring(
        f'<wsen:PullResponse xmlns:wsen="{NAMESPACES["wsen"]}" '
        f'xmlns:addata="{NAMESPACES["addata"]}" xmlns:ad="{NAMESPACES["ad"]}">'
        f"<wsen:Items>{items}</wsen:Items></wsen:PullResponse>"
    )


@pytest.fixture
def client():
    # Exercise collection and formatting without connecting to a domain controller.
    client = object.__new__(ADWSConnect)
    client._resource = "Enumeration"
    client._fqdn = "dc.example.com"
    client._domain = "example.com"
    client._username = "user"
    client._auth = Mock()
    client._schema_attribute_names = None
    client._nmf = Mock()
    client._request_with_retries = Mock(return_value=ET.fromstring(
        f'<response xmlns:wsen="{NAMESPACES["wsen"]}">'
        '<wsen:EnumerationContext>context</wsen:EnumerationContext></response>'
    ))
    client._pull_results = Mock(return_value=(response(), False))
    return client


@pytest.mark.parametrize("debug_only", [False, True])
@pytest.mark.parametrize("level", [logging.INFO, logging.DEBUG])
@pytest.mark.parametrize("empty", [False, True])
def test_lookup_output(client, capsys, caplog, debug_only, level, empty):
    caplog.set_level(level)
    client._pull_results.return_value = (response(empty=empty), False)
    result = client.pull("(objectClass=*)", None, ["distinguishedName"], debug_only=debug_only)
    output = capsys.readouterr()
    visible = not debug_only or level == logging.DEBUG
    expected = "No objects found" if empty else f"distinguishedName: {DN}"
    assert (expected in output.out) == visible
    assert len(client._iter_response_objects(result)) == (0 if empty else 1)
    if not visible:
        assert output.out == output.err == caplog.text == ""
    else:
        assert "Using query:" in caplog.text
        assert "ADWS data collection complete" in output.err + caplog.text


@pytest.mark.parametrize("debug_only", [False, True])
def test_saved_collection_and_recovery(client, capsys, caplog, tmp_path, debug_only):
    caplog.set_level(logging.DEBUG)
    data_path = tmp_path / ".soapy_data"
    client.pull(
        "(objectClass=*)", None, ["distinguishedName"],
        data_path=str(data_path), print_results=False, debug_only=debug_only,
    )
    assert capsys.readouterr().out == ""
    records = [json.loads(line) for line in data_path.read_text().splitlines()]
    assert [record["type"] for record in records] == ["query", "page", "base_complete", "complete"]
    assert ADWSConnect.print_soapy_data(str(data_path)) == (1, 1, 0)
    assert f"distinguishedName: {DN}" in capsys.readouterr().out


@pytest.mark.parametrize("level", [logging.INFO, logging.DEBUG])
def test_ranged_lookup_output(client, capsys, caplog, level):
    caplog.set_level(level)
    initial = response(
        '<addata:member LdapSyntax="DirectoryString" RangeLow="0" RangeHigh="0">'
        '<ad:value>first</ad:value></addata:member>'
    )
    additional = response(
        '<addata:member LdapSyntax="DirectoryString" RangeLow="1" RangeHigh="*">'
        '<ad:value>second</ad:value></addata:member>'
    )
    client._pull_results.side_effect = [(initial, False), (additional, False)]
    result = client.pull("(objectClass=*)", None, ["member"], debug_only=True)
    values = result.findall(".//addata:member/ad:value", NAMESPACES)
    assert [value.text for value in values] == ["first", "second"]
    output = capsys.readouterr()
    if level == logging.INFO:
        assert output.out == output.err == caplog.text == ""
    else:
        assert "second" in output.out
        assert "Collecting ADWS ranged data" in caplog.text


def test_internal_referral_retry_keeps_output_quiet(client, capsys, caplog):
    caplog.set_level(logging.INFO)
    client._request_with_retries.side_effect = [
        ADWSReferralError("other.example.com", DN),
        client._request_with_retries.return_value,
    ]
    client._swap_endpoint = Mock()
    result = _pull_with_referral_follow(client, "(objectClass=*)", None, ["distinguishedName"])
    assert len(client._iter_response_objects(result)) == 1
    client._swap_endpoint.assert_called_once_with("other.example.com", hops=0)
    output = capsys.readouterr()
    assert output.out == output.err == caplog.text == ""


def test_internal_lookup_errors_propagate(client):
    client._pull_results.side_effect = ADWSError("lookup failed")
    with pytest.raises(ADWSError, match="lookup failed"):
        client.pull("(objectClass=*)", None, ["distinguishedName"], debug_only=True)


def test_pull_sends_sdflags_by_default(client):
    ADWSConnect._pull_results(client, client._fqdn, client._nmf, "context")
    request = ET.fromstring(client._request_with_retries.call_args.kwargs["request"])
    control = request.find(".//ad:controls/ad:control", NAMESPACES)
    assert control.attrib["type"] == "1.2.840.113556.1.4.801"
    assert control.findtext("ad:controlValue", namespaces=NAMESPACES) == "MIQAAAADAgEH"


@pytest.mark.parametrize("print_results", [False, True])
def test_enumeration_flags_apply_to_ranged_pulls(client, monkeypatch, capsys, tmp_path, print_results):
    initial = response(
        '<addata:description LdapSyntax="DirectoryString" RangeLow="0" RangeHigh="0">'
        '<ad:value>excluded</ad:value></addata:description>'
        '<addata:member LdapSyntax="DirectoryString" RangeLow="0" RangeHigh="0">'
        '<ad:value>first</ad:value></addata:member>'
    )
    additional = response(
        '<addata:member LdapSyntax="DirectoryString" RangeLow="1" RangeHigh="*">'
        '<ad:value>second</ad:value></addata:member>'
    )
    for page in (initial, additional):
        ET.SubElement(page, f'{{{NAMESPACES["wsen"]}}}EndOfSequence')
        item = page.find(".//addata:computer", NAMESPACES)
        item.remove(item.find("addata:distinguishedName", NAMESPACES))
        reference = ET.SubElement(item, f'{{{NAMESPACES["ad"]}}}objectReferenceProperty')
        ET.SubElement(reference, f'{{{NAMESPACES["ad"]}}}value').text = OBJECT_REFERENCE

    enumerate_response = client._request_with_retries.return_value
    client._request_with_retries.side_effect = [enumerate_response, initial, enumerate_response, additional]
    del client._pull_results
    monkeypatch.setattr(ADWSConnect, "pull_client", Mock(return_value=client))
    monkeypatch.chdir(tmp_path)
    argv = [
        "SOAPy", "example.com/user:password@dc.example.com", "--computers", "--no-sdflags",
        "--filter", "description,distinguishedName,objectSid,member",
        "--exclude-attribute", "DESCRIPTION", "--exclude-attribute", "DISTINGUISHEDNAME",
        "--exclude-attribute", "objectsid",
    ]
    if print_results:
        argv.append("-v")
    monkeypatch.setattr(sys, "argv", argv)
    run_cli()

    live_output = capsys.readouterr().out
    assert ("first" in live_output) == print_results
    assert ("second" in live_output) == print_results
    assert "excluded" not in live_output
    assert "distinguishedName" not in live_output

    calls = [call.kwargs for call in client._request_with_retries.call_args_list]
    assert [call["operation"] for call in calls] == ["Enumerate", "Pull", "Enumerate", "Pull"]
    for call in (calls[1], calls[3]):
        assert ET.fromstring(call["request"]).find(".//ad:controls", NAMESPACES) is None
    for call in (calls[0], calls[2]):
        request = ET.fromstring(call["request"])
        selection = request.findall(".//ad:Selection/ad:SelectionProperty", NAMESPACES)
        assert [entry.text for entry in selection] == ["addata:member"]
    ranged_request = ET.fromstring(calls[2]["request"])
    ldap_query = ranged_request.findtext(".//adlq:Filter", namespaces=NAMESPACES)
    assert ldap_query == r"(objectGUID=\33\22\11\00\55\44\77\66\88\99\aa\bb\cc\dd\ee\ff)"

    spool = (tmp_path / ".soapy_data").read_text()
    assert "excluded" not in spool
    assert DN not in spool
    assert ADWSConnect.print_soapy_data() == (1, 2, 0)
    output = capsys.readouterr().out
    assert "first" in output and "second" in output
    assert "distinguishedName" not in output


@pytest.mark.parametrize("filter_args, error", [
    (["--filter", "*,member"], "single '*'"),
    (["--filter", "description"], "leaves no LDAP attributes"),
])
def test_exclusions_require_remaining_explicit_attributes(monkeypatch, capsys, filter_args, error):
    connect = Mock()
    monkeypatch.setattr(ADWSConnect, "pull_client", connect)
    monkeypatch.setattr(sys, "argv", [
        "SOAPy", "example.com/user:password@dc.example.com", "--computers",
        "--exclude-attribute", "DESCRIPTION", *filter_args,
    ])
    with pytest.raises(SystemExit) as exit_info:
        run_cli()
    assert exit_info.value.code == 2
    assert error in capsys.readouterr().err
    connect.assert_not_called()


def test_default_enumeration_uses_server_attribute_selection(client):
    client.pull("(objectClass=*)", None, None, print_results=False)
    request = ET.fromstring(client._request_with_retries.call_args.kwargs["request"])
    assert request.find(".//ad:Selection", NAMESPACES) is None


def test_custom_data_file_collection_show_and_clear(client, monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("src.soa.logger.init", Mock())
    data_file = tmp_path / "saved results.jsonl"
    default_file = tmp_path / ".soapy_data"
    default_file.write_text("existing default spool")

    # Exercise a referral to ensure the retry uses the same destination.
    original_client = Mock()
    original_client.pull.side_effect = ADWSReferralError("other.example.com", DN)
    connect = Mock(side_effect=[original_client, client])
    monkeypatch.setattr(ADWSConnect, "pull_client", connect)
    monkeypatch.setattr("socket.gethostbyname", Mock(return_value="192.0.2.1"))
    monkeypatch.setattr(sys, "argv", [
        "SOAPy", "example.com/user:password@dc.example.com", "--computers",
        "--data-file", str(data_file),
    ])
    run_cli()
    assert original_client.pull.call_args.kwargs["data_path"] == str(data_file)
    assert data_file.is_file()
    assert f"SOAPy --show --data-file '{data_file}'" in capsys.readouterr().err

    monkeypatch.setattr(sys, "argv", ["SOAPy", "--show", "--data-file", str(data_file)])
    run_cli()
    assert f"distinguishedName: {DN}" in capsys.readouterr().out

    monkeypatch.setattr(sys, "argv", ["SOAPy", "--clear", "--data-file", str(data_file)])
    run_cli()
    run_cli()
    assert not data_file.exists()
    assert default_file.read_text() == "existing default spool"
    assert connect.call_count == 2

    monkeypatch.setattr(sys, "argv", ["SOAPy", "--clear"])
    run_cli()
    assert not default_file.exists()


def test_default_exclusions_use_cached_schema_selection(client, monkeypatch, tmp_path):
    schema_dn = "CN=Schema,CN=Configuration,DC=example,DC=com"
    resource = Mock()
    resource._request_with_retries.return_value = ET.fromstring(
        f'<root xmlns:addata="{NAMESPACES["addata"]}" xmlns:ad="{NAMESPACES["ad"]}">'
        f"<addata:schemanamingcontext><ad:value>{schema_dn}</ad:value></addata:schemanamingcontext></root>"
    )
    connect_resource = Mock(return_value=resource)
    monkeypatch.setattr(ADWSConnect, "put_client", connect_resource)
    monkeypatch.setattr(ADWSConnect, "pull_client", Mock(return_value=client))
    monkeypatch.setattr("src.soa.logger.init", Mock())
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", [
        "SOAPy", "example.com/user:password@dc.example.com", "--computers", "--groups",
        "--exclude-attribute", "DESCRIPTION", "--exclude-attribute", "objectsid",
    ])

    def schema_page(*names):
        items = "".join(
            f"<addata:attributeSchema><addata:ldapDisplayName><ad:value>{name}</ad:value>"
            "</addata:ldapDisplayName></addata:attributeSchema>"
            for name in names
        )
        return ET.fromstring(
            f'<wsen:PullResponse xmlns:wsen="{NAMESPACES["wsen"]}" '
            f'xmlns:addata="{NAMESPACES["addata"]}" xmlns:ad="{NAMESPACES["ad"]}">'
            f"<wsen:Items>{items}</wsen:Items></wsen:PullResponse>"
        )

    client._pull_results.side_effect = [
        (schema_page("description", "customAttribute"), True),
        (schema_page("objectSid", "distinguishedName"), False),
        (response(), False),
        (response(), False),
    ]
    run_cli()

    connect_resource.assert_called_once()
    resource._nmf._sock.close.assert_called_once()
    requests = [
        ET.fromstring(call.kwargs["request"])
        for call in client._request_with_retries.call_args_list
    ]
    schema_request, computers_request, groups_request = requests
    assert schema_request.findtext(".//adlq:BaseObject", namespaces=NAMESPACES) == schema_dn
    assert schema_request.findtext(".//ad:SelectionProperty", namespaces=NAMESPACES) == "addata:lDAPDisplayName"
    assert client._pull_results.call_args_list[0].kwargs["include_sd_flags"] is False
    for request in (computers_request, groups_request):
        selection = request.findall(".//ad:SelectionProperty", NAMESPACES)
        assert [entry.text for entry in selection] == ["addata:customAttribute", "addata:distinguishedName"]


def test_default_exclusions_stop_if_schema_lookup_fails(client, monkeypatch):
    def fail_lookup():
        raise ADWSError("schema unavailable")

    monkeypatch.setattr(client, "_read_schema_attribute_names", fail_lookup)
    with pytest.raises(ADWSError, match="schema unavailable"):
        client.pull("(objectClass=*)", None, None, exclude_attributes=["description"])
    client._request_with_retries.assert_not_called()


def test_exclusions_apply_to_explicit_selection_and_results(client, capsys, tmp_path):
    client._pull_results.return_value = (response(
        '<addata:nTSecurityDescriptor LdapSyntax="OctetString">'
        '<ad:value>excluded</ad:value></addata:nTSecurityDescriptor>'
    ), False)
    data_path = str(tmp_path / ".soapy_data")
    result = client.pull(
        "(objectClass=*)", None, ["distinguishedName", "nTSecurityDescriptor"],
        data_path=data_path, exclude_attributes=["ntsecuritydescriptor"],
    )
    selection = client._request_with_retries.call_args.kwargs["request"]
    assert "addata:distinguishedName" in selection
    assert "addata:nTSecurityDescriptor" not in selection
    assert result.find(".//addata:nTSecurityDescriptor", NAMESPACES) is None
    assert "excluded" not in capsys.readouterr().out

    ADWSConnect.print_soapy_data(data_path, exclude_attributes=["DISTINGUISHEDNAME"])
    assert DN not in capsys.readouterr().out
