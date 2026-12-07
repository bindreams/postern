"""postern.mta.interfaces against the real kernel (Linux only, like the mta container)."""
import ipaddress

from postern.mta import interfaces


def test_local_ipv4_addresses_include_loopback():
    assert ipaddress.IPv4Address("127.0.0.1") in interfaces.local_ipv4_addresses()


def test_attached_to_is_true_for_a_network_holding_a_local_address():
    assert interfaces.attached_to(ipaddress.ip_network("127.0.0.0/8"))


def test_attached_to_is_false_for_a_network_holding_none():
    # TEST-NET-1 (RFC 5737): no host is ever assigned an address in it.
    assert not interfaces.attached_to(ipaddress.ip_network("192.0.2.0/24"))
