"""The IPv4 addresses of this host's network interfaces (Linux)."""
from __future__ import annotations

import errno
import ipaddress
import socket
import struct

_SIOCGIFADDR = 0x8915


def local_ipv4_addresses() -> list[ipaddress.IPv4Address]:
    """The primary IPv4 address of every interface that has one."""
    import fcntl  # Linux only; imported here so the module imports on any platform.

    addresses = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for _, name in socket.if_nameindex():
            request = struct.pack("256s", name.encode()[:15])
            try:
                reply = fcntl.ioctl(sock.fileno(), _SIOCGIFADDR, request)
            except OSError as e:
                if e.errno == errno.EADDRNOTAVAIL:  # the interface has no IPv4 address
                    continue
                raise
            addresses.append(ipaddress.IPv4Address(reply[20:24]))
    return addresses


def attached_to(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """Whether an interface of this host has an address in `network`."""
    return any(address in network for address in local_ipv4_addresses())
