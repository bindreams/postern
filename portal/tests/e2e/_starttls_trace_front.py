"""STARTTLS front for ``openssl s_server -trace``, run as its own container on the e2e-mta network.

Arguments: front port, s_server port, certificate, key, s_server ``-groups`` list.

Prints ``READY`` once listening; after one client's STARTTLS, splices it to s_server, which completes the handshake,
sends a 421 (from stdin) and closes. Then prints ``TRACE`` and the s_server trace, and exits with s_server's status.
"""

import socket
import subprocess
import sys
import threading
from pathlib import Path

TRACE_PATH = Path("/tmp/starttls-front-trace.txt")


def read_line(sock: socket.socket) -> bytes:
    """One CRLF-terminated line, read a byte at a time so nothing after it leaves the socket."""
    line = b""
    while not line.endswith(b"\r\n"):
        byte = sock.recv(1)
        if not byte:
            return line
        line += byte
    return line


def pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while data := src.recv(65536):
            dst.sendall(data)
    except OSError as e:
        print(f"splice: {e!r}", file=sys.stderr, flush=True)
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def main() -> None:
    front_port, server_port, cert, key, groups = sys.argv[1:]
    server = subprocess.Popen(
        [
            "openssl", "s_server", "-accept", f"127.0.0.1:{server_port}", "-naccept", "1", "-cert", cert, "-key", key,
            "-groups", groups, "-trace", "-msgfile",
            str(TRACE_PATH)
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    assert server.stdin is not None and server.stdout is not None
    # Read only once a client is connected: the first SSL_write completes the handshake, then end of input closes.
    server.stdin.write("421 4.3.0 starttls-front.test closing\r\n")
    server.stdin.close()
    server_output: list[str] = []
    for line in server.stdout:
        server_output.append(line)
        if line.strip() == "ACCEPT":
            break
    else:
        sys.exit("s_server exited before listening:\n" + "".join(server_output))
    drain = threading.Thread(target=lambda: server_output.extend(server.stdout or ()))
    drain.start()

    with socket.create_server(("0.0.0.0", int(front_port))) as listener:
        print("READY", flush=True)
        client, _ = listener.accept()

    client.sendall(b"220 starttls-front.test ESMTP\r\n")
    while True:
        verb = read_line(client).split(b" ", 1)[0].strip().upper()
        if verb in (b"EHLO", b"HELO"):
            client.sendall(b"250-starttls-front.test\r\n250 STARTTLS\r\n")
        elif verb == b"STARTTLS":
            client.sendall(b"220 2.0.0 Ready to start TLS\r\n")
            break
        else:
            server.kill()
            sys.exit(f"client sent {verb!r} instead of STARTTLS")

    upstream = socket.create_connection(("127.0.0.1", int(server_port)))
    pumps = [
        threading.Thread(target=pump, args=(client, upstream)),
        threading.Thread(target=pump, args=(upstream, client))
    ]
    for t in pumps:
        t.start()
    for t in pumps:
        t.join()
    server.wait()
    drain.join()
    print("".join(server_output))
    print("TRACE")
    print(TRACE_PATH.read_text(), flush=True)
    if server.returncode != 0:
        print(f"s_server exited {server.returncode}", file=sys.stderr, flush=True)
        sys.exit(server.returncode)


main()
