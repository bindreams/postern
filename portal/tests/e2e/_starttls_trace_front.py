"""STARTTLS front for ``openssl s_server -trace``, run inside the mta container (``python3 <this file> <args>``).

Arguments: front port, s_server port, certificate, key, s_server ``-groups`` list.

Starts s_server, listens on 127.0.0.1:<front port> and prints ``READY``. Takes one SMTP client through the greeting,
EHLO and STARTTLS, then splices its socket to s_server. s_server runs the TLS handshake, sends the 421 reply it was
given on stdin, and closes the connection at stdin's end, so the client defers the delivery. Once both sides have
closed and s_server has exited, prints ``TRACE`` followed by the s_server trace, and exits.

Stdin is a lifeline: when it reaches EOF (the test's ``docker compose exec`` is gone), the front kills s_server and
exits, so a failed test leaves nothing listening.
"""

import os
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
    except OSError:
        pass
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

    def lifeline() -> None:
        sys.stdin.read()
        server.kill()
        os._exit(1)

    threading.Thread(target=lifeline, daemon=True).start()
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

    with socket.create_server(("127.0.0.1", int(front_port))) as listener:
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
    print(TRACE_PATH.read_text())


main()
