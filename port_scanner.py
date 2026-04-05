#!/usr/bin/env python3
"""
Entry-level cybersecurity project:
A basic TCP port scanner for learning network reconnaissance.
"""

from __future__ import annotations

import argparse
import socket
from typing import Iterable


COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 8080]


def parse_ports(port_text: str) -> list[int]:
    ports: set[int] = set()

    for chunk in port_text.split(","):
        value = chunk.strip()
        if not value:
            continue

        if "-" in value:
            start_text, end_text = value.split("-", 1)
            start = int(start_text)
            end = int(end_text)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(value))

    valid_ports = sorted(port for port in ports if 1 <= port <= 65535)
    if not valid_ports:
        raise ValueError("No valid ports were provided.")
    return valid_ports


def scan_port(host: str, port: int, timeout: float) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


def service_name(port: int) -> str:
    try:
        return socket.getservbyport(port)
    except OSError:
        return "unknown"


def scan_ports(host: str, ports: Iterable[int], timeout: float) -> list[int]:
    open_ports: list[int] = []
    for port in ports:
        if scan_port(host, port, timeout):
            open_ports.append(port)
    return open_ports


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan a host for open TCP ports."
    )
    parser.add_argument("host", help="Target host, such as 127.0.0.1 or scanme.nmap.org")
    parser.add_argument(
        "--ports",
        default="common",
        help="Ports to scan, for example '22,80,443' or '1-100'. Default: common",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=0.5,
        help="Socket timeout in seconds. Default: 0.5",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    ports = COMMON_PORTS if args.ports == "common" else parse_ports(args.ports)

    print("\nBasic Port Scanner")
    print("-" * 18)
    print(f"Target: {args.host}")
    print(f"Ports to scan: {len(ports)}")
    print(f"Timeout: {args.timeout} seconds")

    try:
        open_ports = scan_ports(args.host, ports, args.timeout)
    except socket.gaierror:
        print("\nError: Could not resolve the host.")
        return
    except ValueError as error:
        print(f"\nError: {error}")
        return
    except OSError as error:
        print(f"\nNetwork error: {error}")
        return

    print("\nResults:")
    if open_ports:
        for port in open_ports:
            print(f"- Port {port} is open ({service_name(port)})")
    else:
        print("- No open ports found in the selected range.")

    print("\nReminder:")
    print("- Only scan systems you own or have permission to test.")


if __name__ == "__main__":
    main()
