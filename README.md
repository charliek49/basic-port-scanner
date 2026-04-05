# Basic Port Scanner

This is a beginner-friendly cybersecurity project in Python.

It scans a host for open TCP ports and shows which common services may be running.

## Why this is a cybersecurity project

Port scanning is one of the most basic parts of network security and reconnaissance. It helps you understand which services are exposed on a machine.

## Project Structure

```text
cybersec/
└── port_scanner_basic/
    ├── port_scanner.py
    └── README.md
```

## How to run

Scan a short list of common ports:

```bash
cd /home/whitedevil/cybersec/port_scanner_basic
python3 port_scanner.py 127.0.0.1
```

Scan a custom range:

```bash
python3 port_scanner.py 127.0.0.1 --ports "20-100"
```

## Example learning ideas

- add multi-threaded scanning
- detect banners from open services
- save results to a file
- support UDP scanning

## Safety

Only scan systems you own or have permission to test.

## Skill level

Entry level
