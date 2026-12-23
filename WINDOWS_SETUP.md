# Windows Setup Guide

The Python version needs no compiler and no extra packages.

## Step 1: Install Python

1. Download Python 3.8 or newer from https://www.python.org/downloads/
2. Run the installer and tick **"Add python.exe to PATH"**.
3. Open a **new** Command Prompt or PowerShell and check:

```cmd
python --version
```

## Step 2: Run

```cmd
cd C:\path\to\Packet_analyzer-python
python dpi_mt.py test_dpi.pcap output.pcap
```

## Quick Reference

```cmd
# With blocking
python dpi_mt.py input.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50

# Custom thread count
python dpi_mt.py input.pcap output.pcap --lbs 4 --fps 4

# Single-threaded (fastest on large captures)
python main_working.py input.pcap output.pcap
```

## Troubleshooting

**'python' is not recognized**: try `py` instead of `python`, or reinstall with
"Add python.exe to PATH" ticked and open a new terminal.

**Box characters look garbled**: run `chcp 65001` first, or use Windows Terminal.

**Cannot open output file**: close any program that has the file open, or use a
different name.

**test_dpi.pcap is missing**: run `python generate_test_pcap.py`.

## Getting Wireshark Captures

1. Install Wireshark from https://www.wireshark.org/download.html
2. Capture on your "Wi-Fi" or "Ethernet" interface while browsing, then stop.
3. **File → Save As** and choose "Wireshark/tcpdump/... - pcap" (not pcapng).
4. Run: `python dpi_mt.py my_capture.pcap filtered.pcap`
