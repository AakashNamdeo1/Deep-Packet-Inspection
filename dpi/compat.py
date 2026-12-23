"""Small helpers that keep the Python programs behaving like the C++ originals."""

import os
import re
import signal
import sys


def init_process():
    """Call once at the start of every program."""
    # C++ writes raw bytes. Emit UTF-8 on every platform (the reports use box
    # drawing characters) and pass odd bytes from packets through unchanged.
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="surrogateescape")
    # Like a C++ program: Ctrl+C ends all threads at once, and piping into
    # something like `head` ends quietly instead of raising BrokenPipeError.
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    if hasattr(signal, "SIGPIPE"):
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)


def out(text=""):
    """Print text, keeping the right border of boxed lines straight."""
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if len(line) > 1 and line[0] == line[-1] == "║":
            lines[i] = "║" + line[1:-1].rstrip().ljust(62) + "║"
    sys.stdout.write("\n".join(lines) + "\n")


def err(text):
    """Print one line to stderr, after flushing stdout (as std::cerr does)."""
    sys.stdout.flush()
    sys.stderr.write(text + "\n")
    sys.stderr.flush()


def die(message, code):
    """End the whole process immediately, from any thread."""
    err(message)
    os._exit(code)


_STOI = re.compile(r"[ \t\n\v\f\r]*([+-]?[0-9]+)")


def stoi(text):
    """std::stoi: reads a leading integer, ignores what follows, aborts if none."""
    match = _STOI.match(text)
    if match is None:
        die("terminate called after throwing an instance of 'std::invalid_argument'\n"
            "  what():  stoi", 134)
    value = int(match.group(1))
    if not -2**31 <= value < 2**31:
        die("terminate called after throwing an instance of 'std::out_of_range'\n"
            "  what():  stoi", 134)
    return value
