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
    """Read a leading integer; exit with a clear message if there is none."""
    match = _STOI.match(text)
    if match is None:
        die(f"Error: expected a number, got {text!r}", 1)
    value = int(match.group(1))
    if not -2**31 <= value < 2**31:
        die(f"Error: number out of range: {text}", 1)
    return value


def check_paths(input_file, output_file):
    if (os.path.exists(input_file) and os.path.exists(output_file)
            and os.path.samefile(input_file, output_file)):
        die("Error: input and output must be different files", 1)


def check_threads(lbs, fps):
    if lbs < 1 or fps < 1:
        die("Error: --lbs and --fps must be at least 1", 1)
