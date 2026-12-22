"""One-off analysis of log files: handy to try thresholds before deploying."""
import gzip
from datetime import datetime

from .parser import parse_line

LINE_MAX = 8192
EVENTS_MAX = 1_000_000


def bounded_lines(f):
    """Like "for line in f", without ever loading a giant line into memory."""
    while True:
        line = f.readline(LINE_MAX)
        if not line:
            return
        if len(line) == LINE_MAX and not line.endswith("\n"):
            # drop the rest too, or its end would be read as a new line
            while line and not line.endswith("\n"):
                line = f.readline(LINE_MAX)
            continue
        yield line


def read_events(paths):
    now, events = datetime.now(), []
    for path in paths:
        opener = gzip.open if path.endswith(".gz") else open
        # newline="\n" matters: Python also splits on "\r" by default, and an account
        # name containing "\r" could then forge a line
        with opener(path, "rt", encoding="utf-8", errors="replace", newline="\n") as f:
            for line in bounded_lines(f):
                events.extend(parse_line(line, now))
                if len(events) > EVENTS_MAX:  # a partial result would be misleading
                    raise ValueError(f"more than {EVENTS_MAX} events, split the log")
    return events
