"""Shared limits and error types for the VBA scan module.

No file access happens here. Every other module of engine/py imports its
limits and its three error classes from this file so the numbers live in one
place.
"""
import time

MAX_INPUT_BYTES = 64 * 1024 * 1024       # one input file / one vbaProject.bin member
MAX_ZIP_FILE_BYTES = 256 * 1024 * 1024   # a zip is read by member, so its own cap is looser
MAX_DECOMPRESSED = 16 * 1024 * 1024      # one decompressed stream
MAX_TOTAL_TEXT = 32 * 1024 * 1024        # all module text of one run
WALL_CLOCK_SEC = 20.0                    # internal wall clock for the whole run
MAX_MODULES = 1000                       # module records read from one dir stream
MAX_ZIP_ENTRIES = 100000                 # central directory entries looked at
MAX_VBA_PROJECTS = 4                     # vbaProject.bin members analysed per zip
MAX_DIR_ENTRIES = 65536                  # CFB directory entries accepted


class FormatError(Exception):
    """The bytes do not follow the format. `partial` keeps what was decoded so far."""

    def __init__(self, message, partial=b''):
        Exception.__init__(self, message)
        self.partial = bytes(partial)


class LimitError(Exception):
    """A size cap was hit."""


class ScanTimeout(Exception):
    """The internal wall clock ran out."""


class Budget:
    """Wall clock guard. Long loops call check() now and then."""

    def __init__(self, seconds):
        self.deadline = time.monotonic() + float(seconds)

    def check(self):
        if time.monotonic() >= self.deadline:
            raise ScanTimeout('deadline')
