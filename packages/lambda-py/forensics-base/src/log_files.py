"""
Reads compressed logs and login records (struct utmp, in /var/log/wtmp and btmp), and checks journals.

This module uses only the standard library, because the launcher of Plaso imports it too.
"""

import bz2
import lzma
import struct
import time
import zlib
from itertools import chain
from typing import BinaryIO, Iterable, Iterator

# What the launcher of Plaso prints if it cannot tell the time zone of the host
UNKNOWN_TIME_ZONE = "Snapshot Sleuth: the time zone of the host is not known"

CHUNK_BYTES = 1024 * 1024

DECOMPRESSORS = {
    ".gz": lambda: zlib.decompressobj(31),
    ".bz2": bz2.BZ2Decompressor,
    ".xz": lzma.LZMADecompressor,
}

JOURNAL_SIGNATURE = b"LPKSHHRH"
MIN_JOURNAL_HEADER_BYTES, MAX_JOURNAL_HEADER_BYTES = 208, 1024
JOURNAL_TABLES = {4, 5}  # Types of objects
JOURNAL_SEAL, JOURNAL_SEAL_BYTES = 7, 64
MAX_EMPTY_JOURNAL_BYTES = 64 * 1024 * 1024  # systemd makes them with 8 MB or less

LOGIN_RECORD_BYTES = 384
ARM_LOGIN_RECORD_BYTES = 400  # Session and time have 64 bits each on 64-bit ARM
LAST_LOGIN_TYPE = 9  # ACCOUNTING
MAX_LOGIN_HISTORY_BYTES = 256 * 1024 * 1024  # The launcher of Plaso converts them in memory


def read_log(local_path: str, compression: str, deadline: float) -> Iterator[tuple[int, bytes]]:
    """
    Decompress a log, and give each part with the number of its compressed stream.

    A log can consist of several streams, with zeros after each. Raises an OSError if it is
    damaged, or when time.monotonic() passes the deadline.
    """
    stream = 0
    decompressor = None
    data = b""
    with open(local_path, "rb") as log:
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError("The time limit was reached")
            at_end = False
            if not data and (decompressor is None or getattr(decompressor, "needs_input", True)):
                data = log.read(CHUNK_BYTES)
                at_end = not data
            if decompressor is None:
                data = data.lstrip(b"\0") if stream else data
                if at_end:
                    return
                if not data:
                    continue
                decompressor = DECOMPRESSORS[compression]()
                stream += 1
            try:
                chunk = decompressor.decompress(data, CHUNK_BYTES)
            except (zlib.error, lzma.LZMAError) as e:
                raise OSError(f"Damaged: {e}") from e
            if chunk:
                yield stream, chunk
            if decompressor.eof:
                data = decompressor.unused_data
                decompressor = None
            elif at_end and not chunk:
                raise OSError("Damaged: the compressed data is not complete")
            else:
                data = getattr(decompressor, "unconsumed_tail", b"")


def is_empty_journal(journal: BinaryIO) -> bool:
    """
    Whether a journal of systemd never had an entry.

    The numbers in its header do not show this, since whoever removes entries can change them. The
    file must have nothing but tables without contents, and seals.
    """
    journal.seek(0)
    data = journal.read(MAX_EMPTY_JOURNAL_BYTES + 1)
    if not data.startswith(JOURNAL_SIGNATURE) or not MIN_JOURNAL_HEADER_BYTES < len(data) <= MAX_EMPTY_JOURNAL_BYTES:
        return False
    position, = struct.unpack_from("<Q", data, 88)
    if any(data[152:160] + data[176:184]) or not MIN_JOURNAL_HEADER_BYTES <= position <= MAX_JOURNAL_HEADER_BYTES:
        return False
    while position + 16 <= len(data) and any(data[position:position + 16]):
        kind, size = struct.unpack_from("<B7xQ", data, position)
        end = position + size
        is_seal = kind == JOURNAL_SEAL and size == JOURNAL_SEAL_BYTES
        if size < 16 or end > len(data) or not is_seal and (
            kind not in JOURNAL_TABLES or data.count(0, position + 16, end) != size - 16
        ):
            return False
        position = end + -end % 8
    return data.count(0, position) == max(len(data) - position, 0)


def is_from_arm(start: bytes) -> bool:
    """Whether login records, of which this is the start, are from a 64-bit ARM processor."""
    if len(start) < ARM_LOGIN_RECORD_BYTES:
        return False
    # There, the first half of the time is what other processors have as the microseconds
    other_seconds, seconds = struct.unpack_from("<iq", start, 340)
    return other_seconds == 0 and 10**8 < seconds < 2**32


def login_records(chunks: Iterable[bytes]) -> Iterator[bytes]:
    """
    Give each login record in the layout of x86-64, without those that are empty.

    Raises a ValueError after the last one if there was anything else.
    """
    chunks = iter(chunks)
    data = b""
    for chunk in chunks:
        data += chunk
        if len(data) >= ARM_LOGIN_RECORD_BYTES:
            break
    from_arm = is_from_arm(data)
    size = ARM_LOGIN_RECORD_BYTES if from_arm else LOGIN_RECORD_BYTES
    is_damaged = False
    for chunk in chain([b""], chunks):
        data += chunk
        end = len(data) - len(data) % size
        for position in range(0, end, size):
            record = data[position:position + size]
            if from_arm:
                session, seconds, microseconds = struct.unpack_from("<qqq", record, 336)
                times = (value & 0xFFFFFFFF for value in (session, seconds, microseconds))
                record = record[:336] + struct.pack("<III", *times) + record[360:396]
            kind = int.from_bytes(record[:2], "little")
            if 0 < kind <= LAST_LOGIN_TYPE:
                yield record
            elif any(record):
                is_damaged = True
        data = data[end:]
    if data or is_damaged:
        raise ValueError("Has something other than login records, so logins may be missing")
