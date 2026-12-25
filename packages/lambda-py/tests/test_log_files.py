"""Reading compressed logs and the login records of any processor."""

import bz2
import gzip
import lzma
import math
import os
import struct
import time

import pytest


@pytest.fixture
def log_files(container):
    container("evidence-miner")
    from src import log_files

    return log_files


COMPRESS = {".gz": gzip.compress, ".bz2": bz2.compress, ".xz": lzma.compress}


@pytest.mark.parametrize("compression", COMPRESS)
def test_every_stream_of_a_compressed_log_is_read(log_files, tmp_path, compression):
    compress = COMPRESS[compression]
    path = tmp_path / "log"
    path.write_bytes(compress(b"a" * 3_000_000) + compress(b"") + bytes(8) + compress(b"b") + bytes(4))
    content = {}
    for stream, chunk in log_files.read_log(str(path), compression, math.inf):
        assert len(chunk) <= log_files.CHUNK_BYTES
        content[stream] = content.get(stream, b"") + chunk
    assert content == {1: b"a" * 3_000_000, 3: b"b"}


@pytest.mark.parametrize("compression", COMPRESS)
def test_a_damaged_log_is_an_error(log_files, tmp_path, compression):
    data = COMPRESS[compression](os.urandom(3_000_000))
    for damaged in (data[:-2_000_000], data + b"x" * 20, b"\0" + data):
        (tmp_path / "log").write_bytes(damaged)
        with pytest.raises(OSError):
            for _ in log_files.read_log(str(tmp_path / "log"), compression, math.inf):
                pass


def test_padding_does_not_use_up_the_time(log_files, tmp_path):
    # A hole of any size costs an attacker nothing, and Python's gzip reads it byte by byte
    path = tmp_path / "log"
    path.write_bytes(gzip.compress(b""))
    os.truncate(path, 1 << 40)
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        list(log_files.read_log(str(path), ".gz", started + 0.2))
    assert time.monotonic() - started < 5


def record(kind, user, seconds, arm=False):
    layout = "<hxxi32s4s32s256shhqqq16s20x4x" if arm else "<hxxi32s4s32s256shhiii16s20x"
    return struct.pack(layout, kind, 1, b"pts/0", b"ts/0", user, b"203.0.113.9", 0, 0, 5, seconds, 7, b"addr")


@pytest.mark.parametrize("count", [1, 23, 24, 25, 48])
def test_the_login_records_of_an_arm_host_are_converted(log_files, count):
    expected = [record(7, b"root%d" % n, 1_700_000_000 + n) for n in range(count)]
    on_arm = b"".join(record(7, b"root%d" % n, 1_700_000_000 + n, arm=True) for n in range(count))
    assert len(on_arm) == 400 * count
    for data in (on_arm, b"".join(expected)):
        chunks = [data[i:i + 1000] for i in range(0, len(data), 1000)]
        assert list(log_files.login_records(chunks)) == expected


@pytest.mark.parametrize("damage", ["incomplete", "type", "shifted"])
def test_damaged_login_records_are_an_error_after_the_others(log_files, damage):
    good = record(7, b"root", 1_700_000_000)
    middle = {"incomplete": b"", "type": record(99, b"x", 1), "shifted": bytes(16) + good[:-16]}[damage]
    found = []
    with pytest.raises(ValueError):
        for item in log_files.login_records([good + bytes(384) + middle + good + b"x" * (damage == "incomplete")]):
            found.append(item)
    assert found == [good, good]
