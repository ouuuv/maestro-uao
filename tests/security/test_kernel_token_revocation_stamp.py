"""A121-H03: revocation must be seen even when (ino, mtime_ns, size) match.

A token file can be rewritten with the same byte length inside one mtime
pulse (ext4 granularity 4 ms, coarse timestamps elsewhere), or with its
metadata restored explicitly. A stamp of ``(ino, mtime_ns, size)`` cannot
see that write, so a revoked bearer token keeps authenticating. The stamp
must cover the content, not only the metadata.
"""
import asyncio
import json
import os
import urllib.error
import urllib.request

from uao import Orchestrator, quick_manifest
from uao.api import APIServer

NOW = 1_800_000_000
_OLD = f"tok-old:alice:acme:stats:read+invoke;exp={NOW + 100}\n"
_NEW = f"tok-new:alice:acme:stats:read+invoke;exp={NOW + 100}\n"


def _call(base, token):
    req = urllib.request.Request(f"{base}/stats")
    if token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def _stats(base, token):
    return asyncio.to_thread(_call, base, token)


async def test_same_size_same_stamp_revocation_is_seen(tmp_path):
    assert len(_OLD) == len(_NEW), "fixture must keep the byte length equal"
    f = tmp_path / "tokens.txt"
    f.write_text(_OLD)
    os.chmod(f, 0o600)
    before = f.stat()
    orch = Orchestrator()
    orch.register(quick_manifest("upper", tags=["text"]), lambda s: s.upper())
    srv = APIServer(orch, port=0, tokens_file=str(f), clock=lambda: NOW)
    await srv.start()
    base = f"http://127.0.0.1:{srv.port}"
    try:
        assert (await _stats(base, "tok-old"))[0] == 200
        # Revoke tok-old: same byte length, exact metadata restored.
        f.write_text(_NEW)
        os.utime(f, ns=(before.st_atime_ns, before.st_mtime_ns))
        after = f.stat()
        assert (after.st_ino, after.st_mtime_ns, after.st_size) == (
            before.st_ino, before.st_mtime_ns, before.st_size), "stamp must be unchanged"
        assert (await _stats(base, "tok-old"))[0] == 401, "revoked token still accepted"
        assert (await _stats(base, "tok-new"))[0] == 200
    finally:
        await srv.stop()
