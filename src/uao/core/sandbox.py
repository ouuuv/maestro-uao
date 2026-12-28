"""Shared bwrap rootfs layout for every sandboxed execution path.

One definition, used by the process/MCP connectors and the distributed
``sandbox.exec`` handler, so the paths cannot drift apart (A1378-M-014:
each had its own copy binding all of ``/usr`` read-only, exposing every
binary and anything stored under ``/usr`` -- ``/usr/local/etc``,
``/usr/share`` data -- to sandboxed code).

The layout binds only the subtrees execution actually needs: binaries
(``bin``/``sbin``), shared libraries and interpreter stdlib (``lib``/
``lib64``, plus ``local/bin``/``local/lib`` for source-installed
interpreters, ``libexec`` helpers), and tzdata (``share/zoneinfo``).
Everything else under
``/usr`` -- ``share`` data, ``include``, ``src``, ``local/etc``,
``local/share`` -- is absent from the sandbox. Declared residual:
binaries under ``/usr/bin``/``/usr/sbin`` and libraries under the bound
``lib`` trees remain visible and executable inside the sandbox; binding
only the exact binaries a given command needs is a wider design change
(scripts legitimately exec helpers) and is not claimed here.
"""
from __future__ import annotations

import os

#: /usr subtrees bound read-only into the sandbox (A1378-M-014).
USR_BIND_SUBDIRS = ("bin", "sbin", "lib", "lib64", "libexec",
                    "local/bin", "local/sbin", "local/lib", "share/zoneinfo")


def bwrap_layout() -> list[str]:
    """Rootfs layout shared by the usability probe and every isolate path.

    On merged-usr systems /bin, /lib, /lib64 and /sbin are symlinks into
    /usr; a probe that binds only the /usr subtrees and execs /bin/true
    fails there even though isolation would work, pushing operators
    toward the trusted-host-exec override. Probe and isolate must build
    the same rootfs, so both take it from here.
    """
    args = ["--unshare-all"]
    for sub in USR_BIND_SUBDIRS:
        path = f"/usr/{sub}"
        if os.path.isdir(path):
            args += ["--ro-bind", path, path]
    args += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    for d in ("/bin", "/lib", "/lib64", "/sbin"):
        if os.path.islink(d):
            args += ["--symlink", os.readlink(d), d]
        elif os.path.isdir(d):
            args += ["--ro-bind", d, d]
    if os.path.isdir("/etc/alternatives"):
        args += ["--ro-bind", "/etc/alternatives", "/etc/alternatives"]
    return args
