"""Apply rlimits/setsid from a single-threaded wrapper process.

``preexec_fn`` runs Python code between fork and exec; in a multithreaded
process it can deadlock on locks other threads held at fork time. Instead
the child is a fresh, single-threaded interpreter running the fixed
bootstrap below: it applies the limits, then ``exec``s the real command,
so the command keeps the wrapper's pid and process group.
"""
from __future__ import annotations

import json
from typing import Any

#: Default RLIMIT_FSIZE for sandboxed execution (A1378-M-015): the value
#: the distributed sandbox handler already enforced, now the single
#: source every execution path shares so the copies cannot drift.
DEFAULT_FSIZE_BYTES = 16 * 1024 * 1024

BOOTSTRAP = (
    "import json,os,resource,sys\n"
    "lim=json.loads(sys.argv[1]); cmd=sys.argv[3:]\n"
    "if lim.get('setsid'): os.setsid()\n"
    "for name,key in (('RLIMIT_CPU','cpu'),('RLIMIT_AS','as'),"
    "('RLIMIT_NOFILE','nofile'),('RLIMIT_FSIZE','fsize')):\n"
    "    if key in lim:\n"
    # No best-effort escape (A1378-M-016): a limit that cannot be applied
    # -- RLIMIT_AS included -- kills the wrapper before exec, so the
    # command never runs silently unlimited. There is deliberately no
    # spec key that re-enables swallowing the failure.
    "        v=lim[key]; pair=(v,v) if isinstance(v,int) else tuple(v)\n"
    "        resource.setrlimit(getattr(resource,name),pair)\n"
    "os.execvpe(cmd[0],cmd,os.environ)\n"
)


def wrap(python: str, limits: dict[str, Any], cmd: list[str]) -> list[str]:
    """Command line running ``cmd`` under ``limits`` via the bootstrap."""
    return [python, "-c", BOOTSTRAP, json.dumps(limits), "--", *cmd]
