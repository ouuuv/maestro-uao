"""process-json-stdio test tool."""
import json
import sys
import time

req = json.load(sys.stdin)
op, inp = req["operation"], req["input"]
if op == "reverse":
    print(json.dumps({"text": inp["text"][::-1]}))
elif op == "sleep":
    time.sleep(inp["seconds"])
    print(json.dumps({"slept": True}))
elif op == "crash":
    sys.stderr.write("fatal api_key=sk-THISSHOULDBEREDACTED123\n")
    sys.exit(3)
elif op == "limits":
    import os, resource
    print(json.dumps({"nofile": resource.getrlimit(resource.RLIMIT_NOFILE)[0],
                      "cpu": resource.getrlimit(resource.RLIMIT_CPU)[0],
                      "as_mb": resource.getrlimit(resource.RLIMIT_AS)[0] // (1024 * 1024),
                      "sid_is_pid": os.getsid(0) == os.getpid()}))
elif op == "env":
    import os
    print(json.dumps(sorted(os.environ)))
else:
    print("not json")
