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
elif op == "env":
    import os
    print(json.dumps(sorted(os.environ)))
else:
    print("not json")
