"""Aggregate py-spy raw (collapsed) stacks: self samples and inclusive samples per uao frame.

Usage: python aggregate_pyspy.py pyspy-cp-20wfs-main-3c425c1.raw.txt
"""
import collections
import sys


def main(path):
    self_, inc, tot = collections.Counter(), collections.Counter(), 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip()
            if not line:
                continue
            stack, _, n = line.rpartition(" ")
            n = int(n)
            tot += n
            frames = stack.split(";")
            self_[frames[-1]] += n
            for fr in set(frames):
                inc[fr] += n
    print("total", tot)
    print("== self")
    for k, v in self_.most_common(25):
        print(v, k[:150])
    print("== inclusive uao")
    for k, v in [kv for kv in inc.most_common() if "uao/" in kv[0]][:45]:
        print(v, k[:150])


if __name__ == "__main__":
    main(sys.argv[1])
