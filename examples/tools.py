"""Example factories referenced by examples/fleet.json."""


def word_count(text):
    return len(str(text).split())


def shout(text):
    return str(text).upper()
