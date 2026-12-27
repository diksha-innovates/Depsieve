"""Lenient version comparison shared by PyPI and vcpkg pins.

Not a full PEP 440 implementation. A version is split into a numeric release
part and an optional pre-release / post-release tail. Pre-releases (dev, a, b,
rc) sort before the release they precede; post-releases sort after it. A vcpkg
port suffix ("1.2.3#4") is ignored for comparison.
"""

import re
from functools import total_ordering

_PRE_RANK = {"dev": 0, "a": 1, "alpha": 1, "b": 2, "beta": 2,
             "c": 3, "rc": 3, "pre": 3, "preview": 3}
_POST = {"post", "rev", "r", "p"}
_TOKEN = re.compile(r"\d+|[a-z]+")


@total_ordering
class Version:
    def __init__(self, text):
        self.text = str(text).strip()
        self._key = self._parse(self.text)

    @staticmethod
    def _parse(text):
        s = text.lower().split("#", 1)[0].split("+", 1)[0]
        if s.startswith("v"):
            s = s[1:]
        tokens = _TOKEN.findall(s)
        if not tokens or not tokens[0].isdigit():
            raise ValueError("unparseable version: %r" % text)
        release = []
        i = 0
        while i < len(tokens) and tokens[i].isdigit():
            release.append(int(tokens[i]))
            i += 1
        while len(release) > 1 and release[-1] == 0:
            release.pop()
        # phase: 0 = pre-release, 1 = final, 2 = post-release
        phase, rank, num = 1, 0, 0
        if i < len(tokens):
            tag = tokens[i]
            nxt = tokens[i + 1] if i + 1 < len(tokens) else "0"
            n = int(nxt) if nxt.isdigit() else 0
            if tag in _PRE_RANK:
                phase, rank, num = 0, _PRE_RANK[tag], n
            elif tag in _POST:
                phase, rank, num = 2, 0, n
            else:
                raise ValueError("unknown version tag %r in %r" % (tag, text))
        return (tuple(release), phase, rank, num)

    def __eq__(self, other):
        return self._key == _coerce(other)._key

    def __lt__(self, other):
        return self._key < _coerce(other)._key

    def __hash__(self):
        return hash(self._key)

    def __repr__(self):
        return "Version(%r)" % self.text

    def __str__(self):
        return self.text


def _coerce(v):
    return v if isinstance(v, Version) else Version(v)


def in_range(version, introduced=None, fixed=None, last_affected=None):
    """True if introduced <= version < fixed (or <= last_affected)."""
    v = _coerce(version)
    if introduced not in (None, "", "0") and v < _coerce(introduced):
        return False
    if fixed not in (None, "") and v >= _coerce(fixed):
        return False
    if last_affected not in (None, "") and v > _coerce(last_affected):
        return False
    return True
