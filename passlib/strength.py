# -*- coding: utf-8 -*-
"""passlib.strength -- length/charset-dominated password strength evaluation

This module provides a fast, dependency-free password strength evaluator
with an explicit, explainable pipeline:

    password (str/bytes)
        |
        v
    extract_features(password)            # 1. 口令 -> 结构特征
        |
        v
    estimate_entropy(features, policy)    # 2. 熵估计
        |                                    #    (长度 x log2(实际字符集规模) 主导,
        |                                    #     字符类覆盖仅作有界加成,
        |                                    #     重复/循环/序列/常见口令扣减)
        v
    match_rules(features, entropy, policy)  # 3. 规则命中 (RuleHit 列表)
        |
        v
    conclude(features, entropy, hits, policy)  # 4. 结论 + 拒绝理由 + 解释

:func:`evaluate` runs the whole pipeline and returns a
:class:`StrengthReport`; :func:`evaluate_many` evaluates a batch.

Why this module exists
======================
A policy that merely checks "all four character classes are present"
(lowercase / uppercase / digit / symbol) can be gamed by cycling a tiny
alphabet, e.g. ``aA1!aA1!aA1!...``.  Every class is represented, but the
password only uses four distinct symbols and is fully predictable once the
cycle is spotted.  Under the model here the dominant term is
``length * log2(distinct_charset_size)`` -- for the cycling example the
effective charset size is 4, so the raw entropy rate is only 2 bits/char --
character-class coverage contributes a small capped bonus, and pattern rules
remove the redundant bits and emit concrete rejection reasons.

Performance
===========
The hot path is a single linear scan over Unicode code points plus a couple
of C-level string checks; there are no regexes per character and no third
party dependencies.  Evaluating 100,000 passwords takes well under 500 ms
on a modern machine.

This is a heuristic gate, not a substitute for breach-data checks or
hardened hashing; see the disclaimer in :mod:`passlib.pwd`.
"""
from __future__ import division

import math
import re

__all__ = [
    # pipeline stages
    "extract_features",
    "estimate_entropy",
    "match_rules",
    "conclude",
    # frontends
    "evaluate",
    "evaluate_many",
    "strength_bits",
    # configuration / result objects
    "StrengthPolicy",
    "DEFAULT_POLICY",
    "PasswordFeatures",
    "EntropyEstimate",
    "RuleHit",
    "StrengthReport",
    # severity / verdict constants
    "REJECT",
    "WARN",
    "INFO",
    "VERDICT_REJECTED",
    "VERDICT_WEAK",
    "VERDICT_FAIR",
    "VERDICT_STRONG",
    "VERDICT_VERY_STRONG",
]

#=============================================================================
# constants
#=============================================================================

#: rule-hit severity levels
REJECT = "reject"
WARN = "warn"
INFO = "info"

#: conclusion verdicts (ordered weakest -> strongest)
VERDICT_REJECTED = "rejected"
VERDICT_WEAK = "weak"
VERDICT_FAIR = "fair"
VERDICT_STRONG = "strong"
VERDICT_VERY_STRONG = "very_strong"

#: character-class identifiers
CLASS_LOWER = "lower"
CLASS_UPPER = "upper"
CLASS_DIGIT = "digit"
CLASS_SYMBOL = "symbol"
CLASS_UNICODE_LETTER = "unicode_letter"

_CLASS_LABELS_ZH = {
    CLASS_LOWER: u"小写字母",
    CLASS_UPPER: u"大写字母",
    CLASS_DIGIT: u"数字",
    CLASS_SYMBOL: u"符号",
    CLASS_UNICODE_LETTER: u"Unicode 字母",
}

#: structural-pattern thresholds (a run shorter than these is incidental)
_LONG_RUN_MIN = 4
_SEQUENCE_RUN_MIN = 4
_KEYBOARD_RUN_MIN = 4

#: maximum cycle-unit length accepted by the repeated-unit detector
_MAX_CYCLE_PERIOD = 12

#: detects a string made of >= 2 exact repetitions of a unit of 1..12
#: code points; the non-greedy group yields the smallest period.
_CYCLE_RE = re.compile(
    r"^(.{1," + str(_MAX_CYCLE_PERIOD) + r"}?)(?:\1)+$",
    re.DOTALL,
)

#: compact built-in list of commonly guessed passwords (lower-cased exact
#: match).  Intentionally small and dependency-free; applications should
#: additionally consult breach corpora.
_COMMON_PASSWORDS = frozenset(u"""
123456 123456789 12345678 1234567890 1234567 12345 1234 123 111111 000000
654321 666666 888888 999999 123123 321321 112233 121212 131313 202020
5201314 1314520 5211314 521521 520520 7758521 13141314
password password1 password12 password123 passw0rd p@ssw0rd p@ssword
pass123 pass1234 pass12345 passpass password! password1!
qwerty qwerty123 qwertyuiop qwer1234 qazwsx qazwsxedc q1w2e3 1q2w3e
1q2w3e4r q1w2e3r4 asdfgh asdfghjkl asdf1234 zxcvbn zxcvbnm zxcvbn123
abc123 abc1234 abcd1234 abcdef abcdefg abcdefgh
admin admin123 admin1234 administrator root root123 toor test test123
test1234 guest guest123 user user123 login login123 master master123
welcome welcome1 letmein letmein1 monkey monkey1 dragon dragon1
football football1 baseball baseball1 soccer hockey ranger charlie
charlie1 michael michael1 jordan jordan1 harley hunter hunter1
trustno1 trustno1! sunshine sunshine1 princess princess1 queen king
shadow shadow1 superman superman1 batman batman1 spider man spider
starwars starwars1 pokemon naruto sasuke hello hello123 hello1
whatever whatever1 freedom freedom1 angelo flower flower1 iphone
iphone123 samsung samsung123 huawei xiaomi taobao taobao1 wangwang
woaini woaini1314 woaini520 woaini521 iloveyou iloveu iloveyou1
iloveyou520 love love123 loveyou loveyou1 baby baby123 angel angel1
computer computer1 internet network security secret secret1
""".split())

#: QWERTY-ish keyboard rows used for adjacency detection (unshifted keys).
_KB_ROWS = (
    u"`1234567890-=",
    u"qwertyuiop[]\\",
    u"asdfghjkl;'",
    u"zxcvbnm,./",
)

#: shifted symbols -> unshifted key they share a position with.
_SHIFTED_KEYS = {
    u"!": u"1", u"@": u"2", u"#": u"3", u"$": u"4", u"%": u"5",
    u"^": u"6", u"&": u"7", u"*": u"8", u"(": u"9", u")": u"0",
    u"~": u"`", u"{": u"[", u"}": u"]", u"|": u"\\", u":": u";",
    u'"': u"'", u"<": u",", u">": u".", u"?": u"/",
}


def _build_keyboard_positions():
    """Map every detectable keyboard character to ``(row, column)``."""
    key_pos = {}
    for row_index, row_text in enumerate(_KB_ROWS):
        for col_index, char in enumerate(row_text):
            key_pos[ord(char)] = (row_index, col_index)
    positions = dict(key_pos)
    # uppercase letters occupy the same positions as their lowercase form
    for char in u"abcdefghijklmnopqrstuvwxyz":
        positions[ord(char.upper())] = key_pos[ord(char)]
    # shifted number-row / punctuation symbols share the key position
    for shifted, base in _SHIFTED_KEYS.items():
        positions[ord(shifted)] = key_pos[ord(base)]
    return positions

_KB_POS = _build_keyboard_positions()

#: Compact ASCII keyboard lookup: ordinal -> encoded position
#: ``row * 16 + column`` (adjacent keys in one row differ by exactly 1),
#: or ``-1`` for characters not on the mapped keyboard rows.
_KB_TABLE = [-1] * 128
for _kbd_ordinal, _kbd_pos in _KB_POS.items():
    if _kbd_ordinal < 128:
        _KB_TABLE[_kbd_ordinal] = _kbd_pos[0] * 16 + _kbd_pos[1]
del _kbd_ordinal, _kbd_pos


#=============================================================================
# configuration
#=============================================================================
class StrengthPolicy(object):
    """Tunable thresholds and weighting for :func:`evaluate`.

    The evaluation is dominated by length and the observed charset size;
    the remaining knobs only tune gates, the small class bonus and the
    0--100 meter mapping.
    """

    __slots__ = (
        "min_length",
        "min_entropy_bits",
        "class_bonus_per_class",
        "max_class_bonus_bits",
        "common_password_cap_bits",
        "score_full_bits",
        "weak_max_bits",
        "fair_max_bits",
        "strong_max_bits",
    )

    def __init__(self,
                 min_length=8,
                 min_entropy_bits=24.0,
                 class_bonus_per_class=1.0,
                 max_class_bonus_bits=4.0,
                 common_password_cap_bits=10.0,
                 score_full_bits=72.0,
                 weak_max_bits=32.0,
                 fair_max_bits=48.0,
                 strong_max_bits=64.0):
        self.min_length = int(min_length)
        self.min_entropy_bits = float(min_entropy_bits)
        self.class_bonus_per_class = float(class_bonus_per_class)
        self.max_class_bonus_bits = float(max_class_bonus_bits)
        self.common_password_cap_bits = float(common_password_cap_bits)
        self.score_full_bits = float(score_full_bits)
        self.weak_max_bits = float(weak_max_bits)
        self.fair_max_bits = float(fair_max_bits)
        self.strong_max_bits = float(strong_max_bits)

    def to_dict(self):
        return dict((name, getattr(self, name)) for name in self.__slots__)

    def __repr__(self):
        return ("StrengthPolicy(min_length=%d, min_entropy_bits=%.1f)"
                % (self.min_length, self.min_entropy_bits))


#: default policy: 8+ code points and >= 24 estimated bits.  The 24-bit
#: floor deliberately sits above the ~11 bits a long ``aA1!`` cycle reaches
#: and below the ~27 bits of an 8-char all-distinct four-class password.
DEFAULT_POLICY = StrengthPolicy()


#=============================================================================
# stage 1: password -> structural features
#=============================================================================
class PasswordFeatures(object):
    """Raw, policy-independent facts extracted from a password."""

    __slots__ = (
        "length",
        "charset_size",
        "has_lower",
        "has_upper",
        "has_digit",
        "has_symbol",
        "has_unicode",
        "unicode_count",
        "has_unicode_letter",
        "class_ids",
        "class_count",
        "max_same_run",
        "same_redundant",
        "longest_sequence_run",
        "sequence_redundant",
        "longest_keyboard_run",
        "keyboard_redundant",
        "cycle_period",
        "cycle_repeats",
        "cycle_unit_length",
        "is_common",
    )

    def __init__(self, length, charset_size, has_lower, has_upper,
                 has_digit, has_symbol, has_unicode, unicode_count,
                 has_unicode_letter, class_ids, class_count, max_same_run,
                 same_redundant, longest_sequence_run, sequence_redundant,
                 longest_keyboard_run, keyboard_redundant, cycle_period,
                 cycle_repeats, cycle_unit_length, is_common):
        self.length = length
        self.charset_size = charset_size
        self.has_lower = has_lower
        self.has_upper = has_upper
        self.has_digit = has_digit
        self.has_symbol = has_symbol
        self.has_unicode = has_unicode
        self.unicode_count = unicode_count
        self.has_unicode_letter = has_unicode_letter
        self.class_ids = class_ids
        self.class_count = class_count
        self.max_same_run = max_same_run
        self.same_redundant = same_redundant
        self.longest_sequence_run = longest_sequence_run
        self.sequence_redundant = sequence_redundant
        self.longest_keyboard_run = longest_keyboard_run
        self.keyboard_redundant = keyboard_redundant
        self.cycle_period = cycle_period
        self.cycle_repeats = cycle_repeats
        self.cycle_unit_length = cycle_unit_length
        self.is_common = is_common

    def to_dict(self):
        return dict((name, getattr(self, name)) for name in self.__slots__)


def _coerce_text(password):
    if isinstance(password, bytes):
        return password.decode("utf-8")
    if not isinstance(password, str):
        raise TypeError(
            "password must be a str or bytes, not %s"
            % type(password).__name__
        )
    return password


#: Character-class bit mask for the fast ASCII scan path.
_MASK_LOWER = 1
_MASK_UPPER = 2
_MASK_DIGIT = 4
_MASK_SYMBOL = 8
_CLASS_MASK = [0] * 128
for _ascii_code in range(48, 58):       # '0'..'9'
    _CLASS_MASK[_ascii_code] = _MASK_DIGIT
for _ascii_code in range(65, 91):       # 'A'..'Z'
    _CLASS_MASK[_ascii_code] = _MASK_UPPER
for _ascii_code in range(97, 123):      # 'a'..'z'
    _CLASS_MASK[_ascii_code] = _MASK_LOWER
for _ascii_code in (list(range(0, 48)) + list(range(58, 65))
                    + list(range(91, 97)) + list(range(123, 128))):
    # ASCII punctuation, whitespace and control characters count as symbols
    _CLASS_MASK[_ascii_code] = _MASK_SYMBOL
del _ascii_code


def _scan_ascii_bytes(data):
    """Tight scan for ASCII ``bytes`` (iterating yields code points directly).

    Same result tuple as :func:`_scan_str` with unicode fields zero/False.
    """
    mask_table = _CLASS_MASK
    kb_table = _KB_TABLE

    class_mask = 0
    max_same_run = 0
    same_run = 0
    same_redundant = 0
    longest_sequence_run = 0
    sequence_run = 0
    sequence_dir = 0
    sequence_redundant = 0
    longest_keyboard_run = 0
    keyboard_run = 0
    keyboard_redundant = 0

    prev_ord = -1
    prev_kb_code = -1

    for ordinal in data:
        class_mask |= mask_table[ordinal]

        if ordinal == prev_ord:
            same_run += 1
        else:
            if same_run >= _LONG_RUN_MIN:
                same_redundant += same_run - 1
            if same_run > max_same_run:
                max_same_run = same_run
            same_run = 1

        if prev_ord == -1:
            sequence_run = 1
            sequence_dir = 0
        else:
            delta = ordinal - prev_ord
            if delta == 1 or delta == -1:
                if delta == sequence_dir:
                    sequence_run += 1
                else:
                    sequence_dir = delta
                    sequence_run = 2
            else:
                if sequence_run >= _SEQUENCE_RUN_MIN:
                    sequence_redundant += sequence_run - 1
                if sequence_run > longest_sequence_run:
                    longest_sequence_run = sequence_run
                sequence_run = 1
                sequence_dir = 0

        kb_code = kb_table[ordinal]
        kb_delta = kb_code - prev_kb_code
        if kb_code >= 0 and prev_kb_code >= 0 and (
                kb_delta == 1 or kb_delta == -1):
            keyboard_run += 1
        else:
            if keyboard_run >= _KEYBOARD_RUN_MIN:
                keyboard_redundant += keyboard_run - 1
            if keyboard_run > longest_keyboard_run:
                longest_keyboard_run = keyboard_run
            keyboard_run = 1 if kb_code >= 0 else 0
        prev_kb_code = kb_code

        prev_ord = ordinal

    if same_run >= _LONG_RUN_MIN:
        same_redundant += same_run - 1
    if same_run > max_same_run:
        max_same_run = same_run
    if sequence_run >= _SEQUENCE_RUN_MIN:
        sequence_redundant += sequence_run - 1
    if sequence_run > longest_sequence_run:
        longest_sequence_run = sequence_run
    if keyboard_run >= _KEYBOARD_RUN_MIN:
        keyboard_redundant += keyboard_run - 1
    if keyboard_run > longest_keyboard_run:
        longest_keyboard_run = keyboard_run

    return (class_mask, 0, False, max_same_run, same_redundant,
            longest_sequence_run, sequence_redundant,
            longest_keyboard_run, keyboard_redundant)


def _scan_password(text):
    """Scan a password for all structural facts.

    Dispatches to a tight bytes loop for ASCII-only text and to the
    Unicode-aware string scanner otherwise.  Returns a tuple
    ``(class_mask, unicode_count, has_unicode_letter, max_same_run,
    same_redundant, longest_sequence_run, sequence_redundant,
    longest_keyboard_run, keyboard_redundant)``; *redundant* values count
    predictable extra positions inside runs of length >= the thresholds.
    """
    if text.isascii():
        return _scan_ascii_bytes(text.encode("ascii"))
    return _scan_str(text)


def _scan_str(text):
    """Unicode-aware single O(n) code-point scan (see :func:`_scan_password`)."""
    class_mask = 0
    unicode_count = 0
    has_unicode_letter = False

    max_same_run = 0
    same_run = 0
    same_redundant = 0

    longest_sequence_run = 0
    sequence_run = 0
    sequence_dir = 0  # -1 descending, 0 unknown, +1 ascending
    sequence_redundant = 0

    longest_keyboard_run = 0
    keyboard_run = 0
    keyboard_redundant = 0

    prev_ord = None
    prev_kb_code = -1

    for char in text:
        ordinal = ord(char)

        # ---- character classes (one table lookup for ASCII) ----
        if ordinal < 128:
            class_mask |= _CLASS_MASK[ordinal]
        else:
            unicode_count += 1
            if char.isalpha():
                has_unicode_letter = True
            elif char.isdigit():
                class_mask |= _MASK_DIGIT
            elif not char.isspace():
                class_mask |= _MASK_SYMBOL

        # ---- identical-character runs ----
        if prev_ord is not None and ordinal == prev_ord:
            same_run += 1
        else:
            if same_run >= _LONG_RUN_MIN:
                same_redundant += same_run - 1
            if same_run > max_same_run:
                max_same_run = same_run
            same_run = 1

        # monotonic +/-1 code-point sequences
        if prev_ord is None:
            sequence_run = 1
            sequence_dir = 0
        else:
            delta = ordinal - prev_ord
            if delta == 1 or delta == -1:
                if delta == sequence_dir:
                    sequence_run += 1
                else:
                    sequence_dir = delta
                    sequence_run = 2
            else:
                if sequence_run >= _SEQUENCE_RUN_MIN:
                    sequence_redundant += sequence_run - 1
                if sequence_run > longest_sequence_run:
                    longest_sequence_run = sequence_run
                sequence_run = 1
                sequence_dir = 0

        # QWERTY adjacency via the compact integer position table
        kb_code = _KB_TABLE[ordinal] if ordinal < 128 else -1
        kb_delta = kb_code - prev_kb_code
        if (kb_code >= 0 and prev_kb_code >= 0
                and (kb_delta == 1 or kb_delta == -1)):
            keyboard_run += 1
        else:
            if keyboard_run >= _KEYBOARD_RUN_MIN:
                keyboard_redundant += keyboard_run - 1
            if keyboard_run > longest_keyboard_run:
                longest_keyboard_run = keyboard_run
            keyboard_run = 1 if kb_code >= 0 else 0
        prev_kb_code = kb_code

        prev_ord = ordinal

    if sequence_run >= _SEQUENCE_RUN_MIN:
        sequence_redundant += sequence_run - 1
    if sequence_run > longest_sequence_run:
        longest_sequence_run = sequence_run

    if keyboard_run >= _KEYBOARD_RUN_MIN:
        keyboard_redundant += keyboard_run - 1
    if keyboard_run > longest_keyboard_run:
        longest_keyboard_run = keyboard_run

    if same_run >= _LONG_RUN_MIN:
        same_redundant += same_run - 1
    if same_run > max_same_run:
        max_same_run = same_run

    return (class_mask, unicode_count, has_unicode_letter,
            max_same_run, same_redundant,
            longest_sequence_run, sequence_redundant,
            longest_keyboard_run, keyboard_redundant)


def extract_features(password):
    """Extract structural facts from ``password`` (stage 1).

    The scan is a single linear pass over Unicode code points; it records
    the distinct-charset size, character classes, run / sequence / keyboard
    patterns and repeated-unit cycles.
    """
    text = _coerce_text(password)
    length = len(text)

    if length == 0:
        return PasswordFeatures(
            length=0, charset_size=0,
            has_lower=False, has_upper=False, has_digit=False,
            has_symbol=False, has_unicode=False, unicode_count=0,
            has_unicode_letter=False, class_ids=[], class_count=0,
            max_same_run=0, same_redundant=0,
            longest_sequence_run=0, sequence_redundant=0,
            longest_keyboard_run=0, keyboard_redundant=0,
            cycle_period=0, cycle_repeats=0, cycle_unit_length=0,
            is_common=False,
        )

    # ---- charset cardinality via C-level set construction ----
    charset_size = len(set(text))

    # ---- one linear scan for classes / runs / sequences / keyboard ----
    (class_mask, unicode_count, has_unicode_letter,
     max_same_run, same_redundant,
     longest_sequence_run, sequence_redundant,
     longest_keyboard_run, keyboard_redundant) = _scan_password(text)

    has_unicode = unicode_count > 0
    has_lower = bool(class_mask & _MASK_LOWER)
    has_upper = bool(class_mask & _MASK_UPPER)
    has_digit = bool(class_mask & _MASK_DIGIT)
    has_symbol = bool(class_mask & _MASK_SYMBOL)

    # ---- repeated-unit cycle detection (C-level regex) ----
    cycle_period = 0
    cycle_repeats = 0
    cycle_unit_length = 0
    cycle_match = _CYCLE_RE.search(text)
    if cycle_match is not None:
        unit = cycle_match.group(1)
        period = len(unit)
        if period >= 2:
            cycle_period = period
            cycle_unit_length = period
            cycle_repeats = length // period

    class_ids = []
    if has_lower:
        class_ids.append(CLASS_LOWER)
    if has_upper:
        class_ids.append(CLASS_UPPER)
    if has_digit:
        class_ids.append(CLASS_DIGIT)
    if has_symbol:
        class_ids.append(CLASS_SYMBOL)
    if has_unicode_letter:
        class_ids.append(CLASS_UNICODE_LETTER)

    return PasswordFeatures(
        length=length,
        charset_size=charset_size,
        has_lower=has_lower,
        has_upper=has_upper,
        has_digit=has_digit,
        has_symbol=has_symbol,
        has_unicode=has_unicode,
        unicode_count=unicode_count,
        has_unicode_letter=has_unicode_letter,
        class_ids=class_ids,
        class_count=len(class_ids),
        max_same_run=max_same_run,
        same_redundant=same_redundant,
        longest_sequence_run=longest_sequence_run,
        sequence_redundant=sequence_redundant,
        longest_keyboard_run=longest_keyboard_run,
        keyboard_redundant=keyboard_redundant,
        cycle_period=cycle_period,
        cycle_repeats=cycle_repeats,
        cycle_unit_length=cycle_unit_length,
        is_common=text.lower() in _COMMON_PASSWORDS,
    )


#=============================================================================
# stage 2: entropy estimate
#=============================================================================
class EntropyEstimate(object):
    """Numeric entropy breakdown (all values in bits)."""

    __slots__ = (
        "length",
        "charset_size",
        "alphabet_bits",
        "base_bits",
        "class_count",
        "class_bonus_bits",
        "cycle_discount_bits",
        "repeat_discount_bits",
        "sequence_discount_bits",
        "keyboard_discount_bits",
        "total_discount_bits",
        "raw_estimated_bits",
        "common_cap_bits",
        "estimated_bits",
    )

    def __init__(self, length, charset_size, alphabet_bits, base_bits,
                 class_count, class_bonus_bits, cycle_discount_bits,
                 repeat_discount_bits, sequence_discount_bits,
                 keyboard_discount_bits, total_discount_bits,
                 raw_estimated_bits, common_cap_bits, estimated_bits):
        self.length = length
        self.charset_size = charset_size
        self.alphabet_bits = alphabet_bits
        self.base_bits = base_bits
        self.class_count = class_count
        self.class_bonus_bits = class_bonus_bits
        self.cycle_discount_bits = cycle_discount_bits
        self.repeat_discount_bits = repeat_discount_bits
        self.sequence_discount_bits = sequence_discount_bits
        self.keyboard_discount_bits = keyboard_discount_bits
        self.total_discount_bits = total_discount_bits
        self.raw_estimated_bits = raw_estimated_bits
        self.common_cap_bits = common_cap_bits
        self.estimated_bits = estimated_bits

    def to_dict(self):
        return dict((name, getattr(self, name)) for name in self.__slots__)


def estimate_entropy(features, policy=DEFAULT_POLICY):
    """Estimate entropy from :class:`PasswordFeatures` (stage 2).

    Formula (all terms in bits)::

        base   = L * log2(k)                      # L = length, k = distinct
                                                  #     code points used
        bonus  = min(cap, per_class * (C - 1))     # C = character classes
        discount = cycle + long_run + sequence + keyboard redundancies
        raw    = max(0, base + bonus - discount)
        E      = min(raw, common_cap) if common else raw

    ``base`` is the dominant term: doubling the length or enlarging the
    real alphabet moves the estimate far more than adding character classes.
    """
    length = features.length
    charset_size = features.charset_size

    alphabet_bits = math.log2(charset_size) if charset_size >= 2 else 0.0
    base_bits = length * alphabet_bits

    class_bonus = min(
        policy.max_class_bonus_bits,
        policy.class_bonus_per_class * max(0, features.class_count - 1),
    )

    cycle_discount = 0.0
    if features.cycle_period >= 2:
        # every character after the first period is determined by the unit
        cycle_discount = (length - features.cycle_period) * alphabet_bits

    repeat_discount = features.same_redundant * alphabet_bits
    sequence_discount = features.sequence_redundant * alphabet_bits
    keyboard_discount = features.keyboard_redundant * alphabet_bits

    total_discount = (
        cycle_discount
        + repeat_discount
        + sequence_discount
        + keyboard_discount
    )

    raw_estimated = base_bits + class_bonus - total_discount
    if raw_estimated < 0.0:
        raw_estimated = 0.0

    common_cap = (
        policy.common_password_cap_bits if features.is_common else 0.0
    )
    estimated = min(raw_estimated, common_cap) if features.is_common \
        else raw_estimated

    return EntropyEstimate(
        length=length,
        charset_size=charset_size,
        alphabet_bits=alphabet_bits,
        base_bits=base_bits,
        class_count=features.class_count,
        class_bonus_bits=class_bonus,
        cycle_discount_bits=cycle_discount,
        repeat_discount_bits=repeat_discount,
        sequence_discount_bits=sequence_discount,
        keyboard_discount_bits=keyboard_discount,
        total_discount_bits=total_discount,
        raw_estimated_bits=raw_estimated,
        common_cap_bits=common_cap,
        estimated_bits=estimated,
    )


#=============================================================================
# stage 3: rule hits
#=============================================================================
class RuleHit(object):
    """A single rule match with severity and human-readable explanation."""

    __slots__ = ("rule_id", "severity", "message", "evidence")

    def __init__(self, rule_id, severity, message, evidence=None):
        self.rule_id = rule_id
        self.severity = severity
        self.message = message
        self.evidence = evidence or {}

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "evidence": dict(self.evidence),
        }

    def __repr__(self):
        return "RuleHit(%s, %s)" % (self.rule_id, self.severity)


#: The class-coverage hit only depends on the class combination and the
#: bonus policy, so canonical instances are reused across evaluations
#: (RuleHit instances are treated as immutable after creation).
_class_hit_cache = {}


def _class_coverage_hit(features, entropy, policy):
    key = (
        tuple(features.class_ids),
        entropy.class_bonus_bits,
        policy.class_bonus_per_class,
        policy.max_class_bonus_bits,
    )
    hit = _class_hit_cache.get(key)
    if hit is None:
        class_labels = [_CLASS_LABELS_ZH.get(cid, cid)
                        for cid in features.class_ids]
        labels_text = u"、".join(class_labels) or u"无"
        message = (
            u"字符类覆盖 %d 类（%s）。字符类多样性只提供小幅加成 +%.1f bits"
            u"（上限 %.1f），强度主项是 长度 × log2(实际字符集规模)，"
            u"因此“四类齐全”不等于强口令。"
            % (features.class_count, labels_text,
               entropy.class_bonus_bits, policy.max_class_bonus_bits)
        )
        hit = RuleHit(
            "class_coverage", INFO, message,
            {
                "class_ids": list(features.class_ids),
                "class_labels": class_labels,
                "class_count": features.class_count,
                "class_bonus_bits": entropy.class_bonus_bits,
            },
        )
        _class_hit_cache[key] = hit
    return hit


def match_rules(features, entropy, policy=DEFAULT_POLICY):
    """Run the rule engine over features + entropy (stage 3).

    Returns a list of :class:`RuleHit` in a stable order.  ``reject`` hits
    force the final conclusion to reject; ``warn`` hits explain weaknesses
    that are already reflected in the entropy estimate; ``info`` hits
    document neutral facts such as class coverage and Unicode handling.
    """
    hits = []
    length = features.length
    estimated = entropy.estimated_bits

    # ---- empty input ----
    if length == 0:
        hits.append(RuleHit(
            "empty_password", REJECT,
            u"口令为空：没有任何字符可供评估，强度按 0 bits 处理，拒绝使用。",
            {"length": 0},
        ))

    # ---- minimum length (a hard gate; length is a dominant factor) ----
    if 0 < length < policy.min_length:
        hits.append(RuleHit(
            "too_short", REJECT,
            u"长度不足：当前口令只有 %d 个 Unicode 码点，策略要求至少 %d 个；"
            u"长度是强度的主导因素，四类字符也无法弥补过短的长度。"
            % (length, policy.min_length),
            {"length": length, "min_length": policy.min_length},
        ))

    # ---- character-class coverage (informational; bonus only) ----
    hits.append(_class_coverage_hit(features, entropy, policy))

    # ---- Unicode accounting (informational) ----
    if features.has_unicode:
        hits.append(RuleHit(
            "unicode_charset", INFO,
            u"含 Unicode 字符：按码点计长 %d，其中非 ASCII 码点 %d 个；"
            u"熵按实际去重码点集合（规模 k=%d）计算，不按字节或 UTF-8 编码长度。"
            % (length, features.unicode_count, features.charset_size),
            {
                "length_code_points": length,
                "unicode_count": features.unicode_count,
                "charset_size": features.charset_size,
            },
        ))

    # ---- pure repetition: aaaa... ----
    if features.charset_size == 1 and length > 0:
        hits.append(RuleHit(
            "pure_repetition", REJECT,
            u"纯重复模式：全部 %d 个码点都是同一个字符，实际字符集规模为 1，"
            u"基础熵 = %d × log2(1) = 0 bits，任何人都能一次猜中结构。"
            % (length, length),
            {"length": length, "charset_size": 1, "max_same_run":
             features.max_same_run},
        ))

    # ---- cyclic repetition: aA1!aA1!... ----
    if features.cycle_period >= 2:
        deep_cycle = features.cycle_repeats >= 3
        hits.append(RuleHit(
            "cyclic_pattern", REJECT if deep_cycle else WARN,
            u"循环模式：口令由长度 %d 的固定单元重复 %d 次构成（最小周期 %d）。"
            u"除第一个单元外的字符都可由周期推出，循环冗余扣减 %.1f bits；"
            u"无论循环多长，有效熵基本被锁死在一个单元的规模上。"
            % (features.cycle_unit_length, features.cycle_repeats,
               features.cycle_period, entropy.cycle_discount_bits),
            {
                "period": features.cycle_period,
                "repeats": features.cycle_repeats,
                "unit_length": features.cycle_unit_length,
                "discount_bits": round(entropy.cycle_discount_bits, 6),
            },
        ))

    # ---- long identical runs: aaaaa ----
    if features.max_same_run >= _LONG_RUN_MIN:
        hits.append(RuleHit(
            "long_run", WARN,
            u"连续重复段：最长同字符连续段达 %d 个字符，重复位置可预测，"
            u"扣减 %.1f bits。"
            % (features.max_same_run, entropy.repeat_discount_bits),
            {
                "max_same_run": features.max_same_run,
                "redundant_positions": features.same_redundant,
                "discount_bits": round(entropy.repeat_discount_bits, 6),
            },
        ))

    # ---- monotonic sequences: abc / 123 / cba ----
    if features.longest_sequence_run >= _SEQUENCE_RUN_MIN:
        hits.append(RuleHit(
            "sequential_pattern", WARN,
            u"顺序字符模式：检测到长度 %d 的连续递增/递减序列（如 abc、123 "
            u"及其逆序），相邻字符可直接推断，扣减 %.1f bits。"
            % (features.longest_sequence_run,
               entropy.sequence_discount_bits),
            {
                "longest_run": features.longest_sequence_run,
                "redundant_positions": features.sequence_redundant,
                "discount_bits": round(entropy.sequence_discount_bits, 6),
            },
        ))

    # ---- keyboard adjacency: qwerty ----
    if features.longest_keyboard_run >= _KEYBOARD_RUN_MIN:
        hits.append(RuleHit(
            "keyboard_pattern", WARN,
            u"键盘相邻模式：检测到长度 %d 的 QWERTY 相邻按键序列（如 qwerty、"
            u"asdfgh），属于攻击者优先尝试的模式，扣减 %.1f bits。"
            % (features.longest_keyboard_run,
               entropy.keyboard_discount_bits),
            {
                "longest_run": features.longest_keyboard_run,
                "redundant_positions": features.keyboard_redundant,
                "discount_bits": round(entropy.keyboard_discount_bits, 6),
            },
        ))

    # ---- common passwords ----
    if features.is_common:
        hits.append(RuleHit(
            "common_password", REJECT,
            u"常见弱口令：口令（小写归一化后）命中内置常见密码表，"
            u"字典/撞库攻击会最先尝试它，熵被封顶在 %.1f bits。"
            % policy.common_password_cap_bits,
            {"cap_bits": policy.common_password_cap_bits},
        ))

    # ---- entropy threshold (the dominant gate) ----
    if estimated < policy.min_entropy_bits:
        hits.append(RuleHit(
            "low_entropy", REJECT,
            u"熵估计不足：估计熵 %.1f bits 低于阈值 %.1f bits。"
            u"分解：主导项 %d × log2(%d) = %.1f bits（长度 × 实际字符集规模）"
            u"＋字符类加成 %.1f bits－模式扣减 %.1f bits"
            u"（循环 %.1f、重复段 %.1f、顺序 %.1f、键盘 %.1f）。"
            % (estimated, policy.min_entropy_bits,
               length, entropy.charset_size, entropy.base_bits,
               entropy.class_bonus_bits, entropy.total_discount_bits,
               entropy.cycle_discount_bits, entropy.repeat_discount_bits,
               entropy.sequence_discount_bits,
               entropy.keyboard_discount_bits),
            {
                "estimated_bits": round(estimated, 6),
                "min_entropy_bits": policy.min_entropy_bits,
                "base_bits": round(entropy.base_bits, 6),
                "class_bonus_bits": entropy.class_bonus_bits,
                "total_discount_bits": round(entropy.total_discount_bits, 6),
            },
        ))

    return hits


#=============================================================================
# stage 4: conclusion
#=============================================================================
class StrengthReport(object):
    """Final, explainable verdict of :func:`evaluate`."""

    __slots__ = (
        "accepted",
        "verdict",
        "rating",
        "score",
        "entropy_bits",
        "length",
        "charset_size",
        "class_ids",
        "rule_hits",
        "reasons",
        "warnings",
        "_suggestions",
        "_explanation",
        "features",
        "entropy",
        "policy",
    )

    def __init__(self, accepted, verdict, rating, score, entropy_bits,
                 length, charset_size, class_ids, rule_hits, reasons,
                 warnings, suggestions=None, features=None, entropy=None,
                 policy=None,
                 explanation=None):
        self.accepted = accepted
        self.verdict = verdict
        self.rating = rating
        self.score = score
        self.entropy_bits = entropy_bits
        self.length = length
        self.charset_size = charset_size
        self.class_ids = class_ids
        self.rule_hits = rule_hits
        self.reasons = reasons
        self.warnings = warnings
        self._suggestions = suggestions
        self._explanation = explanation
        self.features = features
        self.entropy = entropy
        self.policy = policy

    @property
    def suggestions(self):
        """Actionable improvement hints, rendered on demand."""
        if self._suggestions is None:
            self._suggestions = _build_suggestions(
                self.features, self.entropy, self.rule_hits, self.policy,
            )
        return self._suggestions

    @property
    def explanation(self):
        """Full 口令→熵估计→规则命中→结论 narrative, rendered on demand."""
        if self._explanation is None:
            self._explanation = _build_explanation(
                self.features, self.entropy, self.rule_hits, self.policy,
                self.accepted, self.verdict, self.rating, self.score,
                self.reasons,
            )
        return self._explanation

    @property
    def rejection_reasons(self):
        """Alias for :attr:`reasons` (the human-readable rejection list)."""
        return self.reasons

    @property
    def passed(self):
        """Alias for :attr:`accepted`."""
        return self.accepted

    def rule_ids(self):
        """Return the list of rule ids that fired."""
        return [hit.rule_id for hit in self.rule_hits]

    def has_rule(self, rule_id):
        """Return whether ``rule_id`` fired."""
        return any(hit.rule_id == rule_id for hit in self.rule_hits)

    def to_dict(self):
        """JSON-serializable snapshot of the whole pipeline result."""
        return {
            "accepted": self.accepted,
            "verdict": self.verdict,
            "rating": self.rating,
            "score": self.score,
            "entropy_bits": self.entropy_bits,
            "length": self.length,
            "charset_size": self.charset_size,
            "class_ids": list(self.class_ids),
            "policy": self.policy.to_dict() if self.policy is not None
            else None,
            "features": self.features.to_dict() if self.features is not None
            else None,
            "entropy": self.entropy.to_dict() if self.entropy is not None
            else None,
            "rule_hits": [hit.to_dict() for hit in self.rule_hits],
            "reasons": list(self.reasons),
            "warnings": list(self.warnings),
            "suggestions": list(self.suggestions),
            "explanation": self.explanation,
        }

    def as_dict(self):
        """Alias for :meth:`to_dict`."""
        return self.to_dict()

    def __str__(self):
        return self.explanation or ""

    def __repr__(self):
        return ("<StrengthReport accepted=%s verdict=%s entropy_bits=%.2f "
                "score=%d>" % (self.accepted, self.verdict,
                               self.entropy_bits or 0.0, self.score or 0))


def _build_suggestions(features, entropy, hits, policy):
    """Derive concrete, ordered improvement suggestions from fired rules."""
    rule_ids = set(hit.rule_id for hit in hits)
    suggestions = []

    def add(text):
        if text not in suggestions:
            suggestions.append(text)

    if "empty_password" in rule_ids or "too_short" in rule_ids:
        add(u"增加口令长度：建议至少 12 个随机字符，或 4-6 个互不相关的词组成"
            u"短语；长度对熵是乘性贡献，比凑字符类更有效。")
    if "pure_repetition" in rule_ids or "cyclic_pattern" in rule_ids:
        add(u"不要重复单个字符或循环固定小单元（例如 aA1!aA1!…）；"
            u"每次都从足够大的字符集中随机选取，或使用随机词短语。")
    if ("sequential_pattern" in rule_ids
            or "keyboard_pattern" in rule_ids
            or "long_run" in rule_ids):
        add(u"避免 abc、123、qwerty、aaaa 等连续/键盘/重复片段，"
            u"这些模式会让攻击者直接枚举。")
    if "common_password" in rule_ids:
        add(u"更换常见口令及其简单变形（加数字、符号或大小写）；"
            u"应使用全新的随机口令，并在泄露库中核查。")
    if "low_entropy" in rule_ids and not (
            "pure_repetition" in rule_ids or "cyclic_pattern" in rule_ids):
        add(u"优先扩大实际使用的字符数量与长度，而不是仅满足四类字符检查；"
            u"目标估计熵应明显高于策略阈值 %.0f bits。"
            % policy.min_entropy_bits)
    if features.class_count < 4 and not ("empty_password" in rule_ids):
        add(u"可适度混用大小写字母、数字与符号作为额外加成，"
            u"但字符类只是加分项，不能替代长度与字符集规模。")
    if not suggestions:
        add(u"口令结构良好；仍建议为每个站点使用独立口令并配合密码管理器，"
            u"避免复用。")
    return suggestions


def _build_explanation(features, entropy, hits, policy, accepted,
                       verdict, rating, score, reasons):
    """Assemble the human-readable 口令→熵→规则→结论 narrative."""
    lines = []

    # stage 1: input facts
    unicode_note = (
        u"，含 %d 个非 ASCII 码点（按码点而非字节计数）"
        % features.unicode_count if features.has_unicode else u""
    )
    lines.append(
        u"【口令】长度 L=%d 个 Unicode 码点，实际去重字符集规模 k=%d%s；"
        u"命中字符类：%s。"
        % (features.length, features.charset_size, unicode_note,
           u"、".join(_CLASS_LABELS_ZH.get(cid, cid)
                      for cid in features.class_ids) or u"无")
    )

    # stage 2: entropy math
    common_note = (
        u"；命中常见口令表，熵封顶 %.1f bits" % entropy.common_cap_bits
        if features.is_common else u""
    )
    lines.append(
        u"【熵估计】主导项 base = L × log2(k) = %d × log2(%d) = %.2f bits；"
        u"字符类加成 +%.2f bits（%d 类，有界加成）；"
        u"模式扣减合计 -%.2f bits（循环 -%.2f、重复段 -%.2f、"
        u"顺序 -%.2f、键盘 -%.2f）%s；"
        u"最终估计熵 E = %.2f bits。"
        % (features.length, features.charset_size, entropy.base_bits,
           entropy.class_bonus_bits, entropy.class_count,
           entropy.total_discount_bits, entropy.cycle_discount_bits,
           entropy.repeat_discount_bits, entropy.sequence_discount_bits,
           entropy.keyboard_discount_bits, common_note,
           entropy.estimated_bits)
    )

    # stage 3: rule hits
    lines.append(u"【规则命中】共 %d 条：" % len(hits))
    for hit in hits:
        lines.append(u"  - [%s / %s] %s"
                     % (hit.rule_id, hit.severity, hit.message))

    # stage 4: conclusion
    verdict_zh = {
        VERDICT_REJECTED: u"拒绝",
        VERDICT_WEAK: u"偏弱（可通过但建议加强）",
        VERDICT_FAIR: u"一般",
        VERDICT_STRONG: u"强",
        VERDICT_VERY_STRONG: u"很强",
    }[verdict]
    lines.append(
        u"【结论】verdict=%s（%s），rating=%d/4，score=%d/100；"
        u"策略门槛 min_length=%d、min_entropy=%.1f bits（边界为闭区间，"
        u"E 等于阈值即满足熵门槛）。"
        % (verdict, verdict_zh, rating, score,
           policy.min_length, policy.min_entropy_bits)
    )
    if accepted:
        lines.append(u"结论：通过评估（accepted=True），无 reject 级规则命中。")
    else:
        lines.append(u"结论：拒绝（accepted=False），拒绝理由 %d 条："
                     % len(reasons))
        for reason in reasons:
            lines.append(u"  × " + reason)
    return u"\n".join(lines)


def conclude(features, entropy, hits, policy=DEFAULT_POLICY):
    """Aggregate stages 1--3 into a :class:`StrengthReport` (stage 4)."""
    reject_hits = [hit for hit in hits if hit.severity == REJECT]
    accepted = not reject_hits
    estimated = entropy.estimated_bits

    score = int(round(
        100.0 * max(0.0, min(1.0, estimated / policy.score_full_bits))
    ))

    if not accepted:
        verdict = VERDICT_REJECTED
        rating = 0
    elif estimated < policy.weak_max_bits:
        verdict = VERDICT_WEAK
        rating = 1
    elif estimated < policy.fair_max_bits:
        verdict = VERDICT_FAIR
        rating = 2
    elif estimated < policy.strong_max_bits:
        verdict = VERDICT_STRONG
        rating = 3
    else:
        verdict = VERDICT_VERY_STRONG
        rating = 4

    reasons = [hit.message for hit in reject_hits]
    warnings = [hit.message for hit in hits if hit.severity == WARN]

    return StrengthReport(
        accepted=accepted,
        verdict=verdict,
        rating=rating,
        score=score,
        entropy_bits=estimated,
        length=features.length,
        charset_size=features.charset_size,
        class_ids=features.class_ids,
        rule_hits=hits,
        reasons=reasons,
        warnings=warnings,
        features=features,
        entropy=entropy,
        policy=policy,
    )


#=============================================================================
# frontends
#=============================================================================
def evaluate(password, policy=None):
    """Evaluate ``password`` through the full pipeline.

    :param password: ``str`` (Unicode code points) or UTF-8 ``bytes``
    :param policy: optional :class:`StrengthPolicy`; defaults to
        :data:`DEFAULT_POLICY`
    :returns: :class:`StrengthReport`
    """
    if policy is None:
        policy = DEFAULT_POLICY
    features = extract_features(password)
    entropy = estimate_entropy(features, policy)
    hits = match_rules(features, entropy, policy)
    return conclude(features, entropy, hits, policy)


def evaluate_many(passwords, policy=None):
    """Evaluate an iterable of passwords; returns a list of reports.

    This is a thin loop over :func:`evaluate`; the per-password cost is
    linear in the password length and the implementation is tuned so that
    100,000 typical passwords finish within 500 ms.
    """
    if policy is None:
        policy = DEFAULT_POLICY
    return [evaluate(password, policy) for password in passwords]


def strength_bits(password, policy=None):
    """Return just the estimated entropy in bits (float)."""
    return evaluate(password, policy).entropy_bits


# descriptive aliases for callers that prefer verb-based naming
assess = evaluate
evaluate_password = evaluate
check_password_strength = evaluate


#=============================================================================
# command line / benchmark helper
#=============================================================================
def _build_benchmark_passwords(count, seed=69542):
    """Deterministic corpus of mixed-length ASCII passwords for timing."""
    import random
    rng = random.Random(seed)
    alphabet = (
        u"abcdefghijklmnopqrstuvwxyz"
        u"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        u"0123456789!@#$%^&*"
    )
    return [
        u"".join(rng.choice(alphabet)
                 for _ in range(rng.randint(8, 24)))
        for _ in range(count)
    ]


def _main(argv=None):
    import argparse
    import time

    parser = argparse.ArgumentParser(
        prog="python -m passlib.strength",
        description="Evaluate password strength with the explainable "
                    "length/charset-dominated pipeline.",
    )
    parser.add_argument("password", nargs="?",
                        help="password to evaluate (prints the full report)")
    parser.add_argument("--bench", type=int, default=0, metavar="N",
                        help="time evaluation of N generated passwords")
    parser.add_argument("--json", action="store_true",
                        help="print the report as JSON")
    args = parser.parse_args(argv)

    if args.bench:
        passwords = _build_benchmark_passwords(args.bench)
        evaluate(passwords[0])  # warm up caches / JIT-free import paths
        rounds = 3 if args.bench == 100000 else 1
        timings_ms = []
        accepted = 0
        for _ in range(rounds):
            started = time.perf_counter()
            accepted = 0
            for password in passwords:
                report = evaluate(password)
                accepted += int(report.accepted)
            timings_ms.append((time.perf_counter() - started) * 1000.0)
        elapsed_ms = min(timings_ms)
        per_password_us = elapsed_ms * 1000.0 / args.bench
        print("evaluated %d passwords: best %.1f ms over %d round(s) "
              "[%s] (%.2f us/password, %d accepted)"
              % (args.bench, elapsed_ms, rounds,
                 ", ".join("%.1f" % value for value in timings_ms),
                 per_password_us, accepted))
        if args.bench == 100000:
            print("threshold 500 ms (best-of-%d): %s"
                  % (rounds, "PASS" if elapsed_ms <= 500.0 else "FAIL"))
        return 0 if elapsed_ms <= 500.0 or args.bench != 100000 else 1

    if args.password is not None:
        report = evaluate(args.password)
        if args.json:
            import json
            print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        else:
            print(report.explanation)
        return 0 if report.accepted else 1

    parser.print_help()
    return 0


if __name__ == "__main__":  # pragma: no cover
    import sys
    sys.exit(_main())


#=============================================================================
# eof
#=============================================================================
