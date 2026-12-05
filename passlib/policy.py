# -*- coding: utf-8 -*-
"""passlib.policy -- password policy / strength evaluation entry point.

This is a thin, discoverable alias module for :mod:`passlib.strength`,
which implements the explainable pipeline
``password -> entropy estimate -> rule hits -> conclusion``.

Typical usage::

    >>> from passlib.policy import evaluate, PasswordPolicy
    >>> report = evaluate("aA1!" * 4)
    >>> report.accepted
    False
"""

from passlib.strength import (  # noqa: F401
    REJECT,
    WARN,
    INFO,
    VERDICT_REJECTED,
    VERDICT_WEAK,
    VERDICT_FAIR,
    VERDICT_STRONG,
    VERDICT_VERY_STRONG,
    StrengthPolicy,
    DEFAULT_POLICY,
    PasswordFeatures,
    EntropyEstimate,
    RuleHit,
    StrengthReport,
    extract_features,
    estimate_entropy,
    match_rules,
    conclude,
    evaluate,
    evaluate_many,
    strength_bits,
    assess,
    evaluate_password,
    check_password_strength,
)

#: Semantic alias for callers that think in terms of a password policy.
PasswordPolicy = StrengthPolicy

__all__ = [
    "PasswordPolicy",
    "StrengthPolicy",
    "DEFAULT_POLICY",
    "StrengthReport",
    "PasswordFeatures",
    "EntropyEstimate",
    "RuleHit",
    "evaluate",
    "evaluate_many",
    "strength_bits",
    "assess",
    "evaluate_password",
    "check_password_strength",
    "extract_features",
    "estimate_entropy",
    "match_rules",
    "conclude",
    "REJECT",
    "WARN",
    "INFO",
    "VERDICT_REJECTED",
    "VERDICT_WEAK",
    "VERDICT_FAIR",
    "VERDICT_STRONG",
    "VERDICT_VERY_STRONG",
]
