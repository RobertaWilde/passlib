.. module:: passlib.strength
	:synopsis: explainable, length/charset-dominated password strength evaluation

=================================================
:mod:`passlib.strength` -- password strength pipeline
=================================================

.. versionadded:: 1.7.dev0

This module evaluates passwords with an explicit, explainable four-stage
pipeline:

.. code-block:: text

    password -> extract_features()   # 口令 -> 结构特征
             -> estimate_entropy()   # 熵估计 (长度 x log2(字符集规模) 主导)
             -> match_rules()        # 规则命中 (RuleHit 列表)
             -> conclude()           # 结论 + 拒绝理由 + 解释

The design fixes a common policy flaw: merely requiring all four character
classes can be gamed by cycling a tiny alphabet such as ``aA1!aA1!...``
(four classes present, but only four distinct symbols and a fixed period).
Here the dominant term is ``length * log2(distinct_charset_size)``; character
class coverage contributes only a small capped bonus, while repetition,
cycle, sequence, keyboard and common-password patterns subtract redundant
bits and produce machine-readable rule hits plus human-readable rejection
reasons.

The hot path is a linear scan over Unicode code points (with a tight bytes
fast path for ASCII) plus C-level string checks; evaluating 100,000 typical
passwords stays within the 500 ms budget.

Quick start
===========

.. code-block:: python

    >>> from passlib.strength import evaluate
    >>> report = evaluate("aA1!" * 4)
    >>> report.accepted
    False
    >>> report.entropy_bits
    11.0
    >>> report.rule_ids()
    ['class_coverage', 'cyclic_pattern', 'low_entropy']
    >>> print(report.explanation)
    ...

The same API is re-exported from :mod:`passlib.pwd`
(``passlib.pwd.evaluate``).  A command-line helper is available::

    python -m passlib.strength "aA1!aA1!aA1!aA1!"
    python -m passlib.strength --bench 100000

API
===

.. autofunction:: evaluate
.. autofunction:: evaluate_many
.. autofunction:: strength_bits

.. autoclass:: StrengthPolicy
   :members:

.. autodata:: DEFAULT_POLICY

Pipeline stages
---------------

.. autofunction:: extract_features
.. autofunction:: estimate_entropy
.. autofunction:: match_rules
.. autofunction:: conclude

Result objects
--------------

.. autoclass:: StrengthReport
   :members:

.. autoclass:: EntropyEstimate
   :members:

.. autoclass:: PasswordFeatures
   :members:

.. autoclass:: RuleHit
   :members:

.. warning::

    This is a heuristic gate intended to reject structurally weak passwords
    and explain why.  It is not a substitute for breach-corpus checks,
    rate limiting, or slow password hashing via :mod:`passlib.hash`.


.. seealso::

    :mod:`passlib.pwd` -- the older Shannon-entropy ``strength()`` /
    ``classify()`` helpers and password generation.
