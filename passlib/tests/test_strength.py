# -*- coding: utf-8 -*-
"""passlib.tests -- tests for passlib.strength

Covers the mandated pipeline (password -> entropy estimate -> rule hits ->
explainable conclusion), the ``aA1!`` cycling trap, and every required
boundary: pure repetition, ultra-long passwords, Unicode, and exact
threshold equality.  Also enforces the 100,000-password / 500 ms budget.
"""

import json
import gc
import os
import random
import sys
import time
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__),
                                                os.pardir, os.pardir)))

from passlib import strength as S


CYCLE_PW = u"aA1!" * 4          # four classes, only 4 distinct symbols
STRONG_PW = u"Kx9#mQ2v@Bn8$pL2"  # 16 distinct-ish mixed characters


class PipelineStructureTest(unittest.TestCase):
    """The four-stage flow must exist as public, composable functions."""

    def test_stage_objects_and_order(self):
        password = CYCLE_PW
        features = S.extract_features(password)
        entropy = S.estimate_entropy(features)
        hits = S.match_rules(features, entropy)
        report = S.conclude(features, entropy, hits)

        self.assertIsInstance(features, S.PasswordFeatures)
        self.assertIsInstance(entropy, S.EntropyEstimate)
        self.assertTrue(all(isinstance(hit, S.RuleHit) for hit in hits))
        self.assertIsInstance(report, S.StrengthReport)

        # the report carries every stage result
        self.assertIs(report.features, features)
        self.assertIs(report.entropy, entropy)
        self.assertIs(report.rule_hits, hits)

    def test_evaluate_runs_full_pipeline(self):
        report = S.evaluate(CYCLE_PW)
        self.assertFalse(report.accepted)
        self.assertEqual(report.verdict, S.VERDICT_REJECTED)
        self.assertEqual(report.rating, 0)
        self.assertGreater(len(report.rule_hits), 0)
        self.assertTrue(report.reasons)
        self.assertTrue(report.explanation)
        self.assertTrue(report.suggestions)

    def test_explanation_is_chainable_and_numeric(self):
        report = S.evaluate(CYCLE_PW)
        text = report.explanation
        for marker in (u"【口令】", u"【熵估计】", u"【规则命中】",
                       u"【结论】"):
            self.assertIn(marker, text)
        # the key math is visible in the narrative
        self.assertIn(u"log2(4)", text)
        self.assertIn(u"11.00", text)
        self.assertIn(u"cyclic_pattern", text)
        self.assertIn(u"low_entropy", text)

    def test_report_serializes_to_json(self):
        report = S.evaluate(CYCLE_PW)
        data = report.to_dict()
        encoded = json.dumps(data, ensure_ascii=False)
        decoded = json.loads(encoded)
        self.assertFalse(decoded["accepted"])
        self.assertAlmostEqual(decoded["entropy"]["estimated_bits"], 11.0,
                               places=6)
        self.assertEqual(decoded["length"], 16)
        self.assertEqual(decoded["charset_size"], 4)
        rule_ids = [hit["rule_id"] for hit in decoded["rule_hits"]]
        self.assertIn("cyclic_pattern", rule_ids)
        self.assertIn("low_entropy", rule_ids)
        self.assertEqual(decoded["reasons"], report.reasons)
        self.assertTrue(decoded["explanation"])

    def test_as_dict_alias_and_helpers(self):
        report = S.evaluate(CYCLE_PW)
        self.assertEqual(report.as_dict(), report.to_dict())
        self.assertTrue(report.has_rule("pure_repetition") is False)
        self.assertIn("cyclic_pattern", report.rule_ids())
        self.assertEqual(report.rejection_reasons, report.reasons)
        self.assertIs(report.passed, report.accepted)

    def test_deterministic(self):
        first = S.evaluate(CYCLE_PW).to_dict()
        second = S.evaluate(CYCLE_PW).to_dict()
        self.assertEqual(first, second)

    def test_policy_overrides(self):
        strict = S.StrengthPolicy(min_entropy_bits=1000.0)
        report = S.evaluate(STRONG_PW, strict)
        self.assertFalse(report.accepted)
        self.assertTrue(report.has_rule("low_entropy"))

        long_min = S.StrengthPolicy(min_length=32)
        report = S.evaluate(STRONG_PW, long_min)
        self.assertFalse(report.accepted)
        self.assertTrue(report.has_rule("too_short"))


class HeadlineCycleTest(unittest.TestCase):
    """The motivating bug: ``aA1!`` cycled has all 4 classes but is weak."""

    def test_four_classes_present_yet_rejected(self):
        report = S.evaluate(CYCLE_PW)
        self.assertEqual(report.features.class_count, 4)
        self.assertEqual(report.class_ids,
                         ["lower", "upper", "digit", "symbol"])
        # the old four-class gate would accept this; the new evaluator does not
        self.assertFalse(report.accepted)
        self.assertLess(report.entropy_bits,
                        S.DEFAULT_POLICY.min_entropy_bits)
        self.assertTrue(report.has_rule("cyclic_pattern"))
        self.assertTrue(report.has_rule("low_entropy"))
        cycle_hit = next(h for h in report.rule_hits
                         if h.rule_id == "cyclic_pattern")
        self.assertEqual(cycle_hit.severity, S.REJECT)
        self.assertEqual(cycle_hit.evidence["period"], 4)
        self.assertEqual(cycle_hit.evidence["repeats"], 4)

    def test_cycle_entropy_is_capped_by_unit(self):
        short_cycle = S.evaluate(u"aA1!" * 4)
        long_cycle = S.evaluate(u"aA1!" * 10)
        self.assertAlmostEqual(short_cycle.entropy_bits, 11.0, places=6)
        # making the cycle longer does not add real entropy: the unit is fixed
        self.assertAlmostEqual(long_cycle.entropy_bits,
                               short_cycle.entropy_bits, places=6)
        self.assertFalse(long_cycle.accepted)

    def test_rejection_reasons_name_the_cycle(self):
        report = S.evaluate(CYCLE_PW)
        joined = u"\n".join(report.reasons)
        self.assertIn(u"循环", joined)
        self.assertIn(u"熵", joined)
        # every rejection reason is a non-empty human-readable string
        self.assertTrue(all(isinstance(r, str) and r for r in report.reasons))

    def test_same_length_large_alphabet_is_stronger_and_accepted(self):
        cycle = S.evaluate(CYCLE_PW)
        strong = S.evaluate(STRONG_PW)
        self.assertTrue(strong.accepted, strong.explanation)
        self.assertGreater(strong.entropy_bits, cycle.entropy_bits + 40)
        self.assertIn(strong.verdict,
                      (S.VERDICT_STRONG, S.VERDICT_VERY_STRONG))

    def test_aperiodic_same_alphabet_rates_higher(self):
        # same four symbols, but arranged aperiodically: no cycle to exploit
        varied = u"a!A11!aA1!Aa1!A!"
        report = S.evaluate(varied)
        self.assertEqual(report.charset_size, 4)
        self.assertTrue(report.accepted, report.explanation)
        self.assertGreater(report.entropy_bits,
                           S.evaluate(CYCLE_PW).entropy_bits + 20)
        self.assertFalse(report.has_rule("cyclic_pattern"))


class BoundaryRepetitionTest(unittest.TestCase):
    """Boundary: pure repetition patterns."""

    def test_pure_ascii_repetition(self):
        for password in (u"a", u"a" * 8, u"a" * 16, u"0" * 48, u"Z" * 100):
            report = S.evaluate(password)
            self.assertFalse(report.accepted, password)
            self.assertEqual(report.entropy_bits, 0.0, password)
            self.assertTrue(report.has_rule("pure_repetition"), password)
            self.assertTrue(report.has_rule("low_entropy"), password)
            self.assertEqual(report.features.charset_size, 1)
            self.assertEqual(report.features.max_same_run, len(password))

    def test_pure_unicode_repetition(self):
        report = S.evaluate(u"啦" * 32)
        self.assertFalse(report.accepted)
        self.assertEqual(report.entropy_bits, 0.0)
        self.assertTrue(report.has_rule("pure_repetition"))
        self.assertEqual(report.length, 32)
        self.assertTrue(report.features.has_unicode)


class BoundaryLongPasswordTest(unittest.TestCase):
    """Boundary: ultra-long passwords must stay linear and keep working."""

    @staticmethod
    def _lcg_password(length, seed=12345):
        alphabet = (u"abcdefghijklmnopqrstuvwxyz"
                     u"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                     u"0123456789!@#$%^&*")
        state = seed
        chars = []
        for _ in range(length):
            state = (1103515245 * state + 12345) & 0x7FFFFFFF
            chars.append(alphabet[state % len(alphabet)])
        return u"".join(chars)

    def test_ultra_long_random_password_is_strong_and_fast(self):
        password = self._lcg_password(20000)
        started = time.perf_counter()
        report = S.evaluate(password)
        elapsed = (time.perf_counter() - started) * 1000.0
        self.assertTrue(report.accepted, report.explanation[:400])
        self.assertGreater(report.entropy_bits, 1000.0)
        self.assertLess(elapsed, 200.0)

    def test_100k_repeated_and_cyclic_passwords(self):
        repeated = u"z" * 100000
        started = time.perf_counter()
        report = S.evaluate(repeated)
        self.assertLess((time.perf_counter() - started) * 1000.0, 200.0)
        self.assertFalse(report.accepted)
        self.assertTrue(report.has_rule("pure_repetition"))

        cyclic = u"aA1!" * 25000  # 100,000 code points
        started = time.perf_counter()
        report = S.evaluate(cyclic)
        self.assertLess((time.perf_counter() - started) * 1000.0, 200.0)
        self.assertFalse(report.accepted)
        self.assertTrue(report.has_rule("cyclic_pattern"))
        self.assertAlmostEqual(report.entropy_bits, 11.0, places=6)


class BoundaryUnicodeTest(unittest.TestCase):
    """Boundary: Unicode is counted in code points, not bytes."""

    def test_cjk_short_password(self):
        password = u"中文密码"
        report = S.evaluate(password)
        self.assertEqual(report.length, 4)               # code points
        self.assertEqual(len(password.encode("utf-8")), 12)  # bytes
        self.assertEqual(report.charset_size, 4)
        self.assertEqual(report.class_ids, ["unicode_letter"])
        self.assertAlmostEqual(report.entropy_bits, 8.0, places=6)
        self.assertFalse(report.accepted)
        self.assertTrue(report.has_rule("unicode_charset"))

    def test_unicode_strong_password_accepted(self):
        password = u"日本語のパスワードはとても安全です2026!Ab"
        report = S.evaluate(password)
        self.assertTrue(report.features.has_unicode)
        self.assertTrue(report.accepted, report.explanation[:600])
        self.assertGreater(report.entropy_bits, 64.0)
        self.assertIn("unicode_letter", report.class_ids)

    def test_unicode_sequential_run_detected(self):
        # Greek letters U+03B1..U+03B8 are consecutive code points
        report = S.evaluate(u"αβγδεζηθ")
        self.assertTrue(report.has_rule("sequential_pattern"))
        self.assertFalse(report.accepted)
        self.assertAlmostEqual(report.entropy_bits, 3.0, places=6)

    def test_emoji_code_points_and_default_threshold_equality(self):
        password = u"🔑🔒🚀🎯✨🌟🔥💪"  # 8 distinct emoji
        report = S.evaluate(password)
        self.assertEqual(report.length, 8)
        self.assertEqual(report.charset_size, 8)
        self.assertAlmostEqual(report.entropy_bits, 24.0, places=6)
        # 24.0 == DEFAULT_POLICY.min_entropy_bits: boundary is inclusive
        self.assertGreaterEqual(report.entropy_bits,
                                S.DEFAULT_POLICY.min_entropy_bits)
        self.assertTrue(report.accepted)

    def test_bytes_input_matches_unicode_input(self):
        text = u"パスワードabc123!"
        from_str = S.evaluate(text)
        from_bytes = S.evaluate(text.encode("utf-8"))
        self.assertEqual(from_bytes.entropy_bits, from_str.entropy_bits)
        self.assertEqual(from_bytes.accepted, from_str.accepted)


class BoundaryThresholdTest(unittest.TestCase):
    """Boundary: exactly on the threshold must be accepted (closed interval)."""

    def test_entropy_threshold_is_inclusive(self):
        password = u"Qw8#zX2@vBnM4$pL"
        baseline = S.evaluate(password, S.StrengthPolicy(min_entropy_bits=0.0))
        boundary = baseline.entropy_bits
        self.assertGreater(boundary, 0.0)

        at_boundary = S.evaluate(
            password, S.StrengthPolicy(min_entropy_bits=boundary))
        self.assertTrue(at_boundary.accepted, at_boundary.explanation[:400])
        self.assertFalse(at_boundary.has_rule("low_entropy"))

        just_above = S.evaluate(
            password, S.StrengthPolicy(min_entropy_bits=boundary + 1e-9))
        self.assertFalse(just_above.accepted)
        self.assertTrue(just_above.has_rule("low_entropy"))
        low_hit = next(h for h in just_above.rule_hits
                      if h.rule_id == "low_entropy")
        self.assertEqual(low_hit.severity, S.REJECT)

    def test_length_threshold_exactly_eight(self):
        exact_eight = S.evaluate(u"Ab1!xy9Z")  # length 8, E=27
        self.assertEqual(exact_eight.length, 8)
        self.assertTrue(exact_eight.accepted)
        self.assertFalse(exact_eight.has_rule("too_short"))

        seven = S.evaluate(u"Ab1!xy9")  # length 7
        self.assertEqual(seven.length, 7)
        self.assertFalse(seven.accepted)
        self.assertTrue(seven.has_rule("too_short"))

    def test_empty_password_boundary(self):
        report = S.evaluate(u"")
        self.assertFalse(report.accepted)
        self.assertTrue(report.has_rule("empty_password"))
        self.assertEqual(report.entropy_bits, 0.0)


class RuleReasonsTest(unittest.TestCase):
    """Rule hits and rejection reasons for the classic weak-password set."""

    def test_common_passwords(self):
        for password in (u"password", u"123456", u"qwerty", u"admin123",
                         u"5201314", u"P@ssw0rd", u"qwertyuiop"):
            report = S.evaluate(password)
            self.assertFalse(report.accepted, password)
            self.assertTrue(report.has_rule("common_password"), password)
            self.assertTrue(any(u"常见" in reason for reason in report.reasons),
                            password)

    def test_sequential_and_keyboard_patterns(self):
        cases = [
            (u"abcdefgh", "sequential_pattern"),
            (u"12345678", "sequential_pattern"),
            (u"cbazyxwv", "sequential_pattern"),
            (u"qwertyuiop", "keyboard_pattern"),
            (u"asdfghjkl", "keyboard_pattern"),
        ]
        for password, rule_id in cases:
            report = S.evaluate(password)
            self.assertTrue(report.has_rule(rule_id),
                            "%s -> %s" % (password, report.rule_ids()))
            self.assertFalse(report.accepted, password)
            self.assertTrue(report.warnings or report.reasons)

    def test_unknown_type_rejected(self):
        with self.assertRaises(TypeError):
            S.extract_features(12345)


class ApiSurfaceTest(unittest.TestCase):
    """The new API is reachable from passlib.strength and passlib.pwd."""

    def test_module_exports(self):
        for name in ("evaluate", "evaluate_many", "strength_bits",
                     "extract_features", "estimate_entropy", "match_rules",
                     "conclude", "StrengthPolicy", "DEFAULT_POLICY",
                     "StrengthReport", "PasswordFeatures",
                     "EntropyEstimate", "RuleHit"):
            self.assertTrue(hasattr(S, name), name)

    def test_reexported_from_passlib_pwd(self):
        from passlib import pwd
        self.assertIs(pwd.evaluate, S.evaluate)
        self.assertIs(pwd.StrengthPolicy, S.StrengthPolicy)
        self.assertIs(pwd.evaluate_many, S.evaluate_many)
        report = pwd.evaluate(CYCLE_PW)
        self.assertFalse(report.accepted)

    def test_aliases_and_strength_bits(self):
        self.assertIs(S.assess, S.evaluate)
        self.assertIs(S.evaluate_password, S.evaluate)
        self.assertAlmostEqual(S.strength_bits(CYCLE_PW), 11.0, places=6)

    def test_evaluate_many_matches_evaluate(self):
        passwords = [CYCLE_PW, STRONG_PW, u"中文密码", u""]
        reports = S.evaluate_many(passwords)
        self.assertEqual(len(reports), len(passwords))
        for password, report in zip(passwords, reports):
            self.assertEqual(report.entropy_bits,
                             S.evaluate(password).entropy_bits)
            self.assertEqual(report.accepted, S.evaluate(password).accepted)


class PerformanceTest(unittest.TestCase):
    """100,000 evaluations must finish within 500 ms (best of 7)."""

    @staticmethod
    def _corpus(count=100000, seed=69542):
        rng = random.Random(seed)
        alphabet = (u"abcdefghijklmnopqrstuvwxyz"
                     u"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                     u"0123456789!@#$%^&*")
        return [
            u"".join(rng.choice(alphabet)
                     for _ in range(rng.randint(8, 24)))
            for _ in range(count)
        ]

    def test_100k_passwords_under_500ms(self):
        passwords = self._corpus()
        # warm up caches / branch predictors
        for password in passwords[:500]:
            S.evaluate(password)

        timings_ms = []
        # benchmark convention (like timeit): silence cyclic GC pauses while
        # measuring and take the best of several rounds to absorb scheduling
        gc_was_enabled = gc.isenabled()
        gc.disable()
        try:
            for _ in range(7):
                started = time.perf_counter()
                accepted = 0
                for password in passwords:
                    accepted += int(S.evaluate(password).accepted)
                timings_ms.append((time.perf_counter() - started) * 1000.0)
        finally:
            if gc_was_enabled:
                gc.enable()

        best_ms = min(timings_ms)
        self.assertGreater(accepted, 0)
        self.assertLess(
            best_ms, 500.0,
            msg="100k evaluations took %.1f ms best-of-7 (runs: %s); "
                "limit is 500 ms"
                % (best_ms, ", ".join("%.1f" % value for value in timings_ms)),
        )

    def test_benchmark_cli_small_run(self):
        import contextlib
        import io
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            rc = S._main(["--bench", "1000"])
        self.assertEqual(rc, 0)
        self.assertIn("evaluated 1000 passwords", output.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
