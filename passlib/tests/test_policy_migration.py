"""Tests for gradual policy versioning, statistics, and login rehashing."""

from __future__ import with_statement

import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest import mock

from passlib.context import CryptContext
from passlib.policy import (
    STATE_AHEAD,
    STATE_CURRENT,
    STATE_UNKNOWN,
    STATE_STALE,
    PolicyMigrationManager,
    PolicyVersion,
    PolicyVersionError,
    PolicyVersionTable,
    HashRecord,
    LoginResult,
    SqlitePolicyVersionStore,
    calculate_policy_statistics,
    parse_hash_fingerprint,
    verify_and_upgrade_login,
)

T_V1 = 1704067200  # 2024-01-01T00:00:00Z
T_V2 = 1735689600  # 2025-01-01T00:00:00Z

V1_PBKDF2_HASH = (
    "$pbkdf2-sha256$12000$0123456789abcdef$"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)
V2_PBKDF2_HASH = (
    "$pbkdf2-sha256$29000$fedcba9876543210$"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
)
SHA256_CRYPT_HASH = (
    "$5$rounds=5000$0123456789abcdef$"
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)
BCRYPT_HASH = "$2b$12$" + "A" * 53


def make_table(old_rounds=12000, new_rounds=29000):
    return PolicyVersionTable([
        PolicyVersion(
            "v1",
            {"scheme": "pbkdf2_sha256", "rounds": old_rounds},
            effective_at=T_V1,
            label="old policy",
        ),
        PolicyVersion(
            "v2",
            {"scheme": "pbkdf2_sha256", "rounds": new_rounds},
            effective_at=T_V2,
            label="tightened policy",
        ),
    ])


def make_context(**options):
    options.setdefault("schemes", ["pbkdf2_sha256", "sha256_crypt", "md5_crypt"])
    options.setdefault("default", "pbkdf2_sha256")
    options.setdefault("pbkdf2_sha256__default_rounds", 1000)
    return CryptContext(**options)


class PolicyVersionTableTest(unittest.TestCase):
    def test_table_has_version_parameters_and_effective_time_columns(self):
        table = make_table()
        current = table.current()

        self.assertEqual(current.version, "v2")
        self.assertEqual(current.parameters["scheme"], "pbkdf2_sha256")
        self.assertEqual(current.parameters["rounds"], 29000)
        self.assertEqual(current.effective_at, T_V2)
        self.assertTrue(current.is_active)

        rows = table.as_table()
        self.assertEqual([row["version"] for row in rows], ["v1", "v2"])
        for row in rows:
            self.assertIn("version", row)
            self.assertIn("parameters", row)
            self.assertIn("effective_at", row)
            json.dumps(row, ensure_ascii=False)

    def test_activate_and_rollback(self):
        table = PolicyVersionTable([
            PolicyVersion("v0", {"rounds": 500}, T_V1 - 100000),
            PolicyVersion("v1", {"rounds": 1000}, T_V1),
            PolicyVersion("v2", {"rounds": 2000}, T_V2),
        ])

        self.assertEqual(table.current().version, "v2")
        previous = table.rollback()
        self.assertEqual(previous.version, "v1")
        self.assertEqual(table.current().version, "v1")
        self.assertTrue(table.get("v1").is_active)
        self.assertFalse(table.get("v2").is_active)

        activated = table.activate("v0")
        self.assertEqual(activated.version, "v0")
        self.assertEqual(table.current().version, "v0")

        with self.assertRaises(PolicyVersionError):
            table.rollback()
        with self.assertRaises(PolicyVersionError):
            table.activate("missing")

    def test_missing_or_empty_parameters_are_supported(self):
        table = PolicyVersionTable([
            PolicyVersion("empty", None, T_V1),
            PolicyVersion("partial", {"scheme": "pbkdf2_sha256"}, T_V2),
        ])

        self.assertEqual(table.get("empty").parameters, {})
        self.assertEqual(table.current().version, "partial")
        json.dumps(table.as_table(), ensure_ascii=False)

        stats = calculate_policy_statistics([
            "$pbkdf2-sha256$1000$salt$checksum",
            "not-a-hash",
        ], table)
        self.assertEqual(stats.total, 2)
        self.assertEqual(stats.by_scheme.get("pbkdf2_sha256"), 1)
        self.assertEqual(stats.unknown, 1)

    def test_duplicate_versions_rejected(self):
        table = PolicyVersionTable()
        table.add(PolicyVersion("v1", {}, T_V1))
        with self.assertRaises(PolicyVersionError):
            table.add(PolicyVersion("v1", {}, T_V2))

    def test_sqlite_table_roundtrip(self):
        with tempfile.TemporaryDirectory() as directory:
            database_path = os.path.join(directory, "policy.db")
            with SqlitePolicyVersionStore(database_path) as store:
                store.upsert_version(
                    "v1", {"scheme": "pbkdf2_sha256", "rounds": 1000},
                    T_V1, label="old")
                store.upsert_version(
                    "v2", {"scheme": "pbkdf2_sha256", "rounds": 2000},
                    T_V2, active=True)

                table = store.load_table()
                self.assertEqual(table.current().version, "v2")
                self.assertEqual(table.get("v1").parameters["rounds"], 1000)

                store.set_active("v1")
                rolled_back = store.load_table()
                self.assertEqual(rolled_back.current().version, "v1")
                self.assertFalse(rolled_back.get("v2").is_active)

            connection = sqlite3.connect(database_path)
            try:
                columns = [
                    row[1]
                    for row in connection.execute("PRAGMA table_info(password_policy_versions)")
                ]
                self.assertEqual(columns[:3], ["version", "parameters", "effective_at"])
                count = connection.execute(
                    "SELECT COUNT(*) FROM password_policy_versions").fetchone()[0]
                self.assertEqual(count, 2)
            finally:
                connection.close()


class HashFingerprintTest(unittest.TestCase):
    def test_common_hash_formats(self):
        cases = [
            (V1_PBKDF2_HASH, "pbkdf2_sha256", 12000),
            (V2_PBKDF2_HASH, "pbkdf2_sha256", 29000),
            (SHA256_CRYPT_HASH, "sha256_crypt", 5000),
            ("$6$rounds=10000$salt$checksum", "sha512_crypt", 10000),
            (BCRYPT_HASH, "bcrypt", 12),
            ("$1$salt$checksum", "md5_crypt", None),
            ("pbkdf2_sha256$29000$salt$checksum", "pbkdf2_sha256", 29000),
            (b"$pbkdf2-sha256$1000$salt$checksum", "pbkdf2_sha256", 1000),
        ]
        for hash_value, scheme, rounds in cases:
            fingerprint = parse_hash_fingerprint(hash_value)
            self.assertTrue(fingerprint.recognized, hash_value)
            self.assertEqual(fingerprint.scheme, scheme, hash_value)
            self.assertEqual(fingerprint.rounds, rounds, hash_value)

    def test_unparseable_hash(self):
        fingerprint = parse_hash_fingerprint("plain-password-or-garbage")
        self.assertFalse(fingerprint.recognized)
        self.assertIsNone(fingerprint.scheme)
        self.assertIsNone(fingerprint.rounds)
        unknown_prefix = parse_hash_fingerprint("custom-policy$not-a-round$salt$hash")
        self.assertFalse(unknown_prefix.recognized)


class PolicyStatisticsTest(unittest.TestCase):
    def test_counts_versions_states_and_schemes(self):
        table = make_table()
        annotated = {"hash": V2_PBKDF2_HASH, "policy_version": "v2", "user_id": "u-2"}
        hashes = [V1_PBKDF2_HASH, V2_PBKDF2_HASH, SHA256_CRYPT_HASH,
                  "not-a-hash", annotated]

        stats = calculate_policy_statistics(hashes, table)

        self.assertEqual(stats.total, 5)
        self.assertEqual(stats.active_version, "v2")
        self.assertEqual(stats.current, 2)
        self.assertEqual(stats.migrated, 2)
        self.assertEqual(stats.pending, 1)
        self.assertEqual(stats.stale, 1)
        self.assertEqual(stats.ahead, 0)
        self.assertEqual(stats.unknown, 2)
        self.assertEqual(stats.by_version, {"v1": 1, "v2": 2})
        self.assertEqual(stats.by_state[STATE_CURRENT], 2)
        self.assertEqual(stats.by_state[STATE_STALE], 1)
        self.assertEqual(stats.by_state[STATE_UNKNOWN], 2)
        self.assertEqual(stats.by_scheme["pbkdf2_sha256"], 3)
        self.assertEqual(stats.by_scheme["sha256_crypt"], 1)
        self.assertAlmostEqual(stats.progress_ratio, 0.4)
        self.assertLess(stats.elapsed_seconds, 2.0)

    def test_statistics_after_policy_rollback(self):
        table = make_table()
        hashes = [
            V1_PBKDF2_HASH,
            V2_PBKDF2_HASH,
            {"hash": V2_PBKDF2_HASH, "policy_version": "v2"},
            SHA256_CRYPT_HASH,
            "not-a-hash",
        ]

        table.rollback("v1")
        stats = calculate_policy_statistics(hashes, table)

        self.assertEqual(stats.active_version, "v1")
        self.assertEqual(stats.current, 1)
        self.assertEqual(stats.pending, 0)
        self.assertEqual(stats.ahead, 2)
        self.assertEqual(stats.unknown, 2)
        self.assertEqual(stats.by_state[STATE_AHEAD], 2)
        self.assertEqual(stats.by_version, {"v1": 1, "v2": 2})

    def test_structured_records_and_bytes(self):
        table = make_table()
        stats = calculate_policy_statistics([
            HashRecord(V2_PBKDF2_HASH, "v2", user_id="u-current"),
            V1_PBKDF2_HASH.encode("ascii"),
        ], table)
        self.assertEqual(stats.total, 2)
        self.assertEqual(stats.current, 1)
        self.assertEqual(stats.pending, 1)

    def test_one_million_hashes_under_two_seconds(self):
        count = 1_000_000
        hashes = []
        append = hashes.append
        for index in range(count):
            kind = index % 10
            salt = "salt{:016d}".format(index)
            checksum = "check{:044d}".format(index)
            if kind < 6:
                append("$pbkdf2-sha256$29000${}${}".format(salt, checksum))
            elif kind < 9:
                append("$pbkdf2-sha256$12000${}${}".format(salt, checksum))
            else:
                append("$5$rounds=5000${}${}".format(salt, checksum))

        started = time.perf_counter()
        stats = calculate_policy_statistics(hashes, make_table())
        elapsed = time.perf_counter() - started

        self.assertEqual(stats.total, count)
        self.assertEqual(stats.current, 600_000)
        self.assertEqual(stats.pending, 300_000)
        self.assertEqual(stats.unknown, 100_000)
        self.assertLess(elapsed, 2.0,
                        "one million hash statistics took %.3fs" % elapsed)


class PolicyMigrationManagerTest(unittest.TestCase):
    def setUp(self):
        self.context = make_context()
        self.table = make_table(old_rounds=1000, new_rounds=29000)
        self.manager = PolicyMigrationManager(self.context, self.table)
        self.password = "OldPolicy!2026"

    def test_old_hash_is_verified_and_rehashed_to_new_policy(self):
        old_hash = self.context.encrypt(
            self.password, scheme="pbkdf2_sha256", rounds=1000)

        result = self.manager.login("user-old", self.password, old_hash)

        self.assertIsInstance(result, LoginResult)
        self.assertEqual(tuple(result), (True, result[1]))
        self.assertTrue(result.verified)
        self.assertTrue(result.upgraded)
        self.assertTrue(result.recomputed)
        self.assertFalse(result.coalesced)
        self.assertEqual(result.policy_version, "v1")
        self.assertEqual(result.target_version, "v2")

        new_fingerprint = parse_hash_fingerprint(result.replacement_hash)
        self.assertEqual(new_fingerprint.scheme, "pbkdf2_sha256")
        self.assertEqual(new_fingerprint.rounds, 29000)
        self.assertTrue(self.context.verify(self.password, result.replacement_hash))

        second_login = self.manager.login(
            "user-old", self.password, result.replacement_hash)
        self.assertTrue(second_login.verified)
        self.assertIsNone(second_login.replacement_hash)
        self.assertEqual(second_login.state, STATE_CURRENT)

    def test_legacy_non_pbkdf2_hash_remains_verifiable_and_upgrades(self):
        legacy_hash = self.context.encrypt("legacy-password", scheme="md5_crypt")

        result = self.manager.login("user-md5", "legacy-password", legacy_hash)

        self.assertTrue(result.verified)
        self.assertTrue(result.upgraded)
        self.assertEqual(parse_hash_fingerprint(result[1]).scheme, "pbkdf2_sha256")
        self.assertTrue(self.context.verify("legacy-password", result[1]))

    def test_legacy_sha256_crypt_hash_remains_verifiable_and_upgrades(self):
        legacy_hash = self.context.encrypt(
            self.password, scheme="sha256_crypt", rounds=1000)

        result = self.manager.login("user-sha256-crypt", self.password, legacy_hash)

        self.assertTrue(result.verified)
        self.assertTrue(result.upgraded)
        new_fingerprint = parse_hash_fingerprint(result[1])
        self.assertEqual(new_fingerprint.scheme, "pbkdf2_sha256")
        self.assertEqual(new_fingerprint.rounds, 29000)
        self.assertTrue(self.context.verify(self.password, result[1]))

    def test_version_field_aliases_are_supported(self):
        row = PolicyVersion(
            7,
            policy={"scheme": "pbkdf2_sha256", "rounds": 1234},
            effective_time=T_V2,
        )
        self.assertEqual(row.params["rounds"], 1234)
        self.assertEqual(row.policy["scheme"], "pbkdf2_sha256")
        self.assertEqual(row.effective_time, T_V2)

        table = PolicyVersionTable()
        table.add_version(row)
        table.activate(7)
        self.assertEqual(table.current_version.version, 7)
        self.assertEqual(table.active_version, 7)

    def test_failed_verification_never_rehashes(self):
        old_hash = self.context.encrypt(
            self.password, scheme="pbkdf2_sha256", rounds=1000)

        with mock.patch.object(self.context, "encrypt",
                              wraps=self.context.encrypt) as encrypt_mock:
            result = self.manager.login("user-bad", "wrong-password", old_hash)

        self.assertFalse(result.verified)
        self.assertFalse(result.upgraded)
        self.assertIsNone(result.replacement_hash)
        encrypt_mock.assert_not_called()

    def test_policy_rollback_uses_previous_version_for_old_hashes(self):
        table = make_table()
        manager = PolicyMigrationManager(
            self.context, table, check_context_needs_update=False)
        older_hash = self.context.encrypt(
            "rollback-password", scheme="pbkdf2_sha256", rounds=500)

        table.rollback("v1")
        result = manager.login("user-rollback", "rollback-password", older_hash)

        self.assertTrue(result.verified)
        self.assertTrue(result.upgraded)
        self.assertEqual(result.target_version, "v1")
        self.assertEqual(parse_hash_fingerprint(result[1]).rounds, 12000)
        self.assertTrue(self.context.verify("rollback-password", result[1]))

        already_new_hash = self.context.encrypt(
            "rollback-password", scheme="pbkdf2_sha256", rounds=29000)
        ahead_result = manager.login(
            "user-ahead", "rollback-password", already_new_hash)
        self.assertTrue(ahead_result.verified)
        self.assertIsNone(ahead_result.replacement_hash)
        self.assertEqual(ahead_result.state, STATE_AHEAD)

    def test_missing_policy_parameters_fall_back_to_context_defaults(self):
        strict_context = CryptContext(
            schemes=["pbkdf2_sha256"],
            default="pbkdf2_sha256",
            pbkdf2_sha256__default_rounds=1000,
            pbkdf2_sha256__min_rounds=1000,
        )
        old_context = CryptContext(
            schemes=["pbkdf2_sha256"],
            pbkdf2_sha256__default_rounds=500,
        )
        old_hash = old_context.encrypt(
            "missing-parameter-password", scheme="pbkdf2_sha256", rounds=500)

        for parameters in ({}, {"scheme": "pbkdf2_sha256"}):
            table = PolicyVersionTable([PolicyVersion("p", parameters, T_V1)])
            manager = PolicyMigrationManager(strict_context, table)
            result = manager.login(
                "user-missing", "missing-parameter-password", old_hash)

            self.assertTrue(result.verified, parameters)
            self.assertTrue(result.upgraded, parameters)
            self.assertEqual(parse_hash_fingerprint(result[1]).rounds, 1000, parameters)
            self.assertTrue(
                strict_context.verify("missing-parameter-password", result[1]),
                parameters)

    def test_on_upgrade_callback_receives_version_metadata(self):
        events = []
        manager = PolicyMigrationManager(
            self.context, self.table,
            on_upgrade=lambda user_id, old_hash, new_hash, metadata:
                events.append((user_id, old_hash, new_hash, metadata)),
        )
        old_hash = self.context.encrypt(
            self.password, scheme="pbkdf2_sha256", rounds=1000)

        result = manager.login("user-callback", self.password, old_hash)

        self.assertEqual(len(events), 1)
        user_id, event_old, event_new, metadata = events[0]
        self.assertEqual(user_id, "user-callback")
        self.assertEqual(event_old, old_hash)
        self.assertEqual(event_new, result[1])
        self.assertEqual(metadata["from_version"], "v1")
        self.assertEqual(metadata["to_version"], "v2")

    def test_one_shot_helper_returns_passlib_style_tuple(self):
        old_hash = self.context.encrypt(
            self.password, scheme="pbkdf2_sha256", rounds=1000)
        verified, replacement_hash = verify_and_upgrade_login(
            self.context, self.table, self.password, old_hash, user_id="one-shot")
        self.assertTrue(verified)
        self.assertIsNotNone(replacement_hash)
        self.assertTrue(self.context.verify(self.password, replacement_hash))


class RecordingContext(object):
    def __init__(self, old_hash):
        self.old_hash = old_hash
        self.verify_calls = 0
        self.encrypt_calls = 0
        self._counter_lock = threading.Lock()

    def verify(self, secret, stored_hash, **kwargs):
        with self._counter_lock:
            self.verify_calls += 1
        time.sleep(0.02)
        return secret == "concurrent-password" and stored_hash == self.old_hash

    def encrypt(self, secret, scheme=None, category=None, **kwargs):
        with self._counter_lock:
            self.encrypt_calls += 1
            call_number = self.encrypt_calls
        time.sleep(0.1)
        return "$pbkdf2-sha256$2000$salt{:02d}${}".format(call_number, "x" * 43)


class ConcurrentLoginTest(unittest.TestCase):
    old_hash = "$pbkdf2-sha256$1000$oldsalt$" + "o" * 43

    def _run_two_logins(self, manager):
        barrier = threading.Barrier(2)
        results = []
        errors = []

        def worker():
            try:
                barrier.wait(5)
                results.append(
                    manager.login("same-user", "concurrent-password", self.old_hash))
            except BaseException as exc:  # pragma: no cover - failure reporting
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
            self.assertFalse(thread.is_alive())
        return results, errors

    def test_same_user_concurrent_logins_coalesce_one_recompute(self):
        context = RecordingContext(self.old_hash)
        manager = PolicyMigrationManager(
            context, make_table(), dedupe_ttl_seconds=30)

        results, errors = self._run_two_logins(manager)

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 2)
        self.assertTrue(all(result.verified and result.upgraded for result in results))
        self.assertEqual(results[0][1], results[1][1])
        self.assertEqual(context.verify_calls, 2)
        self.assertEqual(context.encrypt_calls, 1)
        self.assertTrue(any(result.coalesced for result in results))

    def test_disabling_coalescing_covers_two_recompute_path(self):
        context = RecordingContext(self.old_hash)
        manager = PolicyMigrationManager(
            context, make_table(), coalesce_concurrent_upgrades=False)

        results, errors = self._run_two_logins(manager)

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 2)
        self.assertTrue(all(result.verified and result.upgraded for result in results))
        self.assertEqual(context.verify_calls, 2)
        self.assertEqual(context.encrypt_calls, 2)
        self.assertNotEqual(results[0][1], results[1][1])
        self.assertTrue(all(result.recomputed for result in results))


if __name__ == "__main__":
    unittest.main()
