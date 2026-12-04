"""Gradual password-hash policy rollout for Passlib.

This module adds a versioned policy table and an application-facing login
flow for gradually tightening password-hash parameters without forcing all
existing users to reset their passwords.

The main invariants are:

* Old hashes remain verifiable through the configured :class:`~passlib.context.CryptContext`.
* A replacement hash is only produced after a successful verification.
* Policy statistics parse hash metadata only; they never verify passwords or
  rehash hashes.
* The policy table explicitly stores ``(version, parameters, effective_at)``.
* Concurrent logins for the same user/old hash coalesce the expensive
  replacement computation inside one process.

Basic usage::

    from passlib.context import CryptContext
    from passlib.policy import PolicyVersionTable, PolicyMigrationManager

    context = CryptContext(
        schemes=["pbkdf2_sha256", "sha256_crypt", "md5_crypt"],
        default="pbkdf2_sha256",
        pbkdf2_sha256__default_rounds=29000,
    )
    table = PolicyVersionTable([
        {"version": "v1", "parameters": {
            "scheme": "pbkdf2_sha256", "rounds": 12000},
         "effective_at": "2024-01-01T00:00:00+00:00"},
        {"version": "v2", "parameters": {
            "scheme": "pbkdf2_sha256", "rounds": 29000},
         "effective_at": "2025-01-01T00:00:00+00:00"},
    ])
    manager = PolicyMigrationManager(context, table)
    verified, new_hash = manager.verify_and_update(
        password, stored_hash, user_id=user_id)
    if new_hash is not None:
        user_repository.update_hash(user_id, new_hash, table.current().version)

The ``new_hash`` value is returned to the caller, matching the convention of
:meth:`passlib.context.CryptContext.verify_and_update`.  The application is
responsible for persisting it atomically; multi-process deployments should use
a database row lock or compare-and-swap on the old hash.
"""

from __future__ import with_statement

import json
import math
import re
import sqlite3
import threading
import time
from collections import OrderedDict
from datetime import date, datetime, timezone

try:  # Python 3.3+
    from collections.abc import Mapping
except ImportError:  # pragma: no cover - legacy Python
    from collections import Mapping

__all__ = [
    "PolicyError",
    "PolicyVersionError",
    "PolicyConfigurationError",
    "PolicyParameters",
    "PolicyVersion",
    "PolicyVersionTable",
    "PolicyTable",
    "SqlitePolicyVersionStore",
    "POLICY_VERSION_TABLE_DDL",
    "HashFingerprint",
    "parse_hash_fingerprint",
    "normalize_scheme_name",
    "PolicyDecision",
    "PolicyClassifier",
    "PolicyProgress",
    "calculate_policy_statistics",
    "scan_policy_progress",
    "HashRecord",
    "LoginResult",
    "PolicyMigrationManager",
    "PasswordPolicyManager",
    "PolicyManager",
    "GradualPasswordPolicy",
    "verify_and_upgrade_login",
]

# State labels used by statistics and login decisions.
STATE_CURRENT = "current"
STATE_STALE = "stale"
STATE_AHEAD = "ahead"
STATE_UNKNOWN = "unknown"

_SCHEME_ALIASES = {
    "pbkdf2-sha256": "pbkdf2_sha256",
    "pbkdf2_sha256": "pbkdf2_sha256",
    "django_pbkdf2_sha256": "pbkdf2_sha256",
    "pbkdf2-sha1": "pbkdf2_sha1",
    "pbkdf2_sha1": "pbkdf2_sha1",
    "django_pbkdf2_sha1": "pbkdf2_sha1",
    "pbkdf2-sha512": "pbkdf2_sha512",
    "pbkdf2_sha512": "pbkdf2_sha512",
    "5": "sha256_crypt",
    "sha256-crypt": "sha256_crypt",
    "sha256_crypt": "sha256_crypt",
    "sha256": "sha256_crypt",
    "6": "sha512_crypt",
    "sha512-crypt": "sha512_crypt",
    "sha512_crypt": "sha512_crypt",
    "sha512": "sha512_crypt",
    "1": "md5_crypt",
    "md5-crypt": "md5_crypt",
    "md5_crypt": "md5_crypt",
    "apr1": "apr_md5_crypt",
    "apr-md5": "apr_md5_crypt",
    "apr_md5_crypt": "apr_md5_crypt",
    "2": "bcrypt",
    "2a": "bcrypt",
    "2b": "bcrypt",
    "2x": "bcrypt",
    "2y": "bcrypt",
    "bcrypt": "bcrypt",
    "bcrypt-sha256": "bcrypt_sha256",
    "bcrypt_sha256": "bcrypt_sha256",
    "7": "scrypt",
    "scrypt": "scrypt",
    "argon2": "argon2",
    "argon2i": "argon2",
    "argon2id": "argon2",
    "argon2d": "argon2",
}

_INT_KEYS_EXACT_ROUNDS = (
    "rounds", "default_rounds", "work_factor", "cost", "iterations",
)
_INT_KEYS_MIN_ROUNDS = ("min_rounds", "minimum_rounds", "min_cost", "rounds_min")
_INT_KEYS_MAX_ROUNDS = ("max_rounds", "maximum_rounds", "max_cost", "rounds_max")


class PolicyError(Exception):
    """Base class for policy migration errors."""


class PolicyVersionError(PolicyError):
    """A policy version table is invalid or an unknown version was selected."""


class PolicyConfigurationError(PolicyError):
    """Policy parameters are malformed or contain an unsupported value."""


def coerce_effective_at(value=None):
    """Coerce a time value to a POSIX timestamp.

    Accepted values are ``None`` (current time), numeric epoch seconds,
    :class:`datetime.datetime`, :class:`datetime.date`, and ISO-8601 strings.
    """
    if value is None:
        return time.time()
    if isinstance(value, datetime):
        return value.timestamp()
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day).timestamp()
    if isinstance(value, bool):
        raise PolicyConfigurationError("effective_at must be a timestamp, not bool")
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        try:
            return float(text)
        except ValueError:
            pass
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            return datetime.fromisoformat(text).timestamp()
        except ValueError as exc:
            raise PolicyVersionError("invalid effective_at value: %r" % (value,)) from exc
    raise PolicyConfigurationError(
        "effective_at must be a timestamp, datetime, date, or ISO-8601 string; "
        "got %r" % (type(value).__name__,))


def format_effective_at(timestamp):
    """Format a POSIX timestamp as a UTC ISO-8601 string."""
    return datetime.fromtimestamp(float(timestamp), timezone.utc).isoformat().replace(
        "+00:00", "Z")


def coerce_optional_int(value, name="value"):
    """Coerce a policy/cost value to int, returning ``None`` for missing."""
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise PolicyConfigurationError("%s must be an integer, not bool" % name)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise PolicyConfigurationError("%s must be finite" % name)
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        try:
            return int(text)
        except ValueError:
            match = re.search(r"\d+", text)
            if match:
                return int(match.group(0))
    raise PolicyConfigurationError("%s must be an integer, got %r" % (name, value))

def normalize_scheme_name(name):
    """Normalize common hash scheme identifiers to Passlib-style names."""
    if name is None:
        return None
    text = str(name).strip().lower().replace("-", "_")
    return _SCHEME_ALIASES.get(text, text)


class PolicyParameters(dict):
    """Versioned policy parameters.

    This is a plain mapping with convenience accessors.  Unknown parameters
    are preserved so application-specific rules and future hash options can
    be stored in the version row.
    """

    def __init__(self, data=None, **extra):
        super(PolicyParameters, self).__init__()
        if data is None:
            data = {}
        if isinstance(data, PolicyParameters):
            data = data.as_dict()
        if not isinstance(data, Mapping):
            raise PolicyConfigurationError(
                "policy parameters must be a mapping, got %r" % type(data).__name__)
        merged = dict(data)
        merged.update(extra)
        for key, value in merged.items():
            self[key] = value

    def as_dict(self):
        return dict(self)

    def _first_value(self, keys):
        for key in keys:
            value = self.get(key)
            if value is not None and value != "" and value != {}:
                return value
        return None

    @property
    def target_scheme(self):
        value = self._first_value(
            ("scheme", "default_scheme", "hash_scheme", "algorithm", "hash_algorithm"))
        return normalize_scheme_name(value)

    @property
    def target_rounds(self):
        return coerce_optional_int(
            self._first_value(_INT_KEYS_EXACT_ROUNDS), "rounds")

    @property
    def min_rounds(self):
        return coerce_optional_int(self._first_value(_INT_KEYS_MIN_ROUNDS), "min_rounds")

    @property
    def max_rounds(self):
        return coerce_optional_int(self._first_value(_INT_KEYS_MAX_ROUNDS), "max_rounds")

    @property
    def salt_size(self):
        return coerce_optional_int(self.get("salt_size"), "salt_size")

    def hash_options(self):
        value = self._first_value(
            ("hash_options", "encrypt_options", "rehash_options", "encrypt_kwargs"))
        if value is None:
            return {}
        if not isinstance(value, Mapping):
            raise PolicyConfigurationError("hash_options must be a mapping")
        return dict(value)

    def classification_rules(self):
        """Return selector rules used by the fast statistics classifier."""
        rules = {}
        raw_match = self.get("match") or self.get("selector") or self.get("classification")
        if isinstance(raw_match, Mapping):
            for key, value in raw_match.items():
                rules[str(key).lower()] = value

        scheme = self._first_value(
            ("scheme", "default_scheme", "hash_scheme", "algorithm"))
        if scheme is not None and "scheme" not in rules:
            rules["scheme"] = scheme

        rounds = self._first_value(_INT_KEYS_EXACT_ROUNDS)
        if rounds is not None:
            rules.setdefault("rounds", rounds)

        minimum = self._first_value(_INT_KEYS_MIN_ROUNDS)
        if minimum is not None:
            rules.setdefault("min_rounds", minimum)

        maximum = self._first_value(_INT_KEYS_MAX_ROUNDS)
        if maximum is not None:
            rules.setdefault("max_rounds", maximum)

        return rules

    def has_classification_rules(self):
        return bool(self.classification_rules())

    def encrypt_kwargs(self):
        """Build keyword arguments for ``CryptContext.encrypt``."""
        kwargs = self.hash_options()
        rounds = self.target_rounds
        if rounds is not None and "rounds" not in kwargs:
            kwargs["rounds"] = rounds
        salt_size = self.salt_size
        if salt_size is not None and "salt_size" not in kwargs:
            kwargs["salt_size"] = salt_size

        target_scheme = self.target_scheme
        for key, value in self.items():
            if not isinstance(key, str) or "__" not in key:
                continue
            prefix, setting = key.split("__", 1)
            if target_scheme is not None and normalize_scheme_name(prefix) == target_scheme:
                kwargs.setdefault(setting, value)
        return kwargs

    def matches_fingerprint(self, fingerprint):
        return _rules_match(self.classification_rules(), fingerprint)


class PolicyVersion(object):
    """One row of the ``(policy version, parameters, effective time)`` table."""

    def __init__(self, version, parameters=None, effective_at=None,
                 label="", active=False, metadata=None, **aliases):
        if version is None or version == "":
            raise PolicyVersionError("policy version is required")
        if parameters is None:
            parameters = aliases.get("params", aliases.get("policy"))
        if effective_at is None:
            effective_at = aliases.get("effective_time")
        unknown_aliases = set(aliases) - {"params", "policy", "effective_time"}
        if unknown_aliases:
            raise TypeError("unexpected PolicyVersion keywords: %s" %
                            ", ".join(sorted(unknown_aliases)))
        self.version = version
        self.parameters = PolicyParameters(parameters)
        self.effective_at = coerce_effective_at(effective_at)
        self.label = str(label or "")
        self.is_active = bool(active)
        self.metadata = dict(metadata or {})
        self._order = 0

    @property
    def params(self):
        return self.parameters

    @property
    def policy(self):
        return self.parameters

    @property
    def effective_time(self):
        return self.effective_at

    @classmethod
    def from_mapping(cls, row):
        if not isinstance(row, Mapping):
            raise PolicyVersionError("policy row must be a mapping")
        version = row.get("version", row.get("policy_version", row.get("id")))
        parameters = row.get("parameters", row.get("params", row.get("policy_parameters", {})))
        if isinstance(parameters, str):
            parameters = json.loads(parameters)
        effective_at = row.get(
            "effective_at", row.get("effective_time", row.get("effectiveAt", row.get("effective"))))
        metadata = row.get("metadata", {})
        if isinstance(metadata, str):
            metadata = json.loads(metadata)
        return cls(
            version,
            parameters,
            effective_at,
            label=row.get("label", row.get("name", "")),
            active=bool(row.get("is_active", row.get("active", False))),
            metadata=metadata,
        )

    def to_dict(self):
        return {
            "version": self.version,
            "parameters": self.parameters.as_dict(),
            "effective_at": self.effective_at,
            "effective_at_iso": format_effective_at(self.effective_at),
            "label": self.label,
            "is_active": self.is_active,
            "metadata": dict(self.metadata),
        }

    def __repr__(self):
        return "PolicyVersion(version=%r, effective_at=%r)" % (
            self.version, self.effective_at)


class PolicyVersionTable(object):
    """In-memory policy version table with activation and rollback.

    Rows are kept in insertion order internally and returned in effective-time
    order by :meth:`history`.  ``activate`` and :meth:`rollback` move the
    active pointer without deleting history, which is required for safe policy
    rollback and auditability.
    """

    def __init__(self, versions=None, active_version=None):
        self._rows = []
        self._by_version = {}
        self._active_version = None
        self._counter = 0
        if versions:
            for row in versions:
                self.add(row)
        if active_version is not None:
            self.activate(active_version)
        elif self._active_version is not None:
            self.activate(self._active_version)
        elif self._rows:
            self.activate(self.history()[-1].version)

    def add(self, row):
        if isinstance(row, PolicyVersion):
            version_row = row
        elif isinstance(row, Mapping):
            version_row = PolicyVersion.from_mapping(row)
        elif isinstance(row, tuple) and len(row) in (2, 3):
            version, parameters = row[0], row[1]
            effective_at = row[2] if len(row) == 3 else None
            version_row = PolicyVersion(version, parameters, effective_at)
        else:
            raise PolicyVersionError(
                "unsupported policy version row: %r" % (type(row).__name__,))

        if version_row.version in self._by_version:
            raise PolicyVersionError(
                "duplicate policy version: %r" % (version_row.version,))
        version_row._order = self._counter
        self._counter += 1
        self._rows.append(version_row)
        self._by_version[version_row.version] = version_row
        if version_row.is_active and self._active_version is None:
            self._active_version = version_row.version
        return version_row

    def add_version(self, row):
        """Alias for :meth:`add` with a domain-specific name."""
        return self.add(row)

    def get(self, version, default=None):
        return self._by_version.get(version, default)

    def require(self, version):
        row = self.get(version)
        if row is None:
            raise PolicyVersionError("unknown policy version: %r" % (version,))
        return row

    def history(self):
        return sorted(self._rows, key=lambda row: (row.effective_at, row._order))

    def rows(self):
        return list(self._rows)

    def as_table(self):
        return [row.to_dict() for row in self.history()]

    def activate(self, version):
        row = self.require(version)
        for candidate in self._rows:
            candidate.is_active = candidate.version == version
        self._active_version = version
        return row

    def rollback(self, version=None):
        """Activate an explicit version, or the previous effective version."""
        if version is not None:
            return self.activate(version)
        ordered = self.history()
        current = self.current()
        for index, row in enumerate(ordered):
            if row.version == current.version:
                if index == 0:
                    raise PolicyVersionError(
                        "cannot roll back policy %r: no earlier version" % current.version)
                previous = ordered[index - 1]
                self.activate(previous.version)
                return previous
        raise PolicyVersionError("active policy version is not in table")

    def current(self):
        if self._active_version is not None:
            row = self._by_version.get(self._active_version)
            if row is not None:
                return row
        if not self._rows:
            raise PolicyVersionError("policy version table is empty")
        return self.history()[-1]

    @property
    def current_version(self):
        return self.current()

    @property
    def active_version(self):
        return self._active_version

    def __len__(self):
        return len(self._rows)

    def __iter__(self):
        return iter(self.history())

    def __contains__(self, version):
        return version in self._by_version

    def to_json(self):
        return json.dumps(self.as_table(), ensure_ascii=False, sort_keys=True)

    @classmethod
    def from_json(cls, text):
        return cls(json.loads(text))


# Canonical relational schema for applications that want a real table.
POLICY_VERSION_TABLE_DDL = """
CREATE TABLE IF NOT EXISTS password_policy_versions (
    version TEXT PRIMARY KEY,
    parameters TEXT NOT NULL,
    effective_at REAL NOT NULL,
    effective_at_iso TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 0,
    metadata TEXT NOT NULL DEFAULT '{}'
)
""".strip()


class SqlitePolicyVersionStore(object):
    """Small SQLite-backed ``policy version - parameters - effective_at`` table.

    This is optional persistence for applications that do not already store
    policy versions in their own database.  The in-memory
    :class:`PolicyVersionTable` remains the runtime object used by the
    migration manager and statistics.
    """

    def __init__(self, database=":memory:", table_name="password_policy_versions"):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", table_name or ""):
            raise PolicyConfigurationError("invalid SQL table name: %r" % table_name)
        self.database = database
        self.table_name = table_name
        self.conn = sqlite3.connect(database, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.create_table()

    def create_table(self):
        ddl = (
            "CREATE TABLE IF NOT EXISTS {table} ("
            "version TEXT PRIMARY KEY, "
            "parameters TEXT NOT NULL, "
            "effective_at REAL NOT NULL, "
            "effective_at_iso TEXT NOT NULL, "
            "label TEXT NOT NULL DEFAULT '', "
            "is_active INTEGER NOT NULL DEFAULT 0, "
            "metadata TEXT NOT NULL DEFAULT '{{}}')"
        ).format(table=self.table_name)
        self.conn.execute(ddl)
        self.conn.commit()

    def upsert_version(self, version, parameters=None, effective_at=None,
                       label="", active=False, metadata=None):
        parameters_row = PolicyParameters(parameters)
        timestamp = coerce_effective_at(effective_at)
        params_json = json.dumps(parameters_row.as_dict(), ensure_ascii=False, sort_keys=True)
        metadata_json = json.dumps(dict(metadata or {}), ensure_ascii=False, sort_keys=True)
        self.conn.execute(
            "INSERT INTO {table} "
            "(version, parameters, effective_at, effective_at_iso, label, is_active, metadata) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(version) DO UPDATE SET "
            "parameters=excluded.parameters, "
            "effective_at=excluded.effective_at, "
            "effective_at_iso=excluded.effective_at_iso, "
            "label=excluded.label, "
            "is_active=excluded.is_active, "
            "metadata=excluded.metadata".format(table=self.table_name),
            (str(version), params_json, timestamp, format_effective_at(timestamp),
             label, 1 if active else 0, metadata_json),
        )
        if active:
            self._set_active_sql(version)
        else:
            self.conn.commit()
        return PolicyVersion(
            version, parameters_row, timestamp, label=label, active=active,
            metadata=dict(metadata or {}))

    def _set_active_sql(self, version):
        self.conn.execute("UPDATE {table} SET is_active=0".format(table=self.table_name))
        cursor = self.conn.execute(
            "UPDATE {table} SET is_active=1 WHERE version=?".format(table=self.table_name),
            (str(version),))
        if cursor.rowcount == 0:
            self.conn.rollback()
            raise PolicyVersionError("unknown policy version: %r" % (version,))
        self.conn.commit()

    def set_active(self, version):
        self._set_active_sql(version)

    def load_table(self):
        table = PolicyVersionTable()
        cursor = self.conn.execute(
            "SELECT version, parameters, effective_at, label, is_active, metadata "
            "FROM {table} ORDER BY effective_at ASC, rowid ASC".format(table=self.table_name))
        active_version = None
        for record in cursor.fetchall():
            row = PolicyVersion(
                record["version"],
                json.loads(record["parameters"]),
                record["effective_at"],
                label=record["label"] or "",
                active=bool(record["is_active"]),
                metadata=json.loads(record["metadata"] or "{}"),
            )
            table.add(row)
            if row.is_active:
                active_version = row.version
        if active_version is not None:
            table.activate(active_version)
        return table

    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()


class HashFingerprint(object):
    """Cheap metadata extracted from a hash string without verifying it."""

    __slots__ = ("scheme", "rounds", "recognized", "raw")

    def __init__(self, scheme=None, rounds=None, recognized=False, raw=""):
        self.scheme = scheme
        self.rounds = rounds
        self.recognized = recognized
        self.raw = raw

    def __eq__(self, other):
        if not isinstance(other, HashFingerprint):
            return NotImplemented
        return (self.scheme, self.rounds, self.recognized) == (
            other.scheme, other.rounds, other.recognized)

    def __repr__(self):
        return "HashFingerprint(scheme=%r, rounds=%r, recognized=%r)" % (
            self.scheme, self.rounds, self.recognized)


def _decode_hash_value(hash_value):
    if isinstance(hash_value, bytes):
        try:
            return hash_value.decode("ascii").strip()
        except UnicodeDecodeError:
            return hash_value.decode("utf-8", "ignore").strip()
    if isinstance(hash_value, str):
        return hash_value.strip()
    return None


def _rounds_token(token):
    if token is None:
        return None
    text = str(token)
    if text.startswith("rounds="):
        text = text[len("rounds="):]
    try:
        return int(text)
    except (TypeError, ValueError):
        return None


def parse_hash_fingerprint(hash_value):
    """Extract scheme and cost/rounds from common Passlib-compatible hashes.

    This parser is deliberately allocation-light and does not invoke any hash
    handler or password verification.  It supports modular-crypt, Django-style,
    and common LDAP-prefixed encodings used by Passlib's handler ecosystem.
    """
    text = _decode_hash_value(hash_value)
    if text is None or not text:
        return HashFingerprint(None, None, False, "" if text is None else text)

    raw = text
    ldap_match = re.match(r"^\{([A-Za-z0-9._-]+)\}(.*)$", text)
    if ldap_match:
        prefix = ldap_match.group(1)
        remainder = ldap_match.group(2)
        if remainder.startswith("$"):
            text = remainder
        else:
            return HashFingerprint(normalize_scheme_name(prefix), None, True, raw)

    if text.startswith("$"):
        parts = text.split("$")
        ident = parts[1] if len(parts) > 1 else ""
        scheme = normalize_scheme_name(ident)
        rounds = None
        if len(parts) > 2:
            rounds = _rounds_token(parts[2])
        if ident in ("5", "6", "1", "apr1", "7", "2", "2a", "2b", "2x", "2y",
                     "pbkdf2-sha1", "pbkdf2-sha256", "pbkdf2-sha512") or \
                (ident and (ident.startswith("pbkdf2") or ident.startswith("2"))):
            return HashFingerprint(scheme, rounds, rounds is not None or ident in ("1", "apr1"), raw)
        if rounds is not None and scheme:
            return HashFingerprint(scheme, rounds, True, raw)
        return HashFingerprint(scheme if ident else None, rounds, bool(ident), raw)

    if "$" in text:
        parts = text.split("$")
        scheme = normalize_scheme_name(parts[0])
        rounds = _rounds_token(parts[1]) if len(parts) > 1 else None
        normalized_prefix = parts[0].lower().replace("-", "_")
        known_prefix = normalized_prefix in _SCHEME_ALIASES or \
            normalized_prefix.startswith(("pbkdf2", "django_"))
        if scheme and (rounds is not None or known_prefix):
            return HashFingerprint(scheme, rounds, True, raw)

    return HashFingerprint(None, None, False, raw)


def _scheme_matches(expected, actual):
    expected_scheme = normalize_scheme_name(expected)
    actual_scheme = normalize_scheme_name(actual)
    if expected_scheme is None or actual_scheme is None:
        return False
    return expected_scheme == actual_scheme or \
        actual_scheme.startswith(expected_scheme + "_") or \
        expected_scheme.startswith(actual_scheme + "_")


def _rules_match(rules, fingerprint):
    if not rules:
        return False
    if not fingerprint.recognized or fingerprint.scheme is None:
        return False
    for key, expected in rules.items():
        key = str(key).lower()
        if key in ("scheme", "algorithm", "hash_scheme", "default_scheme"):
            if not _scheme_matches(expected, fingerprint.scheme):
                return False
        elif key in _INT_KEYS_EXACT_ROUNDS or key in ("rounds_range", "cost_range"):
            if key in ("rounds_range", "cost_range"):
                if not isinstance(expected, (list, tuple)) or len(expected) != 2:
                    return False
                low = coerce_optional_int(expected[0], "rounds_range[0]")
                high = coerce_optional_int(expected[1], "rounds_range[1]")
                if fingerprint.rounds is None or low is None or high is None:
                    return False
                if not (low <= fingerprint.rounds <= high):
                    return False
            elif fingerprint.rounds is None or coerce_optional_int(expected, key) != fingerprint.rounds:
                return False
        elif key in _INT_KEYS_MIN_ROUNDS:
            minimum = coerce_optional_int(expected, key)
            if minimum is not None and (fingerprint.rounds is None or fingerprint.rounds < minimum):
                return False
        elif key in _INT_KEYS_MAX_ROUNDS:
            maximum = coerce_optional_int(expected, key)
            if maximum is not None and (fingerprint.rounds is None or fingerprint.rounds > maximum):
                return False
        # Unknown selectors are ignored by the fast parser; custom classifiers
        # can be supplied through PolicyClassifier subclasses if needed.
    return True


class PolicyDecision(object):
    """Result of classifying one hash against the active policy."""

    __slots__ = ("state", "active_version", "policy_version", "fingerprint",
                 "needs_recompute", "reason")

    def __init__(self, state, active_version, policy_version=None,
                 fingerprint=None, needs_recompute=False, reason=""):
        self.state = state
        self.active_version = active_version
        self.policy_version = policy_version
        self.fingerprint = fingerprint
        self.needs_recompute = bool(needs_recompute)
        self.reason = reason

    def to_dict(self):
        return {
            "state": self.state,
            "active_version": self.active_version,
            "policy_version": self.policy_version,
            "needs_recompute": self.needs_recompute,
            "reason": self.reason,
            "scheme": self.fingerprint.scheme if self.fingerprint else None,
            "rounds": self.fingerprint.rounds if self.fingerprint else None,
        }


class PolicyClassifier(object):
    """Fast classifier mapping parsed hash metadata to policy versions."""

    def __init__(self, table):
        self.table = table
        self._signature_index = {}
        self._rules = []
        self._order_by_version = {}
        self._build_index()

    def _build_index(self):
        ordered = self.table.history()
        for order, row in enumerate(ordered):
            self._order_by_version[row.version] = order
            parameters = row.parameters
            scheme = parameters.target_scheme
            rounds = parameters.target_rounds
            if scheme is not None and rounds is not None:
                self._signature_index[(scheme, rounds)] = row.version
            rules = parameters.classification_rules()
            if rules:
                self._rules.append((order, row.version, rules))

    def _state_for_row(self, row, active_row):
        if row.version == active_row.version:
            return STATE_CURRENT
        row_order = self._order_by_version.get(row.version, 0)
        active_order = self._order_by_version.get(active_row.version, 0)
        return STATE_STALE if row_order < active_order else STATE_AHEAD

    def _match_version(self, fingerprint):
        if fingerprint.recognized and fingerprint.scheme is not None and fingerprint.rounds is not None:
            version = self._signature_index.get((fingerprint.scheme, fingerprint.rounds))
            if version is not None:
                return self.table.get(version)
        for _order, version, rules in reversed(self._rules):
            if _rules_match(rules, fingerprint):
                return self.table.get(version)
        return None

    def decide(self, fingerprint, active_version=None, annotated_version=None):
        active_row = (
            self.table.require(active_version) if active_version is not None
            else self.table.current()
        )

        if annotated_version is not None:
            annotated_row = self.table.get(annotated_version)
            if annotated_row is not None:
                state = self._state_for_row(annotated_row, active_row)
                return PolicyDecision(
                    state, active_row.version, annotated_row.version, fingerprint,
                    needs_recompute=(state == STATE_STALE), reason="annotated_version")

        if not fingerprint.recognized or fingerprint.scheme is None:
            return PolicyDecision(
                STATE_UNKNOWN, active_row.version, None, fingerprint, False,
                "hash metadata could not be parsed")

        matched_row = self._match_version(fingerprint)
        if matched_row is None:
            return PolicyDecision(
                STATE_UNKNOWN, active_row.version, None, fingerprint, False,
                "no policy version matches hash parameters")

        state = self._state_for_row(matched_row, active_row)
        return PolicyDecision(
            state, active_row.version, matched_row.version, fingerprint,
            needs_recompute=(state == STATE_STALE),
            reason="matched_policy_parameters")


class PolicyProgress(dict):
    """Statistics result with both mapping and attribute access."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


class HashRecord(object):
    """Optional structured input for :func:`calculate_policy_statistics`."""

    __slots__ = ("user_id", "hash", "policy_version")

    def __init__(self, hash_value, policy_version=None, user_id=None):
        self.hash = hash_value
        self.policy_version = policy_version
        self.user_id = user_id


def _extract_stat_item(item):
    if isinstance(item, HashRecord):
        return item.hash, item.policy_version
    if isinstance(item, Mapping):
        stored_hash = item.get("hash") or item.get("password_hash") or \
            item.get("stored_hash") or item.get("hash_value") or item.get("password")
        policy_version = item.get("policy_version", item.get("policyVersion", item.get("version")))
        return stored_hash, policy_version
    return item, None


_FAST_IDENT_SCHEMES = {
    "pbkdf2-sha256": "pbkdf2_sha256",
    "pbkdf2_sha256": "pbkdf2_sha256",
    "django_pbkdf2_sha256": "pbkdf2_sha256",
    "pbkdf2-sha1": "pbkdf2_sha1",
    "pbkdf2_sha1": "pbkdf2_sha1",
    "django_pbkdf2_sha1": "pbkdf2_sha1",
    "pbkdf2-sha512": "pbkdf2_sha512",
    "pbkdf2_sha512": "pbkdf2_sha512",
    "5": "sha256_crypt",
    "sha256_crypt": "sha256_crypt",
    "6": "sha512_crypt",
    "sha512_crypt": "sha512_crypt",
    "1": "md5_crypt",
    "md5_crypt": "md5_crypt",
    "apr1": "apr_md5_crypt",
    "apr_md5_crypt": "apr_md5_crypt",
    "2": "bcrypt",
    "2a": "bcrypt",
    "2b": "bcrypt",
    "2x": "bcrypt",
    "2y": "bcrypt",
    "bcrypt": "bcrypt",
    "7": "scrypt",
    "scrypt": "scrypt",
    "argon2i": "argon2",
    "argon2id": "argon2",
    "argon2d": "argon2",
    "argon2": "argon2",
}


def _fast_rounds(token):
    if not token:
        return None
    if token[0].isdigit():
        try:
            return int(token)
        except ValueError:
            return None
    if token.startswith("rounds="):
        digits = token[len("rounds="):]
        try:
            return int(digits)
        except ValueError:
            return None
    return None


def _fast_parse_signature(hash_value):
    """Return ``(scheme, rounds, recognized)`` using a minimal hot parser."""
    if isinstance(hash_value, bytes):
        try:
            text = hash_value.decode("ascii")
        except UnicodeDecodeError:
            text = hash_value.decode("utf-8", "ignore")
    elif isinstance(hash_value, str):
        text = hash_value
    else:
        return None

    if text.startswith("{"):
        closing = text.find("}")
        if closing != -1:
            prefix = text[1:closing]
            remainder = text[closing + 1:]
            if remainder.startswith("$"):
                text = remainder
            else:
                return normalize_scheme_name(prefix), None, True

    if text.startswith("$"):
        ident_end = text.find("$", 1)
        if ident_end == -1:
            return None, None, False
        ident = text[1:ident_end]
        cost_end = text.find("$", ident_end + 1)
        if cost_end == -1:
            cost_token = text[ident_end + 1:]
        else:
            cost_token = text[ident_end + 1:cost_end]
        scheme = _FAST_IDENT_SCHEMES.get(ident) or normalize_scheme_name(ident)
        rounds = _fast_rounds(cost_token)
        recognized = rounds is not None or ident in ("1", "apr1")
        return scheme, rounds, recognized

    separator = text.find("$")
    if separator == -1:
        return None, None, False
    head = text[:separator]
    cost_end = text.find("$", separator + 1)
    if cost_end == -1:
        cost_token = text[separator + 1:]
    else:
        cost_token = text[separator + 1:cost_end]
    scheme = _FAST_IDENT_SCHEMES.get(head) or normalize_scheme_name(head)
    rounds = _fast_rounds(cost_token)
    recognized = head in _FAST_IDENT_SCHEMES or rounds is not None
    return scheme, rounds, recognized


def calculate_policy_statistics(hashes, policy_table):
    """Calculate migration progress for an iterable of hashes in O(n).

    This never verifies passwords and never rehashes.  It parses only the
    algorithm/cost metadata embedded in each hash and maps it to the version
    table.  The implementation uses direct signature lookups for the common
    case and a small rule scan only for non-exact policy selectors.
    """
    table = policy_table if isinstance(policy_table, PolicyVersionTable) \
        else PolicyVersionTable(policy_table)
    active_row = table.current()
    ordered_rows = table.history()
    active_order = next(
        index for index, row in enumerate(ordered_rows)
        if row.version == active_row.version)

    version_state = {}
    exact_signatures = {}
    for order, row in enumerate(ordered_rows):
        if row.version == active_row.version:
            state = STATE_CURRENT
        elif order < active_order:
            state = STATE_STALE
        else:
            state = STATE_AHEAD
        version_state[row.version] = state
        parameters = row.parameters
        scheme = parameters.target_scheme
        rounds = parameters.target_rounds
        if scheme is not None and rounds is not None:
            exact_signatures[(scheme, rounds)] = (row.version, state)

    classifier = PolicyClassifier(table)
    fast_parse = _fast_parse_signature

    state_counts = {
        STATE_CURRENT: 0,
        STATE_STALE: 0,
        STATE_AHEAD: 0,
        STATE_UNKNOWN: 0,
    }
    version_counts = dict((row.version, 0) for row in table.history())
    scheme_counts = OrderedDict()
    unknown_annotated_versions = OrderedDict()
    total = 0

    started = time.perf_counter()
    for item in hashes:
        stored_hash, annotated_version = _extract_stat_item(item)
        total += 1
        fast_signature = fast_parse(stored_hash)
        scheme = fast_signature[0] if fast_signature is not None else None
        version = None
        state = None

        if annotated_version is not None and annotated_version in version_state:
            version = annotated_version
            state = version_state[annotated_version]
        else:
            if annotated_version is not None:
                unknown_annotated_versions[annotated_version] = \
                    unknown_annotated_versions.get(annotated_version, 0) + 1

            if state is None and fast_signature is not None:
                parsed_scheme, rounds, recognized = fast_signature
                if recognized and parsed_scheme is not None and rounds is not None:
                    exact_match = exact_signatures.get((parsed_scheme, rounds))
                    if exact_match is not None:
                        version, state = exact_match
                        scheme = parsed_scheme

            if state is None:
                fingerprint = parse_hash_fingerprint(stored_hash)
                decision = classifier.decide(
                    fingerprint, active_row.version, annotated_version=None)
                state = decision.state
                version = decision.policy_version
                if fingerprint.scheme:
                    scheme = fingerprint.scheme

        state_counts[state] += 1
        if version is not None:
            version_counts[version] = version_counts.get(version, 0) + 1
        if scheme:
            scheme_counts[scheme] = scheme_counts.get(scheme, 0) + 1

    elapsed = time.perf_counter() - started
    current = state_counts[STATE_CURRENT]
    stale = state_counts[STATE_STALE]
    ahead = state_counts[STATE_AHEAD]
    unknown = state_counts[STATE_UNKNOWN]
    identifiable = total - unknown

    return PolicyProgress(
        total=total,
        current=current,
        migrated=current,
        pending=stale,
        stale=stale,
        ahead=ahead,
        unknown=unknown,
        identifiable=identifiable,
        progress_ratio=(current / float(total) if total else 0.0),
        progress_percent=(100.0 * current / total if total else 0.0),
        compliant_ratio=(current / float(identifiable) if identifiable else 0.0),
        compliant_percent=(100.0 * current / identifiable if identifiable else 0.0),
        by_state=dict(state_counts),
        by_version=dict(version_counts),
        by_scheme=dict(scheme_counts),
        unknown_annotated_versions=dict(unknown_annotated_versions),
        active_version=active_row.version,
        effective_at=active_row.effective_at,
        elapsed_seconds=elapsed,
    )


scan_policy_progress = calculate_policy_statistics
PolicyStatistics = PolicyProgress


class LoginResult(tuple):
    """``(verified, replacement_hash)`` tuple with migration metadata."""

    def __new__(cls, verified, replacement_hash, *, policy_version=None,
                 target_version=None, state=None, coalesced=False,
                 recomputed=False, reason=""):
        result = tuple.__new__(cls, (bool(verified), replacement_hash))
        result.policy_version = policy_version
        result.target_version = target_version
        result.state = state
        result.coalesced = bool(coalesced)
        result.recomputed = bool(recomputed)
        result.reason = reason
        return result

    @property
    def verified(self):
        return self[0]

    @property
    def replacement_hash(self):
        return self[1]

    @property
    def upgraded(self):
        return self[1] is not None

    def as_tuple(self):
        return (self[0], self[1])


class _UpgradeOutcome(object):
    __slots__ = ("replacement_hash", "from_version", "to_version", "state", "reason")

    def __init__(self, replacement_hash, from_version, to_version, state, reason):
        self.replacement_hash = replacement_hash
        self.from_version = from_version
        self.to_version = to_version
        self.state = state
        self.reason = reason


class PolicyMigrationManager(object):
    """Coordinate verification, policy selection, and post-login rehashing.

    A single manager should be shared by the application so its per-process
    concurrency coalescing and short-lived upgrade cache are effective.
    """

    def __init__(self, context, policy_table, *,
                 coalesce_concurrent_upgrades=True,
                 dedupe_cache_size=4096,
                 dedupe_ttl_seconds=60.0,
                 upgrade_unclassified=True,
                 check_context_needs_update=True,
                 lock_stripes=256,
                 on_upgrade=None,
                 clock=time.monotonic):
        self.context = context
        self.policy_table = policy_table if isinstance(policy_table, PolicyVersionTable) \
            else PolicyVersionTable(policy_table)
        self.classifier = PolicyClassifier(self.policy_table)
        self.coalesce_concurrent_upgrades = bool(coalesce_concurrent_upgrades)
        self.upgrade_unclassified = bool(upgrade_unclassified)
        self.check_context_needs_update = bool(check_context_needs_update)
        self.on_upgrade = on_upgrade
        self._clock = clock
        stripe_count = max(1, int(lock_stripes))
        self._locks = [threading.Lock() for _ in range(stripe_count)]
        self._cache = OrderedDict()
        self._cache_lock = threading.Lock()
        self._cache_max_size = max(0, int(dedupe_cache_size))
        self._cache_ttl = max(0.0, float(dedupe_ttl_seconds))

    def _lock_for(self, user_id, stored_hash):
        key = (user_id, stored_hash)
        return self._locks[hash(key) % len(self._locks)]

    def _cache_key(self, user_id, stored_hash, active_version):
        return (user_id, stored_hash, active_version)

    def _cache_get(self, key):
        if not self.coalesce_concurrent_upgrades or self._cache_max_size == 0:
            return None
        with self._cache_lock:
            item = self._cache.get(key)
            if item is None:
                return None
            expires_at, outcome = item
            if expires_at < self._clock():
                self._cache.pop(key, None)
                return None
            self._cache.move_to_end(key)
            return outcome

    def _cache_set(self, key, outcome):
        if not self.coalesce_concurrent_upgrades or self._cache_max_size == 0:
            return
        with self._cache_lock:
            self._cache[key] = (self._clock() + self._cache_ttl, outcome)
            self._cache.move_to_end(key)
            while len(self._cache) > self._cache_max_size:
                self._cache.popitem(last=False)

    def _context_needs_update(self, stored_hash, secret):
        if not self.check_context_needs_update:
            return False
        needs_update = getattr(self.context, "needs_update", None)
        if not callable(needs_update):
            return False
        try:
            return bool(needs_update(stored_hash, secret=secret))
        except TypeError:
            try:
                return bool(needs_update(stored_hash))
            except Exception:
                return False
        except Exception:
            return False

    def _recompute(self, secret, active_row, category, verify_kwargs):
        parameters = active_row.parameters
        encrypt_kwargs = dict(verify_kwargs or {})
        encrypt_kwargs.update(parameters.encrypt_kwargs())
        return self.context.encrypt(
            secret,
            scheme=parameters.target_scheme,
            category=category,
            **encrypt_kwargs
        )

    def verify_and_update(self, secret, stored_hash, user_id=None, *,
                          scheme=None, category=None, **verify_kwargs):
        """Verify a login and, only after success, rehash to active policy.

        Returns a :class:`LoginResult`, which unpacks as
        ``(verified, replacement_hash)`` exactly like
        ``CryptContext.verify_and_update``.
        """
        lock = self._lock_for(user_id, stored_hash)
        with lock:
            verified = self.context.verify(
                secret, stored_hash, scheme=scheme, category=category, **verify_kwargs)
            if not verified:
                return LoginResult(False, None, reason="verification_failed")

            active_row = self.policy_table.current()
            fingerprint = parse_hash_fingerprint(stored_hash)
            decision = self.classifier.decide(fingerprint, active_row.version)
            needs_recompute = decision.needs_recompute
            reason = decision.reason

            if not needs_recompute and self._context_needs_update(stored_hash, secret):
                needs_recompute = True
                reason = "context_needs_update"

            if not needs_recompute and decision.state == STATE_UNKNOWN and \
                    self.upgrade_unclassified:
                needs_recompute = True
                reason = "unclassified_hash_after_successful_verification"

            if not needs_recompute:
                return LoginResult(
                    True, None,
                    policy_version=decision.policy_version,
                    target_version=active_row.version,
                    state=decision.state,
                    reason=reason or "policy_current")

            cache_key = self._cache_key(user_id, stored_hash, active_row.version)
            cached = self._cache_get(cache_key)
            if cached is not None:
                return LoginResult(
                    True, cached.replacement_hash,
                    policy_version=cached.from_version,
                    target_version=cached.to_version,
                    state=cached.state,
                    coalesced=True,
                    recomputed=False,
                    reason="coalesced_concurrent_upgrade")

            replacement_hash = self._recompute(secret, active_row, category, verify_kwargs)
            outcome = _UpgradeOutcome(
                replacement_hash,
                decision.policy_version,
                active_row.version,
                decision.state,
                reason,
            )
            if callable(self.on_upgrade):
                self.on_upgrade(user_id, stored_hash, replacement_hash, {
                    "from_version": outcome.from_version,
                    "to_version": outcome.to_version,
                    "state": outcome.state,
                    "reason": outcome.reason,
                })
            self._cache_set(cache_key, outcome)

            return LoginResult(
                True, replacement_hash,
                policy_version=outcome.from_version,
                target_version=outcome.to_version,
                state=outcome.state,
                coalesced=False,
                recomputed=True,
                reason=reason)

    def login(self, user_id, secret, stored_hash, *, scheme=None, category=None,
              **verify_kwargs):
        """Application-facing login wrapper with ``user_id`` first."""
        return self.verify_and_update(
            secret, stored_hash, user_id=user_id, scheme=scheme,
            category=category, **verify_kwargs)


def verify_and_upgrade_login(context, policy_table, secret, stored_hash,
                             user_id=None, **kwargs):
    """Convenience one-shot login helper.

    Long-running applications should create and reuse a
    :class:`PolicyMigrationManager` so concurrent upgrade coalescing works.
    """
    manager = PolicyMigrationManager(context, policy_table)
    return manager.verify_and_update(
        secret, stored_hash, user_id=user_id, **kwargs)


# Readable aliases for applications and callers that prefer domain names.
PolicyTable = PolicyVersionTable
PasswordPolicyVersion = PolicyVersion
PasswordPolicyTable = PolicyVersionTable
PolicyManager = PolicyMigrationManager
PasswordPolicyManager = PolicyMigrationManager
GradualPasswordPolicy = PolicyMigrationManager
PolicyStats = PolicyProgress
