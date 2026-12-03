"""P63: Adaptive Tech Fingerprinting & Injection Engine Tests.

Verifies:
1. Header & Server fingerprinting (Express, Flask/Werkzeug, Spring).
2. Cookie-based runtime and framework identification.
3. DBMS error signature parsing (PostgreSQL, SQLite, MySQL, MongoDB).
4. Stack-tailored UNION SQL injection generation.
5. Time-based blind SQL injection probe dispatch.
6. NoSQL injection payload generation for MongoDB.
"""
import pytest

from app.nexus.tech_fingerprinter import (
    DBMS_MONGODB,
    DBMS_MYSQL,
    DBMS_POSTGRES,
    DBMS_SQLITE,
    FRAMEWORK_DJANGO,
    FRAMEWORK_EXPRESS,
    FRAMEWORK_SPRING,
    RUNTIME_JAVA,
    RUNTIME_NODEJS,
    RUNTIME_PYTHON,
    TechFingerprinter,
)


def test_express_nodejs_fingerprinting():
    """Verify Express/Node.js detection via headers and cookies."""
    headers = {
        "x-powered-by": "Express",
        "set-cookie": "connect.sid=s%3Aabc123.def; Path=/; HttpOnly",
    }
    body = "Cannot GET /api/unknown-route"

    fp = TechFingerprinter.fingerprint(headers=headers, body=body)
    assert fp.framework == FRAMEWORK_EXPRESS
    assert fp.runtime == RUNTIME_NODEJS
    assert fp.confidence >= 0.7
    assert any("Express" in s for s in fp.signatures_matched)


def test_django_python_fingerprinting():
    """Verify Django/Python detection via cookies and error patterns."""
    headers = {"server": "gunicorn"}
    cookies = {"csrftoken": "xyz987token"}
    body = "django.db.utils.OperationalError: no such column: user_id"

    fp = TechFingerprinter.fingerprint(headers=headers, body=body, cookies=cookies)
    assert fp.framework == FRAMEWORK_DJANGO
    assert fp.runtime == RUNTIME_PYTHON
    assert any("Django" in s for s in fp.signatures_matched)


def test_spring_java_fingerprinting():
    """Verify Spring Boot detection via Whitelabel error page and JSESSIONID."""
    headers = {"server": "Apache-Coyote/1.1"}
    cookies = {"JSESSIONID": "D43A5F8E231"}
    body = "<html><body><h1>Whitelabel Error Page</h1><p>There was an unexpected error</p></body></html>"

    fp = TechFingerprinter.fingerprint(headers=headers, body=body, cookies=cookies)
    assert fp.framework == FRAMEWORK_SPRING
    assert fp.runtime == RUNTIME_JAVA
    assert any("Spring" in s for s in fp.signatures_matched)


def test_dbms_signature_detection():
    """Verify exact DBMS classification based on database driver error strings."""
    # SQLite
    fp_sqlite = TechFingerprinter.fingerprint(body="SQLITE_ERROR: near \"'\": syntax error in sqlite_master")
    assert fp_sqlite.dbms == DBMS_SQLITE

    # PostgreSQL
    fp_pg = TechFingerprinter.fingerprint(body="psycopg2.errors.SyntaxError: syntax error at or near \"admin\"")
    assert fp_pg.dbms == DBMS_POSTGRES

    # MySQL
    fp_mysql = TechFingerprinter.fingerprint(body="You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version")
    assert fp_mysql.dbms == DBMS_MYSQL

    # MongoDB
    fp_mongo = TechFingerprinter.fingerprint(body="MongoServerError: Cast to ObjectId failed for value 'xyz'")
    assert fp_mongo.dbms == DBMS_MONGODB


def test_stack_tailored_sqli_probes():
    """Verify UNION and Time-based probes adapt to the identified DBMS."""
    # PostgreSQL probe generation
    fp_pg = TechFingerprinter.fingerprint(body="syntax error at or near")
    pg_union = TechFingerprinter.get_sqli_union_probes(fp_pg)
    assert any("version()" in probe[1] for probe in pg_union)
    assert any("information_schema" in probe[1] for probe in pg_union)

    pg_time = TechFingerprinter.get_sqli_time_probes(fp_pg, delay_sec=7)
    assert any("pg_sleep(7)" in probe[1] for probe in pg_time)

    # MySQL probe generation
    fp_my = TechFingerprinter.fingerprint(body="corresponds to your MySQL")
    my_time = TechFingerprinter.get_sqli_time_probes(fp_my, delay_sec=4)
    assert any("sleep(4)" in probe[1] for probe in my_time)


def test_nosqli_payload_generation():
    """Verify NoSQL injection probes for MongoDB architectures."""
    probes = TechFingerprinter.get_nosqli_payloads()
    assert len(probes) >= 3
    payloads = [p[1] for p in probes]
    assert {"$ne": None} in payloads
    assert {"$gt": ""} in payloads
