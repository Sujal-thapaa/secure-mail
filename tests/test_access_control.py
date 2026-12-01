"""Automated tests for the prototype. Run:  pytest -v

Test IDs (T1..) map to the testing table in the report (Section VIII / Appendix C).
"""
import os
import sys
import time

import pyotp
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import MAX_MFA_FAILURES, create_app  # noqa: E402

SECRET_BODY = "CONFIDENTIAL: Q3 revenue was $4.2M."


@pytest.fixture
def app(tmp_path):
    a = create_app({"DATABASE": str(tmp_path / "t.db"),
                    "MASTER_KEY_FILE": str(tmp_path / "m.key"),
                    "TESTING": True, "SECRET_KEY": "test", "DEMO_MODE": True})
    with a.app_context():
        a.add_user("nobel@company.com", "Sender#1", "sender", "Nobel")
        a.add_user("other@company.com", "Sender#2", "sender", "Other Sender")
        a.add_user("sujal@gmail.com", "Recipient#1", "recipient", "Sujal")
        a.add_user("attacker@evil.com", "Attacker#1", "recipient", "Attacker")
        a.create_message("nobel@company.com", ["sujal@gmail.com"], "Q3", SECRET_BODY)   # message 1
    return a


def secret(app, email):
    with app.app_context():
        return app.get_db().execute("SELECT totp_secret FROM users WHERE email=?", (email,)).fetchone()[0]


def good_code(app, email):
    """Valid current code; clears replay memory so tests can reuse the same 30s window."""
    with app.app_context():
        app.get_db().execute("UPDATE users SET last_totp_step=0 WHERE email=?", (email,))
        app.get_db().commit()
    return pyotp.TOTP(secret(app, email)).now()


def bad_code(app, email):
    real = pyotp.TOTP(secret(app, email)).now()
    return "000000" if real != "000000" else "111111"


def access(app, email, code, mid=1):
    with app.app_context():
        return app.evaluate_access(mid, email, code)


def revoke(app, mid=1, who="sujal@gmail.com", by="nobel@company.com"):
    with app.app_context():
        return app.set_permission(mid, who, False, by)


# ----------------------------------------------------------- truth table (report Section VIII)
def test_T1_mfa_true_permission_true_granted(app):
    r = access(app, "sujal@gmail.com", good_code(app, "sujal@gmail.com"))
    assert (r["mfa_ok"], r["perm_ok"], r["granted"]) == (True, True, True)
    assert r["body"] == SECRET_BODY


def test_T2_mfa_true_permission_false_denied(app):
    revoke(app)
    r = access(app, "sujal@gmail.com", good_code(app, "sujal@gmail.com"))
    assert (r["mfa_ok"], r["perm_ok"], r["granted"]) == (True, False, False)
    assert r["body"] is None


def test_T3_mfa_false_permission_true_denied(app):
    r = access(app, "sujal@gmail.com", bad_code(app, "sujal@gmail.com"))
    assert (r["mfa_ok"], r["perm_ok"], r["granted"]) == (False, True, False)
    assert r["body"] is None


def test_T4_mfa_false_permission_false_denied(app):
    revoke(app)
    r = access(app, "sujal@gmail.com", bad_code(app, "sujal@gmail.com"))
    assert (r["mfa_ok"], r["perm_ok"], r["granted"]) == (False, False, False)
    assert r["body"] is None


# ----------------------------------------------------------- the report's three demo scenarios
def test_S1_authorized_recipient_reads_message(app):
    assert access(app, "sujal@gmail.com", good_code(app, "sujal@gmail.com"))["granted"]


def test_S2_compromised_email_account_without_totp_device_denied(app):
    # Attacker knows the victim's password (stolen account) but not the authenticator secret.
    r = access(app, "sujal@gmail.com", "123456")
    assert not r["granted"] and not r["mfa_ok"]


def test_S3_revoked_after_successful_open_is_denied_next_time(app):
    assert access(app, "sujal@gmail.com", good_code(app, "sujal@gmail.com"))["granted"]
    assert revoke(app)
    r = access(app, "sujal@gmail.com", good_code(app, "sujal@gmail.com"))
    assert not r["granted"] and r["mfa_ok"] and not r["perm_ok"]


def test_restore_after_revoke_grants_again(app):
    revoke(app)
    with app.app_context():
        assert app.set_permission(1, "sujal@gmail.com", True, "nobel@company.com")
    assert access(app, "sujal@gmail.com", good_code(app, "sujal@gmail.com"))["granted"]


# ----------------------------------------------------------- extra security cases
def test_user_not_on_permission_list_denied_even_with_valid_mfa(app):
    r = access(app, "attacker@evil.com", good_code(app, "attacker@evil.com"))
    assert r["mfa_ok"] and not r["perm_ok"] and not r["granted"]


def test_totp_code_cannot_be_replayed(app):
    code = good_code(app, "sujal@gmail.com")
    assert access(app, "sujal@gmail.com", code)["granted"]
    again = access(app, "sujal@gmail.com", code)          # same code, same window
    assert not again["granted"] and "replay" in again["reason"]
    assert again["mfa_kind"] == "replay" and again["retry_in"] is not None


def test_expired_code_rejected(app):
    old = pyotp.TOTP(secret(app, "sujal@gmail.com")).at(int(time.time()) - 300)
    assert not access(app, "sujal@gmail.com", old)["granted"]


@pytest.mark.parametrize("junk", ["", "abc", "12345", "1234567", " ", "'; DROP TABLE users;--"])
def test_malformed_codes_rejected(app, junk):
    assert not access(app, "sujal@gmail.com", junk)["granted"]


def test_attempts_left_counts_down(app):
    r = access(app, "sujal@gmail.com", bad_code(app, "sujal@gmail.com"))
    assert r["mfa_kind"] == "invalid" and r["attempts_left"] == MAX_MFA_FAILURES - 1


def test_lockout_after_repeated_failures_even_with_right_code(app):
    for _ in range(MAX_MFA_FAILURES):
        access(app, "sujal@gmail.com", bad_code(app, "sujal@gmail.com"))
    r = access(app, "sujal@gmail.com", good_code(app, "sujal@gmail.com"))
    assert not r["granted"] and "locked" in r["reason"] and r["mfa_kind"] == "locked"


def test_fail_closed_when_permission_store_unavailable(app):
    with app.app_context():
        app.get_db().execute("DROP TABLE permissions")
        app.get_db().commit()
    r = access(app, "sujal@gmail.com", good_code(app, "sujal@gmail.com"))
    assert not r["granted"] and r["body"] is None and "error" in r["reason"] and r["error"]


def test_ciphertext_in_database_is_not_plaintext(app):
    with app.app_context():
        row = app.get_db().execute("SELECT ciphertext FROM messages WHERE id=1").fetchone()
    assert b"Q3 revenue" not in row["ciphertext"]


def test_only_original_sender_can_revoke(app):
    with app.app_context():
        assert app.set_permission(1, "sujal@gmail.com", False, "attacker@evil.com") is False
        assert app.set_permission(1, "sujal@gmail.com", False, "sujal@gmail.com") is False
        assert app.set_permission(1, "sujal@gmail.com", False, "other@company.com") is False
    assert access(app, "sujal@gmail.com", good_code(app, "sujal@gmail.com"))["granted"]


def test_every_attempt_is_audited(app):
    access(app, "sujal@gmail.com", bad_code(app, "sujal@gmail.com"))
    access(app, "sujal@gmail.com", good_code(app, "sujal@gmail.com"))
    with app.app_context():
        rows = app.get_db().execute("SELECT outcome FROM audit ORDER BY id").fetchall()
    assert [r["outcome"] for r in rows] == ["DENIED", "GRANTED"]


def test_add_recipient_grants_access_and_is_owner_only(app):
    with app.app_context():
        assert app.add_recipient(1, "attacker@evil.com", "other@company.com") is False
        assert app.add_recipient(1, "attacker@evil.com", "nobel@company.com") is True
    assert access(app, "attacker@evil.com", good_code(app, "attacker@evil.com"))["granted"]


# ----------------------------------------------------------- web layer
def login(client, email, pw):
    return client.post("/login", data={"email": email, "password": pw}, follow_redirects=True)


def test_web_full_flow_and_revoke(app):
    sender, rec = app.test_client(), app.test_client()
    login(sender, "nobel@company.com", "Sender#1")
    login(rec, "sujal@gmail.com", "Recipient#1")

    r = rec.post("/message/1", data={"code": good_code(app, "sujal@gmail.com")})
    assert b"Access granted" in r.data and SECRET_BODY.encode() in r.data

    assert sender.post("/permission/1", data={"recipient": "sujal@gmail.com", "action": "revoke"}).status_code == 302

    r = rec.post("/message/1", data={"code": good_code(app, "sujal@gmail.com")})
    assert b"Access revoked" in r.data and SECRET_BODY.encode() not in r.data


def test_web_get_message_never_shows_content(app):
    rec = app.test_client()
    login(rec, "sujal@gmail.com", "Recipient#1")
    r = rec.get("/message/1")
    assert SECRET_BODY.encode() not in r.data and b"6-digit authenticator code" in r.data


def test_web_inbox_lists_subject_but_not_body(app):
    rec = app.test_client()
    r = login(rec, "sujal@gmail.com", "Recipient#1")
    assert b"Q3" in r.data and SECRET_BODY.encode() not in r.data


def test_web_message_not_addressed_to_you_is_404(app):
    other = app.test_client()
    login(other, "attacker@evil.com", "Attacker#1")
    assert other.get("/message/1").status_code == 404
    assert other.post("/message/1", data={"code": "123456"}).status_code == 404


def test_web_wrong_mfa_does_not_reveal_revocation(app):
    revoke(app)
    rec = app.test_client()
    login(rec, "sujal@gmail.com", "Recipient#1")
    r = rec.post("/message/1", data={"code": bad_code(app, "sujal@gmail.com")})
    assert b"didn&#39;t work" in r.data or b"didn't work" in r.data
    assert b"Access revoked" not in r.data and b"removed your access" not in r.data
    log = rec.get("/audit").data
    assert b"Authenticator code rejected" in log and b"revoked/absent" not in log


def test_web_requires_login(app):
    c = app.test_client()
    assert c.get("/dashboard").status_code == 302
    assert c.get("/inbox").status_code == 302
    assert c.post("/message/1", data={"code": "123456"}).status_code == 302


def test_web_recipient_cannot_revoke_or_compose(app):
    rec = app.test_client()
    login(rec, "sujal@gmail.com", "Recipient#1")
    assert rec.post("/permission/1", data={"recipient": "sujal@gmail.com", "action": "revoke"}).status_code == 403
    assert rec.get("/compose").status_code == 403
    assert rec.get("/sent").status_code == 403


def test_web_sender_cannot_open_or_manage_another_senders_message(app):
    other = app.test_client()
    login(other, "other@company.com", "Sender#2")
    assert other.get("/sent/1").status_code == 404
    assert other.post("/permission/1", data={"recipient": "sujal@gmail.com", "action": "revoke"}).status_code == 403
    assert other.get("/message/1").status_code == 403
    assert access(app, "sujal@gmail.com", good_code(app, "sujal@gmail.com"))["granted"]


def test_web_sender_detail_shows_recipients_and_activity(app):
    access(app, "sujal@gmail.com", good_code(app, "sujal@gmail.com"))
    s = app.test_client()
    login(s, "nobel@company.com", "Sender#1")
    r = s.get("/sent/1")
    assert b"sujal@gmail.com" in r.data and b"opened the message" in r.data and b"Revoke" in r.data


def test_web_compose_sends_encrypted_message(app):
    s = app.test_client()
    login(s, "nobel@company.com", "Sender#1")
    r = s.post("/compose", data={"recipients": "sujal@gmail.com, new@person.org", "subject": "Hello",
                                 "body": "top secret text"}, follow_redirects=True)
    assert b"Encrypted message sent" in r.data and b"new@person.org has no SecureMail account" in r.data
    with app.app_context():
        row = app.get_db().execute("SELECT ciphertext FROM messages WHERE subject='Hello'").fetchone()
    assert b"top secret" not in row["ciphertext"]


def test_web_compose_validation(app):
    s = app.test_client()
    login(s, "nobel@company.com", "Sender#1")
    r = s.post("/compose", data={"recipients": "not-an-email", "subject": "x", "body": "y"})
    assert b"doesn&#39;t look like an email" in r.data or b"look like an email" in r.data
    r = s.post("/compose", data={"recipients": "", "subject": "x", "body": "y"})
    assert b"all required" in r.data


def test_web_bad_password_rejected_and_logged(app):
    c = app.test_client()
    r = login(c, "sujal@gmail.com", "wrong")
    assert b"Incorrect email or password" in r.data
    with app.app_context():
        assert app.get_db().execute("SELECT COUNT(*) FROM audit WHERE outcome='LOGIN_FAILED'").fetchone()[0] == 1


def test_web_password_lockout(app):
    c = app.test_client()
    for _ in range(5):
        login(c, "sujal@gmail.com", "wrong")
    r = login(c, "sujal@gmail.com", "Recipient#1")           # right password, but locked
    assert b"Too many failed sign-in attempts" in r.data
    assert c.get("/inbox").status_code == 302


def test_web_account_switching(app):
    c = app.test_client()
    login(c, "nobel@company.com", "Sender#1")
    login(c, "sujal@gmail.com", "Recipient#1")
    assert c.get("/inbox").status_code == 200                 # active: sujal
    assert c.post("/switch", data={"email": "nobel@company.com"}).status_code == 302
    assert c.get("/sent").status_code == 200                  # active: nobel
    assert c.post("/switch", data={"email": "attacker@evil.com"}).status_code == 403   # never signed in


def test_web_logout_returns_to_other_account(app):
    c = app.test_client()
    login(c, "nobel@company.com", "Sender#1")
    login(c, "sujal@gmail.com", "Recipient#1")
    c.post("/logout")
    assert c.get("/sent").status_code == 200                  # fell back to nobel
    c.post("/logout")
    assert c.get("/sent").status_code == 302


def test_web_csrf_enforced_when_not_testing(tmp_path):
    a = create_app({"DATABASE": str(tmp_path / "c.db"), "MASTER_KEY_FILE": str(tmp_path / "m.key"),
                    "SECRET_KEY": "x"})
    assert a.test_client().post("/login", data={"email": "a", "password": "b"}).status_code == 400


def test_web_security_headers(app):
    r = app.test_client().get("/login")
    assert r.headers["Cache-Control"] == "no-store" and "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]


# ----------------------------------------------------------- demo mode
def test_demo_phone_shows_the_same_code_the_server_accepts(app):
    c = app.test_client()
    code = c.get("/phone/sujal@gmail.com/code").get_json()["code"]
    with app.app_context():
        app.get_db().execute("UPDATE users SET last_totp_step=0"); app.get_db().commit()
    assert access(app, "sujal@gmail.com", code)["granted"]
    assert c.get("/phone/sujal@gmail.com").status_code == 200


def test_demo_phone_is_recipients_only_and_off_when_demo_disabled(app, tmp_path):
    c = app.test_client()
    assert c.get("/phone/nobel@company.com").status_code == 404      # senders have no phone
    assert c.get("/phone/nobody@x.com/code").status_code == 404
    off = create_app({"DATABASE": app.config["DATABASE"], "MASTER_KEY_FILE": app.config["MASTER_KEY_FILE"],
                      "TESTING": True, "DEMO_MODE": False})
    oc = off.test_client()
    assert oc.get("/phone/sujal@gmail.com").status_code == 404
    assert oc.get("/phone/sujal@gmail.com/code").status_code == 404
    assert oc.get("/demo").status_code == 404
    assert oc.post("/demo/reset").status_code == 404
    assert b"Demo accounts" not in oc.get("/login").data


def test_demo_guide_tracks_truth_table_coverage(app):
    c = app.test_client()
    assert b"0 of 4" in c.get("/demo").data
    access(app, "sujal@gmail.com", good_code(app, "sujal@gmail.com"))
    access(app, "sujal@gmail.com", bad_code(app, "sujal@gmail.com"))
    revoke(app)
    access(app, "sujal@gmail.com", good_code(app, "sujal@gmail.com"))
    access(app, "sujal@gmail.com", bad_code(app, "sujal@gmail.com"))
    page = c.get("/demo").data
    assert b"4 of 4" in page and b"mismatch" not in page


def test_demo_reset_loads_demo_data(app):
    c = app.test_client()
    assert c.post("/demo/reset").status_code == 302
    with app.app_context():
        db = app.get_db()
        assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 3
        assert db.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 3
        assert db.execute("SELECT COUNT(*) FROM audit").fetchone()[0] == 0
    c2 = app.test_client()
    assert b"Q3 Financial Report" in login(c2, "sujal@gmail.com", "Recipient#2026").data
