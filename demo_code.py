"""Print the current TOTP code for a user (command-line alternative to the demo phone page).

Usage:  python demo_code.py sujal@gmail.com
"""
import sys

import pyotp

from app import create_app

app = create_app()
with app.app_context():
    row = app.get_db().execute("SELECT totp_secret FROM users WHERE email=?",
                               (sys.argv[1].lower(),)).fetchone() if len(sys.argv) > 1 else None
    if not row:
        sys.exit("Usage: python demo_code.py <email>")
    print(pyotp.TOTP(row["totp_secret"]).now())
