"""Reset the database and load the demo accounts + sample encrypted messages.

Usage:  python seed.py
(The app also does this automatically the first time it starts with an empty database,
 and the Demo guide page has a "Reset demo data" button.)
"""
from app import DEMO_ACCOUNTS, create_app

app = create_app()
with app.app_context():
    app.reset_demo()
print("Demo data loaded. Accounts:")
for email, pw, role, name in DEMO_ACCOUNTS:
    print(f"  {email:<20} {pw:<16} {role:<10} {name}")
print("Start the app with: python app.py   ->  http://127.0.0.1:5000")
