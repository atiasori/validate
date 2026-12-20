#!/usr/bin/env python3
"""
ValiDate – static security checks (no network, no Firebase access).

Run from the repository root:
    python3 tests/security/static_checks.py

Exit code 0 = every check passed, 1 = at least one failed.
Never prints secret values: only check names and file names.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
INDEX = open(os.path.join(ROOT, 'index.html'), encoding='utf-8').read()
RULES = open(os.path.join(ROOT, 'firestore.rules'), encoding='utf-8').read()
RULES_CODE = '\n'.join(l for l in RULES.splitlines() if not l.strip().startswith('//'))

results = []


def check(cid, name, ok, detail=''):
    results.append((cid, name, bool(ok), detail))


def rules_block(path):
    """Text of `match /<path>/{...} { ... }` in the rules."""
    m = re.search(r'match /' + re.escape(path) + r'/\{[^}]+\}\s*\{(.*?)\n    \}', RULES_CODE, re.S)
    return m.group(1) if m else ''


# ---------------- index.html ----------------
csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', INDEX)
check('ST-01', 'CSP meta tag present', csp)
if csp:
    c = csp.group(1)
    for token in ["object-src 'none'", "base-uri 'self'", "form-action 'self'", "default-src 'self'"]:
        check('ST-02', f'CSP contains {token}', token in c)
    check('ST-03', 'CSP has no bare wildcard source', not re.search(r"(^|\s)(\*|https:|http:)(;|\s)", c))

scripts = re.findall(r'<script src="(https?://[^"]+)"([^>]*)>', INDEX)
check('ST-04', 'External scripts found', len(scripts) >= 6, f'{len(scripts)} scripts')
for src, attrs in scripts:
    check('ST-05', f'Pinned version: {src.split("/")[2]}', '@latest' not in src and not re.search(r'/npm/[a-z.-]+$', src) and src != 'https://cdn.tailwindcss.com')
    if not src.startswith('https://cdn.tailwindcss.com/'):
        check('ST-06', f'SRI + crossorigin: {src.split("/")[2]}{src.split("/")[-1][:30]}',
              'integrity="sha384-' in attrs and 'crossorigin="anonymous"' in attrs)
    check('ST-07', f'HTTPS only: {src.split("/")[2]}', src.startswith('https://'))

app_js = INDEX.split('<script>', 1)[-1]
check('ST-08', 'No eval()/new Function() in app code', not re.search(r'(^|[^.\w])eval\(|new Function\(', app_js))
check('ST-09', 'No document.write', 'document.write' not in INDEX)
check('ST-10', 'Frame-busting guard present', 'window.top === window.self' in INDEX)
check('ST-11', 'Cloud data passes through SafeData', all(t in INDEX for t in [
    'SafeData.list(items, SafeData.item)', 'SafeData.list(users, SafeData.user)',
    'SafeData.list(activityLogs, SafeData.log)', 'SafeData.user(profileSnap.data())']))
check('ST-12', 'Admin screens gated by isAdminSession', 'isAdminSession(user)) {\n                root.innerHTML = renderAdminLayout()' in INDEX)
check('ST-13', 'In-app account deletion exists', 'function deleteMyAccount' in INDEX and 'fbUser.delete()' in INDEX)
check('ST-14', 'Re-authentication before account deletion', 'reauthenticateWithCredential' in INDEX and 'reauthenticateWithPopup' in INDEX)
check('ST-15', 'Email verification sent on sign-up', 'sendEmailVerification()' in INDEX)
check('ST-16', 'Password policy (min 8) on sign-up', 'minlength="8"' in INDEX and 'function checkPasswordStrength' in INDEX)
check('ST-17', 'CSV formula neutralization', "/^[=+\\-@\\t\\r]/" in INDEX)
check('ST-18', 'ICS text escaping', 'const icsText' in INDEX)
check('ST-19', 'No Firebase Admin / service account material in the page',
      not re.search(r'"private_key"|service_account|firebase-admin', INDEX))

# ---------------- firestore.rules ----------------
check('SR-01', 'rules_version 2', "rules_version = '2'" in RULES)
check('SR-02', 'No allow-all rule', not re.search(r'allow\s+[\w, ]+:\s*if\s+true\s*;', RULES_CODE))
check('SR-03', 'No recursive wildcard match', '{document=**}' not in RULES_CODE and '=**}' not in RULES_CODE)
check('SR-04', 'admins/ cannot be written by clients', re.search(r'match /admins/\{uid\}\s*\{[^}]*allow write: if false;', RULES_CODE, re.S))
for coll, validator in [('items', 'validItem'), ('subscriptions', 'validSubscription')]:
    blk = rules_block(coll)
    check('SR-05', f'{coll}: owner access requires an active account', blk.count('isActiveUser()') >= 4)
    check('SR-06', f'{coll}: create/update validated by {validator}', blk.count(validator + '(') >= 2)
    check('SR-07', f'{coll}: owner cannot be changed on update', 'request.resource.data.userId == resource.data.userId' in blk)
users = rules_block('users')
check('SR-08', 'users: create forces role user + status active', "request.resource.data.role == 'user'" in users and "request.resource.data.status == 'active'" in users)
check('SR-09', 'users: self-update limited to safe fields', 'affectedKeys()' in users and "'role'" not in users.split('affectedKeys()')[1].split(')')[1])
check('SR-10', 'users: email must match the signed-in token', "request.auth.token.get('email', '').lower()" in users)
logs = rules_block('activityLogs')
check('SR-11', 'activityLogs: never updated, admin-only types protected', 'allow update: if false' in logs and 'isAdminLogType' in logs)
check('SR-12', 'Text fields reject < and >', "!v.matches('(?s).*[<>].*')" in RULES_CODE)
check('SR-13', 'Receipt image restricted to image data URLs and size', 'v.size() <= 900000' in RULES_CODE and 'data:image/(jpeg|png|webp);base64' in RULES_CODE)
check('SR-14', 'config writes limited to admins and known keys', 'hasOnly([\'defaultReminderDays\'' in rules_block('config'))

# ---------------- repository hygiene ----------------
gi_path = os.path.join(ROOT, '.gitignore')
gi = open(gi_path).read() if os.path.exists(gi_path) else ''
check('SH-01', '.gitignore ignores env files and keys', all(t in gi for t in ['.env', '*.pem', 'serviceAccount']))
try:
    tracked = subprocess.run(['git', 'ls-files'], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
except Exception:
    tracked = []
check('SH-02', 'No env/key files tracked by git', not [f for f in tracked if re.search(r'(^|/)\.env|\.pem$|\.p12$|\.key$|service.?account.*\.json$', f, re.I)])
secret_rx = re.compile(r'ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY|sk_live_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{16}|xox[bap]-[A-Za-z0-9-]{10,}')
leaks = []
for f in tracked:
    p = os.path.join(ROOT, f)
    try:
        if os.path.getsize(p) < 5_000_000 and secret_rx.search(open(p, encoding='utf-8', errors='ignore').read()):
            leaks.append(f)
    except OSError:
        pass
check('SH-03', 'No secret patterns in tracked files', not leaks, ', '.join(leaks))

# ---------------- report ----------------
failed = [r for r in results if not r[2]]
for cid, name, ok, detail in results:
    print(f"{'PASS' if ok else 'FAIL'}  {cid}  {name}{('  (' + detail + ')') if detail else ''}")
print(f"\n{len(results) - len(failed)}/{len(results)} passed")
sys.exit(1 if failed else 0)
