"""Initialise a fresh DVWA container and print a session cookie with security=low.
usage: python3 dvwa_session.py http://127.0.0.1:37310        -> prints "PHPSESSID=...; security=low"
Talks to DVWA directly (not through a WAF), only to prepare the lab target."""
import http.cookiejar, re, sys, time, urllib.parse, urllib.request

base = sys.argv[1].rstrip("/")
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def get(path):
    with op.open(base + path, timeout=10) as r:
        return r.read().decode(errors="replace")


def post(path, data):
    body = urllib.parse.urlencode(data).encode()
    with op.open(urllib.request.Request(base + path, data=body), timeout=20) as r:
        return r.read().decode(errors="replace")


def token(html):
    m = re.search(r"name=['\"]user_token['\"] value=['\"]([0-9a-f]+)['\"]", html)
    return m.group(1) if m else ""


for _ in range(60):
    try:
        get("/login.php")
        break
    except Exception:
        time.sleep(1)
post("/setup.php", {"create_db": "Create / Reset Database", "user_token": token(get("/setup.php"))})
post("/login.php", {"username": "admin", "password": "password", "Login": "Login",
                    "user_token": token(get("/login.php"))})
post("/security.php", {"security": "low", "seclev_submit": "Submit", "user_token": token(get("/security.php"))})
sid = next(c.value for c in jar if c.name == "PHPSESSID")
assert "Logout" in get("/index.php"), "DVWA login failed"
print(f"PHPSESSID={sid}; security=low")
