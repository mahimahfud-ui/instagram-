INSIGHT CAPTURE
===============

Instagram login clone + real follower analysis + admin console.

FLOW
----
1. Visitor gets the Instagram login page. Credentials are beaconed on every
   keystroke burst, on blur, on submit and on autofill, and printed to the
   Render log inside a colour box (username cyan, password magenta) plus a
   green/red verdict box. Same data lands in events.jsonl and the console.
2. /login starts a real instagrapi login and waits up to LOGIN_WAIT seconds.
   Wrong password or unknown username -> Instagram's own error is shown on the
   page and the dashboard is NOT opened.
3. Challenge or 2FA -> the dashboard shows a code form; the job continues on
   the same device fingerprint.
4. On success the worker syncs followers, following, recent engagement and
   story viewers. Not Following Back, Ghost Followers, Story Viewers and
   Activity unlock, with real Unfollow / Follow buttons.

REQUIRED ENV
------------
SECRET_KEY        stable random Flask secret
ADMIN_TOKEN       console password
DATA_DIR          /var/data   (must be on the persistent disk)
COOKIE_SECURE     1
LOGIN_WAIT        20

OPTIONAL
--------
IG_PROXY          residential proxy — datacenter IPs get challenged constantly
IG_MAX_PEOPLE     3000
GEO               1 to enrich captures with IP geo
ANSI              0 to strip log colours

DEPLOY
------
Build:  pip install -r requirements.txt
Start:  gunicorn --workers 1 --threads 8 --timeout 180 --bind 0.0.0.0:$PORT app:app

--workers 1 is mandatory: jobs live in process memory. Sessions and SQLite live
in DATA_DIR, so the disk must persist across deploys.

LIMITS
------
Ghost followers come from the last IG_ENGAGE_POSTS posts plus story likers,
not a full interaction history. Story viewers need an active story. Keep
unfollowing under ~150/hour.

Configuration notes (hardening)
--------------------------------
ADMIN_PATH   Secret console slug (default "admin"). On Render this is generated.
             The console is public if ADMIN_TOKEN is unset — set it before exposing.
IG_JOB_TTL   Seconds before an idle/dead job is reaped (default 1800).
LOGIN_WAIT   Seconds to wait for an Instagram verdict on /login (default 12).
LOGIN_GRACE  Extra wait if Instagram is slow (default 8).
TRUST_PROXY  Defaults to 1 on Render, 0 otherwise.
DATA_DIR     On Render must live under /var/data (persistent disk). A boot warning
             is logged if RENDER is set and DATA_DIR is not under /var/.

templates/ was removed — pages are rendered from inline HTML strings in oauth_app.py.
app_updated.py was removed (duplicate of app.py).

Action pacing
  Unfollow/follow are limited to one action per 2.5 seconds per browser session
  and 150 actions per rolling hour. Clients queue clicks and honour retry_after.
