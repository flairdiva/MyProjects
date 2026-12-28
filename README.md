# Flairs Project Hub

The static frontend is `index.html`. It sends login, calendar, account, and blog requests to the Python API in `ServerSide/Server.py`; it does not connect to Firebase. The API reads and writes `ServerSide/datastore.json`, and applies authentication and authorization on every request.

## Initial setup

The datastore must contain an administrator account before the server can be used. In PowerShell, from `ServerSide`, create the first admin once:

```powershell
py Server.py --bootstrap-admin your-username
```

The script prompts for the PIN without displaying it. Bootstrap is refused once any account exists.

Start the API with:

```powershell
py Server.py
```

By default, it listens on `127.0.0.1:8000` and uses `ServerSide/datastore.json`. Keep the server’s control panel on port 5000 private. If the datastore is empty, sign in with the bootstrapped admin and use Management → Import to restore an existing Flairs Hub backup.

## Frontend and public access

`index.html` currently calls `https://desktop-o9u2dnb.tailbc11c8.ts.net`. If the Funnel hostname changes, update `API_BASE` near the top of the page’s main script. The default CORS allowlist permits `https://flairdiva.github.io` and that Tailscale hostname. Set `FLAIRS_ALLOWED_ORIGINS` to a comma-separated list if the frontend origin changes.

Expose only the API port through Tailscale Funnel. The frontend keeps the session token in memory, so a page reload requires signing in again. It no longer stores the PIN in browser storage or appends it to project links; linked project sites may ask users to sign in separately. The server stores PIN verifiers using PBKDF2 and keeps the recoverable PIN copy DPAPI-protected for administrator-only Management display; use the same Windows account/profile to reveal those PINs.

The API never serves `datastore.json` as a file. Non-admin responses omit PINs and restrict account fields; all account writes, blog writes, and community-event writes require an admin session. Calendar-event writes are checked against the logged-in user on the server.
