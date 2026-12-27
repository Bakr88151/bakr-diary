# Encrypted Diary
 
A small Flask web app for private, dated diary entries.
 
## Features
- Separate diary per username (not case-sensitive)
- Entries encrypted with AES-256-GCM, using a key derived from your secret key with scrypt
- Multiple entries per day, readable by date
- Mobile-friendly, with light and dark mode
 
## Project layout
    app.py             application and security settings
    requirements.txt   dependencies
    templates/         HTML pages
    static/style.css   styling
 
## Run locally
    python -m venv .venv
    source .venv/bin/activate        # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    export DIARY_DEV=1               # PowerShell: $env:DIARY_DEV="1"
    python app.py
 
Open http://127.0.0.1:5000
 
## Using the diary
1. **First time:** enter a username, a secret key (12+ characters) and some text. Open "Create a new diary", tick the box, then press **Save entry**.
2. **Write:** enter your username, key and date, type, then **Save entry**.
3. **Read:** choose a date and press **Read this day**.
4. **Browse:** press **Show my dates**, retype your key, then pick a date.
 
## Deploy
Start command:
 
    gunicorn app:app
 
Enable HTTPS on your host and set these variables:
 
| Variable | Purpose |
|---|---|
| `FLASK_SECRET_KEY` | **Required.** Long random value: `python -c "import secrets; print(secrets.token_hex(32))"` |
| `INVITE_CODE` | Recommended. Required to create a diary |
| `ALLOWED_HOSTS` | Your domain(s), comma-separated |
| `TRUSTED_PROXIES` | Number of reverse proxies in front of the app (default 1) |
| `DIARY_DB` | Database path (default `diary.db`). Put it on persistent storage |
 
Never set `DIARY_DEV` on a public server: it allows plain HTTP.
 
The diary secret key and `FLASK_SECRET_KEY` are different things. The first encrypts your entries; the second protects the web forms.
 
## Security notes
- **A lost diary secret key cannot be recovered.**
- Usernames and entry dates are stored unencrypted.
- Encryption happens on the server, so this is not end-to-end encryption. A compromised server could capture your key and text.
- Rate limits are held in memory: they reset on restart and are counted separately by each server process.
 
## Backup
Copy the database file regularly, ideally while the app is stopped. Entries in the backup stay encrypted.
 