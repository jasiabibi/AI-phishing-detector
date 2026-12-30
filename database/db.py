import sqlite3
from datetime import datetime

DB_PATH = 'database/history.db'


def init_db():
    """Create the history table if it does not already exist."""
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS history (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            url        TEXT    NOT NULL,
            result     TEXT    NOT NULL,
            risk_level TEXT    NOT NULL,
            timestamp  TEXT    NOT NULL
        )
    ''')
    conn.commit()
    conn.close()


def save_result(url, result, risk_level):
    """Insert one scan record."""
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        "INSERT INTO history (url, result, risk_level, timestamp) "
        "VALUES (?, ?, ?, ?)",
        (url, result, risk_level,
         datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    )
    conn.commit()
    conn.close()


def get_history(limit=10):
    """Return the most recent scan records."""
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        "SELECT * FROM history ORDER BY id DESC LIMIT ?", (limit,)
    )
    rows = c.fetchall()
    conn.close()
    return rows


def get_stats():
    """
    Return statistics for the dashboard:
      - total, phishing, legitimate counts (all time + today)
      - risk level breakdown
      - top phishing patterns (keyword frequency in phishing URLs)
    """
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    today = datetime.now().strftime("%Y-%m-%d")

    # ── Overall counts ─────────────────────────────────────────
    c.execute("SELECT COUNT(*) FROM history")
    total = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM history WHERE result='Phishing'")
    total_phishing = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM history WHERE result='Legitimate'")
    total_legit = c.fetchone()[0]

    # ── Today's counts ─────────────────────────────────────────
    c.execute("SELECT COUNT(*) FROM history WHERE timestamp LIKE ?", (today + '%',))
    today_total = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM history WHERE result='Phishing' AND timestamp LIKE ?", (today + '%',))
    today_phishing = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM history WHERE result='Legitimate' AND timestamp LIKE ?", (today + '%',))
    today_legit = c.fetchone()[0]

    # ── Risk level breakdown ────────────────────────────────────
    c.execute("SELECT COUNT(*) FROM history WHERE risk_level='High'")
    high = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM history WHERE risk_level='Medium'")
    medium = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM history WHERE risk_level='Low'")
    low = c.fetchone()[0]

    # ── Most common phishing patterns (from URL text) ───────────
    c.execute("SELECT url FROM history WHERE result='Phishing'")
    phishing_urls = [row[0] for row in c.fetchall()]
    conn.close()

    patterns = {
        'IP Address in URL':    0,
        'Missing HTTPS':        0,
        'Suspicious Keywords':  0,
        '@ Symbol in URL':      0,
        'Dash in Domain':       0,
        'URL Shortener Used':   0,
    }
    import re
    keywords = ['verify','login','bank','secure','account',
                'update','confirm','paypal','password','credential',
                'signin','validate','urgent','suspended','billing']

    for url in phishing_urls:
        if re.match(r'https?://\d+\.\d+\.\d+\.\d+', url):
            patterns['IP Address in URL'] += 1
        if not url.startswith('https'):
            patterns['Missing HTTPS'] += 1
        if '@' in url:
            patterns['@ Symbol in URL'] += 1
        if any(kw in url.lower() for kw in keywords):
            patterns['Suspicious Keywords'] += 1
        domain = url.split('/')[2] if len(url.split('/')) > 2 else ''
        if '-' in domain:
            patterns['Dash in Domain'] += 1
        if any(s in url for s in ['bit.ly','goo.gl','tinyurl','ow.ly','t.co']):
            patterns['URL Shortener Used'] += 1

    # Sort patterns by frequency
    sorted_patterns = sorted(patterns.items(), key=lambda x: x[1], reverse=True)

    return {
        'total':          total,
        'total_phishing': total_phishing,
        'total_legit':    total_legit,
        'today_total':    today_total,
        'today_phishing': today_phishing,
        'today_legit':    today_legit,
        'high':           high,
        'medium':         medium,
        'low':            low,
        'patterns':       sorted_patterns,
    }