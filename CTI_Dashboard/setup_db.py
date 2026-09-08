import sqlite3

conn = sqlite3.connect('threat_data.db')
cursor = conn.cursor()

cursor.execute('''
    CREATE TABLE IF NOT EXISTS threat_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_address TEXT UNIQUE,
        abuse_score INTEGER,
        threat_type TEXT DEFAULT 'unknown',
        severity TEXT DEFAULT 'info',
        country TEXT,
        is_vpn INTEGER DEFAULT 0,
        is_tor INTEGER DEFAULT 0,
        reports_count INTEGER DEFAULT 0,
        last_reported TEXT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
    )
''')

print("Database and table 'threat_logs' have been successfully prepared!")

conn.commit()
conn.close()