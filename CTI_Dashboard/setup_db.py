# Import SQLite to create and manage the local database.
import sqlite3

# Open the database and prepare a cursor for SQL commands.
conn = sqlite3.connect('threat_data.db')
cursor = conn.cursor()

# Create the threat log table if it is not already present.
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

# Save the table setup and close the database connection.
conn.commit()
conn.close()
