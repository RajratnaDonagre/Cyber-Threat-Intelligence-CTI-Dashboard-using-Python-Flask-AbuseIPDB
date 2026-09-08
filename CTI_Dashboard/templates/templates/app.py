from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for
import sqlite3
import requests
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from threat_types import ThreatType, ThreatSeverity, get_severity_level, classify_threat_type

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DB_PATH = PROJECT_ROOT / 'threat_data.db'
TEMPLATE_DIR = Path(__file__).resolve().parent

app = Flask(__name__, template_folder=str(TEMPLATE_DIR))
API_KEY = 'd8a1b87dd43d36826bb006ff0470341137eb6d12f752e3e0b5484093862ef3bda226eb8ebc83e79d'


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Create table if it doesn't exist
    cursor.execute(
        '''
        CREATE TABLE IF NOT EXISTS threat_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT UNIQUE,
            abuse_score INTEGER,
            threat_type TEXT DEFAULT 'unknown',
            severity TEXT DEFAULT 'info',
            country TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
        '''
    )
    
    # Add missing columns if they don't exist (migration)
    cursor.execute("PRAGMA table_info(threat_logs)")
    columns = {col[1] for col in cursor.fetchall()}
    
    if 'threat_type' not in columns:
        cursor.execute("ALTER TABLE threat_logs ADD COLUMN threat_type TEXT DEFAULT 'unknown'")
    
    if 'severity' not in columns:
        cursor.execute("ALTER TABLE threat_logs ADD COLUMN severity TEXT DEFAULT 'info'")
    
    conn.commit()
    conn.close()


init_db()


def get_threat_data():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT ip_address, abuse_score, threat_type, severity, country, timestamp FROM threat_logs ORDER BY timestamp DESC")
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]

@app.route('/')
def dashboard():
    data = get_threat_data()
    return render_template('index.html', data=data)
@app.route('/search', methods=['POST'])
def search_ip():
    ip_to_check = request.form.get('ip_address')
    url = 'https://api.abuseipdb.com/api/v2/check'
    querystring = {'ipAddress': ip_to_check, 'maxAgeInDays': '90'}
    headers = {'Accept': 'application/json', 'Key': API_KEY}
    response = requests.get(url, headers=headers, params=querystring)
    
    if response.status_code == 200:
        data = response.json()
        api_data = data['data']
        ip = api_data['ipAddress']
        score = api_data['abuseConfidenceScore']
        country = api_data['countryCode']
        
        # Classify threat type and severity
        threat_type = classify_threat_type(api_data)
        severity = get_severity_level(score)
        
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute('''
            INSERT OR REPLACE INTO threat_logs (ip_address, abuse_score, threat_type, severity, country)
            VALUES (?, ?, ?, ?, ?)
        ''', (ip, score, threat_type, severity, country))
        conn.commit()
        conn.close()
    return redirect(url_for('dashboard'))

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)