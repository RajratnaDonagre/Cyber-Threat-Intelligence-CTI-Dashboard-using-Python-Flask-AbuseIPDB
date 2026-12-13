# Import web, networking, database, and path utilities used by the dashboard.
from pathlib import Path
from flask import Flask, flash, render_template, request, redirect, url_for
import ipaddress
import socket
import sqlite3
import requests
import sys
from urllib.parse import urlparse
import os
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from threat_types import ThreatType, ThreatSeverity, get_severity_level, classify_threat_type

# Set the project paths and initialize the Flask application.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DB_PATH = PROJECT_ROOT / 'threat_data.db'
TEMPLATE_DIR = Path(__file__).resolve().parent
load_dotenv(PROJECT_ROOT / '.env')

app = Flask(__name__, template_folder=str(TEMPLATE_DIR))
app.config['SECRET_KEY'] = os.environ.get('FLASK_SECRET_KEY', 'cti-dashboard-dev-key')
ABUSEIPDB_API_KEY = os.environ.get('ABUSEIPDB_API_KEY')


def init_db():
    # Create the main table and add classification columns for older databases.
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
    # Return saved threat records as dictionaries for the dashboard template.
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT ip_address, abuse_score, threat_type, severity, country, timestamp FROM threat_logs ORDER BY timestamp DESC")
    rows = cursor.fetchall()
    conn.close()
    return [dict(r) for r in rows]


def resolve_scan_target(value):
    """Convert an IP, URL, email, or hostname into an IP for AbuseIPDB."""
    # Validate the input and accept a direct IP address when possible.
    target = (value or '').strip()
    if not target or len(target) > 320:
        raise ValueError('Enter a valid IP address, link, email, or hostname.')

    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        pass

    # Extract the domain from an email address or URL-like input.
    if '@' in target and not target.startswith(('http://', 'https://')):
        target = target.rsplit('@', 1)[-1]

    if '://' not in target:
        target = f'https://{target}'

    hostname = urlparse(target).hostname
    if not hostname:
        raise ValueError('Could not identify a hostname in that input.')

    # Resolve the hostname to an IPv4 address for the reputation lookup.
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror as error:
        raise ValueError(f'Could not resolve {hostname}.') from error


@app.route('/')
def dashboard():
    # Load saved records and render the main dashboard page.
    data = get_threat_data()
    return render_template('index.html', data=data)
@app.route('/search', methods=['POST'])
def search_ip():
    # Validate the API key and convert the submitted target to an IP address.
    submitted_target = request.form.get('ip_address')
    if not ABUSEIPDB_API_KEY:
        flash('Set ABUSEIPDB_API_KEY to enable IP and hostname scans.', 'error')
        return redirect(url_for('dashboard'))

    try:
        ip_to_check = resolve_scan_target(submitted_target)
    except ValueError as error:
        flash(str(error), 'error')
        return redirect(url_for('dashboard'))

    url = 'https://api.abuseipdb.com/api/v2/check'
    querystring = {'ipAddress': ip_to_check, 'maxAgeInDays': '90'}
    headers = {'Accept': 'application/json', 'Key': ABUSEIPDB_API_KEY}
    # Query AbuseIPDB and show a message if the service cannot be reached.
    try:
        response = requests.get(url, headers=headers, params=querystring, timeout=15)
    except requests.RequestException:
        flash('AbuseIPDB could not be reached. Check your connection and try again.', 'error')
        return redirect(url_for('dashboard'))
    
    if response.status_code == 200:
        # Extract the result, classify it, and store it in the database.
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
        flash(f'Scan complete for {ip}.', 'success')
    else:
        flash('AbuseIPDB rejected this scan. Verify your API key and target.', 'error')
    return redirect(url_for('dashboard'))

if __name__ == '__main__':
    # Start the dashboard when this file is run directly.
    app.run(debug=True, host='0.0.0.0', port=5000)
