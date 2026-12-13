# Import libraries for API requests, database access, and configuration.
import requests
import sqlite3
import sys
import os
from pathlib import Path

# Load threat classification helpers from the project folder.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from threat_types import classify_threat_type, get_severity_level

# Set the API details and the IP address to check.
API_KEY = os.environ.get('ad16b79530cfc2f13caed195e4f2a59d98ab7b0c99e1f4dfebb103caa540849739860c66906eb1cd')
IP_TO_CHECK = '118.25.6.39' 
url = 'https://api.abuseipdb.com/api/v2/check'

# Stop early when the required API key is missing.
if not API_KEY:
    raise SystemExit('Set ABUSEIPDB_API_KEY before running this script.')

# Prepare the AbuseIPDB request parameters and headers.
querystring = {
    'ipAddress': IP_TO_CHECK,
    'maxAgeInDays': '90'
}

headers = {
    'Accept': 'application/json',
    'Key': API_KEY
}

print("Getting information from AbuseIPDB...")
# Request reputation data for the selected IP address.
response = requests.get(url, headers=headers, params=querystring)
data = response.json()

# Read the returned IP details and assign threat labels.
ip_address = data['data']['ipAddress']
abuse_score = data['data']['abuseConfidenceScore']
country = data['data']['countryCode']
threat_type = classify_threat_type(data['data'])
severity = get_severity_level(abuse_score)

print(f"Got the information: IP: {ip_address} | Score: {abuse_score}% | Threat: {threat_type} | Severity: {severity} | Country: {country}")

# Save the lookup result to the local SQLite database.
print("Saving information in the database...")

conn = sqlite3.connect('threat_data.db')
cursor = conn.cursor()
cursor.execute('''
    INSERT OR REPLACE INTO threat_logs (ip_address, abuse_score, threat_type, severity, country)
    VALUES (?, ?, ?, ?, ?)
''', (ip_address, abuse_score, threat_type, severity, country))

conn.commit()
conn.close()

print("Data saved successfully in the database!")
