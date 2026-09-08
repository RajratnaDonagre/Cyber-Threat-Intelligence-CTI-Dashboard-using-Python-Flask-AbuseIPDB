import requests
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from threat_types import classify_threat_type, get_severity_level

API_KEY = 'd8a1b87dd43d36826bb006ff0470341137eb6d12f752e3e0b5484093862ef3bda226eb8ebc83e79d' 
IP_TO_CHECK = '118.25.6.39' 
url = 'https://api.abuseipdb.com/api/v2/check'

querystring = {
    'ipAddress': IP_TO_CHECK,
    'maxAgeInDays': '90'
}

headers = {
    'Accept': 'application/json',
    'Key': API_KEY
}

print("Getting information from AbuseIPDB...")
response = requests.get(url, headers=headers, params=querystring)
data = response.json()

ip_address = data['data']['ipAddress']
abuse_score = data['data']['abuseConfidenceScore']
country = data['data']['countryCode']
threat_type = classify_threat_type(data['data'])
severity = get_severity_level(abuse_score)

print(f"Got the information: IP: {ip_address} | Score: {abuse_score}% | Threat: {threat_type} | Severity: {severity} | Country: {country}")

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