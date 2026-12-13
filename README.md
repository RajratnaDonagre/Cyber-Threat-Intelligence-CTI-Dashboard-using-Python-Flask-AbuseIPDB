# 🛡️ Cyber Threat Intelligence (CTI) Dashboard

A lightweight, web-based Cyber Threat Intelligence (CTI) Dashboard built to monitor, analyze, and visualize IP-based threats in real time. Designed to help security analysts and SOC teams quickly assess suspicious IP addresses and track threat metrics from a single interface.

---

## ✨ Key Features

- **Real-Time IP Reputation Lookup:** Integrates with the **AbuseIPDB API** to fetch abuse confidence scores, ISP details, country of origin, and recent threat reports.
- **Interactive Data Visualizations:** Uses **Chart.js** to display threat distributions, severity levels, and historical lookup trends.
- **Local Threat Logging:** Automatically stores queried IPs and analysis results in a lightweight **SQLite3** database for historical tracking and quick reference.
- **Clean Web Interface:** Built with Flask for fast, responsive navigation and easy deployment.

---

## 🛠️ Tech Stack

- **Backend:** Python, Flask
- **Database:** SQLite3
- **Frontend:** HTML5, CSS3, JavaScript, Chart.js
- **Threat Intelligence API:** AbuseIPDB API

---

## 📂 Project Structure

```text
CTIDB-mini-pro/
├── CTI_Dashboard/
│   ├── app.py                 # Main Flask application & API integration
│   ├── templates/             # HTML frontend templates
│   ├── static/                # CSS, JS, and Chart.js assets
│   └── database.db            # SQLite3 database (auto-generated)
└── CTI_Dashboard_Documentation.pdf  # Detailed project documentation
