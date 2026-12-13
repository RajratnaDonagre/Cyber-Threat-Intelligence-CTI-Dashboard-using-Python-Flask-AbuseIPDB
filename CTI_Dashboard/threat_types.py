"""
Threat classification types and severity levels for CTI Dashboard
"""

class ThreatType:
    """Enum for threat classification"""
    # Labels used to describe the observed threat category.
    MALWARE = "malware"
    SPAM = "spam"
    PHISHING = "phishing"
    DDoS = "ddos"
    PROXY = "proxy"
    BOTNET = "botnet"
    SCANNER = "scanner"
    BRUTE_FORCE = "brute_force"
    COMPROMISED = "compromised"
    UNKNOWN = "unknown"


class ThreatSeverity:
    """Threat severity levels based on abuse score"""
    # Severity labels ordered from most urgent to informational.
    CRITICAL = "critical"      # 80-100
    HIGH = "high"              # 60-79
    MEDIUM = "medium"          # 40-59
    LOW = "low"                # 20-39
    INFO = "info"              # 0-19


def get_severity_level(abuse_score):
    """Determine threat severity from abuse score"""
    # Match the score to its corresponding severity range.
    if abuse_score >= 80:
        return ThreatSeverity.CRITICAL
    elif abuse_score >= 60:
        return ThreatSeverity.HIGH
    elif abuse_score >= 40:
        return ThreatSeverity.MEDIUM
    elif abuse_score >= 20:
        return ThreatSeverity.LOW
    else:
        return ThreatSeverity.INFO


def classify_threat_type(abuseipdb_data):
    """Classify threat based on AbuseIPDB response data"""
    # Start with an unknown label until the response provides evidence.
    threat_type = ThreatType.UNKNOWN
    
    # Check usage_type if available
    if 'usageType' in abuseipdb_data:
        usage = abuseipdb_data['usageType'].lower()
        if 'proxy' in usage or 'vpn' in usage:
            threat_type = ThreatType.PROXY
    
    # Check if reports mention specific threats
    if 'reports' in abuseipdb_data and len(abuseipdb_data['reports']) > 0:
        report_comments = ' '.join([r.get('comment', '').lower() for r in abuseipdb_data['reports']])
        
        if 'malware' in report_comments or 'botnet' in report_comments:
            threat_type = ThreatType.MALWARE
        elif 'ddos' in report_comments:
            threat_type = ThreatType.DDoS
        elif 'phishing' in report_comments or 'phish' in report_comments:
            threat_type = ThreatType.PHISHING
        elif 'spam' in report_comments:
            threat_type = ThreatType.SPAM
        elif 'scan' in report_comments or 'scanner' in report_comments:
            threat_type = ThreatType.SCANNER
        elif 'brute' in report_comments or 'ssh' in report_comments:
            threat_type = ThreatType.BRUTE_FORCE
    
    return threat_type
