import random
import time
from typing import List, Dict, Any

CITIES = ["Mumbai", "Delhi", "Bangalore", "Hyderabad", "Chennai", "Pune", "Kolkata", "Ahmedabad", "Jaipur", "Lucknow", "Surat"]
CATEGORIES = ["Deepfake", "Voice Clone", "Phishing", "QR Scam", "UPI Fraud", "Banking Fraud", "WhatsApp Scam", "Fake Government Scheme", "Election Misinformation", "Social Engineering"]
SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

THREAT_TEMPLATES = [
    ("AI-generated voice scams targeting senior citizens detected.", "Verify caller identity before transferring funds."),
    ("Malicious APKs disguised as popular Indian banks are stealing SMS OTPs.", "Only download banking apps from official app stores."),
    ("Election-related deepfake videos of politicians are being distributed on WhatsApp.", "Always verify political videos using TruthShield before sharing."),
    ("Fake UPI QR codes pasted over legitimate merchant codes.", "Verify the merchant name on your UPI app before entering your PIN."),
    ("Phishing campaign impersonating Income Tax department offering refunds.", "Do not click links in unsolicited tax refund SMS messages."),
    ("Scammers offering fake work-from-home jobs via Telegram.", "Never pay a 'registration fee' for a job offer."),
    ("Fraudulent KYC update links sent via SMS.", "Banks never send links for KYC updates. Visit the branch directly."),
    ("Fake customer care numbers appearing in search engine results.", "Always get customer care numbers from the official app or website."),
]

def generate_threat_bulletin() -> Dict[str, Any]:
    template = random.choice(THREAT_TEMPLATES)
    severity = random.choice(["MEDIUM", "HIGH", "CRITICAL", "HIGH"])
    
    return {
        "id": f"THRT-{random.randint(1000, 9999)}",
        "category": random.choice(CATEGORIES),
        "severity": severity,
        "region": random.choice(CITIES),
        "timestamp": "Just now",
        "summary": template[0],
        "recommendation": template[1]
    }

def generate_analytics() -> Dict[str, Any]:
    return {
        "threats_blocked_today": random.randint(15000, 25000),
        "active_investigations": random.randint(300, 800),
        "ai_deepfakes_detected": random.randint(1200, 3000),
        "phishing_domains_flagged": random.randint(5000, 9000),
        "voice_scams_identified": random.randint(400, 1000)
    }

def get_initial_bulletins(count=4) -> List[Dict[str, Any]]:
    bulletins = []
    for i in range(count):
        b = generate_threat_bulletin()
        b["timestamp"] = f"{random.randint(1, 59)} mins ago"
        bulletins.append(b)
    # Sort by criticality just for display
    bulletins.sort(key=lambda x: SEVERITIES.index(x["severity"]), reverse=True)
    return bulletins
