# **🛡️ Network Intrusion Detection System (IDS)**

### **Real-Time Threat Detection using Python & Scapy**

A custom-built, Python/Scapy-based Network Intrusion Detection System that monitors live network traffic and detects three critical attack vectors in real time  port scanning, ARP spoofing, and SSH brute force attacks. Built and validated in an isolated virtual lab environment.

---

## **📌 Table of Contents**

* [Overview](https://claude.ai/chat/99968d2e-cde5-427d-a67b-f73f09a62e78#overview)  
* [Features](https://claude.ai/chat/99968d2e-cde5-427d-a67b-f73f09a62e78#features)  
* [Lab Architecture](https://claude.ai/chat/99968d2e-cde5-427d-a67b-f73f09a62e78#lab-architecture)  
* [Tech Stack](https://claude.ai/chat/99968d2e-cde5-427d-a67b-f73f09a62e78#tech-stack)  
* [Installation](https://claude.ai/chat/99968d2e-cde5-427d-a67b-f73f09a62e78#installation)  
* [Usage](https://claude.ai/chat/99968d2e-cde5-427d-a67b-f73f09a62e78#usage)  
* [Detection Rules](https://claude.ai/chat/99968d2e-cde5-427d-a67b-f73f09a62e78#detection-rules)  
* [Sample Alert Output](https://claude.ai/chat/99968d2e-cde5-427d-a67b-f73f09a62e78#sample-alert-output)  
* [Log Files](https://claude.ai/chat/99968d2e-cde5-427d-a67b-f73f09a62e78#log-files)  
* [Attack Simulation](https://claude.ai/chat/99968d2e-cde5-427d-a67b-f73f09a62e78#attack-simulation)  
* [Project Structure](https://claude.ai/chat/99968d2e-cde5-427d-a67b-f73f09a62e78#project-structure)  
* [CVSS Scores](https://claude.ai/chat/99968d2e-cde5-427d-a67b-f73f09a62e78#cvss-scores)  
* [Disclaimer](https://claude.ai/chat/99968d2e-cde5-427d-a67b-f73f09a62e78#disclaimer)

---

## **📖 Overview**

This project demonstrates the design, implementation, and validation of a **custom Network IDS** from scratch — without relying on commercial tools like Snort or Suricata. The IDS was deployed on a dedicated monitor VM configured in **promiscuous mode**, capturing all traffic on the virtual network and analyzing it in real time using Python and Scapy.

Three attack scenarios were simulated and successfully detected:

* **Port Scanning** (Nmap SYN stealth scan)  
* **ARP Spoofing / MITM** (arpspoof)  
* **SSH Brute Force** (Hydra \+ rockyou.txt)

All findings were documented in a formal **Vulnerability Assessment Report** with CVSS v3.1 scores.

---

## **✨ Features**

* 🔴 **Real-time alerting** — alerts fire instantly as attacks happen  
* 📊 **Dual logging** — saves alerts to both CSV and JSON automatically  
* 🎯 **3 detection rules** — port scan, ARP spoof, brute force  
* ⚙️ **Configurable thresholds** — tune sensitivity at the top of the script  
* 🖥️ **Colour-coded console output** — RED for HIGH, YELLOW for MEDIUM  
* 🔌 **Multi-interface support** — sniff on multiple interfaces simultaneously  
* 📝 **Structured logs** — timestamp, src IP, dst IP, threat type, severity, detail

---

## **🏗️ Lab Architecture**

┌─────────────────────────────────────────────────────┐  
│         VirtualBox Host-Only Network                │  
│              192.168.56.0/24                        │  
│                                                     │  
│  ┌─────────────────┐    ┌─────────────────┐         │  
│  │  Kali Linux     │    │  Metasploitable2│         │  
│  │  (Attacker)     │───▶│  (Victim)       │         │  
│  │  192.168.56.101 │    │  192.168.56.102 │         │  
│  └─────────────────┘    └─────────────────┘         │  
│           │                      │                  │  
│           └──────────┬───────────┘                  │  
│                      ▼                              │  
│           ┌─────────────────┐                       │  
│           │  Kali Linux     │                       │  
│           │  (IDS Monitor)  │◀── promiscuous mode   │  
│           │  192.168.56.103 │    sniffs all traffic  │  
│           └─────────────────┘                       │  
└─────────────────────────────────────────────────────┘

---

## **🛠️ Tech Stack**

| Tool | Purpose |
| ----- | ----- |
| **Python 3** | Core IDS logic |
| **Scapy** | Packet capture & analysis |
| **Nmap** | Port scan simulation |
| **Hydra** | Brute force simulation |
| **arpspoof** | ARP spoof simulation |
| **Wireshark** | Packet capture & analysis |
| **VirtualBox** | Virtual lab environment |
| **Kali Linux** | Attacker & Monitor OS |
| **Metasploitable3** | Intentionally vulnerable victim |

---

## **⚙️ Installation**

### **Prerequisites**

* VirtualBox installed on host machine  
* Kali Linux VM (x2  attacker \+ monitor)  
* Metasploitable3 VM

### **Install dependencies on Monitor VM**

(if not pre installed)  
sudo apt update  
sudo apt install python3-scapy tshark wireshark \-y

### **Verify Scapy installation**

python3 \-c "from scapy.all import \*; print('Scapy ready ✓')"

---

## **🚀 Usage**

### **Basic usage (default interface)**

sudo python3 ids\_monitor.py

### **Sniff on multiple interfaces**

Edit `ids_monitor.py` and set:

IFACE \= \["eth0", "eth1"\]

### **Customise detection thresholds**

Edit the config section at the top of `ids_monitor.py`:

PORT\_SCAN\_THRESHOLD    \= 50   \# SYN packets in window  
PORT\_SCAN\_WINDOW\_SEC   \= 5    \# Time window (seconds)  
BRUTE\_FORCE\_THRESHOLD  \= 10   \# Login attempts in window  
BRUTE\_FORCE\_WINDOW\_SEC \= 60   \# Time window (seconds)  
BRUTE\_FORCE\_PORTS      \= {22, 21, 23, 3389, 5900}

---

## **🔍 Detection Rules**

### **Rule 1 — Port Scan Detection**

Tracks SYN packets per source IP using a sliding time window. Fires when count exceeds threshold.

Threshold : 50 SYN packets in 5 seconds

### **Rule 2 — ARP Spoofing Detection**

Builds a trusted IP→MAC table. Fires when a known IP claims a different MAC address.

Threshold : Any MAC change for known IP

### **Rule 3 — Brute Force Detection**

Monitors SYN packets to service ports (SSH/FTP/Telnet/RDP/VNC) per source IP.

Threshold : 10 attempts to service port in 60 seconds  
---

## **📁 Log Files**

The IDS automatically generates two log files:

### **ids\_alerts.csv**

timestamp,src\_ip,dst\_ip,threat\_type,severity,detail  
2024-04-01 14:32:01,192.168.56.101,192.168.56.102,PORT SCAN DETECTED,HIGH,...  
2024-04-01 14:33:15,192.168.56.101,192.168.56.102,BRUTE FORCE DETECTED — SSH,HIGH,...  
2024-04-01 14:34:02,xx:xx:xx,192.168.56.102,ARP SPOOFING DETECTED,HIGH,...

### **ids\_alerts.json**

\[  
  {  
    "timestamp": "2024-04-01 14:32:01",  
    "src\_ip": "192.168.56.101",  
    "dst\_ip": "192.168.56.102",  
    "threat\_type": "PORT SCAN DETECTED",  
    "severity": "HIGH",  
    "detail": "50 SYN packets in 5s — 45 unique destination ports targeted."  
  }  
\]

---

## **💥 Attack Simulation**

Run these from the **Attacker VM** to test and validate the IDS:

* ### **Port Scan**

* **ARP Spoof**  
* **SSH Brute Force**

---

## **📂 Project Structure**

network-ids/  
├── ids\_monitor.py          \# Main IDS script  
├── ids\_alerts.csv          \# Auto-generated alert log (CSV)  
├── ids\_alerts.json         \# Auto-generated alert log (JSON)  
├── ids\_capture.pcap        \# Wireshark packet capture  
├── NIDS\_realtime detection\_report.pdf  \# Formal assessment report  
└── README.md               \# This file

---

## **📊 CVSS Scores Summary**

| Threat | CVSS Score | Severity | Detected |
| ----- | ----- | ----- | ----- |
| SSH Brute Force | 9.8 | CRITICAL | ✅ YES |
| ARP Spoofing | 8.1 | HIGH | ✅ YES |
| Port Scan | 7.5 | HIGH | ✅ YES |

---

## **⚠️ Disclaimer**

This project was built **strictly for educational purposes** in an isolated virtual lab environment. All attacks were simulated against intentionally vulnerable machines (Metasploitable3) that I own and control. **Never use these techniques against systems you don't own or have explicit permission to test.** Unauthorized network scanning and attacks are illegal.

---

## **🙌 Acknowledgements**

* [Scapy Documentation](https://scapy.readthedocs.io/)  
* [NIST CVSS Calculator](https://nvd.nist.gov/vuln-metrics/cvss/v3-calculator)

---

⭐ **If you found this project useful, consider giving it a star\!**

