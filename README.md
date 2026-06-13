<div align="center">

# ☣️ VulnScan Pro
### *Because ignorance isn't bliss — it's a CVE waiting to happen.*

<img src="https://img.shields.io/badge/Python-3.12-blue?style=for-the-badge&logo=python&logoColor=white"/>
<img src="https://img.shields.io/badge/Flask-3.0-black?style=for-the-badge&logo=flask&logoColor=white"/>
<img src="https://img.shields.io/badge/Ethical_Hacking-Only-red?style=for-the-badge&logo=hackthebox&logoColor=white"/>
<img src="https://img.shields.io/badge/Deployed-Vercel-black?style=for-the-badge&logo=vercel&logoColor=white"/>
<img src="https://img.shields.io/badge/Scans-5_Modules-a78bfa?style=for-the-badge"/>

<br/>

> **"It takes 20 years to build a reputation and a few minutes of a cyber incident to ruin it."**
> VulnScan Pro finds those minutes before attackers do.

<br/>

```
██╗   ██╗██╗   ██╗██╗     ███╗   ██╗███████╗ ██████╗ █████╗ ███╗   ██╗
██║   ██║██║   ██║██║     ████╗  ██║██╔════╝██╔════╝██╔══██╗████╗  ██║
██║   ██║██║   ██║██║     ██╔██╗ ██║███████╗██║     ███████║██╔██╗ ██║
╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║╚════██║██║     ██╔══██║██║╚██╗██║
 ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║███████║╚██████╗██║  ██║██║ ╚████║
  ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
                                              PRO — Web & Network Edition
```

**[🚀 Live Demo](https://your-vercel-url.vercel.app)** · **[📸 Screenshots](#screenshots)** · **[⚡ Scan Modules](#modules)** · **[🛠 Setup](#setup)**

</div>

---

## ☣️ What is VulnScan Pro?

VulnScan Pro is a **professional-grade vulnerability assessment tool** that scans websites and network targets for real security weaknesses — the same kinds of checks that penetration testers run manually, automated into a single beautiful interface.

Enter any domain or IP address. Hit scan. In seconds, you get a **full vulnerability report** with risk scores, severity ratings, and actionable findings — just like a real security audit.

Built as **Project 2** of the Thiranex Cybersecurity Internship. This is not a toy. This is how real security teams think.

> ⚠️ **ETHICAL USE ONLY.** Only scan systems you own or have explicit written permission to test. Unauthorized scanning is illegal under the Computer Fraud and Abuse Act (CFAA) and equivalent laws worldwide.

---

## ⚡ Scan Modules <a name="modules"></a>

VulnScan Pro runs **5 independent scanning engines** in parallel:

### 🛡️ Module 1 — Security Headers Analysis
Checks for 7 critical HTTP security headers that browsers rely on to protect users:

| Header | Risk if Missing |
|--------|----------------|
| `Strict-Transport-Security` | Forces HTTP instead of HTTPS — man-in-the-middle attacks |
| `Content-Security-Policy` | XSS attacks can execute arbitrary scripts |
| `X-Frame-Options` | Site can be embedded in iframes — clickjacking |
| `X-Content-Type-Options` | MIME sniffing attacks |
| `X-XSS-Protection` | Cross-site scripting filter disabled |
| `Referrer-Policy` | Sensitive URLs leak to third parties |
| `Permissions-Policy` | Camera/mic/location access uncontrolled |

---

### 🔒 Module 2 — SSL Certificate Inspector
Deep-dives into the target's SSL/TLS certificate:
- ✅ Validates certificate authenticity
- 📅 Checks expiry date — warns if < 30 days remaining
- 🏢 Identifies the Certificate Authority (issuer)
- ❌ Flags self-signed or invalid certificates as **CRITICAL**

---

### 📂 Module 3 — Sensitive File Exposure Scanner
Probes 10 commonly exposed paths that developers accidentally leave public:

```
/.env          → Passwords, API keys, database credentials
/.git/config   → Full source code leak
/phpmyadmin    → Direct database admin access
/admin         → Admin panel exposed to the world
/config.php    → Application configuration
/backup.zip    → Complete site backup downloadable
... and 4 more
```

---

### 🌐 Module 4 — Open Port Scanner
Scans 12 critical ports using concurrent TCP socket connections:

```
Port 21   (FTP)        → Unencrypted file transfer
Port 23   (Telnet)     → CRITICAL — unencrypted remote access
Port 3306 (MySQL)      → CRITICAL — database exposed publicly
Port 3389 (RDP)        → CRITICAL — remote desktop hijacking
Port 27017 (MongoDB)   → CRITICAL — often zero authentication
Port 443  (HTTPS)      → ✅ Good — encrypted traffic
... and 6 more
```

---

### 🔍 Module 5 — DNS & Network Intelligence
- Resolves the target hostname to its real IP address
- Detects DNS failures that indicate misconfiguration
- Lays the groundwork for deeper network reconnaissance

---

## 📊 Risk Scoring System

Every finding is weighted and summed into a **Risk Score**:

```
Critical finding  →  +10 points
High finding      →   +5 points
Medium finding    →   +3 points
Low finding       →   +1 point
```

**Score → Risk Level:**
```
0       →  🟢 Secure          (Rare. Very rare.)
1–10    →  🟡 Low Risk        (Minor tweaks needed)
11–25   →  🟠 Moderate Risk   (Needs attention this week)
26–50   →  🔴 High Risk       (Fix this today)
50+     →  💀 Critical Risk   (You're already compromised)
```

---

## 🛠 Tech Stack

```
Backend         →  Python 3.12 + Flask
Scanning        →  socket, ssl, requests, concurrent.futures
Frontend        →  Vanilla HTML5 + CSS3 + JavaScript (ES6+)
Fonts           →  Inter + JetBrains Mono
Icons           →  Font Awesome 6.5
Concurrency     →  ThreadPoolExecutor (parallel port scanning)
Hosting         →  Vercel (serverless)
```

---

## 🚀 Setup & Run Locally <a name="setup"></a>

**1. Clone the repo**
```bash
git clone https://github.com/veeranjaneya45/vulnscan-pro.git
cd vulnscan-pro
```

**2. Install dependencies**
```bash
pip install flask requests
```

**3. Run the app**
```bash
python app.py
```

**4. Open in browser**
```
http://127.0.0.1:5000
```

**5. Try scanning**
```
example.com         ← safe public target to test with
scanme.nmap.org     ← Nmap's official test server (legal to scan)
```

---

## 📁 Project Structure

```
vulnscan-pro/
│
├── app.py                  # Flask backend — all 5 scan engines
├── requirements.txt        # Python dependencies
├── vercel.json             # Vercel serverless config
│
├── templates/
│   └── index.html          # Full frontend (HTML + JS)
│
└── static/
    └── style.css           # Dark red threat UI with animations
```

---

## 🔐 Security Concepts Learned

Building VulnScan Pro taught me real penetration testing fundamentals:

- **HTTP security headers** — what they do and what breaks without them
- **SSL/TLS internals** — certificate chains, expiry, and verification
- **Port scanning** — TCP handshake, open/closed/filtered states
- **Concurrent programming** — `ThreadPoolExecutor` for parallel scans
- **OSINT techniques** — DNS resolution, server fingerprinting
- **Vulnerability severity ratings** — Critical / High / Medium / Low (CVSS-inspired)
- **Ethical hacking principles** — scope, authorization, responsible disclosure

---

## 🌐 Deployment

Deployed on **Vercel** — every push auto-deploys:

```bash
git add .
git commit -m "your message"
git push  # Live in 60 seconds ✅
```

---

## ⚠️ Legal Disclaimer

VulnScan Pro is built for **educational and ethical security research only**.

- ✅ Scan your own websites and servers
- ✅ Scan systems with explicit written permission
- ✅ Use on CTF (Capture The Flag) challenges
- ❌ Never scan systems without authorization
- ❌ Never use findings to exploit or damage systems

The author takes no responsibility for misuse of this tool.

---

## 👨‍💻 Author

**Veeranjaneya** 

<div align="center">

---

*"The quieter you become, the more you are able to hear."* — Kali Linux

**⭐ Star this repo if VulnScan Pro opened your eyes to how exposed the web really is.**

</div>
