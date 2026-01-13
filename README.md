```
╔═══════════════════════════════════════════════════════════════════════════════════╗
║                                                                                   ║
║  ███████╗███████╗ ██████╗██╗   ██╗██████╗ ███████╗                                ║
║  ██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██╔════╝                                ║
║  ███████╗█████╗  ██║     ██║   ██║██████╔╝█████╗                                  ║
║  ╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██╔══╝                                  ║
║  ███████║███████╗╚██████╗╚██████╔╝██║  ██║███████╗                                ║
║  ╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝                                ║
║                                                                                   ║
║   █████╗ ██╗   ██╗████████╗ ██████╗ ███╗   ███╗ █████╗ ████████╗██╗ ██████╗ ███╗  ║
║  ██╔══██╗██║   ██║╚══██╔══╝██╔═══██╗████╗ ████║██╔══██╗╚══██╔══╝██║██╔═══██╗████╗ ║
║  ███████║██║   ██║   ██║   ██║   ██║██╔████╔██║███████║   ██║   ██║██║   ██║██╔██╗║
║  ██╔══██║██║   ██║   ██║   ██║   ██║██║╚██╔╝██║██╔══██║   ██║   ██║██║   ██║██║╚██║
║  ██║  ██║╚██████╔╝   ██║   ╚██████╔╝██║ ╚═╝ ██║██║  ██║   ██║   ██║╚██████╔╝██║ ╚█║
║  ╚═╝  ╚═╝ ╚═════╝    ╚═╝    ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═╝   ╚═╝   ╚═╝ ╚═════╝ ╚═╝  ╚║
║                                                                                   ║
║   █████╗ ██╗   ██╗██████╗ ██╗████████╗                                            ║
║  ██╔══██╗██║   ██║██╔══██╗██║╚══██╔══╝                                            ║
║  ███████║██║   ██║██║  ██║██║   ██║                                               ║
║  ██╔══██║██║   ██║██║  ██║██║   ██║                                               ║
║  ██║  ██║╚██████╔╝██████╔╝██║   ██║                                               ║
║  ╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝   ╚═╝                                               ║
║                                                                                   ║
║           🛡️  Enterprise Security Scanner for Automation Workflows                ║
║                                                                                   ║
╚═══════════════════════════════════════════════════════════════════════════════════╝
```

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Security](https://img.shields.io/badge/security-scanner-red.svg)](https://github.com/VibeCodingLab-LLC/secure-automation-audit)
[![OWASP](https://img.shields.io/badge/OWASP-compliant-green.svg)](https://owasp.org)

---

## 🎯 What It Does

Scan **Zapier**, **n8n**, **Make.com** workflows and APIs for security vulnerabilities.

| Vulnerability | Severity | Detection |
|--------------|----------|-----------|
| Hardcoded API Keys/Secrets | 🔴 CRITICAL | 40+ patterns (AWS, Stripe, OpenAI, GitHub) |
| Unencrypted HTTP | 🔴 CRITICAL | URL analysis with safe-host filtering |
| Missing Authentication | 🔴 CRITICAL | Context-aware detection |
| SQL Injection Risk | 🔴 CRITICAL | Pattern matching in queries |
| Weak Authentication | 🟠 HIGH | Basic Auth detection |
| No Encryption at Rest | 🟠 HIGH | Storage without encryption |
| GDPR Compliance Gaps | 🟡 MEDIUM | Data retention analysis |

---

## 📋 Prerequisites

### System Requirements
```
OS:     Linux, macOS, Windows (WSL2 recommended)
Python: 3.8 or higher
RAM:    512MB minimum
Disk:   100MB free space
```

### Install System Dependencies

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install -y python3 python3-pip python3-venv git curl

# macOS
brew install python3 git

# Verify Python version (must be 3.8+)
python3 --version
```

---

## 🚀 Installation

### Step 1: Clone Repository
```bash
git clone https://github.com/VibeCodingLab-LLC/secure-automation-audit.git
cd secure-automation-audit
```

### Step 2: Create Virtual Environment
```bash
# Create venv
python3 -m venv venv

# Activate venv (Linux/macOS)
source venv/bin/activate

# Activate venv (Windows)
.\venv\Scripts\activate

# Verify activation (should show venv path)
which python
```

### Step 3: Install Dependencies
```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### Step 4: Verify Installation
```bash
python cli.py --version
python cli.py --dry-run examples/sample_workflow.json
```

---

## ⚡ Quick Start

### Interactive Mode (Recommended)
```bash
source venv/bin/activate
python cli.py
```

### Command Line Mode
```bash
# Basic scan
python cli.py scan workflow.json

# With options
python cli.py scan workflow.json --client "Acme Corp" --type zapier

# Dry run
python cli.py scan workflow.json --dry-run

# Debug mode
python cli.py scan workflow.json --debug
```

---

## 🧪 Dry Run Mode

```bash
python cli.py scan workflow.json --dry-run
```

Preview what will be scanned without executing.

---

## 🔧 Debugging

```bash
# Verbose output
python cli.py scan workflow.json --verbose

# Debug mode
python cli.py scan workflow.json --debug

# Environment variable
DEBUG=1 python cli.py scan workflow.json
```

---

## 📁 Project Structure

```
secure-automation-audit/
├── cli.py                    # Interactive CLI (main entry)
├── security_auditor.py       # Core scanner engine
├── requirements.txt          # Python dependencies
├── README.md
├── examples/
│   └── sample_workflow.json
└── tests/
    └── test_auditor.py
```

---

## 🏢 Professional Services

| Service | Price | Delivery |
|---------|-------|----------|
| Basic Audit | $349 | 2 days |
| Standard Audit | $849 | 3-5 days |
| Premium Audit | $1,999 | 5-7 days |

**Contact:** [Fiverr - VibeCodingLab](https://fiverr.com/vibecodelab)

---

## 📄 License

MIT License - [VibeCodingLab-LLC](https://github.com/VibeCodingLab-LLC) | Ghostnode Industries
