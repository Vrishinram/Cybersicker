<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:070B14,50:0F2922,100:00D4AA&height=210&section=header&text=CYBERSICKER&fontSize=52&fontColor=FFFFFF&fontAlignY=38&desc=Autonomous%20Agentic%20AI%20SOC%20for%20IoT%20Threat%20Detection%20%26%20Response&descAlignY=58&descSize=16" width="100%" alt="CYBERSICKER Banner"/>

<img src="logo.png" alt="CYBERSICKER Logo" width="140"/>

<p>
  <strong>A dual-core autonomous blue-team SOC platform fusing a Google Gemini 2.5 Flash LangChain agent with deep-learning autoencoder anomaly detection for IoT environments.</strong>
</p>

<p>
  <a href="https://cybersicker-soc.vercel.app"><img src="https://img.shields.io/badge/Live%20Demo-cybersicker--soc.vercel.app-00D4AA?style=for-the-badge&logo=vercel&logoColor=black" alt="Live Demo"/></a>
  <img src="https://img.shields.io/badge/Python-3.9+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.9+"/>
  <img src="https://img.shields.io/badge/LLM-Gemini%202.5%20Flash-4285F4?style=for-the-badge&logo=googlegemini&logoColor=white" alt="Gemini 2.5 Flash"/>
  <img src="https://img.shields.io/badge/Agent-LangChain-1C3C3C?style=for-the-badge&logo=langchain&logoColor=white" alt="LangChain"/>
  <img src="https://img.shields.io/badge/License-MIT-00D4AA?style=for-the-badge" alt="MIT License"/>
</p>

<p>
  <a href="#-overview">Overview</a> &bull;
  <a href="#-key-features">Features</a> &bull;
  <a href="#-architecture">Architecture</a> &bull;
  <a href="#-tech-stack">Tech Stack</a> &bull;
  <a href="#-quick-start">Quick Start</a> &bull;
  <a href="#-project-structure">Structure</a>
</p>

</div>

---

## 🎯 Overview

**CYBERSICKER** is a **dual-core intelligent security platform** built for autonomous IoT cyberattack detection, triage, and incident response. It pairs a **Google Gemini 2.5 Flash** LangChain agent orchestrating 5 live security investigation tools with a **TensorFlow/Keras autoencoder + PCA** anomaly detector trained on the NSL-KDD traffic dataset.

> [!IMPORTANT]
> This tool is designed for **authorized security testing, blue-team simulation, and defensive research only**. Always obtain proper authorization before assessing any network or system.

---

## ✨ Key Features

| Module | Capability |
| :--- | :--- |
| **Agentic AI Core** | Autonomous Gemini 2.5 Flash orchestrator (`LangChain`) selecting and chaining 5 security tools in real time |
| **IoT Anomaly Detection Core** | Deep autoencoder (`Dense(16) -> Dense(8) -> Dense(16)`) + PCA (95% variance) flagging botnets, DDoS floods, ransomware &amp; lateral movement via MSE threshold (`> 0.5`) |
| **Threat Intelligence Tools** | VirusTotal IP reputation checks, MAC vendor OUI lookup (`macvendors.com`), and NIST NVD CVE/CVSS queries |
| **Incident Response Playbook RAG** | ChromaDB + HuggingFace embeddings over `playbook.env.txt` (380-line NIST CSF 2.0 &amp; MITRE ATT&amp;CK aligned SOPs) |
| **Dual Interface** | Custom dark-themed **Streamlit SOC Dashboard** (`app.py`), **CLI Terminal Agent** (`agent.py`), FastAPI backend (`api.py`), and optional **Next.js** dashboard (`frontend/`) |

---

## 🏗️ Architecture

```mermaid
flowchart TD
    U["Analyst / User Input (Dashboard or CLI)"] --> AG["Gemini 2.5 Flash Agent (LangChain Orchestrator)"]
    AG --> T1["Network Scanner (Autoencoder + PCA)"]
    AG --> T2["VirusTotal API (IP Reputation)"]
    AG --> T3["NIST NVD API (CVE Lookup)"]
    AG --> T4["MAC Vendor API (IoT Inventory)"]
    AG --> T5["Playbook RAG (ChromaDB + HF Embeddings)"]
    T1 --> R["Formatted SOC Incident Report"]
    T2 --> R
    T3 --> R
    T4 --> R
    T5 --> R
```

### Autoencoder Pipeline &amp; Dataset

- **Dataset**: `KDDTrain+.txt` (NSL-KDD, ~19 MB, 125,973 records across TCP/UDP/ICMP; labels: DoS, Probe, R2L, U2R, Normal)
- **Flow**: Numeric columns → `StandardScaler` → `PCA (95% variance)` → Autoencoder (5 epochs, batch size 256) → MSE reconstruction error (`> 0.5` flagged)
- **Playbook Coverage (`playbook.env.txt`)**: SOP-001 (IoT Botnet: Mirai/Mozi), SOP-002 (ICMP Flood/DDoS), SOP-003 (IoT Ransomware), NIST CSF 2.0, MITRE ATT&amp;CK for ICS/IoT, SEV-1 to SEV-4 escalation matrix, and 5-VLAN zero-trust isolation

---

## 🛠️ Tech Stack

| Layer | Technology |
| :--- | :--- |
| **Dashboards &amp; API** | Streamlit, FastAPI, Uvicorn, optional Next.js TypeScript (`frontend/`) |
| **LLM &amp; Orchestration** | Google Gemini 2.5 Flash, LangChain (`langchain-google-genai`, `langchain-openai`, `langchain-groq`) |
| **ML &amp; Anomaly Detection** | TensorFlow / Keras Autoencoder, Scikit-learn (`PCA`, `StandardScaler`), Pandas, NumPy |
| **Playbook RAG** | ChromaDB, `sentence-transformers` (`HuggingFaceEmbeddings`) |
| **Threat Intelligence** | VirusTotal API, NIST NVD API, `macvendors.com` API |
| **Deployment &amp; Testing** | Docker, `docker-compose.yml`, `Makefile`, Pytest (`tests/`) |

---

## 🚀 Quick Start

### 1. Clone &amp; Install

```bash
git clone https://github.com/Vrishinram/Cybersicker.git
cd Cybersicker

python -m venv venv
# Windows: venv\Scripts\activate
# macOS/Linux: source venv/bin/activate

pip install -r requirements.txt
```

### 2. Configure Environment Variables

Copy `.env.example` to `.env` and add your keys:

```env
GOOGLE_API_KEY="your_google_gemini_api_key"   # Required
VT_API_KEY="your_virustotal_api_key"          # Optional (IP reputation)
```

### 3. Run

```bash
# Streamlit SOC Dashboard (http://localhost:8501)
streamlit run app.py

# Or CLI Terminal Agent
python agent.py

# Or run tests
pytest
```

**Example CLI prompts:**
```text
> scan KDDTrain+.txt
> check ip 8.8.8.8
> lookup mac 00:1A:2B:3C:4D:5E
> cve sudo
> playbook botnet response
```

### Core Agent Tool Signatures

```python
network_scanner(file_path: str) -> str
check_ip_virustotal(ip_address: str) -> str
lookup_mac_address(mac: str) -> str
query_cve_database(product: str) -> str
consult_playbook(query: str) -> str
```

---

## 📁 Project Structure

```text
Cybersicker/
├── app.py                  # Streamlit SOC dashboard
├── agent.py                # CLI terminal agent
├── api.py                  # FastAPI backend service
├── autoencoder.py          # Keras autoencoder + PCA anomaly detector
├── tools.py                # Security investigation tool definitions
├── playbook.env.txt        # 380-line NIST CSF 2.0 + MITRE ATT&CK IR playbook
├── KDDTrain+.txt           # NSL-KDD network traffic dataset (~19 MB)
├── frontend/               # Optional Next.js TypeScript SOC dashboard
├── tests/                  # Pytest suite (autoencoder & tools)
├── Dockerfile              # Container build
├── docker-compose.yml      # Multi-service orchestration
├── pyproject.toml          # Project metadata & pytest config
└── requirements.txt        # Python dependencies
```

---

## 📄 License

Distributed under the **MIT License** — see [LICENSE](LICENSE) for details.

---

<div align="center">

<p><strong>Built with 🛡️ by Vrishin Ram K</strong></p>

<p>
  <a href="https://github.com/Vrishinram"><img src="https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github&logoColor=white" alt="GitHub"/></a>
  <a href="https://linkedin.com/in/vrishin-ram-k"><img src="https://img.shields.io/badge/LinkedIn-0077B5?style=for-the-badge&logo=linkedin&logoColor=white" alt="LinkedIn"/></a>
  <a href="https://portfolio-vrishinrams-projects.vercel.app"><img src="https://img.shields.io/badge/Portfolio-00D4AA?style=for-the-badge&logo=googlechrome&logoColor=black" alt="Portfolio"/></a>
</p>

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:070B14,50:0F2922,100:00D4AA&height=90&section=footer" width="100%" alt="Footer Wave"/>

</div>
