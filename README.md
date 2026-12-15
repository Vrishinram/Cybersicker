# CYBERSICKER — Autonomous Blue-Team SOC Workbench

> Autonomous LLM-Powered Security Operations Center for Real-Time Threat Triage, Deep Flow Anomaly Detection, Adaptive Security Guidance, and Active Defense Containment.  
> **Author:** Vrishin Ram.K

---

## Live Deployments & Repository Links

- **Production Console (Vercel):** [https://cybersicker-soc.vercel.app](https://cybersicker-soc.vercel.app)
- **Source Code Repository (GitHub):** [https://github.com/Vrishinram/Cybersicker](https://github.com/Vrishinram/Cybersicker)
- **Primary Feature Branch:** `feat/unified-pipeline-and-cloud-deploy`

---

## System Overview

**CYBERSICKER** (`v2.5.0`) is an autonomous Blue-Team Security Operations Center (SOC) workbench built for both seasoned security analysts and everyday users. It unifies an unsupervised autoencoder + PCA pipeline for real-time network flow anomaly scoring with an autonomous multi-provider LLM agent orchestrating threat enrichment, RAG playbook retrieval, active defense containment, and plain-English security guidance.

### Core Capabilities

1. **Multi-Engine Agentic Reasoning & Adaptive UX:**
   - **Flexible LLM Orchestration:** Local private inference via **Ollama** (`llama3.2`), cloud **Google Gemini** (`gemini-2.5-flash`, `gemini-1.5-flash`, `gemini-1.5-pro`), **Groq** (`llama-3.3-70b-versatile` via `gsk_` keys), plus an offline Blue-Team Knowledge Engine & deterministic IR synthesis fallback.
   - **Adaptive Audience Intelligence:** Serves both SOC engineers (structured incident dossiers, `iptables`/`ufw`/`sysctl` hardening commands, log forensics, SOC analyst interview prep) and everyday users (plain-English guides on compromised devices, phishing detection, passphrases, and public Wi-Fi safety).
   - **Zero-Fallback RFC 791 Validation:** Strict IPv4 octet validation (`0–255`), case-insensitive CVE extraction, and IEEE MAC OUI parsing (`app/utils/entity_parser.py`).
   - **5 Integrated Security Tools:**
     1. **Network Traffic Anomaly Scan** — Autoencoder + PCA MSE scoring on `.pcap`, `.pcapng`, `.csv`, or `.txt` captures.
     2. **VirusTotal IP Threat Intelligence** — Async VirusTotal v3 lookups with multi-vendor detection ratios and ASN attribution (with curated reference resilience when offline).
     3. **NIST NVD CVE Advisory** — Async NIST NVD REST API 2.0 lookups for CVSS v3.1 scores, vector strings, CWE weaknesses, and remediation advisories (with curated catalog resilience for rate-limited environments, including `CVE-2024-3094` XZ Utils).
     4. **Hardware MAC OUI Resolution** — Offline IEEE OUI registry + Locally Administered Address (LAA) detection + `api.macvendors.com` fallback.
     5. **Consult Playbook (ChromaDB RAG)** — Persistent semantic vector retrieval of NIST CSF & MITRE ATT&CK-aligned Standard Operating Procedures.

2. **Deep Anomaly Detection & Packet Flow Ingestion:**
   - **Packet & Flow Parsing:** Live ingestion of `.pcap` and `.pcapng` captures via Scapy (`app/services/pcap_extractor.py`), reconstructing bidirectional TCP/UDP flows and extracting 38 numerical NSL-KDD traffic features.
   - **Neural Autoencoder + PCA Pipeline:** `StandardScaler` normalization, 95% variance `PCA` compression, and `(16 -> 8 -> 16)` Autoencoder reconstruction (`TensorFlow/Keras` with automatic `scikit-learn` `MLPRegressor` fallback in `autoencoder.py` and `models/autoencoder_mlp.joblib`).
   - **Dynamic MSE Scoring:** Flows exceeding the reconstruction Mean Squared Error threshold (`DEFAULT_THRESHOLD = 0.042` in the API scanner) are flagged as anomalies with high-risk feature attribution.

3. **Active Defense & Incident Containment:**
   - **Perimeter Firewall Blocking:** `POST /api/v1/containment/block-ip` generates/stages drop rules for `iptables`, `nftables`, `ufw`, and `pfSense`.
   - **Endpoint Host Isolation:** `POST /api/v1/containment/isolate-host` stages interface teardown, `FORWARD` drops, ARP cache purge, and 802.1X Quarantine VLAN (`999`) assignment.
   - **OASIS STIX 2.1 Export:** `POST /api/v1/containment/export-stix` (and client-side TypeScript exporter) builds valid STIX 2.1 JSON bundles (`bundle`, `identity`, `incident`, `indicator`, `vulnerability`, `course-of-action`, `relationship`).

4. **Real-Time Telemetry & Modern SOC UI:**
   - **Streaming Telemetry:** WebSocket (`/ws/telemetry`), Server-Sent Events (`/api/v1/telemetry/stream`), and buffered polling (`/api/v1/telemetry/events`).
   - **Next.js 16 Workbench:** Cyberpunk dark console with spring animations, threat escalation pulses, drag-and-drop PCAP/CSV dropzone, live syntax-highlighted telemetry dock (`ALL`, `INF`, `WRN`, `ERR`), one-click **Run All Tools** pipeline, **AI ENGINE** modal for runtime Gemini/Groq key configuration, and a component showcase at `/design-system`.

---

## Technical Architecture

```
                       +-------------------------------------------+
                       |   Operator Console (Next.js 16 / React 19)|
                       |   https://cybersicker-soc.vercel.app      |
                       |   - Serverless Proxy & Cloud LLM Fallback |
                       +---------------------+---------------------+
                                             |
                                             | HTTPS / WSS / SSE
                                             v
                       +-------------------------------------------+
                       |   FastAPI SOC Engine (api.py :8000)       |
                       +---------------------+---------------------+
                                             |
         +-------------------+---------------+---------------+-------------------+
         |                   |                               |                   |
         v                   v                               v                   v
+-----------------+ +-------------------+           +-----------------+ +-----------------+
| LLM Orchestrator| | Live Threat Intel |           | ML Anomaly Core | | ChromaDB RAG    |
| - Ollama        | | - VirusTotal v3   |           | - Scapy PCAP    | | - NIST CSF /    |
| - Gemini 2.5    | | - NIST NVD 2.0    |           | - Scaler + PCA  | |   MITRE ATT&CK  |
| - Groq Llama3.3 | | - IEEE OUI Lookup |           | - Autoencoder   | | - SOP Playbooks |
+-----------------+ +-------------------+           +-----------------+ +-----------------+
         |                   |                               |                   |
         +-------------------+---------------+---------------+-------------------+
                                             |
                                             v
                       +-------------------------------------------+
                       |   Active Defense & Containment Engine     |
                       |   - Host Isolation (/isolate-host)        |
                       |   - Firewall Rules (/block-ip)            |
                       |   - OASIS STIX 2.1 Bundler (/export-stix) |
                       +-------------------------------------------+
```

---

## Directory Structure

```
Cybersicker/
├── api.py                           # Primary FastAPI SOC backend entrypoint (v2.5.0)
├── app.py                           # Legacy Streamlit SOC dashboard (port 8501)
├── agent.py                         # Interactive CLI agent runner (Ollama / Gemini)
├── autoencoder.py                   # Keras / scikit-learn MLP Autoencoder + PCA trainer & scanner
├── tools.py                         # Unified LangChain @tool definitions
├── KDDTrain+.txt                    # NSL-KDD baseline reference dataset
├── requirements.txt                 # Python runtime dependencies
├── pyproject.toml                   # Project metadata & pytest configuration
├── Makefile                         # Common install, test, run, and Docker targets
├── Dockerfile                       # Python 3.11 container image
├── docker-compose.yml               # Multi-container setup (FastAPI :8000 + Streamlit :8501)
├── .env.example                     # Sample environment variables
├── SECURITY.md                      # Security architecture & audit notes
│
├── models/
│   ├── autoencoder_mlp.joblib       # Persisted scikit-learn MLP Autoencoder weights
│   ├── pca.joblib                   # Persisted PCA (0.95 variance) transformer
│   ├── scaler.joblib                # Persisted StandardScaler pipeline
│   └── metadata.json                # Model metadata
│
├── data/
│   └── chroma_db/                   # Persistent ChromaDB vector store
│
├── app/
│   ├── routers/
│   │   ├── agent.py                 # /api/chat, /api/tools/parse-entities, /api/tools/playbook-rag
│   │   ├── ingest.py                # /api/v1/scan/traffic (.pcap, .pcapng, .csv, .txt, JSON)
│   │   ├── containment.py           # /api/v1/containment/{block-ip,isolate-host,export-stix}
│   │   └── telemetry.py             # /ws/telemetry, /api/v1/telemetry/stream, /api/v1/telemetry/events
│   ├── services/
│   │   ├── virustotal.py            # Async VirusTotal v3 client
│   │   ├── nvd.py                   # Async NIST NVD 2.0 REST client
│   │   ├── oui.py                   # IEEE MAC OUI resolution service
│   │   ├── playbook_rag.py          # Persistent ChromaDB SOP playbook vector store
│   │   ├── chroma_rag.py            # Legacy ChromaDB RAG helper
│   │   ├── pcap_extractor.py        # Scapy flow reconstruction & NSL-KDD feature extraction
│   │   ├── traffic_scanner.py       # In-memory Autoencoder batch/stream inference service
│   │   └── telemetry.py             # In-memory event ring buffer & async pub/sub broadcaster
│   └── utils/
│       ├── entity_parser.py         # RFC 791 IPv4, CVE, and MAC regex validator
│       └── stix_exporter.js         # STIX 2.1 JSON generator helper
│
├── frontend/
│   ├── app/
│   │   ├── page.tsx                 # Core Next.js 16 SOC Workbench interface
│   │   ├── layout.tsx               # Root layout and theme setup
│   │   ├── globals.css              # Cyberpunk dark theme, motion keyframes & terminal CSS
│   │   ├── design-system/page.tsx   # Reusable cyber UI design system showcase
│   │   ├── health/route.ts          # Frontend health route
│   │   ├── utils/stix_exporter.ts   # TypeScript STIX 2.1 export utilities
│   │   └── api/                     # Next.js serverless routes (chat, tools/*, v1/*, health)
│   ├── components/
│   │   ├── Header.tsx               # Top bar with API status, AI ENGINE config & RESET SESSION
│   │   ├── Sidebar.tsx              # Triage tool arsenal & dropzone host
│   │   ├── SidebarDropzone.tsx      # Drag-and-drop .pcap/.pcapng/.csv ingestion
│   │   ├── ChatFeed.tsx             # Threat feed, verdict badges & containment controls
│   │   ├── TelemetryDock.tsx        # Syntax-highlighted streaming log terminal
│   │   └── cyber/                   # AlertModal, LogPanel, ScanButton primitives
│   └── package.json                 # Next.js 16.1.7, React 19.2.3, Lucide, Tailwind CSS v4
│
└── tests/
    ├── test_autoencoder.py          # ML autoencoder & path validation tests
    ├── test_ollama_engine.py        # Ollama engine tests
    ├── test_prompt_diversity.py     # Adaptive prompt & entity routing tests
    └── test_tools.py                # Security tool unit tests
```

---

## Installation & Setup

### Prerequisites
- **Python** 3.10+ (3.11 recommended)
- **Node.js** 20+ and `npm`
- **Git**
- **Ollama** (optional, for local private LLM inference)

### 1. Clone & Configure Backend

```bash
git clone https://github.com/Vrishinram/Cybersicker.git
cd Cybersicker

# Create and activate a virtual environment
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # Linux / macOS

# Install Python dependencies
pip install -r requirements.txt
```

Copy `.env.example` to `.env` and configure your keys:

```env
# LLM Engine (Default: local Ollama)
LLM_PROVIDER=ollama
OLLAMA_HOST=http://localhost:11434
OLLAMA_MODEL=llama3.2

# Cloud LLM Keys (optional fallback / frontend AI Engine)
GOOGLE_API_KEY=your_gemini_key_here
GROQ_API_KEY=your_groq_gsk_key_here

# Threat Intelligence API Keys (optional)
VT_API_KEY=your_virustotal_api_key_here
NVD_API_KEY=your_nvd_api_key_here
```

### 2. Run Backend Services

```bash
# Start FastAPI SOC backend on port 8000
uvicorn api:app --host 127.0.0.1 --port 8000 --reload
# Or using Makefile:
make run-api
```

Available backend endpoints:
- **Interactive OpenAPI Docs:** `http://127.0.0.1:8000/docs`
- **Health Check:** `http://127.0.0.1:8000/health` (alias `/api/health`)
- **SSE Telemetry Stream:** `http://127.0.0.1:8000/api/v1/telemetry/stream`
- **WebSocket Telemetry:** `ws://127.0.0.1:8000/ws/telemetry`

#### Alternative Interfaces (CLI & Legacy Streamlit)

```bash
# Interactive terminal SOC agent
python agent.py          # or: make run-cli

# Legacy Streamlit dashboard on port 8501
streamlit run app.py
```

### 3. Run Frontend (Next.js 16)

```bash
cd frontend
npm install
npm run dev              # Development server on http://localhost:3000
```

> **Tip:** In the web UI, click **AI ENGINE** in the header to supply a Google Gemini or Groq (`gsk_...`) API key at runtime, or set `BACKEND_URL` (defaults to `http://127.0.0.1:8000`) / `GEMINI_API_KEY` / `GROQ_API_KEY` in `frontend/.env.local` for serverless deployments.

For production builds:

```bash
cd frontend
npm run build
npm run start
```

### 4. Docker Compose Deployment

```bash
docker compose up -d     # Launches cybersicker-api (:8000) & cybersicker-dashboard (:8501)
```

### 5. Running Tests

```bash
pytest tests/ -v         # or: make test
```

---

## API Reference

### 1. Network Traffic Ingestion & Scanning

- **`POST /api/v1/scan/traffic`** — Accepts multipart uploads (`.pcap`, `.pcapng`, `.csv`, `.txt`) or JSON (`raw_csv` / `records` matrix) with an optional `threshold` (default `0.042`). Reconstructs bidirectional flows via Scapy and returns MSE scores, anomaly counts, and top anomalous endpoints.
- **`POST /api/tools/scan`** — Runs Autoencoder inference on `raw_csv`, a `filepath`, or a 250-line sample of `KDDTrain+.txt` by default.

### 2. Autonomous Triage & Intelligence Tools

- **`POST /api/chat`** — Dispatches natural language prompts, extracts/validates IPv4, CVE, and MAC indicators, runs concurrent enrichment + ChromaDB RAG, and synthesizes a response via Ollama, Gemini, or the deterministic IR fallback.
- **`POST /api/tools/ip-check`** — VirusTotal v3 IPv4 reputation lookup.
- **`POST /api/tools/mac-lookup`** — IEEE MAC OUI vendor resolution & LAA detection.
- **`POST /api/tools/cve-lookup`** — NIST NVD REST API 2.0 vulnerability lookup.
- **`POST /api/tools/playbook`** / **`POST /api/tools/playbook-rag`** — Semantic SOP retrieval from ChromaDB.
- **`POST /api/tools/parse-entities`** — Strict RFC 791 IPv4, CVE, and MAC extraction endpoint.
- **`POST /api/tools/full-triage`** (alias **`POST /api/tools/all`**) — Runs Scanner + VirusTotal + NIST NVD + MAC OUI + Playbook RAG concurrently via `asyncio.gather()`.

### 3. Active Defense & Containment

#### `POST /api/v1/containment/block-ip`
Stages perimeter drop rules for `iptables` (default), `nftables`, `ufw`, or `pfsense`.

```json
{
  "ip_address": "185.220.101.43",
  "firewall_type": "iptables",
  "direction": "both",
  "dry_run": false
}
```

**Response:**
```json
{
  "success": true,
  "status": "IP_BLOCKED",
  "target_ip": "185.220.101.43",
  "firewall_type": "iptables",
  "rule_commands": [
    "iptables -I INPUT -s 185.220.101.43 -m comment --comment 'Cybersicker Blue-Team Automated Containment' -j DROP",
    "iptables -I OUTPUT -d 185.220.101.43 -m comment --comment 'Cybersicker Blue-Team Automated Containment' -j DROP"
  ],
  "applied_at": "2026-11-10T14:23:00+00:00",
  "audit_note": "Traffic with 185.220.101.43 blackholed at perimeter boundary."
}
```

#### `POST /api/v1/containment/isolate-host`
Stages host interface shutdown (`ip link set dev <iface> down`), `FORWARD` drops, ARP purge, and optional `ebtables` + Quarantine VLAN (`999`) assignment.

#### `POST /api/v1/containment/export-stix`
Exports a valid OASIS STIX 2.1 JSON bundle containing `identity`, `incident`, `indicator`, `vulnerability`, `course-of-action`, and `relationship` objects.

### 4. Telemetry & Health

- **`WS /ws/telemetry`** — Full-duplex WebSocket telemetry stream.
- **`GET /api/v1/telemetry/stream`** (alias `/api/telemetry/stream`) — Server-Sent Events (SSE) stream.
- **`GET /api/v1/telemetry/events`** (alias `/api/telemetry/events`) — Buffered recent telemetry events (`limit` 1–100).
- **`GET /health`** (alias `/api/health`) — Backend status, active LLM configuration, API key flags, ChromaDB, and Autoencoder readiness.

---

## Standard Operating Procedures (ChromaDB Playbooks)

CYBERSICKER indexes MITRE ATT&CK and NIST CSF-aligned runbooks inside persistent ChromaDB (`app/services/playbook_rag.py`):

| Playbook ID | Title | Threat Category | MITRE ATT&CK |
|---|---|---|---|
| **SOP-001_BOTNET_C2** | IoT Botnet C2 Infection & Perimeter Isolation | Botnet Infection / Command and Control | `T1584`, `T1071` |
| **SOP-003_RANSOMWARE** | Ransomware Outbreak & C2 Encryption Containment | Ransomware / Mass Data Encryption | `T1486`, `T1584` |
| **SOP-004_SYN_FLOOD** | SYN Flood / TCP Denial of Service Mitigation | Denial of Service / Network Saturation | `T1499.001` |
| **SOP-005_ARP_SPOOFING** | ARP Poisoning & Man-In-The-Middle Defense | Network Spoofing / Eavesdropping | `T1557.002` |
| **SOP-006_RCE_SUPPLY_CHAIN** | Web Shell & Remote Code Execution / Supply-Chain Containment | Remote Code Execution / Supply-Chain Backdoor | `T1505.003`, `T1059`, `T1195` |
| **SOP-007_UNAUTHORIZED_IOT** | Rogue / Unauthorized IoT Device Containment | Rogue Hardware / Peripheral Incursion | `T1200`, `T1078` |

---

## Machine Learning Model Specifications

- **Architecture:** Symmetric Bottleneck Autoencoder (`Input -> 16 (ReLU) -> 8 (ReLU) -> 16 (ReLU) -> Output (Linear)`) implemented in TensorFlow/Keras with automatic `scikit-learn` `MLPRegressor` fallback (`models/autoencoder_mlp.joblib`).
- **Preprocessing:** `StandardScaler` (`models/scaler.joblib`) followed by `PCA(n_components=0.95)` (`models/pca.joblib`), with adaptive scaling fallback for arbitrary custom CSV schemas.
- **Training Baseline:** NSL-KDD (`KDDTrain+.txt`).
- **Decision Threshold:** Reconstruction MSE (`DEFAULT_THRESHOLD = 0.042` in `app/services/traffic_scanner.py`; `0.5` default in standalone `autoencoder.py`).

---

## Security & Governance

- Strict RFC 791 IPv4 boundary validation rejects malformed addresses rather than substituting silent defaults.
- Sanitized tool outputs and indirect prompt injection protections in `tools.py`.
- Dry-run simulation support on firewall and host isolation endpoints (`"dry_run": true`).
- Standards-compliant OASIS STIX 2.1 export for SIEM/SOAR ingestion.
- See [SECURITY.md](SECURITY.md) for the full security audit and hardening details.

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
