# MITRE RAG Threat-Hunting Assistant

A lightweight Retrieval-Augmented Generation (RAG) security CLI built with Python, **ChromaDB**, and **Google Gemini (`gemini-2.5-flash` & `gemini-embedding-001`)** that maps Linux File Integrity Monitor (FIM) alerts to official **MITRE ATT&CK** techniques and generates grounded remediation steps with strict source citations.

---

## Architecture & How It Works

Instead of relying on an LLM's general memory—which can hallucinate inaccurate security guidance—this tool grounds every response in verified threat intelligence:

1. **Knowledge Base Ingestion & Embeddings:** Converts official MITRE ATT&CK Linux persistence and privilege escalation records (such as Cron jobs, Systemd services, SSH `authorized_keys`, and `sudoers` configurations) into dense vector embeddings using `gemini-embedding-001`.
2. **In-Memory Vector Search:** Stores embeddings inside a zero-setup, in-memory **ChromaDB** collection (`chromadb.Client()`), enabling fast semantic retrieval with no external database binaries required.
3. **Alert-to-Technique Retrieval:** Accepts a File Integrity Monitor alert (e.g., an unauthorized SHA-256 hash change in `/etc/systemd/system/`) and retrieves the top matching MITRE ATT&CK records via semantic similarity search.
4. **Citation-Locked Inference:** Passes only the retrieved MITRE records to `gemini-2.5-flash` with a strict system prompt requiring **inline citations** (e.g., `[MITRE T1543.002]`) and prohibiting answers outside the retrieved context.

---

## Tech Stack

- **Language:** Python 3.10+
- **AI SDK & Models:** `google-genai` (`gemini-embedding-001` for embeddings, `gemini-2.5-flash` for grounded synthesis)
- **Vector Database:** `ChromaDB` (In-memory semantic search)
- **Security Framework:** MITRE ATT&CK (Linux Persistence & Privilege Escalation)

---

## Quickstart & Setup

### 1. Clone the Repository
```bash
git clone [https://github.com/hangrydino4-sketch/mitre-rag-threat-hunter.git](https://github.com/hangrydino4-sketch/mitre-rag-threat-hunter.git)
cd mitre-rag-threat-hunter
