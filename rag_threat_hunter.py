# Installation:
# pip install google-genai chromadb

#!/usr/bin/env python3
"""
RAG Threat-Hunting Assistant (MITRE ATT&CK Linux Persistence & PrivEsc)
Author: Elijah Berg
Description: Embeds a curated MITRE ATT&CK Linux knowledge base using
gemini-embedding-001 into an in-memory ChromaDB vector store, retrieves top
matching techniques for File Integrity Monitor (FIM) alerts, and generates
strictly grounded remediation guidance with inline citations.
"""

import os
import chromadb
from google import genai
from google.genai import types

# ---------------------------------------------------------------------------
# 1. BUILT-IN MITRE ATT&CK LINUX KNOWLEDGE BASE (6 Techniques)
# ---------------------------------------------------------------------------
MITRE_KNOWLEDGE_BASE = [
    {
        "id": "T1053.003",
        "name": "Scheduled Task/Job: Cron",
        "paths": "/etc/crontab, /etc/cron.d/*, /var/spool/cron/crontabs/*",
        "description": (
            "Adversaries abuse the cron utility to schedule malicious scripts for recurring "
            "execution at system startup or set intervals, maintaining root or user persistence."
        ),
        "remediation": (
            "Inspect modified cron files, remove unauthorized entries, verify file ownership "
            "(root:root 0644), and audit /var/log/syslog for unexpected CRON executions."
        ),
    },
    {
        "id": "T1543.002",
        "name": "Create or Modify System Process: Systemd Service",
        "paths": "/etc/systemd/system/*.service, /lib/systemd/system/*.service",
        "description": (
            "Attackers create or modify systemd unit files to execute payloads as background "
            "daemons with root privileges whenever the Linux host boots."
        ),
        "remediation": (
            "Run 'systemctl stop <service>' and 'systemctl disable <service>', delete the rogue "
            ".service unit file, execute 'systemctl daemon-reload', and inspect ExecStart binaries."
        ),
    },
    {
        "id": "T1098.004",
        "name": "Account Manipulation: SSH Authorized Keys",
        "paths": "~/.ssh/authorized_keys, /root/.ssh/authorized_keys",
        "description": (
            "Adversaries append their own public SSH key to a victim's authorized_keys file "
            "to establish stealthy, passwordless remote access surviving password resets."
        ),
        "remediation": (
            "Diff authorized_keys against known administrative keys, remove unrecognized public "
            "keys immediately, enforce 0600 permissions, and review /var/log/auth.log."
        ),
    },
    {
        "id": "T1548.003",
        "name": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        "paths": "/etc/sudoers, /etc/sudoers.d/*",
        "description": (
            "Attackers modify sudoers rules (such as adding NOPASSWD: ALL) to allow low-privilege "
            "accounts to escalate to full root execution without entering a password."
        ),
        "remediation": (
            "Validate syntax and remove unauthorized NOPASSWD directives using 'visudo', "
            "audit /etc/sudoers.d/ drop-in files, and rotate compromised user credentials."
        ),
    },
    {
        "id": "T1546.004",
        "name": "Event Triggered Execution: Unix Shell Configuration Modification",
        "paths": "~/.bashrc, ~/.bash_profile, /etc/profile, /etc/bash.bashrc",
        "description": (
            "Malicious commands or reverse shells are injected into shell initialization scripts "
            "so they trigger automatically whenever an administrator opens an interactive terminal."
        ),
        "remediation": (
            "Compare shell profile scripts against clean baseline hashes, strip injected payloads, "
            "and check active child processes spawned by bash/zsh."
        ),
    },
    {
        "id": "T1574.006",
        "name": "Hijack Execution Flow: Dynamic Linker Hijacking (LD_PRELOAD)",
        "paths": "/etc/ld.so.preload, /etc/ld.so.conf.d/*",
        "description": (
            "Adversaries register malicious shared object (.so) libraries in /etc/ld.so.preload "
            "so their code loads into every dynamically linked binary for stealthy rootkit hooking."
        ),
        "remediation": (
            "Inspect /etc/ld.so.preload for unauthorized .so paths, remove malicious entries, "
            "run 'ldconfig', and quarantine the referenced shared library binary."
        ),
    },
]


def get_embedding(client: genai.Client, text: str) -> list[float]:
    """Generates a dense vector embedding using gemini-embedding-001."""
    res = client.models.embed_content(
        model="gemini-embedding-001",
        contents=text,
    )
    return res.embeddings[0].values


def build_vector_store(client: genai.Client):
    """Ingests MITRE ATT&CK techniques into an in-memory ChromaDB collection."""
    chroma_client = chromadb.Client()  # Purely in-memory, zero disk artifacts
    collection = chroma_client.create_collection(name="mitre_linux_attack")

    print("[*] Ingesting MITRE ATT&CK Linux knowledge base into in-memory ChromaDB...")
    for item in MITRE_KNOWLEDGE_BASE:
        doc_text = (
            f"MITRE {item['id']} - {item['name']}. "
            f"Target Paths: {item['paths']}. "
            f"Behavior: {item['description']} "
            f"Remediation: {item['remediation']}"
        )
        vector = get_embedding(client, doc_text)
        collection.add(
            ids=[item["id"]],
            embeddings=[vector],
            documents=[doc_text],
            metadatas=[{"mitre_id": item["id"], "name": item["name"]}],
        )

    print(f"[+] Successfully indexed {len(MITRE_KNOWLEDGE_BASE)} MITRE ATT&CK techniques.\n")
    return collection


def hunt_alert(client: genai.Client, collection, alert_text: str) -> None:
    """Queries ChromaDB for top 2 matches and generates a cited Gemini response."""
    query_vector = get_embedding(client, alert_text)
    results = collection.query(query_embeddings=[query_vector], n_results=2)

    retrieved_docs = results["documents"][0]
    retrieved_ids = results["ids"][0]
    distances = results["distances"][0]

    print(f"[*] Top Retrieved Contexts: {retrieved_ids} (Distances: {[round(d, 3) for d in distances]})")

    context_block = "\n\n".join(retrieved_docs)
    system_instruction = (
        "You are a Senior Threat-Hunting AI Assistant. Answer ONLY using the provided "
        "MITRE ATT&CK context block below. Explain the likely attack vector and step-by-step "
        "Linux remediation commands using inline citations like [MITRE T1543.002]. "
        "CRITICAL RULE: If the retrieved context does not apply to the alert, explicitly state: "
        "'No matching MITRE ATT&CK intelligence was found in the local knowledge base.'"
    )

    response = client.models.generate_content(
        model="gemini-2.5-flash",
        contents=f"RETRIEVED CONTEXT:\n{context_block}\n\nFIM ALERT:\n{alert_text}",
        config=types.GenerateContentConfig(
            system_instruction=system_instruction,
            temperature=0.1,
        ),
    )

    print("\n" + "=" * 65)
    print("GROUNDED THREAT-HUNTING BRIEFING")
    print("=" * 65)
    print(response.text)


if __name__ == "__main__":
    if not os.environ.get("GEMINI_API_KEY"):
        print("[Error] Please set GEMINI_API_KEY environment variable first.")
        exit(1)

    genai_client = genai.Client()
    vector_collection = build_vector_store(genai_client)

    default_alert = "Unauthorized SHA-256 hash change detected in /etc/systemd/system/backup.service"
    print(f"Default FIM Alert: {default_alert}")
    user_input = input("Enter FIM alert to investigate (or press Enter to use default): ").strip()
    target_alert = user_input if user_input else default_alert

    hunt_alert(genai_client, vector_collection, target_alert)
