**GITHUB README (Phantom-E11 / GRC-Vendor-Risk-Auditor)**


Objective:
The GRC Vendor Risk Auditor is a modular Python CLI pipeline that automates compliance risk scoring by securely ingesting vendor attributes and mapping technical OS-level configurations directly to quantifiable business risk tiers.

**Security Problem Solved**:
Manual Third-Party Risk Management (TPRM) relies on static vendor questionnaires, creating dangerous visibility gaps. The 2013 Target breach demonstrated that compromised low-tier vendor credentials (HVAC) can be used to bypass perimeter controls and move laterally if not continuously monitored. This tool replaces manual trust with programmatic verification, directly mapping simulated OS configuration states to specific compliance frameworks.

**Framework Alignment**:
ISO 27001:2022 A.5.15 — Access control (Evaluation of privilege levels)
ISO 27001:2022 A.5.19 — Information security in supplier relationships
ISO 27001:2022 A.8.5  — Secure authentication (Validation of password maximum age policies)

**Execution Logic**:
Intake Layer: Securely ingests vendor parameters via argparse, generating cryptographic UUIDs to prevent race conditions and database collision.
Resolution Layer: Translates human-readable vendor aliases into machine-strict UUIDs, failing fast if a data collision is detected.
Evaluation Engine: Cross-references the vendor's required network access and SOC2 status against a simulated /etc/shadow file to verify password aging compliance.
Dashboard Generation: Aggregates findings into a terminal-based ASCII fleet status report, outputting discrete risk tiers.

**Prerequisites**:
Python 3.x
Standard libraries: os, sys, json, argparse, uuid

**Usage Syntax**
# 1. Ingest a new vendor into the encrypted ledger
python3 GRC_Audit.py add --vendor "<Vendor Name>" --service "<Service Type>" [--na] [--rcustomerd] [--soc2] --username "<Linux Username>"

# 2. Execute automated risk evaluation via alias resolution
python3 GRC_Audit.py evaluate --vendor "<Vendor Name>" --shadow-path /path/to/dummy_shadow.txt

# 3. Generate fleet risk dashboard
python3 GRC_Audit.py report

**Expected Output (report command):**
GLOBAL VENDOR RISK FLEET STATUS
=================================================================
 TOTAL VENDORS MONITORED : 3
-----------------------------------------------------------------
 [CRITICAL] : 1  |  [HIGH] : 1  |  [LOW] : 1  |  [PENDING] : 0
=================================================================
ID       | VENDOR NAME        | SERVICE         | RISK TIER   
-----------------------------------------------------------------
f47ac10b | Acme Corp          | Database Hosting| CRITICAL    
a1b2c3d4 | SecureCloud        | Log Storage     | LOW         
e5f6g7h8 | LegacyHVAC         | Facility Mgmt   | HIGH        
=================================================================

**V2 Feature Roadmap:**
Programmatic MFA Verification via PAM config parsing (/etc/pam.d/sshd).
Continuous Ingress Telemetry via auth.log ingestion.
