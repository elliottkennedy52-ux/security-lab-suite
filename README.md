# security-lab-suite

Unified Python `tkinter` desktop control plane and `.desktop` launcher wrapping **10 security engineering & auditing CLI tools** into a single dark-mode GUI workflow with one-click file browsing, live audit execution, and `pytest` verification.

## Integrated Security Tools
1. **Email Auth & Phishing Auditor** (`email-auth-phish-auditor`)
2. **SBOM & Supply-Chain Auditor** (`sbom-supply-chain-auditor`)
3. **Terraform & K8s IaC Auditor** (`iac-misconfig-auditor`)
4. **Vulnerability Triage Engine** (`vuln-triage-engine`)
5. **Entra ID & RBAC Auditor** (`entra-rbac-auditor`)
6. **Web Access Log Auditor** (`web-access-log-auditor`)
7. **SSH Intrusion Log Auditor** (`ssh-log-auditor`)
8. **HTTP Security Header Auditor** (`http-header-auditor`)
9. **DVWA Auto Scanner** (`dvwa-auto-scanner`)
10. **Sentinel KQL Hunting Pack** (`sentinel-kql-hunting-pack`)

## Quick Start
```bash
# Launch the desktop GUI
python3 security_lab_launcher.py

# Run unit tests and linter
python3 -m pytest -v
ruff check .
```

- **Linux EDR & FIM Agent (`linux-edr-agent`):** Process/reverse-shell detection, SHA-256 file integrity monitoring, and quarantine containment.
