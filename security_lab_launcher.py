#!/usr/bin/env python3
"""Clickable Desktop GUI Launcher for Elliott's Security Engineering Labs."""

from __future__ import annotations

import subprocess
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, scrolledtext, ttk

LABS_DIR = Path.home() / "labs"

LABS = [
    ("Linux EDR & FIM Agent", "linux-edr-agent", "edr_agent.py", "--scan-procs"),
    ("IoC Enricher & SOAR Playbook", "ioc-enricher", "ioc_enricher.py", "samples/phishing_alert.log"),
    ("Suricata NIDS PCAP Lab", "suricata-nids-lab", "nids_triage.py", "--simulate"),
    (
        "Email Auth & Phishing Auditor",
        "email-auth-phish-auditor",
        "email_auditor.py",
        "samples",
    ),
    (
        "SBOM & Supply-Chain Auditor",
        "sbom-supply-chain-auditor",
        "sbom_auditor.py",
        "samples",
    ),
    (
        "Terraform & K8s IaC Auditor",
        "iac-misconfig-auditor",
        "iac_auditor.py",
        "samples",
    ),
    ("SCAP Compliance Auditor", "scap-compliance-auditor", "scap_auditor.py", "samples/sample_xccdf_results.xml"),
    ("Vulnerability Triage Engine", "vuln-triage-engine", "triage_engine.py", ""),
    ("Entra ID & RBAC Auditor", "entra-rbac-auditor", "entra_auditor.py", ""),
    ("Web Access Log Auditor", "web-access-log-auditor", "src/auditor.py", ""),
    ("SSH Intrusion Log Auditor", "ssh-log-auditor", "auditor.py", "--demo"),
    (
        "HTTP Security Header Auditor",
        "http-header-auditor",
        "header_audit.py",
        "http://127.0.0.1:4280",
    ),
    ("DVWA Auto Scanner", "dvwa-auto-scanner", "", "--help"),
    ("Splunk SPL Detection Pack", "splunk-spl-detection-pack", "spl_validator.py", "--validate"),
    ("Sentinel KQL Hunting Pack", "sentinel-kql-hunting-pack", "", ""),
]


def find_script(repo_dir: Path, preferred: str) -> Path | None:
    if preferred and (repo_dir / preferred).is_file():
        return repo_dir / preferred
    for pattern in ("*.py", "src/*.py"):
        for candidate in sorted(repo_dir.glob(pattern)):
            if (
                not candidate.name.startswith("test_")
                and candidate.name != "__init__.py"
            ):
                return candidate
    return None


class SecurityLabApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Elliott Kennedy — Security Lab Suite")
        self.geometry("1040x650")
        self.configure(bg="#0f172a")

        header = tk.Label(
            self,
            text="Security Engineering Lab Launcher",
            font=("Sans", 15, "bold"),
            fg="#38bdf8",
            bg="#0f172a",
            pady=10,
        )
        header.pack(fill="x")

        main_frame = tk.Frame(self, bg="#0f172a")
        main_frame.pack(fill="both", expand=True, padx=12, pady=6)

        left = tk.Frame(main_frame, bg="#1e293b", width=270)
        left.pack(side="left", fill="y", padx=(0, 10))

        tk.Label(
            left,
            text="Select Security Tool",
            font=("Sans", 11, "bold"),
            fg="#f8fafc",
            bg="#1e293b",
            pady=8,
        ).pack(fill="x")

        canvas = tk.Canvas(left, bg="#1e293b", highlightthickness=0, width=250)
        scrollbar = ttk.Scrollbar(left, orient="vertical", command=canvas.yview)
        list_frame = tk.Frame(canvas, bg="#1e293b")
        list_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all")),
        )
        win_id = canvas.create_window((0, 0), window=list_frame, anchor="nw")
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(win_id, width=e.width))
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        def _on_mousewheel(event: tk.Event) -> None:
            if getattr(event, "num", None) == 4 or getattr(event, "delta", 0) > 0:
                canvas.yview_scroll(-1, "units")
            elif getattr(event, "num", None) == 5 or getattr(event, "delta", 0) < 0:
                canvas.yview_scroll(1, "units")

        for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            canvas.bind(seq, _on_mousewheel)
            list_frame.bind(seq, _on_mousewheel)

        self.selected_lab = tk.IntVar(value=0)
        for idx, (label, _, _, _) in enumerate(LABS):
            rb = tk.Radiobutton(
                list_frame,
                text=label,
                variable=self.selected_lab,
                value=idx,
                command=self.on_select_lab,
                indicatoron=False,
                selectcolor="#0284c7",
                bg="#1e293b",
                fg="#e2e8f0",
                activebackground="#334155",
                activeforeground="#ffffff",
                anchor="w",
                padx=10,
                pady=6,
                relief="flat",
            )
            rb.pack(fill="x", padx=6, pady=2)
            for seq in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
                rb.bind(seq, _on_mousewheel)

        right = tk.Frame(main_frame, bg="#0f172a")
        right.pack(side="right", fill="both", expand=True)

        ctrl = tk.Frame(right, bg="#0f172a")
        ctrl.pack(fill="x", pady=(0, 8))

        tk.Label(ctrl, text="Target / Args:", fg="#cbd5e1", bg="#0f172a").pack(
            side="left"
        )
        self.arg_var = tk.StringVar()
        self.arg_entry = ttk.Entry(ctrl, textvariable=self.arg_var, width=28)
        self.arg_entry.pack(side="left", padx=6, fill="x", expand=True)

        ttk.Button(ctrl, text="Browse File...", command=self.pick_file).pack(
            side="left", padx=3
        )
        ttk.Button(ctrl, text="Run Audit", command=self.run_selected).pack(
            side="left", padx=3
        )
        ttk.Button(ctrl, text="Run Pytest", command=self.run_tests).pack(
            side="left", padx=3
        )

        self.output = scrolledtext.ScrolledText(
            right,
            bg="#020617",
            fg="#22c55e",
            insertbackground="#ffffff",
            font=("Monospace", 10),
            wrap="word",
        )
        self.output.pack(fill="both", expand=True)
        self.on_select_lab()

    def on_select_lab(self) -> None:
        _, folder, _, default_arg = LABS[self.selected_lab.get()]
        repo_dir = LABS_DIR / folder
        if (
            not default_arg
            and folder not in {"vuln-triage-engine", "entra-rbac-auditor"}
            and (repo_dir / "samples").is_dir()
        ):
            default_arg = "samples"
        self.arg_var.set(default_arg)

    def pick_file(self) -> None:
        _, folder, _, _ = LABS[self.selected_lab.get()]
        chosen = filedialog.askopenfilename(initialdir=str(LABS_DIR / folder))
        if chosen:
            self.arg_var.set(chosen)

    def execute_cmd(self, cmd: list[str], cwd: Path) -> None:
        self.output.delete("1.0", tk.END)
        self.output.insert(tk.END, f"$ {' '.join(cmd)}\n{'=' * 65}\n\n")
        self.update()
        res = subprocess.run(
            cmd, check=False, cwd=str(cwd), capture_output=True, text=True
        )
        if res.stdout:
            self.output.insert(tk.END, res.stdout)
        if res.stderr:
            self.output.insert(tk.END, f"\n[STDERR]\n{res.stderr}")

    def run_selected(self) -> None:
        label, folder, preferred, _ = LABS[self.selected_lab.get()]
        repo_dir = LABS_DIR / folder
        if folder == "sentinel-kql-hunting-pack":
            kql_files = sorted(repo_dir.rglob("*.kql")) + sorted(repo_dir.rglob("*.md"))
            self.output.delete("1.0", tk.END)
            self.output.insert(
                tk.END, f"{label} Files:\n\n" + "\n".join(str(p) for p in kql_files)
            )
            return

        script = find_script(repo_dir, preferred)
        if not script:
            self.output.delete("1.0", tk.END)
            self.output.insert(tk.END, f"No Python entrypoint found in {repo_dir}")
            return

        args = self.arg_var.get().strip().split() if self.arg_var.get().strip() else []
        self.execute_cmd(["python3", str(script), *args], repo_dir)

    def run_tests(self) -> None:
        _, folder, _, _ = LABS[self.selected_lab.get()]
        self.execute_cmd(["python3", "-m", "pytest", "-v"], LABS_DIR / folder)


if __name__ == "__main__":
    SecurityLabApp().mainloop()
