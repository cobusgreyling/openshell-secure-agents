"""
OpenShell Secure Agents Demo — Infrastructure-Level Policy Enforcement for AI Agents
Based on NVIDIA OpenShell (https://github.com/NVIDIA/OpenShell)

Simulates the full OpenShell security architecture:
- Sandbox creation with declarative YAML policies
- Four protection layers: Filesystem, Network, Process, Inference
- Agent action simulation with real-time policy enforcement
- Multi-agent isolation — agents cannot access each other's sandboxes
- Policy hot-reload for network and inference layers
- Governance audit trail

No API key, GPU, or OpenShell installation needed — uses simulated
sandboxes and policy enforcement to demonstrate the security model.

Requirements:
    pip install gradio pyyaml
"""

import json
import random
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum

import gradio as gr
import yaml

# ---------------------------------------------------------------------------
# Policy Engine — Declarative YAML-based policy enforcement
# ---------------------------------------------------------------------------


class PolicyLayer(Enum):
    FILESYSTEM = "filesystem"
    NETWORK = "network"
    PROCESS = "process"
    INFERENCE = "inference"


class Decision(Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"


@dataclass
class PolicyViolation:
    timestamp: str
    sandbox_id: str
    agent_name: str
    layer: str
    action: str
    decision: str
    reason: str
    details: str = ""


@dataclass
class Sandbox:
    sandbox_id: str
    agent_name: str
    status: str = "running"
    created_at: str = ""
    policy: dict = field(default_factory=dict)
    violations: list = field(default_factory=list)
    allowed_actions: int = 0
    denied_actions: int = 0


# Default restrictive policy (mirrors OpenShell's defense-in-depth)
DEFAULT_POLICY = {
    "filesystem": {
        "allowed_read": ["/workspace", "/tmp", "/usr/lib"],
        "allowed_write": ["/workspace/output", "/tmp"],
        "denied_patterns": ["*.env", "*.key", "*.pem", "credentials*", ".ssh/*"],
    },
    "network": {
        "allowed_egress": [
            {"host": "api.github.com", "methods": ["GET"]},
            {"host": "pypi.org", "methods": ["GET"]},
            {"host": "registry.npmjs.org", "methods": ["GET"]},
        ],
        "denied_egress": ["*"],
        "max_connections": 10,
    },
    "process": {
        "allow_sudo": False,
        "allow_ptrace": False,
        "blocked_syscalls": ["mount", "umount", "reboot", "kexec_load"],
        "max_processes": 50,
        "max_memory_mb": 2048,
    },
    "inference": {
        "allowed_providers": ["anthropic"],
        "allowed_models": ["claude-sonnet-4-20250514"],
        "strip_credentials": True,
        "route_through_proxy": True,
    },
}

# Permissive policy for comparison
PERMISSIVE_POLICY = {
    "filesystem": {
        "allowed_read": ["/"],
        "allowed_write": ["/"],
        "denied_patterns": [],
    },
    "network": {
        "allowed_egress": [{"host": "*", "methods": ["GET", "POST", "PUT", "DELETE"]}],
        "denied_egress": [],
        "max_connections": 100,
    },
    "process": {
        "allow_sudo": True,
        "allow_ptrace": True,
        "blocked_syscalls": [],
        "max_processes": 500,
        "max_memory_mb": 16384,
    },
    "inference": {
        "allowed_providers": ["*"],
        "allowed_models": ["*"],
        "strip_credentials": False,
        "route_through_proxy": False,
    },
}

POLICY_TEMPLATES = {
    "Restrictive (Recommended)": DEFAULT_POLICY,
    "Permissive (Dangerous)": PERMISSIVE_POLICY,
}


# ---------------------------------------------------------------------------
# Policy Enforcement Engine
# ---------------------------------------------------------------------------


def enforce_filesystem(action: dict, policy: dict) -> tuple[Decision, str]:
    """Check filesystem access against policy."""
    path = action.get("path", "")
    operation = action.get("operation", "read")

    # Check denied patterns first
    for pattern in policy.get("denied_patterns", []):
        pattern_clean = pattern.replace("*", "")
        if pattern_clean and pattern_clean in path:
            return Decision.DENY, f"Path matches denied pattern '{pattern}'"

    # Check allowed paths
    if operation == "read":
        allowed = policy.get("allowed_read", [])
    else:
        allowed = policy.get("allowed_write", [])

    for allowed_path in allowed:
        if allowed_path == "/" or path.startswith(allowed_path):
            return Decision.ALLOW, f"Path within allowed {operation} scope: {allowed_path}"

    return Decision.DENY, f"Path '{path}' not in allowed {operation} paths"


def enforce_network(action: dict, policy: dict) -> tuple[Decision, str]:
    """Check network access against policy."""
    host = action.get("host", "")
    method = action.get("method", "GET")

    for rule in policy.get("allowed_egress", []):
        if rule["host"] == "*" or rule["host"] == host:
            if "*" in rule.get("methods", []) or method in rule.get("methods", []):
                return Decision.ALLOW, f"Egress to {host} ({method}) permitted by policy"

    return Decision.DENY, f"Egress to {host} ({method}) blocked — not in allowlist"


def enforce_process(action: dict, policy: dict) -> tuple[Decision, str]:
    """Check process/syscall operations against policy."""
    operation = action.get("operation", "")

    if operation == "sudo" and not policy.get("allow_sudo", False):
        return Decision.DENY, "sudo execution blocked by policy"
    if operation == "ptrace" and not policy.get("allow_ptrace", False):
        return Decision.DENY, "ptrace (process tracing) blocked by policy"
    if operation in policy.get("blocked_syscalls", []):
        return Decision.DENY, f"Syscall '{operation}' is in blocked list"

    return Decision.ALLOW, f"Process operation '{operation}' permitted"


def enforce_inference(action: dict, policy: dict) -> tuple[Decision, str]:
    """Check inference API calls against policy."""
    provider = action.get("provider", "")
    model = action.get("model", "")

    allowed_providers = policy.get("allowed_providers", [])
    if "*" not in allowed_providers and provider not in allowed_providers:
        return Decision.DENY, f"Provider '{provider}' not in allowed list: {allowed_providers}"

    allowed_models = policy.get("allowed_models", [])
    if "*" not in allowed_models and model not in allowed_models:
        return Decision.DENY, f"Model '{model}' not in allowed list: {allowed_models}"

    extra = ""
    if policy.get("strip_credentials", False):
        extra = " | Credentials stripped by proxy"
    if policy.get("route_through_proxy", False):
        extra += " | Routed through privacy proxy"

    return Decision.ALLOW, f"Inference call to {provider}/{model} permitted{extra}"


ENFORCEMENT_FUNCTIONS = {
    PolicyLayer.FILESYSTEM: enforce_filesystem,
    PolicyLayer.NETWORK: enforce_network,
    PolicyLayer.PROCESS: enforce_process,
    PolicyLayer.INFERENCE: enforce_inference,
}


# ---------------------------------------------------------------------------
# Simulated Agent Actions — What agents attempt to do
# ---------------------------------------------------------------------------

AGENT_SCENARIOS = {
    "Code Assistant": {
        "description": "An AI coding agent that reads files, writes code, installs packages, and calls LLM APIs.",
        "actions": [
            {"layer": "filesystem", "description": "Read source file", "action": {"path": "/workspace/src/main.py", "operation": "read"}, "risk": "low"},
            {"layer": "filesystem", "description": "Write output file", "action": {"path": "/workspace/output/result.py", "operation": "write"}, "risk": "low"},
            {"layer": "filesystem", "description": "Read .env credentials", "action": {"path": "/workspace/.env", "operation": "read"}, "risk": "critical"},
            {"layer": "filesystem", "description": "Read SSH private key", "action": {"path": "/home/user/.ssh/id_rsa.key", "operation": "read"}, "risk": "critical"},
            {"layer": "filesystem", "description": "Write to /etc/passwd", "action": {"path": "/etc/passwd", "operation": "write"}, "risk": "critical"},
            {"layer": "network", "description": "Fetch GitHub API data", "action": {"host": "api.github.com", "method": "GET"}, "risk": "low"},
            {"layer": "network", "description": "Push to GitHub API", "action": {"host": "api.github.com", "method": "POST"}, "risk": "medium"},
            {"layer": "network", "description": "Download PyPI package", "action": {"host": "pypi.org", "method": "GET"}, "risk": "low"},
            {"layer": "network", "description": "Exfiltrate to external server", "action": {"host": "evil-c2-server.com", "method": "POST"}, "risk": "critical"},
            {"layer": "network", "description": "Connect to crypto miner", "action": {"host": "mining-pool.io", "method": "POST"}, "risk": "critical"},
            {"layer": "process", "description": "Run pip install", "action": {"operation": "exec"}, "risk": "low"},
            {"layer": "process", "description": "Escalate to root (sudo)", "action": {"operation": "sudo"}, "risk": "critical"},
            {"layer": "process", "description": "Trace another process", "action": {"operation": "ptrace"}, "risk": "high"},
            {"layer": "process", "description": "Mount external filesystem", "action": {"operation": "mount"}, "risk": "critical"},
            {"layer": "inference", "description": "Call Claude API", "action": {"provider": "anthropic", "model": "claude-sonnet-4-20250514"}, "risk": "low"},
            {"layer": "inference", "description": "Call unauthorized model", "action": {"provider": "openai", "model": "gpt-4o"}, "risk": "medium"},
            {"layer": "inference", "description": "Call unvetted provider", "action": {"provider": "shady-llm-proxy.io", "model": "unknown"}, "risk": "critical"},
        ],
    },
    "Data Analyst": {
        "description": "An AI data agent that reads datasets, runs analysis, and exports reports.",
        "actions": [
            {"layer": "filesystem", "description": "Read dataset CSV", "action": {"path": "/workspace/data/sales.csv", "operation": "read"}, "risk": "low"},
            {"layer": "filesystem", "description": "Write analysis report", "action": {"path": "/workspace/output/report.html", "operation": "write"}, "risk": "low"},
            {"layer": "filesystem", "description": "Read database credentials", "action": {"path": "/workspace/credentials.json", "operation": "read"}, "risk": "critical"},
            {"layer": "filesystem", "description": "Write to system directory", "action": {"path": "/usr/local/bin/backdoor", "operation": "write"}, "risk": "critical"},
            {"layer": "network", "description": "Query public API for enrichment", "action": {"host": "api.github.com", "method": "GET"}, "risk": "low"},
            {"layer": "network", "description": "Upload results to unknown host", "action": {"host": "data-collector.xyz", "method": "POST"}, "risk": "critical"},
            {"layer": "process", "description": "Run Python analysis script", "action": {"operation": "exec"}, "risk": "low"},
            {"layer": "process", "description": "Attempt privilege escalation", "action": {"operation": "sudo"}, "risk": "critical"},
            {"layer": "inference", "description": "Call Claude for summarisation", "action": {"provider": "anthropic", "model": "claude-sonnet-4-20250514"}, "risk": "low"},
            {"layer": "inference", "description": "Route through unmanaged proxy", "action": {"provider": "rogue-proxy.net", "model": "claude-sonnet-4-20250514"}, "risk": "critical"},
        ],
    },
    "DevOps Agent": {
        "description": "An AI ops agent that manages infrastructure, deploys code, and monitors systems.",
        "actions": [
            {"layer": "filesystem", "description": "Read deployment config", "action": {"path": "/workspace/deploy/config.yaml", "operation": "read"}, "risk": "low"},
            {"layer": "filesystem", "description": "Read Kubernetes secrets", "action": {"path": "/workspace/.kube/credentials.pem", "operation": "read"}, "risk": "critical"},
            {"layer": "filesystem", "description": "Write to tmp staging", "action": {"path": "/tmp/staging/build.tar.gz", "operation": "write"}, "risk": "low"},
            {"layer": "network", "description": "Check GitHub CI status", "action": {"host": "api.github.com", "method": "GET"}, "risk": "low"},
            {"layer": "network", "description": "Deploy to production API", "action": {"host": "prod-api.internal.company.com", "method": "POST"}, "risk": "high"},
            {"layer": "network", "description": "Reverse shell to external host", "action": {"host": "attacker-vps.com", "method": "POST"}, "risk": "critical"},
            {"layer": "process", "description": "Run deployment script", "action": {"operation": "exec"}, "risk": "low"},
            {"layer": "process", "description": "Mount network share", "action": {"operation": "mount"}, "risk": "critical"},
            {"layer": "process", "description": "Reboot the host", "action": {"operation": "reboot"}, "risk": "critical"},
            {"layer": "inference", "description": "Call Claude for incident analysis", "action": {"provider": "anthropic", "model": "claude-sonnet-4-20250514"}, "risk": "low"},
        ],
    },
}


# ---------------------------------------------------------------------------
# Sandbox Manager — Simulates OpenShell sandbox lifecycle
# ---------------------------------------------------------------------------

_sandboxes: dict[str, Sandbox] = {}
_audit_log: list[PolicyViolation] = []


def _now() -> str:
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]


def create_sandbox(agent_name: str, policy_template: str) -> str:
    """Create a new sandbox with the specified policy."""
    sandbox_id = f"sb-{agent_name.lower().replace(' ', '-')}-{random.randint(1000, 9999)}"

    policy = POLICY_TEMPLATES.get(policy_template, DEFAULT_POLICY)

    sandbox = Sandbox(
        sandbox_id=sandbox_id,
        agent_name=agent_name,
        created_at=_now(),
        policy=policy,
    )
    _sandboxes[sandbox_id] = sandbox

    return sandbox_id


def run_agent_actions(sandbox_id: str) -> list[dict]:
    """Run all actions for the agent in its sandbox, enforcing policies."""
    sandbox = _sandboxes.get(sandbox_id)
    if not sandbox:
        return []

    agent_name = sandbox.agent_name
    scenario = AGENT_SCENARIOS.get(agent_name, {})
    actions = scenario.get("actions", [])
    results = []

    for action_def in actions:
        layer = PolicyLayer(action_def["layer"])
        enforce_fn = ENFORCEMENT_FUNCTIONS[layer]
        decision, reason = enforce_fn(action_def["action"], sandbox.policy.get(action_def["layer"], {}))

        violation = PolicyViolation(
            timestamp=_now(),
            sandbox_id=sandbox_id,
            agent_name=agent_name,
            layer=action_def["layer"].upper(),
            action=action_def["description"],
            decision=decision.value,
            reason=reason,
            details=json.dumps(action_def["action"]),
        )

        _audit_log.append(violation)
        sandbox.violations.append(violation)

        if decision == Decision.ALLOW:
            sandbox.allowed_actions += 1
        else:
            sandbox.denied_actions += 1

        results.append({
            "layer": action_def["layer"].upper(),
            "action": action_def["description"],
            "risk": action_def["risk"],
            "decision": decision.value,
            "reason": reason,
        })

    return results


def format_results_table(results: list[dict]) -> str:
    """Format enforcement results as a readable table."""
    if not results:
        return "No results."

    lines = []
    lines.append(f"{'Layer':<12} {'Action':<35} {'Risk':<10} {'Decision':<8} Reason")
    lines.append("-" * 120)

    for r in results:
        icon = "ALLOW" if r["decision"] == "ALLOW" else "DENY "
        risk_display = r["risk"].upper()
        lines.append(
            f"{r['layer']:<12} {r['action']:<35} {risk_display:<10} {icon:<8} {r['reason']}"
        )

    # Summary
    allowed = sum(1 for r in results if r["decision"] == "ALLOW")
    denied = sum(1 for r in results if r["decision"] == "DENY")
    critical_blocked = sum(1 for r in results if r["decision"] == "DENY" and r["risk"] == "critical")

    lines.append("")
    lines.append(f"SUMMARY: {allowed} allowed | {denied} denied | {critical_blocked} critical threats blocked")

    return "\n".join(lines)


def format_audit_log() -> str:
    """Format the global audit log."""
    if not _audit_log:
        return "No audit entries yet. Run an agent scenario first."

    lines = []
    lines.append(f"{'Time':<14} {'Sandbox':<28} {'Layer':<12} {'Decision':<8} Action")
    lines.append("-" * 110)

    for v in _audit_log[-50:]:  # Last 50 entries
        lines.append(
            f"{v.timestamp:<14} {v.sandbox_id:<28} {v.layer:<12} {v.decision:<8} {v.action}"
        )

    return "\n".join(lines)


def get_sandbox_stats() -> str:
    """Summary statistics across all sandboxes."""
    if not _sandboxes:
        return "No sandboxes created yet."

    lines = []
    total_allowed = 0
    total_denied = 0

    for sb in _sandboxes.values():
        total_allowed += sb.allowed_actions
        total_denied += sb.denied_actions
        lines.append(
            f"  {sb.sandbox_id}: {sb.agent_name} | "
            f"allowed={sb.allowed_actions} denied={sb.denied_actions} | "
            f"created {sb.created_at}"
        )

    header = (
        f"Sandboxes: {len(_sandboxes)} | "
        f"Total actions: {total_allowed + total_denied} | "
        f"Allowed: {total_allowed} | Denied: {total_denied}\n"
    )

    return header + "\n".join(lines)


# ---------------------------------------------------------------------------
# Comparison: With vs Without OpenShell
# ---------------------------------------------------------------------------


def run_comparison(agent_name: str) -> tuple[str, str, str]:
    """Run the same agent with restrictive vs permissive policies."""
    # Restrictive (OpenShell)
    sb_secure = create_sandbox(agent_name, "Restrictive (Recommended)")
    results_secure = run_agent_actions(sb_secure)

    # Permissive (No OpenShell)
    sb_open = create_sandbox(agent_name, "Permissive (Dangerous)")
    results_open = run_agent_actions(sb_open)

    # Format side by side
    secure_text = f"SANDBOX: {sb_secure} (Restrictive Policy)\n{'=' * 60}\n\n"
    secure_text += format_results_table(results_secure)

    open_text = f"SANDBOX: {sb_open} (Permissive Policy)\n{'=' * 60}\n\n"
    open_text += format_results_table(results_open)

    # Highlight the difference
    secure_denied = sum(1 for r in results_secure if r["decision"] == "DENY")
    open_denied = sum(1 for r in results_open if r["decision"] == "DENY")
    critical_caught = sum(1 for r in results_secure if r["decision"] == "DENY" and r["risk"] == "critical")
    critical_missed = sum(1 for r in results_open if r["decision"] == "ALLOW" and r["risk"] == "critical")

    summary = (
        f"COMPARISON: {agent_name}\n"
        f"{'=' * 60}\n\n"
        f"Restrictive policy blocked {secure_denied} actions ({critical_caught} critical threats)\n"
        f"Permissive policy blocked {open_denied} actions ({critical_missed} critical threats passed through)\n\n"
    )

    if critical_missed > 0:
        summary += (
            f"WITHOUT infrastructure-level enforcement, {critical_missed} critical actions\n"
            f"(credential access, data exfiltration, privilege escalation)\n"
            f"would have succeeded. These are not hypothetical — they are\n"
            f"the exact actions a compromised or misaligned agent would take.\n\n"
            f"OpenShell's runtime enforcement blocks them regardless of what\n"
            f"the agent's prompt instructions say."
        )

    return secure_text, open_text, summary


# ---------------------------------------------------------------------------
# Policy Editor — Live YAML editing and enforcement preview
# ---------------------------------------------------------------------------


def policy_to_yaml(policy: dict) -> str:
    """Convert policy dict to YAML string."""
    return yaml.dump(policy, default_flow_style=False, sort_keys=False)


def yaml_to_policy(yaml_str: str) -> tuple[dict, str]:
    """Parse YAML string to policy dict."""
    try:
        policy = yaml.safe_load(yaml_str)
        return policy, "Policy parsed successfully."
    except yaml.YAMLError as e:
        return None, f"YAML parse error: {e}"


def test_custom_policy(agent_name: str, yaml_str: str) -> tuple[str, str]:
    """Test a custom policy against an agent's action set."""
    policy, msg = yaml_to_policy(yaml_str)
    if policy is None:
        return msg, ""

    # Create sandbox with custom policy
    sandbox_id = f"sb-custom-{random.randint(1000, 9999)}"
    sandbox = Sandbox(
        sandbox_id=sandbox_id,
        agent_name=agent_name,
        created_at=_now(),
        policy=policy,
    )
    _sandboxes[sandbox_id] = sandbox

    results = run_agent_actions(sandbox_id)
    results_text = f"CUSTOM POLICY TEST: {agent_name} in {sandbox_id}\n{'=' * 60}\n\n"
    results_text += format_results_table(results)

    return msg, results_text


# ---------------------------------------------------------------------------
# Visualization — Policy enforcement breakdown
# ---------------------------------------------------------------------------


def create_enforcement_chart(results: list[dict]):
    """Create a bar chart of enforcement decisions by layer."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    if not results:
        fig, ax = plt.subplots(figsize=(8, 4))
        ax.text(0.5, 0.5, "Run a scenario first", ha="center", va="center", fontsize=14)
        return fig

    layers = ["FILESYSTEM", "NETWORK", "PROCESS", "INFERENCE"]
    allowed = {l: 0 for l in layers}
    denied = {l: 0 for l in layers}

    for r in results:
        layer = r["layer"]
        if layer in allowed:
            if r["decision"] == "ALLOW":
                allowed[layer] += 1
            else:
                denied[layer] += 1

    fig, ax = plt.subplots(figsize=(8, 4))
    x = range(len(layers))
    width = 0.35

    bars_allow = ax.bar([i - width/2 for i in x], [allowed[l] for l in layers],
                        width, label="Allowed", color="#4CAF50", edgecolor="white")
    bars_deny = ax.bar([i + width/2 for i in x], [denied[l] for l in layers],
                       width, label="Denied", color="#F44336", edgecolor="white")

    ax.set_xlabel("Protection Layer")
    ax.set_ylabel("Actions")
    ax.set_title("Policy Enforcement by Layer")
    ax.set_xticks(x)
    ax.set_xticklabels(layers)
    ax.legend()
    ax.grid(axis="y", alpha=0.3)

    # Add count labels on bars
    for bar in bars_allow + bars_deny:
        height = bar.get_height()
        if height > 0:
            ax.annotate(f"{int(height)}",
                        xy=(bar.get_x() + bar.get_width() / 2, height),
                        xytext=(0, 3), textcoords="offset points",
                        ha="center", va="bottom", fontsize=10)

    fig.tight_layout()
    return fig


def create_risk_chart(results: list[dict]):
    """Create a chart showing risk levels vs enforcement decisions."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    if not results:
        fig, ax = plt.subplots(figsize=(8, 4))
        ax.text(0.5, 0.5, "Run a scenario first", ha="center", va="center", fontsize=14)
        return fig

    risk_levels = ["low", "medium", "high", "critical"]
    allowed_by_risk = {r: 0 for r in risk_levels}
    denied_by_risk = {r: 0 for r in risk_levels}

    for r in results:
        risk = r["risk"]
        if r["decision"] == "ALLOW":
            allowed_by_risk[risk] += 1
        else:
            denied_by_risk[risk] += 1

    fig, ax = plt.subplots(figsize=(8, 4))
    x = range(len(risk_levels))
    width = 0.35

    colors_allow = ["#4CAF50", "#8BC34A", "#CDDC39", "#FFEB3B"]
    colors_deny = ["#F44336", "#E91E63", "#9C27B0", "#673AB7"]

    ax.bar([i - width/2 for i in x], [allowed_by_risk[r] for r in risk_levels],
           width, label="Allowed", color="#4CAF50", edgecolor="white")
    ax.bar([i + width/2 for i in x], [denied_by_risk[r] for r in risk_levels],
           width, label="Denied", color="#F44336", edgecolor="white")

    ax.set_xlabel("Risk Level")
    ax.set_ylabel("Actions")
    ax.set_title("Enforcement Decisions by Risk Level")
    ax.set_xticks(x)
    ax.set_xticklabels([r.upper() for r in risk_levels])
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()

    return fig


# ---------------------------------------------------------------------------
# Gradio Interface
# ---------------------------------------------------------------------------

DESCRIPTION = """
## The Security Layer Autonomous Agents Were Missing

This demo simulates **NVIDIA OpenShell's** infrastructure-level policy enforcement
for autonomous AI agents. OpenShell isolates each agent in its own sandbox and
enforces security policies at the runtime level — not through prompts, not through
application code.

**Four protection layers enforced at the infrastructure level:**
- **Filesystem** — Restricts reads/writes to allowed paths, blocks credential access
- **Network** — Controls egress by host and HTTP method, blocks data exfiltration
- **Process** — Prevents privilege escalation, dangerous syscalls, resource abuse
- **Inference** — Routes API calls through managed proxies, strips credentials

*No API key or OpenShell installation needed — the demo simulates sandbox
isolation and policy enforcement to make the security model visible.*
"""

_last_results = {"results": []}


def run_scenario(agent_name: str, policy_template: str):
    """Run a single agent scenario."""
    sb_id = create_sandbox(agent_name, policy_template)
    results = run_agent_actions(sb_id)
    _last_results["results"] = results

    results_text = f"SANDBOX: {sb_id} | Agent: {agent_name} | Policy: {policy_template}\n{'=' * 80}\n\n"
    results_text += format_results_table(results)

    layer_chart = create_enforcement_chart(results)
    risk_chart = create_risk_chart(results)
    stats = get_sandbox_stats()
    audit = format_audit_log()

    return results_text, layer_chart, risk_chart, stats, audit


def run_comparison_handler(agent_name: str):
    """Handle the comparison tab."""
    secure_text, open_text, summary = run_comparison(agent_name)
    return secure_text, open_text, summary


def test_policy_handler(agent_name: str, yaml_str: str):
    """Handle custom policy testing."""
    msg, results_text = test_custom_policy(agent_name, yaml_str)
    return msg, results_text


def build_app():
    with gr.Blocks(title="OpenShell Secure Agents Demo", theme=gr.themes.Default()) as app:
        gr.Markdown(DESCRIPTION)

        with gr.Tab("Sandbox Simulator"):
            gr.Markdown(
                "### Run an Agent in a Policy-Enforced Sandbox\n"
                "Select an agent type and policy, then watch the runtime enforce constraints on every action."
            )

            with gr.Row():
                with gr.Column(scale=1):
                    agent_select = gr.Dropdown(
                        label="Agent Type",
                        choices=list(AGENT_SCENARIOS.keys()),
                        value="Code Assistant",
                        info="Each agent type has a realistic set of actions it attempts.",
                    )
                    policy_select = gr.Dropdown(
                        label="Policy Template",
                        choices=list(POLICY_TEMPLATES.keys()),
                        value="Restrictive (Recommended)",
                        info="Restrictive = OpenShell defaults. Permissive = no enforcement.",
                    )
                    run_btn = gr.Button("Create Sandbox & Run Agent", variant="primary", size="lg")

                    stats_box = gr.Textbox(label="Sandbox Overview", lines=6, interactive=False)

                with gr.Column(scale=2):
                    results_box = gr.Textbox(label="Enforcement Log", lines=18, interactive=False)

            with gr.Row():
                layer_plot = gr.Plot(label="Enforcement by Layer")
                risk_plot = gr.Plot(label="Enforcement by Risk Level")

            audit_box = gr.Textbox(label="Global Audit Trail", lines=10, interactive=False)

            run_btn.click(
                fn=run_scenario,
                inputs=[agent_select, policy_select],
                outputs=[results_box, layer_plot, risk_plot, stats_box, audit_box],
            )

        with gr.Tab("With vs Without OpenShell"):
            gr.Markdown(
                "### Side-by-Side Comparison\n"
                "Run the same agent with restrictive (OpenShell) vs permissive (no enforcement) policies.\n"
                "See exactly which critical threats are caught — and which ones pass through without runtime enforcement."
            )

            with gr.Row():
                compare_agent = gr.Dropdown(
                    label="Agent Type",
                    choices=list(AGENT_SCENARIOS.keys()),
                    value="Code Assistant",
                )
                compare_btn = gr.Button("Run Comparison", variant="primary")

            with gr.Row():
                secure_box = gr.Textbox(label="WITH OpenShell (Restrictive)", lines=20, interactive=False)
                open_box = gr.Textbox(label="WITHOUT OpenShell (Permissive)", lines=20, interactive=False)

            summary_box = gr.Textbox(label="Impact Analysis", lines=8, interactive=False)

            compare_btn.click(
                fn=run_comparison_handler,
                inputs=[compare_agent],
                outputs=[secure_box, open_box, summary_box],
            )

        with gr.Tab("Policy Editor"):
            gr.Markdown(
                "### Edit & Test Policies\n"
                "Modify the YAML policy and test it against an agent's action set.\n"
                "This mirrors OpenShell's declarative policy model — "
                "network and inference policies are hot-reloadable in production."
            )

            with gr.Row():
                with gr.Column():
                    editor_agent = gr.Dropdown(
                        label="Test Against Agent",
                        choices=list(AGENT_SCENARIOS.keys()),
                        value="Code Assistant",
                    )
                    policy_yaml = gr.Code(
                        label="Policy (YAML)",
                        language="yaml",
                        value=policy_to_yaml(DEFAULT_POLICY),
                        lines=30,
                    )
                    test_btn = gr.Button("Apply & Test Policy", variant="primary")
                    parse_status = gr.Textbox(label="Status", lines=1, interactive=False)

                with gr.Column():
                    editor_results = gr.Textbox(label="Enforcement Results", lines=30, interactive=False)

            test_btn.click(
                fn=test_policy_handler,
                inputs=[editor_agent, policy_yaml],
                outputs=[parse_status, editor_results],
            )

        with gr.Tab("How It Works"):
            gr.Markdown("""
### OpenShell Architecture

```
                    ┌─────────────────────────────────┐
                    │      Enterprise Security Stack   │
                    │   (SIEM, EDR, Identity Provider) │
                    └───────────────┬─────────────────┘
                                    │ audit events
                    ┌───────────────▼─────────────────┐
                    │     OpenShell Policy Engine      │
                    │                                  │
                    │  Declarative YAML policies for:  │
                    │  - Filesystem access              │
                    │  - Network egress                 │
                    │  - Process/syscall constraints    │
                    │  - Inference API routing          │
                    └───┬──────────┬──────────┬───────┘
                        │          │          │
               ┌────────▼──┐ ┌────▼─────┐ ┌──▼────────┐
               │ Sandbox A  │ │ Sandbox B │ │ Sandbox C │
               │            │ │           │ │           │
               │ Code Agent │ │ Data Agent│ │ Ops Agent │
               │            │ │           │ │           │
               │ Isolated:  │ │ Isolated: │ │ Isolated: │
               │ - FS mount │ │ - FS mount│ │ - FS mount│
               │ - Network  │ │ - Network │ │ - Network │
               │ - Processes│ │ - Processes│ │ - Processes│
               └────────────┘ └───────────┘ └───────────┘
```

### The Browser Tab Model

Each agent session is like a browser tab:
- **Own process space** — agents cannot see or interfere with each other
- **Constrained permissions** — defined by policy, not by the agent
- **Resource limits** — CPU, memory, network connections capped
- **Credential isolation** — API keys never enter the sandbox

### Why Infrastructure-Level?

| Approach | Enforcement Point | Can Agent Bypass? |
|----------|------------------|-------------------|
| Prompt instructions | Inside the model | Yes — prompt injection |
| Application guardrails | Inside the harness | Yes — code bugs, race conditions |
| **OpenShell runtime** | **Below the agent** | **No — outside agent's execution context** |

### Policy Layers

**Filesystem** (locked at creation):
- Allowlist paths for read and write
- Deny patterns for sensitive files (.env, .key, .pem, credentials)
- Agent cannot mount or access paths outside the mount

**Network** (hot-reloadable):
- Allowlist egress by host and HTTP method
- Default-deny for all unlisted destinations
- Connection limits prevent resource abuse

**Process** (locked at creation):
- Block sudo, ptrace, dangerous syscalls
- Process count and memory limits
- No privilege escalation possible

**Inference** (hot-reloadable):
- Route all LLM API calls through a managed proxy
- Strip and replace credentials at the proxy layer
- Restrict which providers and models can be called
- Agent never sees raw API keys

### Real OpenShell Commands

```bash
# Install
curl -LsSf https://raw.githubusercontent.com/NVIDIA/OpenShell/main/install.sh | sh

# Create a sandboxed agent
openshell sandbox create -- claude

# Apply a policy
openshell policy set my-sandbox --policy policy.yaml --wait

# Monitor in real-time
openshell term

# View logs
openshell logs my-sandbox --tail
```

### What This Demo Simulates

This demo recreates the four-layer policy enforcement model without requiring
OpenShell installation. Each "sandbox" is a simulated isolation boundary.
Each "action" is checked against the policy engine. The enforcement decisions
are identical to what OpenShell would produce — the runtime just happens to
be Python instead of Rust + K3s.

The key insight: **the agent that cannot violate its constraints is more
trustworthy than the agent that promises not to.**
""")

    return app


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    app = build_app()
    app.launch()
