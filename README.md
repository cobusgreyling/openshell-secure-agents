# OpenShell Secure Agents

![OpenShell Secure Agents](header.jpg)

Blog post and interactive demo exploring NVIDIA OpenShell — the open-source runtime that enforces security policies on autonomous AI agents at the infrastructure level.

## Blog

[openshell_secure_agents_blog.md](openshell_secure_agents_blog.md) — Analysis of OpenShell's architecture: sandbox isolation, the browser tab security model, behaviour/policy separation, NemoClaw reference stack, and what it does and doesn't solve.

Based on: [How Autonomous AI Agents Become Secure by Design With NVIDIA OpenShell](https://blogs.nvidia.com/blog/secure-autonomous-ai-agents-openshell/)

## Demo

Interactive Gradio app simulating OpenShell's four-layer policy enforcement engine.

### Run

```bash
pip install gradio pyyaml
python openshell_secure_agents_demo.py
```

No API key, GPU, or OpenShell installation needed.

### Features

- **Sandbox Simulator** — Create sandboxes with different policies, run agents (Code Assistant, Data Analyst, DevOps Agent), see every action enforced in real-time
- **With vs Without OpenShell** — Side-by-side comparison: restrictive vs permissive policies on the same agent
- **Policy Editor** — Edit YAML policies and test enforcement instantly
- **How It Works** — Architecture diagrams, CLI reference, protection layer details

### Protection Layers Simulated

| Layer | What It Controls | Locked/Hot-Reload |
|-------|-----------------|-------------------|
| Filesystem | Read/write path restrictions, credential file blocking | Locked at creation |
| Network | Egress allowlist by host and HTTP method | Hot-reloadable |
| Process | sudo, ptrace, dangerous syscalls, resource limits | Locked at creation |
| Inference | Provider/model allowlist, credential stripping, proxy routing | Hot-reloadable |
