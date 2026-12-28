<div align="center">

<a href="https://tcpcat.io"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/hero-dark.svg">
  <img src="docs/assets/readme/hero-light.svg" width="100%" alt="tcpcat: know what your servers expose. See what is reachable, decide what should be, prove it is fixed.">
</picture></a>

<p>
<a href="https://github.com/NycolazSec/tcpcat/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/NycolazSec/tcpcat/ci.yml?branch=main&style=flat-square&label=CI&labelColor=0b1424"></a>
<a href="https://scorecard.dev/viewer/?uri=github.com/NycolazSec/tcpcat"><img alt="OpenSSF Scorecard" src="https://img.shields.io/ossf-scorecard/github.com/NycolazSec/tcpcat?style=flat-square&label=OpenSSF%20Scorecard&labelColor=0b1424"></a>
<a href="https://www.bestpractices.dev/projects/14561"><img alt="OpenSSF Best Practices" src="https://img.shields.io/cii/level/14561?style=flat-square&label=OpenSSF%20Best%20Practices&labelColor=0b1424"></a>
<a href="https://pkg.go.dev/github.com/NycolazSec/tcpcat"><img alt="Go Reference" src="https://img.shields.io/badge/go.dev-reference-1f4fd1?style=flat-square&logo=go&logoColor=white&labelColor=0b1424"></a>
<a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-1f4fd1?style=flat-square&labelColor=0b1424"></a>
<br>
<a href="https://github.com/NycolazSec/tcpcat/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/NycolazSec/tcpcat?style=flat-square&label=release&color=1f4fd1&labelColor=0b1424"></a>
<a href="https://github.com/NycolazSec/homebrew-tap"><img alt="Homebrew" src="https://img.shields.io/badge/brew-nycolazsec%2Ftap-1f4fd1?style=flat-square&logo=homebrew&logoColor=white&labelColor=0b1424"></a>
<a href="https://github.com/NycolazSec/tcpcat/pkgs/container/tcpcat"><img alt="Container image" src="https://img.shields.io/badge/ghcr.io-nycolazsec%2Ftcpcat-1f4fd1?style=flat-square&logo=docker&logoColor=white&labelColor=0b1424"></a>
<a href="https://blackarch.org/scanner.html"><img alt="BlackArch" src="https://img.shields.io/badge/BlackArch-packaged-1f4fd1?style=flat-square&logo=archlinux&logoColor=white&labelColor=0b1424"></a>
<a href="#from-an-ai-assistant-tcpcat-as-an-mcp-server-tcpcat-mcp"><img alt="Official MCP Registry" src="https://img.shields.io/badge/MCP%20Registry-listed-1f4fd1?style=flat-square&labelColor=0b1424"></a>
<a href="https://glama.ai/mcp/servers/NycolazSec/tcpcat"><img alt="Glama" src="https://img.shields.io/badge/Glama-listed-1f4fd1?style=flat-square&labelColor=0b1424"></a>
<br>
<a href="https://github.com/NycolazSec/tcpcat/labels/good%20first%20issue"><img alt="Good first issues" src="https://img.shields.io/github/issues/NycolazSec/tcpcat/good%20first%20issue?style=flat-square&label=good%20first%20issues&color=1f4fd1&labelColor=0b1424"></a>
<a href="https://github.com/NycolazSec/tcpcat/graphs/contributors"><img alt="Contributors" src="https://img.shields.io/github/contributors/NycolazSec/tcpcat?style=flat-square&color=1f4fd1&labelColor=0b1424"></a>
<a href="https://github.com/NycolazSec/tcpcat-scripts"><img alt="WASM dissector hub" src="https://img.shields.io/badge/WASM%20dissectors-hub-1f4fd1?style=flat-square&logo=webassembly&logoColor=white&labelColor=0b1424"></a>
<a href="https://discord.gg/syn"><img alt="Discord" src="https://img.shields.io/badge/Discord-join-5865F2?style=flat-square&logo=discord&logoColor=white&labelColor=0b1424"></a>
<a href="https://hub.xerj.org/contributors/NycolazSec"><img alt="XERJ Corpus Hub contributor" src="https://hub.xerj.org/contributors/NycolazSec/badge.svg"></a>
</p>

<p><a href="#quick-start"><b>Quick start</b></a> · <a href="#features"><b>Features</b></a> · <a href="#how-tcpcat-compares"><b>How it compares</b></a> · <a href="#plain-language-verdicts-with-tcpcats-ai---ai"><b>tcpcat's AI</b></a> · <a href="#from-an-ai-assistant-tcpcat-as-an-mcp-server-tcpcat-mcp"><b>MCP server</b></a> · <a href="#cli-reference"><b>CLI reference</b></a> · <a href="#contributing"><b>Contributing</b></a></p>

</div>

**tcpcat looks at your servers from the outside, the way an attacker would. It
tells you which open ports and services are dangerous, and it proves when they
are fixed.** It is one open-source binary, for the hosts and networks you are
responsible for. Try it on your own machine, without root:

```bash
brew install nycolazsec/tap/tcpcat     # or: go install github.com/NycolazSec/tcpcat/cmd/tcpcat@latest
tcpcat -sT -sV --ai localhost
```

<div align="center">

![tcpcat scanning scanme.nmap.org with --ai-deep: open ports, versions, weak crypto and CVEs, then its AI tells how the scan went, what the machine is, and the fixes in order](docs/demo.gif)

</div>

<!-- Regenerate this demo with: vhs docs/demo.tape  (see docs/demo.tape) -->

> [!TIP]
> **Want to help?** Teach tcpcat's AI a service you run (Jellyfin, Home
> Assistant, Proxmox, a game server…) in about ten minutes, or
> [translate it into your language](https://github.com/NycolazSec/tcpcat/issues/96):
> each is one YAML file, written from the browser, without Go.
> [Vint](https://github.com/NycolazSec/vint), tcpcat's assistant, needs help too
> ([try it in your browser](https://nycolazsec.github.io/vint/), nothing to install):
> [explain an error message](https://github.com/NycolazSec/vint/labels/error%20message) (one JSON file), or
> [answer a networking question](https://github.com/NycolazSec/vint/blob/main/qa/QUESTIONS.md) in your own words.
> Pick one of the [good first issues](https://github.com/NycolazSec/tcpcat/labels/good%20first%20issue).

### Why scan your own servers?

Docker, Kubernetes, a cloud security group or a package installed in a hurry
can open a port without telling you. Your configuration says what *should* be
reachable; only a look from the outside says what *is*. tcpcat takes that look,
then tells you what to do about it.

Only wondering about one port? [181 services, port by
port](https://nycolazsec.github.io/vint/ports/): may it be open to the internet,
why, and the command that limits it. The pages come from the
service dictionaries of tcpcat and Vint.

### What it does, in three steps

<table>
<tr>
<td width="33%" valign="top">
<img src="docs/assets/readme/icon-see.svg" width="44" height="44" alt=""><br>
<b>1. See</b><br>
The open ports, the service and version behind each one, and the vulnerabilities that really apply to it. For Debian and Ubuntu packages, they are checked against the distribution's own patches, not just the version number.<br><br>
<code>tcpcat -sV --exploit-intel &lt;host&gt;</code>
</td>
<td width="33%" valign="top">
<img src="docs/assets/readme/icon-decide.svg" width="44" height="44" alt=""><br>
<b>2. Decide</b><br>
You write down what should be reachable, and from where, in a short YAML file. tcpcat checks reality against it and fails your CI on the first gap.<br><br>
<code>tcpcat policy check exposure.yaml</code>
</td>
<td width="33%" valign="top">
<img src="docs/assets/readme/icon-prove.svg" width="44" height="44" alt=""><br>
<b>3. Prove</b><br>
A signed record of every finding, a replay that confirms each fix, and an alert when a new port or CVE appears.<br><br>
<code>--evidence</code> <code>tcpcat replay</code>
</td>
</tr>
</table>

**Who it is for:** system administrators, DevOps and hosting teams, and small
companies without a security team. Penetration testers can use it too, with
written authorization.

## Features

<table>
<tr>
<td width="33%" valign="top">
<img src="docs/assets/readme/icon-engine.svg" width="44" height="44" alt=""><br>
<b>A complete scanner</b><br>
SYN, connect and UDP scans, service, version and OS detection, and an eBPF/AF_XDP engine for large ranges on Linux.<br><br>
<code>-sS</code> <code>-sU</code> <code>-sV</code> <code>--ebpf</code>
</td>
<td width="33%" valign="top">
<img src="docs/assets/readme/icon-ai.svg" width="44" height="44" alt=""><br>
<b>An AI that explains</b><br>
For each open port: what it is, why it matters, how to close it. It runs on your machine, with no cloud call, in English, French, Spanish, Bengali and Japanese.<br><br>
<code>--ai</code> <code>--ai-deep</code>
</td>
<td width="33%" valign="top">
<img src="docs/assets/readme/icon-vulns.svg" width="44" height="44" alt=""><br>
<b>Vulnerabilities that apply</b><br>
CVEs from OSV and Vulners, checked against Debian and Ubuntu patches, with CISA KEV and EPSS to show what is exploited for real.<br><br>
<code>--exploit-intel</code>
</td>
</tr>
<tr>
<td width="33%" valign="top">
<img src="docs/assets/readme/icon-alerts.svg" width="44" height="44" alt=""><br>
<b>Alerts on change</b><br>
Scheduled runs compare with the previous one and alert you when a new port or CVE appears.<br><br>
<code>--baseline</code> <code>--notify-webhook</code>
</td>
<td width="33%" valign="top">
<img src="docs/assets/readme/icon-mcp.svg" width="44" height="44" alt=""><br>
<b>For AI assistants</b><br>
Claude Code, Cursor or any MCP client can scan the hosts you allow, and nothing else. Listed in the official MCP Registry.<br><br>
<code>tcpcat mcp --allow &lt;hosts&gt;</code>
</td>
<td width="33%" valign="top">
<img src="docs/assets/readme/icon-aistack.svg" width="44" height="44" alt=""><br>
<b>Self-hosted AI checks</b><br>
Finds the Ollama, Open WebUI, ComfyUI, vLLM and MCP servers that anyone can use, and says how to close them.<br><br>
<code>--profile ai</code>
</td>
</tr>
</table>

The full list is under [Core Capabilities](#core-capabilities).

## Quick start

```bash
# Install (Go 1.26+)
go install github.com/NycolazSec/tcpcat/cmd/tcpcat@latest

# 1. See: what does this host expose, and is any of it dangerous?
tcpcat -sT -sV --ai localhost            # your own machine, no root needed
sudo tcpcat -sV -p 22,80,443 203.0.113.10   # a server of yours (SYN scan)
```

> [!TIP]
> No server at hand yet? Download the sample report once: both tcpcat
> commands below then work offline, without scanning anything.
>
> ```bash
> curl -sLO https://raw.githubusercontent.com/NycolazSec/tcpcat/main/examples/sample-report.json
> tcpcat ai explain sample-report.json
> tcpcat ai identify "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13" --port 22
> ```

Prefer a package, a container, or a prebuilt binary?

```bash
# macOS / Linux (Homebrew)
brew install nycolazsec/tap/tcpcat

# BlackArch Linux
sudo pacman -S tcpcat

# Container (raw sockets need the extra capabilities)
docker run --rm --cap-add=NET_RAW --cap-add=NET_ADMIN \
  ghcr.io/nycolazsec/tcpcat:latest -sV -p 22,80,443 scanme.nmap.org
```

Binaries and packages are on the
[releases page](https://github.com/NycolazSec/tcpcat/releases); other channels
(AUR, BlackArch, Kali) are tracked in
[docs/DISTRIBUTION.md](docs/DISTRIBUTION.md). To build from source, see
[Installation](#installation--prerequisites).

```text
[*] Target loaded: scanme.nmap.org (1 IP(s) resolved)
[*] Running Host Discovery...
    ├─ [UP] 45.33.32.156
[*] Ports loaded: 3 port(s) targeted
────────────────────────────────────────────────────────────────────────────
[+] 45.33.32.156:22    ─ OPEN  (time=151.73ms | reason=SYN-ACK Received)
[+] 45.33.32.156:80    ─ OPEN  (time=150.57ms | reason=SYN-ACK Received)
[~] 45.33.32.156 ─ Not shown: 1 closed port(s)
────────────────────────────────────────────────────────────────────────────
[*] Running Service & Version Detection...
[v] 45.33.32.156:22    ─ SERVICE: openssh 6.6.1p1 (OS: ubuntu)
[v] 45.33.32.156:80    ─ SERVICE: apache 2.4.7 (OS: ubuntu)
    [!] http: missing security header: Content-Security-Policy
    [!] http: missing security header: X-Frame-Options
────────────────────────────────────────────────────────────────────────────
[*] Running Vulnerability Lookup (Source: OSV API)...
[!] 45.33.32.156:22    - 56 vulnerabilities found for openssh 6.6.1p1
    |_ CVE-2023-38408 (CVSS: 9.8) - insufficiently trustworthy search path in ssh-agent PKCS#11...
    |_ CVE-2020-15778 (CVSS: 7.8) - command injection in scp.c toremote function...
    ... (trimmed)
```

Add `-j report.json` for a full JSON report, `--sarif report.sarif` for
SARIF 2.1.0 output, or `-oH report.html` for a report you can send to someone.

Then turn what you saw into a rule, and keep proof of it:

```bash
# 2. Decide: what should the internet be able to reach?
cat > exposure.yaml <<'EOF'
version: 1
name: public exposure of web-01
zones:
  web: [203.0.113.10]
rules:
  - name: only SSH and the website are public
    from: internet
    to: web
    ports: top-1000                    # the most used ports, databases included
    allow: [22/tcp, 80/tcp, 443/tcp]   # anything else reachable is a violation
    require: [443]                     # must stay reachable
EOF
tcpcat policy check exposure.yaml --from internet   # exits 1 on any gap, so it can gate CI

# 3. Prove: record what was open, then check it again after the fix
sudo tcpcat -sV -p 22,80,443 --evidence audit.json 203.0.113.10
tcpcat replay audit.json                            # FIXED or STILL OPEN for each finding
```

Each step has its own section below:
[segmentation testing as code](#segmentation-testing-as-code),
[verifiable evidence](#verifiable-evidence-and-fix-verification---evidence-tcpcat-replay),
[continuous monitoring](#continuous-monitoring-with-alerts) and
[who is behind each open port](#explaining-exposure-who-is-behind-each-open-port-tcpcat-inventory--tcpcat-explain).

> Only scan hosts and networks you own or have explicit written permission to
> test. `scanme.nmap.org` is a public host Nmap provides for scan testing. See
> the [Legal & Ethical Notice](#legal--ethical-notice).

More recipes — eBPF high-throughput scans, OT/ICS, scope files, WASM detection
scripts, AWS discovery — are in [examples/](examples/).

---

## Overview

**tcpcat** checks what the servers and networks you are responsible for expose. Under the hood it is a complete network scanner written in Go: SYN, connect and UDP scans, service, version and OS detection, and an eBPF/AF_XDP engine. The scan is only the first step, though. tcpcat also ties each open port to the program behind it, checks it against the exposure you declared, and keeps signed evidence that you can replay after a fix.

### Project Status

tcpcat is **free and open-source software under the AGPL-3.0**, maintained by Nicolas Blondelle (NycolazSec) and its contributors. It does not provide a hosted scanning service, paid support, managed assessments, or customer accounts. The project is intended for learning, network administration, and authorized security testing.

### Core Capabilities

**1. See: what is reachable**
- Port scanning: TCP SYN, connect, ACK, Window, FIN, NULL and Xmas, UDP and ICMP, plus host discovery
- Service, version and operating-system detection
- Vulnerability correlation (OSV, Vulners, offline database). Debian and Ubuntu packages are checked against the distribution's own fixes, and `--exploit-intel` adds CISA KEV and EPSS to show what is exploited for real
- The program behind each port: process, systemd unit, Docker container or Kubernetes pod (`tcpcat inventory` + `tcpcat explain`)
- Asynchronous DNS/mDNS/NetBIOS service discovery
- The self-hosted AI stack: Ollama, Open WebUI, ComfyUI, vLLM, llama.cpp, LiteLLM, the vector databases (Qdrant, Chroma, Weaviate, Milvus), MCP servers and A2A agents, with what their answers prove (`--profile ai`)
- From an AI assistant: `tcpcat mcp` lets Claude, Cursor or any MCP client scan the hosts you authorize and explain what they expose

**2. Decide: what should be reachable**
- Exposure and segmentation rules in YAML, checked from each vantage point (`tcpcat policy check`), with exit codes and SARIF for CI
- Fixes to review: the nftables rule, systemd drop-in or NetworkPolicy that closes an exposure (`--remediate`). tcpcat applies nothing itself

**3. Prove: that it is fixed, and stays fixed**
- Evidence bundles signed with Ed25519, and `tcpcat replay` to confirm each fix
- Scheduled runs that compare with the previous one (`--baseline`) and alert on change (`--notify-webhook`)
- JSON, SARIF and HTML reports

**Under the hood**
- eBPF/AF_XDP engine for high-throughput scans on Linux
- WebAssembly (WASM) detection engine with sandboxed execution
- Custom protocol dissectors in TinyGo, Rust, C, or Zig: a dissector can only
  talk to the port being scanned, through one host function. Start from the
  30-line template in [examples/wasm-dissector](examples/wasm-dissector)
  ([SDK and ABI](docs/WASM_SDK.md))

**Deprecated: IDS/IPS visibility testing.** The packet-variation, fragmentation
and decoy options do not help you check your own exposure. They still work, print
a warning, and will be removed in 2.0. See [docs/IDS_VISIBILITY.md](docs/IDS_VISIBILITY.md).

---

## How tcpcat compares

Where tcpcat fits next to the tools people already reach for. This is meant to
be honest about where the others are strong, not a scoreboard.

| | tcpcat | Nmap | RustScan | naabu | Masscan |
|---|:---:|:---:|:---:|:---:|:---:|
| TCP SYN / connect scan | ✅ | ✅ | ✅ | ✅ | ✅ (SYN) |
| Kernel-bypass data path | ✅ eBPF/AF_XDP | ❌ | ❌ | ❌ | ✅ PF_RING |
| Service + version detection | ✅ | ✅ | ↪ via Nmap | ❌ | ❌ |
| OS detection | ✅ | ✅ | ❌ | ❌ | ❌ |
| CVE correlation built in | ✅ OSV/Vulners/offline | ↪ vulners NSE | ❌ | ❌ | ❌ |
| Custom detection scripts | ✅ **sandboxed WASM** | ✅ Lua (NSE) | ❌ | ❌ | ❌ |
| SARIF output (CI/DevSecOps) | ✅ | ❌ | ❌ | ❌ | ❌ |
| Exposure rules checked from each vantage | ✅ `policy check` | ❌ | ❌ | ❌ | ❌ |
| Program/container/pod behind each port | ✅ `inventory` + `explain` | ❌ | ❌ | ❌ | ❌ |
| Signed evidence + replay after a fix | ✅ `--evidence` + `replay` | ❌ | ❌ | ❌ | ❌ |
| Signed releases + SBOM | ✅ cosign + CycloneDX | — | — | — | — |
| License | AGPL-3.0 | NPSL | GPL/MIT | MIT | AGPL-3.0 |

**On speed:** masscan and ZMap remain the reference for internet-wide
blasting; Nmap is superbly tuned for a single network. tcpcat's goal isn't to
beat them at raw packets-per-second — it's to pair a kernel-bypass engine with
real detection and reporting. In the [reproducible lab](benchmarks/README.md),
on a laptop's virtual interface the eBPF engine is within ~1.1× of Nmap while
using a fraction of the CPU of a raw-socket SYN scan; its advantage grows on a
real NIC in native/zero-copy mode. **We publish only numbers you can reproduce
with one command** — see [benchmarks/](benchmarks/).

**What's genuinely unique** is what comes after the scan: checking exposure
against rules you wrote, from several vantage points; naming the program,
container or pod behind each port; and keeping signed evidence that you can
replay to prove a fix. Detection logic can also be written in **sandboxed
WebAssembly** (Rust/Zig/TinyGo/C) that can only talk to the port being scanned.
See [docs/WASM_SDK.md](docs/WASM_SDK.md).

---

## Architecture

### Kernel-Space Operations (eBPF/AF_XDP)
With `--ebpf`, an XDP hook redirects replies into AF_XDP sockets, which skips most of the per-packet kernel work. The gain needs a network card with zero-copy support; in copy mode (virtual interfaces) tcpcat uses its raw-socket engine instead, which is as fast there. See [Performance](#performance).

### Detection Integration
Real-time CVE correlation across multiple intelligence feeds (Vulners API, Google OSV, offline database).

---

## Installation & Prerequisites

**Requirements:**
- Go 1.26+
- Linux kernel 5.8+ (for eBPF/XDP, optional but recommended)
- CAP_SYS_ADMIN or root (for raw socket operations)
- gcc/clang (for eBPF compilation, optional)

**Install with Go (fastest):**
```bash
go install github.com/NycolazSec/tcpcat/cmd/tcpcat@latest
sudo tcpcat --help
```

**Build from source:**
```bash
git clone https://github.com/NycolazSec/tcpcat.git
cd tcpcat
go mod tidy
go build -o tcpcat ./cmd/tcpcat
sudo ./tcpcat --help
```

**Prebuilt packages:** `.deb`, `.dmg`, and per-platform binaries are attached
to each [GitHub release](https://github.com/NycolazSec/tcpcat/releases).

**Shell completions:** Bash `source <(tcpcat completion bash)`; Zsh
`source <(tcpcat completion zsh)`; Fish `source (tcpcat completion fish | psub)`.

### Verifying a release

Every release ships a `checksums.txt`, a CycloneDX **SBOM** per archive, and a
**cosign** signature of the checksums file (keyless, tied to the GitHub Actions
OIDC identity and logged in Sigstore's public transparency log). To verify an
archive you downloaded:

```bash
# 1. Verify the checksums file was signed by this project's release workflow
cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature  checksums.txt.sig \
  --certificate-identity-regexp 'https://github.com/NycolazSec/tcpcat/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt

# 2. Verify your archive's hash is the one listed in the signed checksums file
sha256sum --check --ignore-missing checksums.txt
```

---

## Common Scenarios

### Rapid Topology Mapping (1K Most Common Ports)
```bash
sudo tcpcat -sS --top-ports 1000 --rate 100000 target.domain
```

### Service Enumeration with Fingerprinting
```bash
sudo tcpcat -sV -p 22,80,443,3306,5432,27017 192.168.0.0/24 -j results.json
```

### Ultra-Fast Enumeration (eBPF Mode)
```bash
sudo tcpcat --ebpf -p 1-1000 10.0.0.0/16 -w 128 -T 5
```

### Distributed Traceroute (Layer 3 Topology)
```bash
sudo tcpcat --traceroute target.domain -p 80,443 --max-hops 30
```

### Enterprise Authorized Audit

Create a scope file containing only explicitly authorized IP addresses, CIDRs, or hostnames. Blank lines and comments beginning with `#` are ignored.

```text
# scope.txt
127.0.0.0/8
10.42.0.0/16
app-test.example.internal
```

Run a conservative scan that restricts resolved targets to that scope and produces operational reports:

```bash
sudo tcpcat \
  --profile safe-production \
  --scope-file scope.txt \
  -Pn -p 443 -sV \
  -j report.json \
  --sarif report.sarif \
  --audit-log audit.jsonl \
  10.42.10.15
```

`safe-production` sets timing `-T 2`, limits scan traffic to 300 packets per second, enables service detection, and disables evasion, fragmentation, decoys, smart bypass, and unlimited concurrency. It is intended for approved production assessments; it does not replace written authorization or a documented maintenance window.

### Self-hosted AI: Ollama, Open WebUI, vector databases, MCP servers (`--profile ai`)

Tens of thousands of Ollama servers, MCP servers and AI web interfaces answer
anyone on the internet, most of them without a password. Ollama and ComfyUI
have no login at all; vLLM and llama.cpp only ask for a key when started with
`--api-key`; a LiteLLM gateway without a master key spends your paid API
keys for anyone; a vector database without a key (Qdrant, Weaviate and
Milvus by default, Chroma always) gives away the documents your AI apps
search; and an MCP server hands whoever reaches it the tools of an AI agent.
Check yours:

```bash
tcpcat --profile ai --ai myserver.example.com
```

`--profile ai` turns on service detection and, when no ports are given, scans
the ports this stack uses by default (80, 443, 1234, 3000, 4000, 6333, 7860,
8000, 8080, 8188, 8443, 8888, 9091, 11434, 19530). On every port that answers HTTP, with or
without the profile, `-sV` asks a few questions that change nothing on the
server, and tcpcat only reports what the answers prove:

| Service | How tcpcat knows | What it proves |
|---|---|---|
| Ollama | `Ollama is running`, `/api/version` | `/api/tags` lists its models to anyone |
| Open WebUI | `/api/config` | login turned off, no account yet (the first to sign up becomes admin), or sign-up open to anyone |
| ComfyUI | `/system_stats` | no login: anyone can run jobs and see the images |
| vLLM, llama.cpp, other OpenAI-compatible APIs | `/v1/models` and its `owned_by` | the models answer without an API key |
| LiteLLM | its page, `/health/liveliness` | `/v1/models` answers without its master key: anyone spends your provider keys |
| Qdrant | its own answer to `/` (title and version) | `/collections` lists its collections without an API key |
| Chroma | `/api/v2/heartbeat` (`/api/v1` before 1.0), `/api/v2/version` | anyone can count and read its collections |
| Weaviate | its own answer to `/`, `/v1/meta` | anonymous access is on: `/v1/schema` lists its collections |
| Milvus | `POST /v2/vectordb/collections/list` on 19530; `/api/v1/_cluster/info` on its management port, 9091 | authorization is off: its collections, or its nodes, addresses and version, to anyone |
| MCP servers | `server/discover` (MCP 2026-07-28) or `initialize`, then `tools/list`; `/sse` for the older transport | anyone can connect and call its tools, or the server asks for OAuth authorization |
| A2A agents | the agent card, `/.well-known/agent-card.json` (`agent.json` before A2A 0.3) | its skills, and whether the card declares any authentication (tcpcat sends the agent no task) |

```text
[v] 203.0.113.10:8000 ─ SERVICE: mcp  | banner=[files 1.2.0]
    [!] no authentication: anyone can call its 2 tool(s)
```

With `--ai`, each one gets a verdict and a fix: `OLLAMA_HOST` on 127.0.0.1,
`--api-key`, `ENABLE_SIGNUP=False`, `LITELLM_MASTER_KEY`, the database's API
key or authorization setting, an SSH tunnel or a VPN. A website is not
mistaken for one of them: an answer only counts when it has the product's own
shape, not just a 200. Scan only servers you own or are authorized to test.

### From an AI assistant: tcpcat as an MCP server (`tcpcat mcp`)

`tcpcat mcp` runs tcpcat as an [MCP](https://modelcontextprotocol.io) server,
so Claude, Cursor or any MCP client can check what your servers expose and
explain it in the conversation. Ask "what does myserver.example.com expose?"
or "is my Ollama open to the internet?", and the assistant runs tcpcat.

| Tool | What it does | Network |
|---|---|---|
| `scan` | what a host exposes, port by port: what answers, whether it should be reachable, why, and how to fix it, with the evidence | TCP connect scan of an authorized target |
| `check_ai_stack` | the same on the ports of the self-hosted AI stack: Ollama, Open WebUI, ComfyUI, vLLM, llama.cpp, LiteLLM, vector databases, MCP servers, A2A agents | TCP connect scan of an authorized target |
| `explain_service` | what a service or port is, and whether it should be reachable from the internet | none |
| `identify_banner` | which service a banner comes from, with tcpcat's offline model | none |

An assistant can be steered by what it reads (a web page, an issue, a file),
so **you** decide what it may scan, when you configure it; the assistant
cannot change it:

- it only scans the targets given with `--allow` or `--scope-file` (CIDRs,
  IPs, host names); with neither, the scanning tools refuse every target;
- at most 64 addresses and 1,000 ports a call, and one scan at a time;
- a TCP connect scan with service detection, as an unprivileged user: no raw
  packets, no evasion option, nothing the assistant can turn on.

Claude Code:

```bash
claude mcp add --transport stdio tcpcat -- tcpcat mcp --allow 203.0.113.10,myserver.example.com
```

Claude Desktop, Cursor and other clients (`mcpServers` in their configuration):

```json
{
  "mcpServers": {
    "tcpcat": {
      "command": "tcpcat",
      "args": ["mcp", "--allow", "203.0.113.10,myserver.example.com", "--lang", "en"]
    }
  }
}
```

With Docker, without installing tcpcat (the image the
[official MCP Registry](https://registry.modelcontextprotocol.io) lists as
`io.github.NycolazSec/tcpcat`):

```json
{
  "mcpServers": {
    "tcpcat": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/nycolazsec/tcpcat:latest",
               "mcp", "--allow", "203.0.113.10,myserver.example.com"]
    }
  }
}
```

In a container, `localhost` is the container itself: give your server's
address or name.

It speaks MCP over stdin and stdout, through the
[official Go SDK](https://github.com/modelcontextprotocol/go-sdk), up to the
2026-07-28 revision. Scan progress goes to standard error, which clients keep
as the server's log.

[![NycolazSec/tcpcat MCP server](https://glama.ai/mcp/servers/NycolazSec/tcpcat/badges/score.svg)](https://glama.ai/mcp/servers/NycolazSec/tcpcat)

tcpcat is listed on [Glama](https://glama.ai/mcp/servers/NycolazSec/tcpcat):
there you can browse its tools, check its quality score and try it online
with the [MCP Inspector](https://glama.ai/mcp/inspector) before installing it.

### Industrial / OT networks

Programmable logic controllers, RTUs and other field devices can fault under ordinary scanning: a half-open SYN can wedge a small TCP stack, parallelism and high rates overrun tiny connection tables, and malformed or fragmented packets are exactly the kind of input that trips fragile firmware. The `ot` profile is built for these networks — deliberately gentle rather than stealthy:

```bash
sudo tcpcat --profile ot --scope-file scope.txt 10.10.0.0/24
```

`ot` uses a full TCP connect scan only (never a raw SYN, UDP, or eBPF/AF_XDP scan), one connection at a time (`-w 1`), a 5 packets-per-second rate, timing `-T 1`, and sends nothing crafted — no evasion, fragmentation, decoys, or smart bypass. Service detection stays on but only reads what a device offers; no active protocol query is sent to control-plane ports. When no ports are given, it scans a curated set of industrial control ports and names the protocol behind each open one:

| Protocol | Port | Protocol | Port |
|---|---|---|---|
| S7comm (Siemens) | 102 | OPC UA | 4840 |
| Modbus | 502 | OMRON FINS | 9600 |
| Red Lion Crimson | 789 | DNP3 | 20000 |
| Foundation Fieldbus | 1089/1091 | ProConOS | 20547 |
| Niagara Fox (Tridium) | 1911/4911 | PROFINET | 34962/34964 |
| PCWorx (Phoenix Contact) | 1962 | EtherNet/IP | 2222/44818 |
| IEC 60870-5-104 | 2404 | BACnet | 47808 |
| CODESYS | 2455 | | |

By default, OT ports are named passively — no query is sent to a control port. To read an exact vendor and version (which enables CVE correlation), add `--ot-probe`:

```bash
sudo tcpcat --profile ot --ot-probe -p 502 10.10.0.5
```

`--ot-probe` sends **one well-formed, read-only** protocol query per supported port and parses the reply. Currently supported: Modbus (function 43 / MEI 14, "Read Device Identification" → vendor, product, revision) and EtherNet/IP (encapsulation "List Identity" → product name, revision). It never sends a malformed frame and never writes to or commands the device. It only fires on ports with a registered probe; any other port is still named passively. Because even a legitimate query can disturb the most fragile equipment, `--ot-probe` is strictly opt-in and is never enabled by the `ot` profile on its own.

Even the `ot` profile is not risk-free on the most sensitive equipment. Scan only within an authorized scope and maintenance window, and coordinate with the OT/process owner first.

Use a valid earlier tcpcat JSON report as a baseline to identify newly exposed ports, service/version changes, and newly detected CVEs:

```bash
sudo tcpcat \
  --profile safe-production \
  --scope-file scope.txt \
  -Pn -p 443 -sV \
  -j report-current.json \
  --baseline report-previous.json \
  --changes changes.json \
  10.42.10.15
```

The baseline must be a non-empty JSON report created by tcpcat. A new, empty file cannot be used as a baseline.

### Plain-language verdicts with tcpcat's AI (`--ai`)

tcpcat has its own AI, which runs offline inside the binary. It reads a scan
and says what to fix, why, and how, in English or French. Every statement
comes with the evidence it rests on: the banner, the probe, the CVE, or "port
number only".

```bash
tcpcat -sT -sV --ai --ai-lang fr 203.0.113.10
# [MOYEN] 203.0.113.10:22  OpenSSH est joignable depuis Internet : limitez qui peut l'atteindre
#    pourquoi SSH sur Internet est acceptable s'il est bien configuré, mais des robots y essaient...
#    action   N'autorisez le port 22 que depuis des adresses de confiance (liste blanche du pare-feu)...
#    preuves  bannière : SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4 · 3 autres failles connues ne
#             concernent que les programmes clients (ssh, scp, sftp), pas ce serveur · ...
# [INFO] 203.0.113.10:21  Port 21 : la réponse vient probablement de votre propre réseau, pas de cette machine
#    preuves  ce port a répondu en 7 ms, les autres ports de la machine en 97 ms environ
# [ok] 203.0.113.10:25565  Serveur Minecraft est public, c'est normal

tcpcat -sT -sV --ai-deep 203.0.113.10   # take the time: verify, profile the machine, plan the fixes
tcpcat ai explain scan.json             # judge a saved scan (exits 1 if something must be fixed)
tcpcat ai policy scan.json              # draft exposure.yaml for `tcpcat policy check`
tcpcat ai identify "-NOAUTH Authentication required." --port 6390   # -> Redis, never public
```

The AI combines four things:
- a dictionary of about a hundred services: what each is, whether it belongs
  on the internet, why exposing it is dangerous and how to stop it;
- a small banner model, trained on nearly 10,000 banners under nine
  simulated network conditions (truncated banners, noise, rebranded banners,
  non-standard ports...). It names the right kind of service in 96 % of
  cases on a non-standard port, against 21 % for port conventions;
- about 1,000 exact fingerprints from Rapid7 Recog, which name the product,
  its version and the operating system when a banner gives them away;
- reasoning that weighs vulnerabilities, sets aside client-only CVEs and
  spots answers from a middlebox.

See [docs/AI.md](docs/AI.md).

### Continuous monitoring with alerts

Point `-j` and `--baseline` at the same state file and run tcpcat on a schedule: each run compares against the previous one, then becomes the next baseline. Add `--notify-webhook` to be alerted only when something changes — a newly exposed port, a changed service/version, or a newly correlated CVE:

```bash
# crontab -e — every night at 02:00, against an authorized scope
0 2 * * * /usr/local/bin/tcpcat --profile safe-production --scope-file /etc/tcpcat/scope.txt \
  -Pn -p 22,80,443 -sV --exploit-intel \
  -j /var/lib/tcpcat/state.json --baseline /var/lib/tcpcat/state.json \
  --notify-webhook "https://discord.com/api/webhooks/..." \
  10.42.0.0/24
```

The first run has no baseline yet and only records the state. The payload adapts to the destination: Discord webhooks receive a chat message, Slack incoming webhooks receive `{"text": ...}`, and any other URL receives a JSON body with the message plus the full structured comparison. No alert is sent when nothing changed. Treat the webhook URL as a secret, since anyone who has it can post to your channel.

### Explaining exposure: who is behind each open port (`tcpcat inventory` + `tcpcat explain`)

A scanner sees *that* port 5000 is open, not *which program* is behind it or *why* it is reachable. A host agent sees that a process listens on 5000, not whether anyone outside can reach it. tcpcat joins the two:

```bash
# 1. On the host (Linux, as root): every listening TCP socket and what owns it --
#    process, systemd unit, Docker container (incl. docker-proxy), Kubernetes pod,
#    plus NodePort/LoadBalancer Services. Reads /proc; sends nothing on the network.
sudo tcpcat inventory                      # writes inventory.json

# 2. Copy inventory.json to ANOTHER machine (your laptop) and run there:
tcpcat explain inventory.json --expect 22,80,443,25565-25570
```

`explain` takes the host's public address from the inventory, probes from where it runs only the ports that matter (the listening ones, plus Kubernetes Service and node ports), slowly and with retries so anti-scan protections on the path don't make results flicker, then explains each port. It refuses to run on the host itself. Before trusting any result it probes a few ports where, per the inventory, nothing listens: if they answer, a device on the path (VPN, phone hotspot, proxy, antivirus web shield, anti-DDoS mitigation) is answering for the host, and explain stops instead of reporting every port as open. Use `--target` when the host has several public addresses or sits behind NAT, `--ports` to probe more ports, and `tcpcat explain inventory.json scan.json` to explain a scan you ran yourself.

```
[!!] EXPOSED     5000/tcp
     reachable from the scanner, and docker-proxy (pid 811, container mock-aws) listens on 0.0.0.0
     fix: Published by Docker for mock-aws (-> 172.17.0.2:5000). Publish it on loopback only (`-p 127.0.0.1:5000:5000` ...) or drop the port mapping.
[!!] EXPOSED     6379/tcp
     reachable from the scanner, and redis-server (pid 912, unit redis-server.service) listens on 0.0.0.0
     fix: Set `bind 127.0.0.1 ::1` and `protected-mode yes` in redis.conf. Its configuration: `systemctl cat redis-server.service`.
[!]  FORWARDED   8443/tcp
     reachable from the scanner, but no process on this host listens on it for this address: the connection is forwarded
     fix: Find the forwarding rule: `iptables -t nat -S | grep -- '--dport 8443'` ...
[~]  SHIELDED    5432/tcp
     postgres (pid 700, unit postgresql@16-main.service) listens on ::, but the scan found it filtered: only the firewall keeps it off the network
[✓]  EXPOSED (expected) 443/tcp
```

| Class | Meaning |
|---|---|
| `EXPOSED` | reachable, and a local process listens on it: owner and a concrete fix (Redis, PostgreSQL, MySQL/MariaDB, MongoDB, SSH, Docker, Node/Python/Java apps...) |
| `FORWARDED` | reachable with no local listener for that address: Docker/Kubernetes port mapping, DNAT, cloud load balancer (the matching Kubernetes Service is named when kubectl is available) |
| `SHIELDED` | listens on every interface, but the firewall blocks it: one rule away from exposure |
| `REFUSED` | listens, but connections are refused: a REJECT rule, or a Docker-published port with nothing listening inside the container |
| `LOCAL` | bound to loopback or another address only |
| `UNTESTED` | listens on a reachable address the scan didn't probe |

`explain` exits `1` when something reachable wasn't declared with `--expect`, so it can run in CI. Secret-looking command-line arguments are redacted from the inventory; still, it describes the inside of the host, so don't publish it.

### Segmentation testing as code

Describe which flows your network should allow, then let tcpcat check reality from each vantage point (a laptop on the guest Wi-Fi, a CI runner on the internet, a jump host in the office LAN):

```yaml
# segmentation.yaml
version: 1
name: PCI segmentation
zones:
  servers: [10.0.20.0/24]
  shop: [shop.example.com]
rules:
  - name: guests reach no server
    from: guest-wifi
    to: servers
    ports: top-1000          # or "22,80,443", "1-65535"; default top-1000
  - name: only HTTPS is public
    from: internet
    to: shop
    ports: "1-1024"
    allow: [443/tcp, 80/tcp] # anything else reachable is a violation
    require: [443]           # must stay reachable
```

```bash
tcpcat policy check segmentation.yaml --from guest-wifi -j guest.json --sarif guest.sarif
tcpcat policy matrix guest.json internet.json office.json   # merge the vantages into one table
```

`policy check` uses TCP connect probes (no root), runs only the rules whose `from` matches `--from`, and exits `0` when compliant, `1` on any violation, `2` on a usage or configuration error — so it can gate a CI pipeline after every firewall change. Unknown keys in the policy file are rejected, so a typo such as `alow:` can't silently turn a rule into "allow nothing". Add `--scope-file` to refuse probing anything outside an authorized scope. Segmentation tests of this kind are what PCI DSS requirement 11.4.5 asks for.

In GitHub Actions, [tcpcat-action](https://github.com/NycolazSec/tcpcat-action)
runs the same check from the runner and shows each violation in the
repository's code scanning tab:

```yaml
permissions:
  contents: read
  security-events: write     # to upload the SARIF report

jobs:
  check:
    runs-on: ubuntu-latest   # the Action runs on Linux runners
    steps:
      - uses: actions/checkout@v7
      - uses: NycolazSec/tcpcat-action@v1
        with:
          policy: segmentation.yaml
          from: internet     # this runner stands for "the internet"
```

### IPv6-only exposure (`--dual-stack`)

A host published with both A and AAAA records is often firewalled for IPv4 only. tcpcat normally scans a name's IPv4 address, so a service open on the IPv6 side goes unseen. `--dual-stack` looks up the IPv6 address published for each IPv4 target (its name, or its reverse-DNS name for a bare IP), scans it on the same ports, and reports the differences:

```bash
tcpcat -sT -p 22,80,443,3306,5432 --dual-stack -j report.json --sarif report.sarif www.example.com
# [!!] IPv6-only exposure: www.example.com port 22 open on 2001:db8::10, not on 192.0.2.10
```

IPv6-only ports get a `dual_stack` object in the JSON report, a finding, a `medium` risk (`high` for remote administration, database, cache and file-sharing ports) and a `DUAL-STACK-IPV6-ONLY` SARIF rule. The IPv6 leg always uses TCP connect, whatever scan type the IPv4 leg used. Only DNS-published addresses are compared.

### Verifiable evidence and fix verification (`--evidence`, `tcpcat replay`)

`--evidence <file>` writes a bundle of every open port: when, from which host and source address it was seen, how it answered (reason, latency, service, banner and its SHA-256, TLS certificate, CVE IDs), and the command line with secret values (API keys, webhook URLs) redacted. A `<file>.sha256` digest is always written next to it; `--evidence-key` adds an Ed25519 signature (`<file>.sig`):

```bash
tcpcat evidence keygen --out auditor                  # auditor.key (private, 0600) + auditor.pub
tcpcat -sT -sV -p 1-1024 --evidence audit.json --evidence-key auditor.key 10.0.0.0/24
tcpcat evidence verify audit.json --pub auditor.pub   # anyone holding the public key
tcpcat replay audit.json --pub auditor.pub -j retest.json
# [✓] FIXED      dcbfe83ea190 10.0.0.5:21 (vsftpd 2.3.4) -- port no longer accepts connections
# [✗] STILL OPEN 6d4bf0b5ee34 10.0.0.7:23 -- port still accepts connections
```

`replay` refuses to run on a bundle whose signature or digest doesn't match, re-probes each recorded port (or one, with `--finding <id>`), and exits `0` only when every finding is fixed — a remediation ticket can be closed on that. A silent port counts as fixed only if its machine answers elsewhere: when the whole machine is silent (off, or out of reach from where you are), the result is `NO ANSWER` and the exit status `1`. A service still open but answering with a different banner is reported as `CHANGED`. The keys are standard PKCS#8/PKIX PEM, so `openssl` can verify the signature too.

### Grouping unrecognized services

With `-sV`, services that answer with a banner tcpcat can't name are grouped across hosts after normalizing volatile values (numbers, versions, hex IDs, addresses, host names). A group seen on several hosts is printed with a suggested signature for `internal/service/signatures.go`:

```
[?] Same unrecognized service on 2 hosts [6405ff6b7dd4]: "AcmeDB v<ver> session=<hex> ready"
    10.0.0.4:7000, 10.0.0.9:7000
    suggested signature: {"CHANGE-ME", regexp.MustCompile(`^AcmeDB\s+v([\d.]+[a-z]?\d*)\s+session=(?:0x)?[0-9a-fA-F]+\s+ready`), false},
```

`--fingerprints-out <file>` exports the groups with no address and no raw banner (template, ports, host count, suggested signature), so it can be attached to a GitHub issue to help grow the signature set.

---

## CLI Reference

### Target Specification
```
<target>              IP address, FQDN, CIDR network, or range
-iL <file>           Batch targets from file (one per line)
```
IPv6 literals, IPv6 CIDRs (capped at a /108, ~1M hosts, to avoid trying to
enumerate an infeasible address count), and hostnames that only resolve to
AAAA records are all accepted. `-sT`/`-sU`/service detection work over IPv6
exactly as over IPv4; the raw-socket scan techniques below (`-sS/-sA/-sW/
-sN/-sF/-sX`) and `--ebpf` remain IPv4-only and return a clear error if
pointed at an IPv6 target instead of silently misbehaving.

### Discovery Methods
```
-sn                   Host enumeration only (no port scan)
-Pn                   Skip host discovery; treat all as online
-PU <port>            UDP ping discovery (ephemeral probe)
```

### Scan Techniques
```
-sS                   TCP SYN scan (half-open; needs root)
-sT                   TCP Connect() scan (full 3-way handshake)
-sA                   TCP ACK scan (firewall state detection)
-sW                   TCP Window scan (packet filtering inference)
-sN/-sF/-sX           TCP NULL/FIN/Xmas scans (RFC 793 compliance)
-sU                   UDP probe enumeration
-sI <zombie>          TCP Idle scan (spoofed source via zombie)
--ebpf                Enable AF_XDP kernel-space engine
```

### Port Specification
```
-p <list>             Explicit ports (e.g., 80,443,1000-2000); -p- or -p 1- for all 65,535
--top-ports <n>       First n of tcpcat's port list (up to 1,370): the ports most often open,
                      every port the AI dictionary can judge, common service ports, then 1-1024
--open                Filter results to established/open state only
```

### Service Intelligence
```
-sV                   Probe response fingerprinting + version correlation
-O                    Remote OS detection via TTL/MSS/window analysis
                      (needs -sS or --ebpf on Linux, as root, to read a raw SYN/ACK)
--scripts <dir>       Load WASM detection modules (*.wasm); write one: docs/WASM_SDK.md
--jarm                Active JARM TLS fingerprint on TLS ports (opt-in: 10 extra probes/target)
--ot-probe            Read exact vendor/version from OT ports (Modbus...) via one read-only query (opt-in)
--exploit-intel       Enrich correlated CVEs with CISA KEV + EPSS and prioritize by them (opt-in)
--ai                  tcpcat's AI judges the results: what to fix, why, how (offline; see docs/AI.md)
--ai-deep             Thorough AI analysis: read-only follow-up probes, machine profile, ordered plan
--ai-lang <fr|en>     Language of the AI's answers (default: from $LANG)
--ai-from <vantage>   internet or internal (default: internal when every target is private)
--dual-stack          Also scan each target's DNS-published IPv6 address; flag ports open on IPv6 only
```
On a `443`/`8443` port, `-sV` also runs an independent TLS/certificate
probe and attaches the result as `tls` in JSON output: negotiated
version/cipher, certificate subject/issuer/expiry, and warnings for a
self-signed or expired certificate, a hostname mismatch, a deprecated
protocol version (< TLS 1.2), or a known-insecure cipher suite. It always
inspects the certificate presented, valid or not -- an invalid cert is
the finding, not a reason to skip the probe.

The same probe also reports post-quantum readiness (`pqc_group`/`pqc_ready`
in JSON): on TLS 1.3, tcpcat's Go toolchain offers a hybrid ML-KEM key
exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, or `SecP384r1MLKEM1024`)
by default, so whichever group the target actually negotiates says whether
it's ready for the ongoing NIST post-quantum migration. A TLS 1.3 target
that falls back to a classical group (e.g. plain `X25519`) is flagged with
a warning.

With `--jarm`, `-sV` also computes an active JARM fingerprint (`jarm.hash`
in JSON) on TLS ports: 10 deliberately varied TLS ClientHellos (different
versions, cipher orderings, GREASE, ALPN sets) whose responses are
fuzzy-hashed into a 62-character fingerprint. Two servers running the same
TLS stack/config produce the same JARM hash regardless of hostname or IP --
useful for identifying C2 infrastructure, cloned or rogue servers, and
misconfigured load balancers, and for cross-referencing public JARM
threat-intel feeds. Opt-in because it's 10 extra connections with
non-standard ClientHellos per target, not part of the default `-sV` probe.

On a web port (`80`/`443`/`8080`/`8443`/`8000`/`8888`), `-sV` also runs an
independent HTTP security posture probe and attaches the result as
`http_posture` in JSON output: which common security response headers
(`Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`,
`Referrer-Policy`, and `Strict-Transport-Security` over TLS) are missing,
and whether `.git/HEAD`, `.git/config`, or `.env` are actually exposed --
each checked against the response body's own content, not just its status
code, so a site whose router returns `200` for any path doesn't get
flagged for files that don't really exist.

On an SSH service, `-sV` also audits the server's configuration and attaches
the result as `ssh_posture` in JSON output. It completes the SSH
identification and key-exchange-init exchange (on the same connection, so no
second socket an SSH server would throttle), reads the offered algorithms, and
flags the weak or deprecated ones: SHA-1 key exchanges, `ssh-rsa`/`ssh-dss`
host keys, CBC/arcfour/3DES ciphers, and MD5/SHA-1/truncated/64-bit MACs, plus
a legacy SSH protocol 1.x offer. It's a configuration audit — offering a weak
algorithm is a finding to review, not proof a session will negotiate it.

The same audit says whether the server offers a post-quantum key exchange
(`pqc_kex`/`pqc_ready` in `ssh_posture`): `mlkem768x25519-sha256` or
`sntrup761x25519-sha512`, which OpenSSH has offered by default since 8.9. A
server that offers neither is flagged, because OpenSSH 10.1 and later warn
that the connection "is not using a post-quantum key exchange algorithm"
every time someone connects to it. After service detection, one line counts
the SSH and TLS services that offer a post-quantum key exchange and names the
others; tcpcat's AI report and the MCP `scan` tool carry the same count
(`post_quantum`).

`-sV` also actively identifies common IoT and out-of-band-management services
that stay silent until spoken to: **MQTT** (TCP 1883; sends a CONNECT and reads
the CONNACK, and flags a broker that accepts anonymous connections), **CoAP**
(UDP 5683; a `/.well-known/core` discovery request), and **IPMI/BMC** (UDP 623;
an RMCP Get-Channel-Authentication-Capabilities request — an IPMI interface
reachable from an untrusted network is itself worth flagging). These join the
existing UDP probes (DNS, SNMP, NTP, SSDP, mDNS, SIP, IKE, QUIC, …) and OT
control-port naming.

### Deprecated: IDS/IPS visibility options
`--evasion`, `--jitter`, `--frag`, `--ttl-mode`, `--probe-ttl`, `--window-size`,
`--source-port-mode`, `--decoy`, `--smart-bypass`, `--relay-server`, `-sI`, and the
`--deep-inspect` family still work, print a deprecation warning, and will be removed
in tcpcat 2.0. See [docs/IDS_VISIBILITY.md](docs/IDS_VISIBILITY.md).

### Performance Tuning
```
-T <0-5>               Timing template (0=paranoid, 5=insane)
-w <count>             Probes in flight at once. Default: CPU cores x 32, and on raw
                       scans (-sS, -sA, ...) a congestion window that grows while the
                       network answers cleanly and backs off on retransmissions.
                       A connect scan (-sT) from a private address to a public
                       target, or through a VPN, keeps 32, so a home router's
                       connection table does not fill up. Giving -w fixes the
                       count.
--rate <pps>           Maximum probe rate (packets/sec, default 1000), 0=unlimited
--adaptive-rate        Adjust send rate from observed RTT/loss (AIMD) instead of a fixed --rate
--max-retries <n>      Resend a probe up to <n> times before marking it filtered (default 2)
--no-randomize         Dispatch probes in target/port list order instead of a randomized permutation
-v                     Verbose output (stack trace on errors)
```

### Output & Reporting
```
-j <file>              Export a detailed JSON report
-oX <file>              Export XML
-oH <file>              Export a self-contained HTML report (shareable; shows KEV/EPSS when enabled)
-oG <file>              Export grepable output (one line per host)
-oN <file>              Export a plain-text report
--sarif <file>          Export open-port and CVE findings as SARIF 2.1.0
--audit-log <file>      Append one scan audit record per line (JSONL)
--baseline <file>       Load a previous tcpcat JSON report for comparison
--changes <file>        Write comparison results; requires --baseline
--notify-webhook <url>  Alert a Discord/Slack/HTTP webhook when changes are found; requires --baseline
--evidence <file>       Write a verifiable evidence bundle of open ports (re-check with `tcpcat replay`)
--evidence-key <key>    Sign the evidence bundle with an Ed25519 key (`tcpcat evidence keygen`)
--fingerprints-out <f>  With -sV, export unrecognized-service groups (no addresses, no raw banners)
--update                Check the latest GitHub release and update this binary
```

Every format may be requested in the same run; each writes its own file.
All of them group results per scanned host, so a CIDR or `-iL` scan
reports each address separately. The XML export carries the full `-sV`
picture — service name/version/OS, the TLS block (negotiated version,
cipher, certificate details, warnings), HTTP posture findings (missing
security headers, exposed paths), and correlated CVEs — rather than just
the port state.

`--update` downloads the release archive matching the current OS and CPU architecture, verifies it against the release `checksums.txt`, and replaces the current executable atomically. It requires a published GitHub release with matching assets and may require elevated permissions when the binary is installed in a system directory. The option does not update source checkouts or package-manager installations.

### Scan exit status

A complete scan exits with status `0`. An incomplete scan exits with status `1` when one or more probes cannot be sent. For example, if the interface goes down during an `--ebpf` scan, the affected ports are reported as `Not probed`.

### Audit subcommands

```
tcpcat policy check <policy.yaml> --from <vantage> [-j f] [--sarif f] [--rate n] [-T n] [--scope-file f]
tcpcat policy matrix <report.json>...
tcpcat evidence keygen --out <prefix>
tcpcat evidence verify <bundle.json> [--pub <key.pub>]
tcpcat replay <bundle.json> [--pub <key.pub>] [--finding <id>] [-j f] [--timeout ms]
tcpcat inventory [-o inventory.json]
tcpcat explain <inventory.json> [scan.json] [--expect 22,80,443,8000-8010] [--target ip] [--ports p] [-j f]
tcpcat ai explain <scan.json> [--lang fr|en] [--from internet|internal] [-j f] [--policy f]
tcpcat ai policy <scan.json> [-o exposure.yaml] [--lang fr|en]
tcpcat ai identify "<banner>" [--port n]
tcpcat ai model
```

Exit status: `0` compliant / all fixed, `1` violation / still reproducing, `2` usage or configuration error.

### Enterprise Scan Controls
```
--config <file>             Load flag defaults from a file; command-line flags override them
--scope-file <file>         Restrict resolved targets to authorized CIDRs, IPs, or hostnames
--resume <file>             Resume an interrupted scan: skip target/ports already recorded, append new ones
--exclude <list>            Comma-separated hosts, CIDRs, or names to leave out of the scan
--profile safe-production   Apply conservative rate, timing, and non-evasive scan settings
--profile ot                Gentle profile for fragile industrial/OT networks (PLC/RTU/ICS)
--profile ai                Check the self-hosted AI stack (Ollama, Open WebUI, vLLM, vector databases, MCP)
```

#### Config files

Keep a repeatable scan in a file instead of a long command line. The format is
flat `key: value` (or `key = value`); keys are flag names with or without
leading dashes, `#` starts a comment, and booleans are `true`/`false`. A flat
YAML file works too.

```yaml
# scan.conf
profile: safe-production
scope-file: /etc/tcpcat/scope.txt
sV: true
exploit-intel: true
p: "22,80,443"
rate: 300
```

```bash
# Anything on the command line overrides the file (here, the ports):
sudo tcpcat --config scan.conf -p 443 10.42.0.0/24
```

### Report Semantics

For every open port examined with `-sV`, `vulnerability_assessment` explains the outcome of vulnerability matching:

| Status | Meaning |
|--------|---------|
| `matched` | One or more version-based vulnerability matches were found. |
| `no_match` | A service and version were detected, but no matching entry exists in the selected source. |
| `not_assessed` | A reliable service version was not detected, so no version-based lookup was possible. |

Version-based findings include a CVSS-derived severity, remediation guidance, and `confidence: "version-based"`. They are correlation results, not proof that an issue is exploitable on the target.

With `--exploit-intel`, tcpcat additionally queries two live feeds and reorders each host's findings so the most urgent lead: CVEs in CISA's **Known Exploited Vulnerabilities (KEV)** catalog (`known_exploited: true` in JSON, `[KEV: exploited in the wild]` in the console) come first, then by **EPSS** score (`epss`/`epss_percentile` in JSON — FIRST.org's predicted 30-day exploitation probability), then by CVSS. This turns a long CVSS-ranked list into a "patch these first" order; a high-CVSS CVE that nobody is exploiting sinks below a medium-CVSS one that is. Enrichment is best-effort and opt-in (it adds network round-trips): offline or on a feed error, findings keep their CVSS-only ordering. KEV/EPSS are prioritization signals, not proof of exploitability on your specific target.

Without `--vulners-apikey`, tcpcat uses its embedded offline vulnerability database. The database currently includes selected Apache, nginx, and OpenSSH versions; its coverage is intentionally limited and an absent match is not evidence that a target is secure.

---

## Performance

A speed figure is only worth something next to the conditions it was measured
in and proof that nothing was missed, so the benchmark is a script rather than
a table:

```bash
./benchmarks/run.sh        # needs Docker, about 5 minutes
```

It builds tcpcat from your checkout, starts targets with a known set of open
ports, and runs tcpcat (`--ebpf` and plain `-sS`), Nmap and naabu on the same
interface under the same rate ceiling. The report records the kernel, the NIC,
every tool's version, timings, CPU time and packets dropped, and marks a tool
invalid if one of its runs missed a single open port.
[benchmarks/README.md](benchmarks/README.md) describes the protocol, how to run
it through a real NIC, and a sample report.

A run on an x86_64 server (kernel 6.12, 8 cores, copy mode over a veth
interface), SYN scan of all 65,535 ports on 2 hosts, 25,000 packets/s ceiling,
3 runs each:

| Tool | Mean ± σ | CPU | Open ports found |
|------|----------|-----|------------------|
| tcpcat `-sS` | 5.51 s ± 0.06 | 25.8 s | 80/80 |
| nmap | 5.56 s ± 0.04 | 5.0 s | 80/80 |
| tcpcat `--ebpf` | 5.65 s ± 0.13 | 8.7 s | 80/80 |
| naabu | 18.05 s ± 0.04 | 51.5 s | 80/80 |

At this rate tcpcat (eBPF or SYN) and nmap finish in the same time, but the
eBPF engine does it with about 3× less CPU than the raw SYN scan and 6× less
than naabu. Flat out (no rate ceiling) the SYN scan is fastest, and every
tcpcat mode still finds 80/80 where naabu drops to 79/80. The eBPF engine's
speed upside needs a multi-queue NIC with zero-copy, which this copy-mode
measurement does not exercise.

> The figures shown until v1.5.0 (2.62× faster than Nmap, 4.69× faster than
> naabu) are withdrawn: a bug made tcpcat scan only the first of the two
> targets, and the run did not check which ports were found.

---

## Platform Support

| OS | Raw Sockets | eBPF/XDP | Status |
|----|-------------|---------|--------|
| Linux (5.8+) | ✓ | ✓ | Full support |
| Linux (<5.8) | ✓ | — | Socket-based only |
| macOS 11+ | ✓ | — | Limited (no XDP) |
| Windows 10+ | — | — | Socket-only (connect-style scans) |
| BSD variants | ✓ | — | Experimental |

---

## Legal & Ethical Notice

**AUTHORIZATION REQUIRED.** tcpcat is a dual-use tool for authorized security
audits, penetration testing, network engineering research, and system
administration only. It is not a hosted or managed scanning service — there
is no remote infrastructure, no user accounts, and no scanning performed on
anyone's behalf by the maintainers. Unauthorized access to, or interference
with, a computer system is a criminal offense in most jurisdictions,
including under the U.S. Computer Fraud and Abuse Act, Articles 323-1 to
323-3-1 of the French *Code pénal*, the UK Computer Misuse Act 1990, and
equivalent statutes elsewhere.

Before scanning any system or network you do not solely own or administer,
you must hold **explicit, written authorization** from its owner, covering a
documented scope and assessment window. The Operator — not the maintainers
— bears full and exclusive criminal and civil responsibility for every
packet the binary emits and every consequence that follows, including
collateral impact, unintended denial of service, and violations of a
network or hosting provider's Acceptable Use Policy.

Advanced options such as decoy traffic, fragmentation, and packet variation
exist to help an authorized team validate what its own IDS/IPS and
monitoring stack records under varied traffic patterns. They are
visibility-testing instruments, not a warranty: they do not guarantee
security-control bypass, reduced detection, or access to a target, and a
version/banner-based CVE match is a lead requiring validation, not
confirmation of exploitability.

tcpcat is provided **"AS IS", with zero warranty and zero liability** for
the authors and contributors, to the maximum extent permitted by law (see
LICENSE §§8–9). See [NOTICE.md](NOTICE.md) for the full legal notice —
software status, operator responsibility, disclaimer of warranty, dual-use
capabilities, sanctions/export-control guidance, and the contribution policy
— and [SECURITY.md](SECURITY.md) to report a vulnerability in tcpcat itself
through a private GitHub Security Advisory. Neither document is legal advice
or a compliance certification.

---

## Contributing

Bug reports and pull requests are welcome. The quickest way in is to teach
tcpcat's AI a service you know: one entry in a YAML file, explained in
[CONTRIBUTING.md](CONTRIBUTING.md#your-first-contribution-in-ten-minutes).
Issues labelled
[good first issue](https://github.com/NycolazSec/tcpcat/labels/good%20first%20issue)
are scoped for a first pull request, and questions are welcome in
[Discussions](https://github.com/NycolazSec/tcpcat/discussions).

Without code, you can also teach Vint, tcpcat's assistant: pick one of the
[networking questions of Vint](https://github.com/NycolazSec/vint/blob/main/qa/QUESTIONS.md) and answer it in your own words,
in English or French, from your browser. Vint learns from answers written
by people, never by an AI.

[CONTRIBUTING.md](CONTRIBUTING.md) also covers the development setup, coding
guidelines and pre-PR checklist, and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
the community expectations. Report security vulnerabilities privately, as
[SECURITY.md](SECURITY.md) explains, not as public issues. Release history is
in [CHANGELOG.md](CHANGELOG.md).

### Contributors

If tcpcat is useful to you, a ⭐ on GitHub helps other admins find it.

[![Contributors](https://contrib.rocks/image?repo=NycolazSec/tcpcat)](https://github.com/NycolazSec/tcpcat/graphs/contributors)

### Built on

tcpcat stands on the work of these projects:
- [Rapid7 Recog](https://github.com/rapid7/recog) (BSD-2-Clause): the banner
  examples and patterns the AI's model is trained on;
- [cilium/ebpf](https://github.com/cilium/ebpf) and
  [asavie/xdp](https://github.com/asavie/xdp): the eBPF and AF_XDP engine;
- [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto): the SSH
  posture and login-method checks;
- [wazero](https://github.com/tetratelabs/wazero): the WebAssembly runtime of
  the dissector modules;
- [OSV](https://osv.dev), [Vulners](https://vulners.com),
  [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
  and [FIRST EPSS](https://www.first.org/epss/): vulnerability data.

---

## License

tcpcat is free software under the **GNU Affero General Public License v3.0
(AGPL-3.0)**; see [LICENSE](LICENSE). You may use, modify, and self-host it.
If you distribute tcpcat or a modified version, or offer a modified version to
others over a network, you must release the complete corresponding source under
the AGPL. Running it, including for authorized assessments of your clients'
networks, does not require you to publish anything.

Contributions are accepted under the same license, with no Contributor License
Agreement to sign.

Versions up to and including **v1.4.1** were released under the Apache License
2.0 ([LICENSE-Apache-2.0.txt](LICENSE-Apache-2.0.txt)) and remain available
under those terms. Versions after v1.4.1 up to and including v1.10.0 were also
offered under a commercial license, which is no longer offered.

<br>

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/footer-dark.svg">
  <img src="docs/assets/readme/footer-light.svg" width="100%" alt="">
</picture>

<a href="https://tcpcat.io">tcpcat.io</a> ·
<a href="https://github.com/NycolazSec/tcpcat/releases">Releases</a> ·
<a href="CHANGELOG.md">Changelog</a> ·
<a href="SECURITY.md">Security policy</a> ·
<a href="https://discord.gg/syn">Discord</a>

</div>
