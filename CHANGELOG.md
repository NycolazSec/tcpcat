# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/).
Full diffs for every release are available via GitHub's
[compare view](https://github.com/NycolazSec/tcpcat/compare) and
[Releases page](https://github.com/NycolazSec/tcpcat/releases).

## [Unreleased]

### Added
- The AI dictionary knows RustDesk's ID and relay servers (21116 in TCP and UDP,
  21117), which only your own clients should reach. Contributed by @jay23606
  (#223).
- The AI dictionary knows Zabbix, its agent (10050) and its server (10051), and
  says what an agent tells about its machine. Contributed by @jay23606 (#227).
- The AI dictionary knows Frigate, the recorder for security cameras (8971), and
  warns that its internal port 5000 asks for no login. Contributed by @jay23606
  (#229).

### Fixed
- The AI dictionary was checked entry by entry, and about thirty of them say
  more exactly what is at stake. Among them: Pterodactyl's SFTP no longer gets
  the advice meant for OpenSSH, the Docker API over TLS no longer the advice
  for port 2375; Cassandra and MongoDB say that they ask for no password by
  default, RabbitMQ no longer says so; the read-only kubelet port and
  kube-proxy's health check are no longer said to give control of the cluster;
  the `sshd_config` advice also turns off keyboard-interactive logins.
- UDP ports the dictionary did not know: RDP (3389), rpcbind (111), SQL Server
  Browser (1434), Consul (8301, 8302, 8600), DNP3, OMRON FINS, EtherNet/IP,
  PROFINET and CODESYS V3 (1740, with 11740/tcp). BACnet is UDP only.

## [1.15.1] - 2026-12-28

### Added
- tcpcat's AI recognizes the AirPlay receiver of a Mac, an Apple TV or a
  speaker (its `AirTunes` header), which belongs on the local network only.

### Changed
- Vint is no longer asked about a port whose banner already names the
  service: it is asked by port number, and spoke of what is usual there
  instead (Cassandra for a Mac's AirPlay on 7000).

### Fixed
- `tcpcat replay` no longer reports `FIXED` when the whole machine is silent.
  A port that stops answering counts as fixed only if its machine answers
  elsewhere (another recorded port, or a refusal on 443, 80 or 22);
  otherwise the result is `NO ANSWER` (`no_answer` in the JSON report) and
  the exit status is 1.

## [1.15.0] - 2026-12-27

### Added
- The AI matches banners against Recog's fingerprints too: 1,045 of its
  patterns that name a product or a system, derived from the same pinned
  Recog files as the banner model. A matching fingerprint comes before the
  model and the port; findings show the product, often its version, and the
  system, and `tcpcat ai identify` prints the fingerprint. The banner model
  and its evaluation are unchanged (#204).
- tcpcat's AI recognizes Terraria servers (7777), meant to be public for
  players. Contributed by @jay23606 (#180).
- tcpcat's AI recognizes Minecraft Bedrock Edition servers (19132 and
  19133/udp), meant to be public for players. Contributed by @jay23606 (#192).
- tcpcat's AI recognizes Valheim servers (2456 and 2457/udp; the second
  answers Steam's server queries). Contributed by @shamilhabeebnelli (#193).
- tcpcat's AI recognizes FiveM servers (30120, TCP and UDP), meant to be
  public, and their txAdmin panel (40120), which should not be. Contributed
  by @shamilhabeebnelli (#194).
- tcpcat's AI recognizes the Nginx Proxy Manager administration interface
  (81), which controls every proxied site and its certificates. Contributed
  by @jay23606 (#199).
- tcpcat's AI recognizes Netdata (19999), whose dashboard has no login by
  default. Contributed by @jay23606 (#200).
- tcpcat's AI recognizes Source engine game servers (Counter-Strike 2, Team
  Fortress 2, Garry's Mod: 27015/udp), meant to be public, and their RCON
  console (27015), which should stay private. Contributed by @jay23606 (#191).
- tcpcat's AI recognizes Immich (2283), whose remote access should go through
  a reverse proxy with HTTPS. Contributed by @jay23606 (#202).
- tcpcat's AI recognizes n8n (5678), whose workflows hold the credentials of
  every service they connect to. Contributed by @jay23606 (#205).

### Changed
- `--ai`, `--ai-deep` and `tcpcat ai explain` give one report: Vint's answer
  is shown under the port it is about, on a line marked `vint`, instead of in
  a section after the report, and goes into the JSON report in the finding's
  `assistant` field. The verdicts and the counts stay the AI's (#190).
- `--ai`, `--ai-deep` and `tcpcat ai explain` say when Vint cannot answer,
  in the report's language: one gray line when it is not installed, naming
  the ports it would have been asked about (`--ai-vint=false` on a scan
  hides it), and a clear message when it runs past its time limit or fails.
  [docs/AI.md](docs/AI.md#how-tcpcat-talks-to-vint) now describes how tcpcat
  talks to it (#190).
- `--ai` and `--ai-deep` ask Vint through its profiles, Pulse and Astral,
  whose answers are checked against the IANA registry and Vint's documents.
  The report says what backs each answer, and Vint takes about a second a
  port instead of four (#190).
- The README shows how to try the AI offline, on the sample report and on a
  single banner, and how to run `tcpcat policy check` in GitHub Actions with
  tcpcat-action (#206).

### Fixed
- A `TCPCAT_VINT` that names something that is not a program is reported
  instead of silently ignored, and a process Vint leaves behind can no
  longer keep tcpcat waiting past Vint's time limit (#190).
- A scan through a VPN tunnel (utun, wg, tun, ppp...) is no longer reported
  like a scan behind a home router: it names the VPN interface and says to
  scan without it, since a VPN service may drop most of a scan's connections
  and make every port look filtered. A connect scan through a VPN keeps 32
  connections at a time, and the AI diagnosis gives the VPN as the likely
  cause of an all-filtered result (#203).

## [1.14.0] - 2026-12-12

### Added
- `-sV` recognizes the vector databases that hold what AI apps search:
  Qdrant, Chroma, Weaviate and Milvus (its API and its management port,
  9091). It names each one from its own answer, with its version, and says
  when it lists its collections, or for Milvus its nodes, to a client with no
  key. tcpcat's AI tells how to close each one (an API key, anonymous access
  off, authorization on) and why it should stay off the internet (#171).
- `-sV` recognizes the LiteLLM gateway and says when it serves its models
  without a master key, which spends the provider keys it holds (#171).
- `-sV` reads the card of an A2A agent (`/.well-known/agent-card.json`, or
  `agent.json` before A2A 0.3): its name, version and skills, and whether the
  card declares any authentication. tcpcat sends the agent no task (#171).
- `--ai` and `tcpcat ai explain` ask Vint, tcpcat's own assistant (a small
  language model, a separate program), about up to three open ports the
  dictionary does not know (ten with `--ai-deep`), when it is installed
  (`TCPCAT_VINT`, or `vint` on the `PATH`). Its answers come after the
  report and never change a verdict; `--ai-vint=false` leaves it out, and
  without Vint nothing changes. Vint is not released yet: it will be once it
  has learned from answers written by people, in
  [vint-data](https://github.com/NycolazSec/vint/tree/main/qa) (#172), now the
  `qa/` folder of the Vint repository.
- `--profile ai` and the MCP tool `check_ai_stack` also scan Qdrant's (6333)
  and Milvus's (19530, 9091) ports. 6333, 6334 and 19530 are now in the top
  200; the default top 100 is unchanged (#171).
- The README has a new header, grouped badges, the three steps (see, decide,
  prove) and a features table (#170), and links tcpcat's listing on Glama
  (#169).

### Fixed
- The README and the code said tcpcat's port list holds 1,361 ports; it holds
  1,370 (#171).

## [1.13.0] - 2026-12-12

### Added
- The JSON report (`-j`) now includes an `"engine"` field (`"af_xdp"`,
  `"raw"`, `"udp"`, or `"connect"`) in its metadata so reports show which
  scan engine produced them, including when `--ebpf` falls back to raw
  sockets or UDP dial (`"udp"`) (#69). Contributed by @hedigrrr1 (#159).
- `-sV` says whether an SSH server offers a post-quantum key exchange
  (`mlkem768x25519-sha256` or `sntrup761x25519-sha512`, in `ssh_posture` as
  `pqc_kex` and `pqc_ready`), and flags a server that offers neither: OpenSSH
  10.1 and later warn at every connection to it. A line after service
  detection counts the SSH and TLS services that offer one and names the
  others. tcpcat's AI and the MCP `scan` tool report the same count
  (`post_quantum`), and `--ai-deep` says how to fix it for OpenSSH (upgrade
  before 8.9, or put back what a `KexAlgorithms` line removed), Go's
  x/crypto/ssh and other servers.
- tcpcat's AI recognizes Mumble (64738, TCP and UDP), a voice server meant to
  be public. Contributed by @hedigrrr1 (#160).
- tcpcat's AI recognizes TeamSpeak 3: the voice server (9987/udp) and its
  file transfer port (30033) are meant to be public, while the ServerQuery
  administration ports (10011, 10022) should stay off the internet. These
  ports are now in the top 200. Contributed by @shamilhabeebnelli (#163).
- tcpcat's AI speaks Japanese (`--ai-lang ja`). Contributed by @Daronely
  (#162).
- The README and the man page document the scan's exit status: `0` for a
  complete scan, `1` when some probes could not be sent. Contributed by
  @Aaqibhafeezkhan (#161).

### Fixed
- In English, the good news of `--ai-deep` no longer puts a space before the
  colon (`22 (OpenSSH) : only accepts key-based logins`), a French spacing.

## [1.12.1] - 2026-12-06

### Changed
- The Kali packaging metadata (`debian/`) follows 1.12.0. The description
  and the man page cover the self-hosted AI checks, `--profile` and
  `tcpcat mcp`, and list the four languages of the AI.
- The BlackArch PKGBUILD copy follows 1.12.0.

### Fixed
- When tcpcat's AI tells you to close a port, it now adds that a firewall
  rule does not stop a port Docker publishes, and how to publish it on
  127.0.0.1 instead (`-p 127.0.0.1:<port>:<container port>`). Docker
  forwards those connections to the container before the host's input rules
  see them.
- `tcpcat explain --remediate` no longer writes an nftables input rule for a
  port that Docker publishes or another rule forwards, since that rule would
  not close it. It writes a comment that says so and points to the rebind
  hint.
- The CVE line of a scan no longer ends with "not applicable to )" when no
  OS was identified. It says which records were left out and why.
- CVE matching by product name (the OSV lookup for a banner such as
  `Redis 7.4.12`) no longer lists flaws that this release does not have:
  - a fix on another release branch is no longer read as the fix of every
    branch: Redis 8.0.2 fixing a flaw says nothing about 7.4.12, which got
    its own fix in 7.4.4;
  - a distro's backported fix (`5:7.0.15-1~deb12u6`) is no longer read as
    an upstream release;
  - a vendor bulletin that covers several CVEs is judged CVE by CVE;
  - when only other branches settle it, tcpcat reads the CVE's own record,
    which lists the releases that carry the flaw. A flaw in a module or a
    fork packaged under the same name (RedisBloom, Valkey) and code that
    never reached the release's branch are left out.
  In the other direction, Bitnami's version ranges are now read, so
  Apache 2.4.49 now lists CVE-2021-41773 and CVE-2021-42013.
- Scanning from inside a network, tcpcat's AI no longer calls an AI service
  "as expected" when a probe got in without credentials: Ollama, Open WebUI,
  ComfyUI, an OpenAI-compatible server, an MQTT broker (to review, medium)
  or an MCP server (to review, high, since its tools act with the server's
  own rights). The title says that it answers anyone on the network, and the
  advice is to turn on its authentication or limit who reaches it. A Redis,
  Docker API or Elasticsearch that a deep check got into gets the same
  title.
- In `tcpcat ai explain --deep`, hosts that answered the same way share one
  line in "how the scan went", and each explanation is given once, instead
  of once per host. "A machine exposing one service" now names the service.
- A Redis, Docker API or Elasticsearch that a deep check got into no longer
  appears twice in the plan.
- A finding no longer ends with "the most serious:" and nothing after it
  when none of the version's known flaws is rated 7 or more.
- An FTP server whose greeting does not say "FTP" (`220 Floor 2 copier`) is
  no longer reported as a mail server. When the greeting names neither,
  tcpcat sends `FEAT`, which FTP servers answer and mail servers refuse,
  and falls back to the port.
- "SMBv1 is enabled" is no longer reported for a server that turned SMB1
  off: Samba answers the SMB1 request with "none of your dialects", which
  was read as SMB1 in use.
- A Telnet service that starts with option negotiation, as busybox
  `telnetd` does, is no longer reported as silent. tcpcat refuses the
  options and keeps the login prompt that follows as the banner. The
  Telnet banner signature had never matched, since a Go regexp reads the
  0xFF byte as an invalid character.
- An SMB port whose dialect the SMB2 probe read (`SMB 2.1`) is identified
  by that probe, not "by its port only".
- The banner of a Redis that answered INFO is its version
  (`redis_version:7.4.12`), not the reply's length (`$5516`).
- An HTTP service a probe identified (ComfyUI, behind its `aiohttp` banner)
  no longer carries "the detector named it Web server (HTTP)": the banner
  model reading an HTTP banner as a web server is no disagreement, and
  when the model does disagree, the evidence now says it was the model.
- Scanning from inside a network, an address where every port stayed
  silent no longer suggests that a firewall ignores you first. The alert
  says that, inside a network, it most often means no machine uses the
  address, and addresses in that case share one alert. An address that
  got "no route to host" is reported as having no machine, not as a
  firewall refusing ports.

## [1.12.0] - 2026-12-04

### Added
- `tcpcat mcp` runs tcpcat as an MCP server, so Claude, Cursor or any MCP
  client can check what a server exposes and explain it: `scan`,
  `check_ai_stack`, `explain_service` and `identify_banner`. The assistant
  only scans the targets given with `--allow` or `--scope-file`, at most 64
  addresses and 1,000 ports a call, with a TCP connect scan and no option it
  can turn on. Built on the official MCP Go SDK (MCP up to 2026-07-28).
  Each release publishes it to the official MCP Registry as
  `io.github.NycolazSec/tcpcat`, run from the container image.
- tcpcat checks the self-hosted AI stack. On every port that answers HTTP,
  `-sV` recognizes Ollama, Open WebUI, ComfyUI, vLLM, llama.cpp, other
  OpenAI-compatible APIs and MCP servers (Streamable HTTP, MCP 2026-07-28 and
  earlier, and the older SSE transport), with read-only questions, and says
  what their answers prove: models anyone can use, an Open WebUI with login
  off, no admin yet or open sign-up, an MCP server whose tools anyone can
  call. `--profile ai` scans the ports this stack uses by default, and
  tcpcat's AI explains how to close each one.
- tcpcat's AI recognizes Plex Media Server, whose Remote Access forwards port
  32400 on purpose. Contributed by @jay23606 (#141).
- tcpcat's AI speaks Bengali (`--ai-lang bn`). Contributed by
  @rayhanul-islam-git (#146).

### Changed
- When a web server answers on the usual port of a service meant to be public
  but does not say which service it is, tcpcat's AI no longer reports that
  service as "public, as expected". It asks to confirm what listens on the
  port, and a draft policy no longer requires the port to stay open (#143).

### Fixed
- tcpcat's AI lines up its columns and wraps its text by what the terminal
  shows, not by the number of characters. In Bengali, where some vowel signs
  and the mark that joins consonants take no column of their own, the table
  of `tcpcat ai model` was out of line. English, French and Spanish print
  exactly as before.

## [1.11.0] - 2026-11-30

### Added
- Shell completions: `tcpcat completion bash`, `zsh` or `fish` prints a
  completion script for every option and subcommand
  (`source <(tcpcat completion bash)`). The option definitions now live in
  one place, `config.DefineFlags`, so the completion cannot drift from them.
  Contributed by @developersnufi (#123).
- tcpcat's AI recognizes Gitea and Forgejo, and explains why a self-hosted Git
  service should not be open to everyone. Contributed by
  @avaldivieso-meraki (#98).
- tcpcat's AI recognizes Rust game servers and their RCON console, which it
  says to keep off the internet. Contributed by @jay23606 (#133).
- tcpcat's AI recognizes Uptime Kuma, whose dashboard it says to keep private.
  Contributed by @jay23606 (#137).
- tcpcat's AI recognizes Syncthing, and tells its sync port, which may be
  public, from its web interface, which should not be. Contributed by
  @jay23606 (#140).
- tcpcat's AI can speak any language. A translation is one YAML file in
  `internal/ai/locales` (`es.yaml`, `pt-BR.yaml`…) that anyone can write from
  the browser, starting from `TEMPLATE.yaml`; texts it leaves out are shown in
  English. `--ai-lang`, `--lang` and `$LANG` select it (`es_MX.UTF-8` selects
  `es`), and the numbers follow its conventions. CI checks every file: known
  texts only, and the same placeholders as the English.
  `go run ./internal/ai/localetool status` shows how much of each language is
  done.
- tcpcat's AI speaks Spanish (`--ai-lang es`). Contributed by
  @SantiagoAgudelo369 (#136).

### Changed
- tcpcat is released under the GNU AGPL-3.0 only. The commercial (OEM)
  license is no longer offered, and contributions no longer need a
  Contributor License Agreement: they are accepted under the AGPL-3.0, like
  the rest of the code. `--version` and `--license` print the new terms.
  Earlier versions keep theirs.
- The Kali packaging metadata (`debian/`) follows 1.10.0. The description
  says what tcpcat is for, and the man page documents the AI options and
  `tcpcat ai`.
- The BlackArch PKGBUILD matches the one BlackArch builds. Its license is
  AGPL-3.0-only (BlackArch's package said Apache-2.0), and its build stamps
  the version, so `tcpcat --version` no longer prints "dev" there.
  docs/DISTRIBUTION.md explains how the package is built and updated.

### Fixed
- A connect scan (`-sT`) from behind a home router no longer fills the
  router's connection table. Every filtered port kept an entry there until it
  timed out; past a few dozen connections at a time, the router dropped or
  refused new ones, the scan's own included, and every port of the target
  looked filtered. When the scan leaves from a private address towards a
  public target and `-w` is not given, it now keeps 32 connections at a time,
  and says so.
- `--open` no longer hides the closed and filtered ports from the AI. It
  still trims the console and the exports to the open ports, but `--ai` and
  `--ai-deep` read every port again, so they can still tell how a firewall
  filters the machine, or that the scan was blocked.
- A host with many filtered ports no longer prints one line per port: past
  25, they are counted in its "Not shown" line, like the closed ones. `-v`
  lists them all.
- Flaws of OpenSSH's client tools (`ssh`, `scp`, `sftp`…) found for a scanned
  SSH server are marked "client tools only, not the server", and no longer
  count in the findings summary, which now leaves out every flaw marked not
  applicable, as each host's headline risk already did.
- tcpcat's AI:
  - names the scanner's own router as a possible cause of a block when the
    scan goes through one that translates addresses (a home box), and points
    to fewer connections at once (`-w 16`) before suspecting the machine.
  - says that port 25 answering closed among filtered ports usually comes
    from an internet provider blocking outgoing mail, not from the machine.
  - says that ports which reach the machine with nothing listening may be
    services that are stopped, not only opening rules left behind.
  - warns, for a sensitive port reached from the internet, that it may be
    open for the scanner's own address only (an allow list), before telling
    to close it.
  - writes the advice about SSH answering on several ports as one sentence,
    with the ports inside it.

## [1.10.0] - 2026-11-27

### Added
- A thorough analysis mode for tcpcat's AI: `--ai-deep` on a scan, or
  `tcpcat ai explain --deep`. It verifies its own hypotheses with read-only
  follow-up probes, and never sends a credential:
  - SSH login methods and weak algorithms;
  - whether the kubelet, the Kubernetes API, the Docker API, Elasticsearch
    and Redis answer anonymous clients;
  - whether an alternate web port is Pterodactyl Wings;
  - whether port 80 redirects to HTTPS;
  - certificate problems.

  It then works out what the machine is, says what is fine, and ends with a
  plan ordered by severity, with the exact setting to change.
- A hardened lab for the AI (`test/ailab`, run in CI by the AI lab workflow).
  Nine target machines are each defended differently: an allow-list
  firewall, no firewall, ICMP rejects, silent open ports, a late SSH banner,
  a temporary limit and a ban after the scan, an SSH tarpit, nothing
  reachable. They run in their own network namespaces with real nftables
  rules. tcpcat scans each one with `--ai-deep`, and the test checks that
  the AI names the defense, and no other.
- When the host blocked the scanner, a service that answers the follow-up
  check is explained by the block ("the block, not the service, had cut
  service detection short"), not by a slow service.
- The AI recognizes an SSH tarpit (endlessh), a deliberate trap for bots
  (new dictionary entry `ssh-tarpit`). When everything is filtered, it also
  mentions that the machine may only open to a VPN or after port knocking.
- A verifiable banner model. `internal/ai/aitrain/recog.lock` pins the
  training data: the Recog commit, and the SHA-256 of every file the trainer
  reads. The trainer refuses other data unless run with `-update-lock`.
  Training is reproducible byte for byte, on x86 and ARM alike: the
  provenance in the model comes from the lock, not from the clock or git. A
  new workflow rebuilds the model on every change, in a network namespace
  with no network and as an unprivileged user, and fails unless it matches
  the committed weights. On `main`, it signs a provenance attestation:
  `gh attestation verify internal/ai/model/weights.bin --repo NycolazSec/tcpcat`.
- The AI tells how the scan went and what blocks it. Host by host, it
  separates ports closed by the machine (RST), dropped silently, refused by
  ICMP, and open but silent, and names the filtering: an allow-list
  firewall, no firewall, forgotten opening rules, a rejecting firewall, or a
  timeout too short for the latency. With `--ai-deep` it then checks this
  on the network, read-only:
  - whether the scanner was blocked during the scan;
  - whether the block lifts after 15 s (a rate limit) or not (a ban);
  - whether a host where everything was filtered answers one slow
    connection;
  - how long a silent service takes to send its banner. A banner that comes
    late is used to identify the service.
- A spinner while the AI works (`--ai`, `--ai-deep`, `ai explain --deep`):
  a twinkling star, what it is doing and for how long. It is drawn only on a
  terminal, and not at all for work that finishes at once.
- The AI says when the scan cannot be trusted, before its findings:
  - every port filtered: the machine is off or ignores the scanner. This is
    no longer reported as "no sensitive port reachable";
  - every open port silent: something on the path may be answering for the
    machine;
  - a scan run from a Kubernetes node: cluster ports may be open to that node
    only, so they are "to be confirmed" rather than critical.

### Changed
- A stronger banner model for tcpcat's AI. It is a logistic regression over
  the banner (n-grams, words, first characters, shape) with a calibrated
  port table, in place of naive Bayes. It is trained on 9,878 banners
  instead of 2,043: Recog's examples, banners generated from Recog's
  patterns, MySQL error packets and binary noise. Training covers two more
  network conditions: rebranded banners, and servers that keep talking
  after the banner. On the same held-out banners:
  - non-standard port: 95.7 % right instead of 87.2 %;
  - truncated, noisy and on a non-standard port: 91.1 % instead of 79.9 %;
  - exact product on a non-standard port: 92.9 % instead of 79.4 %.

  It stays at 100 % on standard ports and takes 375 KB.
  `go run ./internal/ai/aitrain -sweep` tunes the training on the
  calibration split, never on the test split.
- With `--ai-lang fr`, everything the AI quotes from the scanner is in
  French: the port's reason ("SYN-ACK reçu") and the probes' SSH, TLS and SMB
  warnings. The help of `tcpcat ai`, its error messages, the service names
  in `ai identify` and `tcpcat ai model` are in French too.
- `tcpcat ai model` shows the model's scores per network condition.
- `tcpcat ai identify` adds up its guesses by kind of service when it is
  unsure of the product. When it cannot decide, it says so ("FTP or SMTP?")
  instead of saying the dictionary does not know the service. The analysis
  uses the same sums: a banner that is surely FTP but of an unknown product
  is FTP.
- `tcpcat -h` prints a short help, ordered by what tcpcat is for (see,
  decide, prove). `--help-all` prints every option.
- Subcommands (`ai`, `policy`, `explain`, ...) no longer print the ASCII
  banner before their report.

### Deprecated
- The IDS/IPS evasion and packet-debugging options print a warning and will
  be removed in 2.0: `--evasion`, `--jitter`, `--ttl-jitter`, `--ttl-mode`,
  `--probe-ttl`, `--window-size`, `--source-port-mode`, `--frag`, `--decoy`,
  `--smart-bypass`, `--relay-server`, `-sI`, and the `--deep-inspect`
  family. They do not help check your own exposure.
  `--decoy auto` spoofs public DNS resolvers' addresses. See
  docs/IDS_VISIBILITY.md.

### Removed
- `-oS` (export in "leetspeak").
- The internal phase reports, test scripts and roadmap that were in
  `docs/`. Some of them still quoted speed figures that had been withdrawn.
  Git history keeps them.

### Fixed
- Closed ports that answer with a reset no longer read as "no firewall": a
  firewall that rejects with a reset looks the same from outside, and the
  AI now says so.
- "How the scan went" lists what the scan cannot tell first, then the
  story, so that "blocked during the scan" comes before "after 15 s, it
  answers again".
- The thorough analysis could wait for minutes on a port that accepts a
  connection and then says nothing (a SYN proxy, a tarpit). The SSH
  login-methods check bounded the TCP connection, but not the handshake that
  follows. It now gives up after its timeout.
- The thorough analysis' plan listed every weak SSH algorithm and the whole
  `sshd_config` fix inline, which buried the other steps. The plan now names
  the first few algorithms, and points to the port's detail, which shows each
  verified issue's fix. The `sshd_config` lines are printed one per line, to
  copy as they are (`lines` in the JSON).
- A flaw of OpenSSH's client titled "In ssh in OpenSSH ..." was counted
  against the server and listed among its most serious flaws. Client-only
  flaws are now recognized with or without the leading "In".
- The thorough analysis said nothing when a follow-up probe got no answer.
  It now reports "could not be verified".
- A port where service detection got nothing back was judged on its number
  as if confirmed. It is now marked "to be confirmed", with that evidence.
- The machine profile could read "Serving websites." without a subject. It
  now reads "a machine serving websites".
- The `.deb` and `.rpm` packages still described tcpcat with its old
  tagline. They now say what it is for, like the Homebrew formula.
- The 1.9.0 entry of this changelog listed changes merged after the v1.9.0
  tag: `--ai-deep`, the short help, the deprecations and the removals. They
  ship in 1.10.0 and are listed here.

## [1.9.0] - 2026-11-26

### Added
- tcpcat's AI. It runs offline, inside the binary, and says what to fix, why
  and how, in English or French. Every statement comes with its evidence.
  Use it with `--ai` on a scan, or with
  `tcpcat ai explain|policy|identify|model`. It is made of three parts:
  - a dictionary of about a hundred services
    (`internal/ai/kb/services.yaml`);
  - a banner model trained on Rapid7 Recog under seven simulated network
    conditions: on a non-standard port it names the right kind of service in
    91 % of cases, against 20 % for port conventions;
  - reasoning that weighs CVEs, sets aside client-only OpenSSH flaws and
    spots replies from a middlebox.

  See docs/AI.md.
- `-p-` (and `-p 1-`, `-p -1024`) for open-ended port ranges, as in Nmap.
- Minecraft servers are recognised with the server-list status ping, which
  is read-only and reports the version and player count.

### Changed
- tcpcat now says what it is for: know what your servers expose (see,
  decide, prove). The README, the `--help` banner, the package descriptions
  and CITATION.cff were rewritten around it.
- The default `--rate` is 1000 packets/s (it was 500).

### Fixed
- `--top-ports 1000` scanned only 59 ports. The list was rebuilt and now
  holds 1,361 ports, in this order: the ports most often open, every port
  the AI dictionary can judge, common service ports, then 1 to 1024. It is
  tcpcat's own list, not copied from another scanner.
- Hosts that silently drop most ports are no longer scanned at about 170
  probes/s whatever `--rate` said. Each silent probe holds its slot for
  every retry, so the probe window now grows on silence, up to what
  `--rate` needs. It only does so while no congestion is visible, and
  `--rate` stays the ceiling.
- Service detection asks silent ports over HTTP, then over TLS when the
  server says it speaks TLS. This catches a web server on an unusual port
  (an Apache on 8090 used to show as `unknown`) and TLS APIs on any port.
- The Kubernetes API is recognised from its JSON `Status` answer
  (`kubernetes-api`).
- tcpcat's AI treats "HTTP" as a transport. HTTPS on 10250 is judged as the
  kubelet and HTTP on 2375 as the Docker API, not as a public website. A
  website on a port other than 80/443 is flagged for review.

## [1.8.1] - 2026-11-23

### Fixed
- Homebrew: the release now updates `Formula/tcpcat.rb` in the tap. v1.8.0
  wrote its formula to the tap's root, which Homebrew ignores, so
  `brew install nycolazsec/tap/tcpcat` kept installing 1.7.0.
- CVE lookups no longer report vulnerabilities that were fixed before the
  detected version. A lookup by name returns every ecosystem's view of a CVE,
  and tcpcat matched the version against all of them: an Ubuntu release that
  never shipped a fix, or another package listed in the same record, made
  every version "affected" (OpenSSH 10.0p2 was flagged with CVE-2023-38408,
  fixed in 9.3p2). Upstream versions are now compared with the release that
  fixed the CVE, and only the scanned package's own entries count.
- On Debian, the distro's own answer is used: a banner such as
  `OpenSSH_10.0p2 Debian-7+deb13u4` is matched against Debian's records for
  that release (the lookup used to send the whole banner as the version and
  silently fell back to the upstream match), so backported fixes are no
  longer reported, nor issues Debian rates `unimportant` for its build.
- OSV `last_affected` range events are honoured.

## [1.8.0] - 2026-11-22

### Added
- Homebrew: `brew install nycolazsec/tap/tcpcat` on macOS and Linux. Each
  release publishes the formula to
  [NycolazSec/homebrew-tap](https://github.com/NycolazSec/homebrew-tap).
- Benchmark results across a real network (two servers 11 ms apart, through
  a WireGuard tunnel) in `docs/BENCHMARK_RESULTS.md`, and how to run the
  benchmark through a tunnel interface in `benchmarks/README.md`.

### Changed
- Raw scans (`-sS`, `-sA`, `-sW`, `-sN`, `-sF`, `-sX`, and AF_XDP) adapt how
  many probes are in flight when `-w` is not given. Each worker waits for its
  probe's reply, so throughput is about workers ÷ round trip: the old fixed
  default (CPU cores × 32) capped a scan across a real network well below
  `--rate` (128 workers at 11 ms is about 11,700 probes/s). The count now
  starts at that default and moves like a TCP congestion window: it grows
  while probes are answered on their first attempt, up to twice what `--rate`
  needs in flight (rate × round trip) and at most 4,096; it stops growing
  while the round trip is above twice the fastest one seen, the sign of a
  queue building before it overflows; and it drops to 70% when a reply only
  came after a retransmission, the congestion signal Nmap uses. A port that
  never answers (a firewall) does not slow the scan, and the window never
  goes below the old default. `-w` still fixes the count, and connect, UDP
  and idle scans and the `safe-production` and `ot` profiles are unchanged.
  A scan says how the window moved, and warns when 1% or more of the replies
  needed a retransmission. Across a real network this took a full-range
  scan of two hosts from 11.95 s to 5.38 s at 25,000 pps and from 12.07 s
  to 3.75 s at 100,000 pps (Nmap: 13.4 s), every run finding every open
  port; on a LAN it is unchanged.
- Kali packaging metadata (`debian/`) and the BlackArch PKGBUILD follow
  v1.7.0.

### Fixed
- `benchmarks/lab/report.py` quotes speed ratios against tcpcat's raw-socket
  engine when the AF_XDP engine was not run, instead of reporting that it had
  no valid run.

### Removed
- `docs/COMPETITIVE_ANALYSIS.md` and `docs/COMPETITOR_MATRIX.md`, which still
  quoted the withdrawn speed figures.

## [1.7.0] - 2026-11-17

### Added
- `--ebpf-copy`: keep the AF_XDP engine when it can only run in copy mode
  (see Changed).

### Changed
- `--ebpf` now uses the raw-socket engine when AF_XDP can only run in copy
  mode (veth, most virtual NICs, drivers without zero-copy), and says so. In
  copy mode every frame is still copied through the kernel and one thread
  owns the AF_XDP send ring, so a full-range lab scan was about 4 times
  slower than the raw-socket engine, which sends from every core.
  `--ebpf-copy` keeps AF_XDP anyway; so does `-f`, which only the AF_XDP path
  implements.
- Raw-socket scans (`-sS` without `--ebpf`, and `-sA`, `-sW`, `-sF`, `-sN`,
  `-sX`, idle) use about 5 to 8 times less CPU per probe. Every probe used to
  open, bind and close its own send socket and look up its source address
  (a UDP dial plus two netlink dumps); one send socket per interface is now
  shared and the address is cached for a few seconds. Measured on Linux 6.12:
  from about 200 to 21-42 µs of CPU per probe, 90 to 20 allocations. In the
  benchmark lab (`benchmarks/`), a full-range SYN scan of two hosts went from
  4.5 s and 25 s of CPU to 1.3 s and 6.7 s.

### Fixed
- `--ebpf` no longer crashes when a send fails for good, for instance when
  the interface goes down mid-scan: the AF_XDP library panicked on any
  unexpected `sendto` error, from the sender or from the receive loop
  sending a RST. The error is now reported once, the remaining ports are
  reported with the reason "Not probed: AF_XDP transmit failed", the reports
  are still written, and the scan exits 1 since it is incomplete.
- The macOS installers (`.pkg`, `.dmg`) shipped a binary that reported
  `tcpcat dev (commit none, built unknown)`: `build-dmg.sh` built it without
  the version stamp the other release archives get. It now carries the
  release version, commit and build date.
- A release no longer goes out without its macOS installers when GitHub has
  no macOS arm64 runner to give (v1.6.0's installer job was never picked up):
  the job falls back to the Intel macOS image, and `macos-installers.yml`
  can rebuild the installers of an existing release by hand.
- `--ebpf` reported open ports as FILTERED when it ran many probes at once,
  without having sent them. With `-w 4096` (the default on a 128-core
  host), a lab scan found 3 of its 80 open ports, and 91 % of its probes
  were reported FILTERED with the reason "XDP TX Ring Congestion" although
  none of them had left. Three causes are fixed:
  - A probe whose frame found the send queue full gave up at once. It now
    waits for room, so the scan slows down to what the engine can send.
  - A probe's timeout started when its frame was queued, so frames waiting
    behind thousands of others timed out before they had left. The timeout
    now starts when the frame is on the TX ring.
  - In copy mode the kernel sends at most 32 frames per kick, and the rest
    of each 64-frame batch waited in the TX ring until it filled and new
    probes found no room. The engine now kicks again until the ring drains.

  The same lab scan now finds all 80 open ports at 256, 1 024, 4 096 and
  8 192 workers, with no timeout. A probe that still cannot be sent is
  reported with the reason "Not probed: AF_XDP transmit queue saturated",
  and the end of the scan says how many there were.

## [1.6.0] - 2026-11-17

### Added
- `--profile ot` runs a per-target latency circuit breaker: it learns each
  target's baseline round-trip time and aborts the scan on a target whose
  latency rises in a sustained way (over +15%) or that stops answering after
  it had answered, so a fragile industrial/OT device (PLC, camera, building
  controller) is not pushed over by the scan. Skipped ports carry the reason
  and every trip is logged at the end of the run.
- `--ebpf` now asks the kernel for AF_XDP **zero-copy** when the hook is
  attached in the driver's native path, so the NIC can DMA frames straight
  into the socket's UMEM. It falls back to copy mode when the driver or
  interface does not support zero-copy (generic attach, veth, many cloud
  NICs); `--debug` reports which mode is in use.
- `tcpcat drift <before.json> <after.json>`: compare two `tcpcat inventory`
  snapshots of the same host and report what changed in its exposure -- a port
  that started listening, one that stopped, one that widened from loopback to
  every interface (the usual sign of a service rebinding after an update), and
  the program behind a port changing. Ports newly reachable from outside are
  listed first; a plain restart (same program, new PID) is not flagged. `-j`
  writes the diff as JSON and the exit code is 1 when anything became
  externally reachable, so it gates a CI job between audits.
- `tcpcat explain --remediate <file>`: for every port classified EXPOSED or
  FORWARDED that no `--expect`/policy allowed, generate the defensive config
  that closes it -- an nftables rule (the live line drops the port off
  loopback, a commented line is the allow-list template to edit), a systemd
  drop-in that confines the unit with `IPAddressDeny=any`/`IPAddressAllow`,
  and a Kubernetes default-deny-ingress NetworkPolicy when the owner is a pod.
  The policy selects the pod's workload by its labels, which `tcpcat
  inventory` now records (`pod_labels`, read through kubectl) without the
  per-revision hashes; when they are unknown it carries a placeholder
  selector that matches no pod until edited, never an empty one (which would
  cut ingress to every pod of the namespace). Each policy is named after its
  pod and port. Everything written is inert text to review and apply by hand; tcpcat runs
  none of it. `--remediate-key` signs each bundle with an Ed25519 key from
  `tcpcat evidence keygen`.
- WebAssembly dissector SDK. A dissector can now talk to the port it is run
  against through one sandboxed host function, `tcpcat.probe`: it reaches only
  the host and port being scanned, at most 4 probes of 64 KiB per run.
  `examples/wasm-dissector/` is a TinyGo template (a Redis dissector in about
  30 lines) that `./build.sh` compiles to a `.wasm` file `--scripts` loads as
  is; [docs/WASM_SDK.md](docs/WASM_SDK.md) documents the ABI for other
  languages.
- Dissector results are stored in the JSON report, per port, under `scripts`.
- `benchmarks/`: a reproducible benchmark. `./benchmarks/run.sh` builds tcpcat
  from the checkout, starts targets with a known set of open ports, runs
  tcpcat, Nmap and naabu under the same rate ceiling, and writes a report with
  the kernel, NIC, versions, timings, CPU time, packets dropped and, for every
  run, whether each open port was found. A run that misses a port is marked
  invalid whatever its speed.
- `--debug` with `--ebpf` prints, per queue, the frames received and sent and
  the replies the kernel dropped.
- `tcpcat passive [--duration <d>] [--json]`: discover what a host listens on
  and who it talks to by watching the kernel instead of probing it -- nothing
  is sent on the wire. An eBPF program on the `sock/inet_sock_set_state`
  tracepoint reports every socket entering LISTEN and every connection
  reaching ESTABLISHED, inbound and outbound told apart. Linux 5.8 or later,
  root or CAP_BPF, IPv4 for now; see
  [docs/PASSIVE_DISCOVERY.md](docs/PASSIVE_DISCOVERY.md).
- `tcpcat scripts search|info|install|list|remove|dir`: install WASM
  dissectors from a hub, a static `index.json` that pins each module's
  SHA-256. `install` verifies the digest before writing the module, so a
  tampered or corrupted `.wasm` is refused; `--scripts "$(tcpcat scripts dir)"`
  loads what was installed. The default hub is
  [NycolazSec/tcpcat-scripts](https://github.com/NycolazSec/tcpcat-scripts);
  `--index` or `$TCPCAT_SCRIPTS_INDEX` points at another one, and
  `examples/scripts-hub/` is a reference hub to fork.
- Multi-arch container images (linux/amd64 and linux/arm64) are published to
  `ghcr.io/nycolazsec/tcpcat` with every release, tagged with the version and
  `latest`.

### Fixed
- Only the first target given on the command line was scanned:
  `tcpcat <host1> <host2>` silently ignored `<host2>`. All targets are scanned
  now, separated by spaces or commas.
- `--ebpf` found nothing on hosts of the scanner's own network: every frame was
  addressed to the first entry of the ARP table instead of the target's own MAC
  address (or the gateway's, for routed targets).
- `--ebpf` missed open ports and slowed down sharply from a few thousand
  packets per second: its AF_XDP sockets used 64-slot rings, so probes were
  dropped before being sent and replies before being read, and the receive
  loop and the senders shared the socket's frame table without a lock. Rings
  are now sized for a scan and that table is locked.
- SYN scans (`-sS` without `--ebpf`) missed open ports at high rates: the raw
  receive socket kept the kernel's default buffer, which overflowed under the
  burst of replies.

### Security
- A crafted ICMP "port unreachable" reply could make the `--ebpf` engine read
  past the end of the frame.

### Changed
- `--ebpf` batches transmitted frames: AF_XDP has a single TX ring, so a
  dedicated flusher coalesces up to 64 probe frames into one Transmit (one
  sendto) instead of one syscall per probe. In copy mode on a loaded or
  virtualized host, the per-probe sendto under the socket lock was the main
  wall-time cost.
- `--ebpf` receive is now interrupt-driven and unpinned in copy mode;
  busy-poll and CPU-pinning are kept only for the zero-copy path where
  they help. In copy mode (virtual NICs, generic attach, drivers without
  zero-copy) the spinning pinned RX thread only burned a core and, on a
  busy or virtualized host, slowed the scan by stealing a vCPU and
  serializing transmit (a loaded server ran the copy-mode scan at ~15k pps
  against ~25k on an idle one). `--debug` reports the RX mode.
- The speed figures published so far (2.62x faster than Nmap, 4.69x faster
  than naabu) were measured while only the first of the two targets was being
  scanned, and without checking that every open port was found. They are
  withdrawn; see [benchmarks/README.md](benchmarks/README.md) for the protocol
  that replaces them.
- Console output is condensed: a finding that enumerates items (weak ciphers,
  MACs, key exchanges) shows what fits on one line then `(+N more)`, and each
  port lists its 8 highest-CVSS CVEs followed by `... and N more`. The JSON,
  SARIF and XML reports still carry every CVE and the full finding text.

## [1.5.0] - 2026-10-10

### Added
- `tcpcat policy check <policy.yaml> --from <vantage>`: segmentation testing as
  code. A YAML policy declares zones and, per vantage point, which TCP ports may
  (`allow`) or must (`require`) be reachable; tcpcat checks them with connect
  probes and exits 1 on any violation, with JSON and SARIF reports.
  `tcpcat policy matrix` merges reports from several vantages into one table.
- `--dual-stack`: scan the IPv6 address published (DNS AAAA) for each IPv4
  target on the same ports and report ports open on IPv6 only, the usual sign
  of firewall rules written for IPv4 alone. New `dual_stack` JSON field and
  `DUAL-STACK-IPV6-ONLY` SARIF rule.
- `--evidence <file>` (+ `--evidence-key`): a bundle of every open port with
  when, from where and how it answered, secrets redacted, a SHA-256 digest and
  an optional Ed25519 signature. `tcpcat evidence keygen|verify` manage keys and
  check integrity; `tcpcat replay <bundle>` re-probes each finding and exits 0
  only when all are fixed.
- With `-sV`, unrecognized services are grouped across hosts by normalized
  banner, with a suggested signature; `--fingerprints-out` exports the groups
  without addresses or raw banners.
- `tcpcat inventory` + `tcpcat explain`: exposure attribution. `inventory`
  (Linux, run on the host, reads /proc) lists every listening TCP socket with
  its owner: process, systemd unit, Docker container (docker-proxy included)
  or Kubernetes pod. Copied to another machine, `tcpcat explain
  inventory.json` probes the host from there and classifies each port as
  EXPOSED (owner and a concrete fix), FORWARDED (NAT, Docker or Kubernetes,
  with the Service named), SHIELDED (only the firewall protects it), REFUSED
  (e.g. a stale Docker port mapping), LOCAL or UNTESTED. Control ports detect
  a VPN, proxy or anti-DDoS device answering for the host, and explain then
  refuses to report. Exits 1 when a port not declared with `--expect` is
  reachable.

### Changed
- SARIF locations for IPv6 addresses are now bracketed (`tcp://[2001:db8::1]:22`).
- Subcommands (`policy`, `inventory`, `explain`, `evidence`, `replay`) print the
  startup banner; the scan engine gained a quiet mode for them.

### Fixed
- Host names containing a dash (`my-server.example.com`) were rejected as
  malformed IP ranges ("invalid range format"). Only targets made of digits,
  dots and a dash are now treated as ranges.

## [1.4.4] - 2026-10-09

### Security
- Local web UI (`--web`): API requests now require a random per-session token,
  delivered in the URL printed at startup. Requests whose `Host` header doesn't
  name the listener (DNS rebinding) or whose `Origin` is another site
  (cross-site requests) are rejected, and responses set anti-framing and
  `nosniff` headers. Up to v1.4.3, any web page open in the operator's browser
  could start a scan through `POST /api/scan` while `--web` was running. A
  warning is printed when listening beyond loopback.

## [1.4.3] - 2026-10-09

### Added
- `--exploit-intel`: enrich correlated CVEs with CISA KEV (known-exploited)
  and FIRST.org EPSS scores, and reorder each host's findings KEV-first, then
  by EPSS, then CVSS. New `known_exploited`/`epss`/`epss_percentile` JSON
  fields and console badges. Best-effort and opt-in (adds live lookups).
- `-oH`: export a self-contained, responsive HTML report (summary cards,
  per-host open ports, CVEs with CVSS/severity and KEV/EPSS badges). Rendered
  with `html/template`, so host-supplied banners/CVE titles are auto-escaped.
- `--notify-webhook`: when a scan's comparison against `--baseline` finds a new
  open port, a changed service/version, or a new CVE, POST an alert to a
  Discord, Slack, or generic HTTP webhook. Nothing is sent when nothing
  changed. Point `-j` and `--baseline` at one state file for scheduled
  attack-surface monitoring.
- `--config`: load flag defaults from a flat `key: value` file (a flat YAML
  file works too); command-line flags override it.
- SSH configuration audit (`ssh_posture`): `-sV` reads an SSH server's offered
  key-exchange/host-key/cipher/MAC algorithms and flags weak or deprecated
  ones (SHA-1 kex, `ssh-rsa`/`ssh-dss` host keys, CBC/arcfour/3DES ciphers,
  MD5/SHA-1/truncated/64-bit MACs, legacy protocol 1.x).
- MQTT (TCP 1883), CoAP (UDP 5683) and IPMI/BMC (UDP 623) service probes, with
  a finding for an MQTT broker that accepts anonymous connections.

### Changed
- Load the `--baseline` before exports run, so `-j` and `--baseline` can share
  one state file; a missing baseline is treated as the first run, not an error.

### Security
- Release artifacts are now signed with cosign (keyless) and ship a CycloneDX
  SBOM per archive. See "Verifying a release" in the README.

## [1.4.2] - 2026-09-30

### Added
- `--profile ot`: a gentle scan profile for fragile industrial/OT networks
  (PLC, RTU, ICS). Forces a full TCP connect scan (never raw SYN, UDP or
  eBPF), one connection at a time, 5 pps, timing `-T 1`, and disables every
  crafted-packet feature. When no ports are given it scans a curated set of
  industrial control ports and names the protocol behind each (Modbus,
  S7comm, EtherNet/IP, DNP3, BACnet, OPC UA, PROFINET, IEC-104, and more).
- Port-based naming for common OT/ICS protocols in service detection, so an
  open control port is identified without sending it any active probe.
- `--ot-probe`: opt-in, read-only OT identification. Sends one well-formed
  protocol query per supported port to read the exact vendor/product/version
  (Modbus function 43 / MEI 14 "Read Device Identification", and EtherNet/IP
  "List Identity"), which feeds CVE correlation. Never sends malformed frames,
  never writes to the device, and is never enabled automatically by the `ot`
  profile.

### Changed
- **License: tcpcat is now dual-licensed (AGPL-3.0 or commercial), not
  Apache-2.0.** The public version is free and open source under the GNU
  Affero GPL v3.0; embedding it in a proprietary product or hosted service
  without the AGPL's copyleft obligations requires a commercial (OEM) license
  (see COMMERCIAL-LICENSE.md) -- the dual-license model used by MySQL and
  others. Versions up to and including v1.4.1 remain under the Apache License
  2.0 (LICENSE-Apache-2.0.txt). This applies to later versions only.
- TLS inspection and JARM fingerprinting now cover any open port, not just
  443/8443: a broader set of implicit-TLS ports is always inspected, and with
  `--jarm` a TLS handshake is attempted on every open port so JARM covers a
  TLS service the fast `--ebpf` scan finds on a non-standard port.

### Fixed
- TLS and JARM results were only attached to the output for web ports; a TLS
  service on a non-web port had its fingerprint computed but dropped.

### Removed
- Dropped the unused `pkg/rawnet` package (dead code that also broke the
  Windows build) and an unreachable AF_XDP host-discovery branch.

## [1.4.1] - 2026-09-28

### Added
- Debian packaging (`debian/`) following Kali Linux's conventions for Go
  tools, including a `tcpcat(1)` man page, so the tool can be packaged for
  Debian-based distributions.

### Changed
- The Go module path is now `github.com/NycolazSec/tcpcat` (was `tcpcat`):
  `go install github.com/NycolazSec/tcpcat/cmd/tcpcat@latest` now works, and
  distribution packaging can rely on the standard import path.
- Release packages (.deb/.rpm) now list https://tcpcat.io as the project
  homepage.

## [1.4.0] - 2026-09-26

### Added
- `--debug` flag: hides low-level eBPF/XDP engine diagnostics (interface
  auto-detection, XDP hook attach/detach, ring buffer setup, NAPI tuning
  hints, phase timings) by default; scan results and real warnings/errors
  stay visible unconditionally.
- ARP-based host discovery for targets on the interface's own subnet:
  settles most of a LAN /24 in milliseconds instead of paying every
  unresponsive host's full ICMP/TCP discovery timeout, falling back to the
  existing ping-based discovery when ARP isn't available (no CAP_NET_RAW,
  non-Linux, etc.).
- `--show-closed`: CLOSED ports are now rolled into a single "Not shown: N
  closed port(s)" line per host by default so open ports aren't buried in a
  large scan; `--show-closed` restores the old per-port listing. JSON/SARIF
  and other exports are unaffected -- console display only.
- Findings summary by severity (critical/high/medium/low/info, each with
  its count and affected hosts) printed before the final "Scan completed"
  line.
- Distro-aware CVE correlation: recognizes Debian's `+debNNuM` and Ubuntu's
  `~ubuYYMM` package-version suffixes and checks them against the distro's
  own OSV ecosystem, so an already-backported fix isn't misreported as
  still-vulnerable from the upstream version string alone.
- CVE applicability annotations: a CVE whose title names an OS or optional
  component tcpcat didn't detect (e.g. Windows-only, requires wsrep/Galera)
  is now flagged `not_applicable`/`requires_component` instead of silently
  counting toward a host's risk severity.
- TLS certificate reuse detection: flags a certificate fingerprint seen on
  more than one distinct host (shared load balancer/CDN, or an unintended
  shared private key), alongside each host's JARM fingerprint.
- PostgreSQL missing-TLS and SMB signing/SMBv1 findings surfaced as their
  own console/JSON entries.
- Active scan profile announcement: `--profile safe-production` now prints
  what it changed (rate/timing/evasion/-sV) right after the banner instead
  of applying silently.

### Changed
- Console color palette consolidated to red/white/black: warnings, tips,
  and `--help` section headers now use a consistent red/white/gray scheme
  instead of a mix of yellow/cyan/green; the startup banner and OPEN
  (green) / CLOSED (red) port results keep their original colors.
- Rate limiter reserves 64 evenly-spaced token slots per sleep instead of
  sleeping once per packet, fixing throughput collapsing far below the
  requested `--rate` on large high-rate scans (measured ~2,500pps actual
  against a requested 25,000pps on a 327k-job scan).
- OS detection: reported once per host instead of repeated on every open
  port, single-sample confidence capped at 90%, and "Linux 3.x-5.x"
  relabeled "Linux 3.x-6.x" to match what the fingerprint actually covers.
- Vulnerability-lookup outcome messages harmonized into one consistent
  format across the "found", "zero after filtering", and "skipped" cases.

### Fixed
- **Security:** the eBPF/XDP hook redirected *all* traffic on interfaces
  without per-queue sysfs entries (a Linux bridge, the common `--ebpf`
  target) into tcpcat's own socket instead of just the scan's own probe
  traffic -- confirmed as the cause of a full network freeze (SSH cut,
  k3s pods destabilized) on a shared Docker bridge during testing. The
  eBPF classifier now only redirects the scan's own probe/discovery
  traffic; everything else passes through the kernel stack untouched.
- The eBPF collection (program + map) is now explicitly released on
  shutdown instead of relying on Go's GC finalizer or process-exit
  cleanup, removing a multi-second hang some interfaces hit after
  "eBPF XDP hook detached successfully".
- A worker-goroutine panic no longer kills the whole scan; the XDP hook is
  now also detached on an unrecovered panic in the main goroutine, so a
  crash can no longer leave the interface's traffic silently redirected.
- HTTP service detection now correctly identifies the server behind an
  HTTP/2-only TLS port instead of reporting a bare `ssl/h2`.
- MySQL/MariaDB banners no longer show raw handshake bytes
  (length/sequence/salt) mixed into the printable version string.
- SARIF export: empty scans no longer serialize `results`/`rules` as JSON
  `null` (invalid per the SARIF 2.1.0 schema), and `shortDescription` is
  now the required message object instead of a bare string. `--sarif` and
  `--audit-log` now print the same export-confirmation line every other
  format already did.
- Port 139 identified as `netbios-ssn` instead of `unknown`.

## [1.3.0] - 2026-09-25

### Added
- `-sV`/`--jarm` now enumerate exactly which TLS versions a server
  completes a handshake with (down to TLS 1.0), separate from the version
  it negotiates by default -- a server can default to TLS 1.3 while
  still accepting a downgrade to TLS 1.0/1.1 from a client that asks for
  it, which is the real legacy-protocol exposure an audit cares about.
  Flags legacy-version acceptance as a finding
  (`internal/service/tls.go`'s `probeSupportedTLSVersions`).
- `--jarm` now matches a computed hash against a small, sourced table of
  known JARM fingerprints -- Cobalt Strike, Metasploit, AsyncRAT, Merlin
  C2, Trickbot, and major CDN/service families, cross-referenced against
  the reference `salesforce/jarm` README, plus a Go `net/http` default
  TLS server fingerprint captured and verified locally
  (`internal/service/jarm_db.go`).

### Fixed
- `-sV` no longer prints `(OS: )` with nothing after it when OS detection
  left the field genuinely undetermined rather than explicitly
  "unknown".
- A TLS handshake that succeeds but whose application layer nothing
  above recognises (e.g. an HTTP/2 endpoint whose binary preface never
  looks like "HTTP/") now reports `ssl/h2`/`ssl/http`/`ssl/unknown`
  (via the negotiated ALPN) instead of a bare `unknown`, which discarded
  the one thing that was actually verified.
- A certificate expiring within 48h now escalates to a critical,
  hour-granular warning (`~24h`) instead of a misleadingly calm
  "expires in 0 day(s)" from a floored day count.
- A certificate SAN mismatch is downgraded to informational, with the
  actual SANs listed, when the target was scanned by bare IP (expected --
  most certificates only carry DNS SANs); scanning by the wrong hostname
  still reports at full warning severity.
- Vulnerability lookup now prints an explicit message when it's skipped
  (no service version detected) or finds zero matches, instead of
  staying silent in both cases indistinguishably from "not run yet".
- Section separators lengthened to match the JARM hash line's width.

## [1.2.0] - 2026-09-25

### Added
- `-i`/`--interface <iface>`: pin a scan to a specific network interface
  instead of the auto-detected default-gateway interface. Fixes scanning
  targets only reachable through a local virtual interface -- a Docker
  bridge (`br-*`), a VPN tunnel, or a secondary NIC -- which auto-detection
  never picks since none of those carry the default route. Validated at
  startup via `net.InterfaceByName` (a clear fatal error if the interface
  doesn't exist), and threaded through every scan path: the AF_XDP/eBPF
  engine attaches its XDP hook to this exact interface
  (`internal/scan/xdp.go`), raw-socket scans (`-sS`/`-sA`/`-sW`/`-sN`/
  `-sF`/`-sX`) bind their send/receive sockets to it via `SO_BINDTODEVICE`
  on Linux (`internal/scan/raw_tcp.go`), and TCP Connect scans (`-sT`)
  dial from its address (`internal/scan/connect.go`,
  `internal/evasion/dialer.go`). New shared `internal/netiface` package
  resolves the interface's IP/subnet/MAC directly, bypassing the old
  UDP-dial-based default-route guess.

## [1.1.0] - 2026-09-23

### Added
- `--jarm`: opt-in active JARM TLS server fingerprinting on TLS ports
  (`internal/service/jarm.go`). Sends 10 deliberately varied ClientHellos
  (TLS version, cipher ordering, GREASE, ALPN set, extension ordering) and
  fuzzy-hashes the responses into a 62-char fingerprint -- a direct,
  byte-for-byte port of the reference `salesforce/jarm` implementation
  (BSD-3-Clause), validated against it live: identical hashes for
  google.com, cloudflare.com, and github.com. Opt-in (10 extra
  connections/non-standard ClientHellos per target), reported as
  `jarm.hash` in JSON and an XML attribute.
- `-sV`'s TLS probe now reports post-quantum key-exchange readiness
  (`internal/service/tls.go`). Go 1.26's `crypto/tls` already offers a
  hybrid ML-KEM group (`X25519MLKEM768`, `SecP256r1MLKEM768`, or
  `SecP384r1MLKEM1024`) by default on every TLS 1.3 ClientHello; this reads
  back which group the target actually negotiated (`pqc_group`/`pqc_ready`
  in JSON, plus an XML attribute) and warns when a TLS 1.3 target falls
  back to a classical-only group instead. No new handshake, no new flag --
  it rides the existing independent TLS probe.
- `--mptcp`: opt-in Multipath TCP detection. A SYN scan (`-sS` or `--ebpf`)
  advertises an MP_CAPABLE option (TCP kind 30, RFC 8684) in its SYN, and a
  target that also speaks MPTCP echoes MP_CAPABLE in the SYN/ACK -- so its
  presence in the reply marks a multipath-capable stack (an OS default on
  recent Apple/Android devices and on operator/CDN front ends like
  Cloudflare). It rides in the SYN the scan already sends, so it costs no
  extra packets, and the reply's option is read from the frame already
  captured for OS detection. It is opt-in because adding the option to
  every SYN would shift the OS fingerprint; the default probe is unchanged,
  byte for byte. Reported as `[MPTCP]` in the reason and `mptcp` in JSON.
- QUIC / HTTP/3 detection on UDP 443 and 8443 (`internal/scan/quic_probe.go`).
  Rather than forge a full encrypted QUIC Initial (fragile crypto where one
  wrong byte reads as "no QUIC"), the probe sends a long-header packet
  stamped with a GREASE version no server implements; RFC 9000 requires any
  QUIC server to answer with a Version Negotiation packet listing its
  supported versions, regardless of the payload. That is an unambiguous
  QUIC marker nothing else on UDP produces -- so 443/UDP now comes back as
  `open (quic)` on an HTTP/3 host and stays silent otherwise. Verified live
  against google.com, 8.8.8.8 and 8.8.4.4 (all `open (quic)`) with no false
  positive on a non-QUIC host.

### Removed
- `internal/scripting`: dropped `ExploitFrameworkV2`'s code-loading path
  (`ExploitModule.Code` was passed straight into the Wasm runtime and
  executed against a target's `ip:port`) and the unused `PayloadGenerator`
  stub. CVE metadata is now handled by `AdvisoryCatalog` /
  `VulnerabilityAdvisory`, which only ever compares version strings --
  it holds no executable payload and never runs anything against a host.
  Behavior for existing callers (there were none outside this package's own
  tests) is unaffected; this removes a capability, it does not rename one.

## [1.1.0-beta.2] - 2026-09-17

### Added
- AF_XDP receive path now uses busy-polling and per-queue CPU pinning
  (`internal/scan/xdp_busypoll.go`). Each XSK socket is switched into
  preferred busy-poll mode (`SO_PREFER_BUSY_POLL` + `SO_BUSY_POLL` +
  `SO_BUSY_POLL_BUDGET`), and each per-queue RX goroutine is locked to a
  stable core (`runtime.LockOSThread` + `SchedSetaffinity`). At the
  multi-Mpps rates a SYN sweep produces this keeps the RX ring from
  overflowing (a dropped reply reads as a filtered port) and keeps CPU off
  the softirq path. All of it is best-effort: the sockopts touch only
  tcpcat's own fd and are skipped on kernels older than 5.11, and an
  unpinnable loop still runs. The interface's system-wide NAPI tunables
  (`napi_defer_hard_irqs`, `gro_flush_timeout`) are surfaced as a hint
  rather than silently rewritten, since they are the operator's NIC.
- AF_XDP scan probes now wake on their reply instead of polling
  (`internal/scan/xdp_waiters.go`). Each probe published its result into a
  shared map that the scanning goroutine polled on a 5 ms timer, which
  floored every probe's latency at ~5 ms even when the reply came back in
  0.2 ms -- so against same-subnet hosts, throughput was capped near 200
  probes/sec/goroutine by the poll granularity alone, not the wire. Probes
  now register a channel keyed by target before transmitting (mirroring the
  raw-socket path's rxWaiters), and the RX loop delivers the reply straight
  into it the instant a matching frame arrives; a local reply completes
  immediately. Registering before the transmit closes the race where a
  sub-millisecond reply arrives before the waiter exists, and a reply with
  no waiter is now dropped rather than leaked into the map forever as the
  old code did on every timed-out probe.
- UDP scanning now sends real protocol payloads (`internal/scan/udp_payloads.go`).
  The scanner used to fire an empty datagram, which almost no UDP service
  answers, so nearly every port came back `open|filtered` -- a non-answer.
  It now sends a valid request for the service a port is known to carry
  (DNS/53, NTP/123, SNMP/161, NetBIOS/137, IKE/500, SSDP/1900, mDNS/5353,
  SIP/5060, RPC portmapper/111, TFTP/69), turning most of those into a
  definite `open` and, when the reply matches the protocol's signature, a
  free service identification (e.g. `open (dns)`). `--data-string` still
  overrides the built-in payload, and a port with no known probe falls back
  to the previous empty-datagram behaviour.
- `--resume <file>`: an interrupted scan can be finished by re-running the
  same command with the same `--resume` file (`internal/scan/checkpoint.go`).
  Each result is appended to the file as JSON Lines as it is produced, so a
  Ctrl-C, dropped SSH session, or crash loses nothing; on the next run the
  target/port pairs already recorded are skipped and their results merged
  back into the output, the way nmap's and masscan's `--resume` work. The
  file doubles as a complete record of the finished portion, and a corrupt
  file is reported rather than silently restarting from zero.
- Curated banner signature table for service detection
  (`internal/service/signatures.go`). The passive banner grab used to
  recognise a few protocols by a bare prefix ("220" -> `smtp`) and rarely
  captured a version. It now matches the exact product and version --
  OpenSSH, vsftpd, ProFTPD, Pure-FTPd, Postfix, Exim, Sendmail, Dovecot,
  nginx, Apache, lighttpd, IIS, Caddy, MongoDB, Elasticsearch, MariaDB,
  RabbitMQ and more -- reporting e.g. `proftpd 1.3.5` where it used to say
  a bare `ftp`. This matters beyond cosmetics: CVE correlation keys on the
  product name and version, and a generic `ftp`/`smtp` with no version
  matches nothing. An unrecognised banner still falls back to the generic
  protocol name, so nothing regresses.

### Changed
- All console output is now English. A handful of user-facing log and error
  strings were still French (the XDP engine's zero-copy/hook-detach lines,
  the flag-value warning, the XML serialization error, the Linux-only AF_XDP
  error, and two example-script strings), so a scan printed a mix of both
  languages; they are now consistent.

## [1.1.0-beta.1] - 2026-09-13

### Added
- `--version`: prints the build version, commit, and date, then exits. The
  GoReleaser ldflags already injected `main.version`/`commit`/`date`, but
  no variables existed to receive them, so the information was silently
  discarded on every release build.
- `--max-hops <n>`: maximum hops for `--traceroute` (default 30).
- `--exclude <list>`: comma-separated hosts, CIDRs, or names left out of a
  scan. `FilterExcluded` was already implemented and unit-tested in
  `internal/target/generator.go` but nothing ever called it and no flag fed
  `opts.ExcludeHost`, so exclusion simply did not exist. Names are resolved
  (`ExpandExclusions`) rather than ignored, while CIDRs stay CIDRs and are
  matched by containment; an entry that resolves to nothing is reported
  instead of dropped quietly, since an exclusion that silently does nothing
  is worse than none at all.
- `-oX`, `-oG`, `-oN`, `-oS`: the XML, grepable, plain-text, and leetspeak
  exports in `internal/output/` were fully implemented and unit-tested but
  had no CLI flag reaching them -- only JSON, SARIF, and the JSONL audit
  log were ever wired up, so four working formats sat unreachable. Each
  may be combined with any other in a single run.

### Fixed
- OS fingerprinting now works on a raw-socket SYN scan (`-sS -O`), not just
  `--ebpf`. The raw send path had the same option-less SYN bug just fixed
  for AF_XDP (`raw_tcp.go`, data offset `0x50`), and the shared receive
  loop parsed only flags and window out of each reply and threw the frame
  away. The SYN now carries the standard option set, the reply frame is
  kept with its header offsets, and `ScanSYNPort` classifies it under `-O`.
  The two send paths share one option block (`tcp_options.go`) so they
  cannot drift apart. `-O` now warns only when the chosen scan type genuinely
  cannot see a SYN/ACK (`-sT`/`-sU` and the like), no longer for `-sS`.
- `--max-hops` and the traceroute port were documented but ignored:
  `--traceroute -p 443 --max-hops 15` traced port 80 with 30 hops
  regardless. `--max-hops` is now a real flag, and the traceroute uses the
  first `-p` port (falling back to 80).
- OS fingerprinting matched healthy Linux hosts against the Cisco IOS
  signature. The AF_XDP SYN probe was built with no TCP options at all
  (`constructSYNFrame`, data offset 5), and SACK, timestamps and window
  scaling are *negotiated*: a server may only use them in its SYN/ACK if
  the client offered them first. Every target therefore replied with an
  option-less SYN/ACK -- which is exactly the signature of a minimal
  network-gear stack, so `scanme.nmap.org` came back as "Cisco IOS/IOS-XE
  (73% confidence)". The probe now advertises MSS, SACK-permitted,
  Timestamps, NOP and Window scale in the order a modern Linux client
  sends them, so the reply reflects the target's own stack. The TCP
  checksum and IP total length cover the larger header, verified by a test
  that folds the recomputed checksum back to zero.
- `-O` silently did nothing outside the AF_XDP path: `opts.OsDetect` was
  registered, documented, and read by no code at all. OS classification
  only ever ran from `xdpRxLoop`, which is the one place a raw SYN/ACK is
  visible. It now warns when the flag cannot do anything on the selected
  scan type instead of reporting no OS and letting it look like the target
  could not be identified.
- AF_XDP host discovery ignored `--rate` entirely. `DiscoverHostsXDP`
  fired its 3-4 probes per host in a tight loop, bounded only by how fast
  the TX ring drained, so a `/16` sweep put a few hundred thousand frames
  on the wire before the paced scan proper had even started. It now takes
  the same pacer the scan engine uses (`NewLimiterFromOptions`, shared by
  both so `--rate` means one thing) and reserves one slot per frame it is
  about to send.
- TLS and HTTP probes now send the name the target was asked for -- as SNI,
  and as the HTTP `Host` header -- instead of only ever addressing the
  resolved IP. Every host behind name-based virtual hosting served its
  fallback certificate to the old probe, which then reported "self-signed
  certificate" and "certificate does not match" for a perfectly healthy
  server: scanning `google.com` produced two false findings about an
  `invalid2.invalid` certificate Google never serves to a real client. The
  same blind spot applied to the banner grab and the posture checks, which
  were describing whichever site the address falls back to rather than the
  one asked for. `ParseTargetsWithNames` keeps the name alongside each
  resolved address so `DetectService` can use it; a target given as a bare
  address behaves exactly as before, and a genuine mismatch is still
  reported (now naming what it failed to match).
- `--payload-analysis` did nothing: the flag parsed into `opts.PayloadAnalysis`
  and no code ever read it. It now forces the L7 dissection section of deep
  inspection, which is what it always advertised.
- Every file export now groups results per scanned host
  (`internal/output/hosts.go`). The XML, grepable, plain-text, and
  leetspeak formats each took a single `target` string and ignored
  `TargetResult.IP` entirely, so a CIDR or `-iL` scan attributed every
  host's ports to one address -- the grepable footer even reported
  `1 IP address scanned` regardless of how many were. Wiring the flags up
  without this would have shipped that bug rather than merely hiding it.
- The XML export carried only a port's state, service name, and banner,
  dropping everything else `-sV` collects: version, OS, the TLS block, the
  HTTP posture findings, and correlated CVEs. JSON got all of it for free
  through nested structs; XML hand-maps its own types and was never
  updated as those features landed. `<service>` and `<vulnerabilities>`
  are now pointers so `encoding/xml` omits them entirely instead of
  emitting an empty pair of tags on every closed port.
- TLS/certificate inspection (`internal/service/tls.go`), surfaced as a
  new `TLSInfo` on every `-sV` result for a `443`/`8443` port: negotiated
  TLS version and cipher suite, the presented certificate's subject,
  issuer, and expiry, and a set of human-readable warnings -- self-signed
  certificate, hostname/IP mismatch, expired or expiring within 14 days,
  deprecated protocol version (< TLS 1.2), or a cipher suite from
  `crypto/tls`'s own insecure list. The probe deliberately always dials
  with `InsecureSkipVerify` (a self-signed or expired certificate is
  exactly the finding this exists to surface, not something that should
  make the handshake fail silently) and with `MinVersion: TLS 1.0` (Go's
  client otherwise refuses to even negotiate down far enough to detect a
  server that only offers TLS 1.0/1.1, which is precisely the server this
  is meant to flag). It runs as its own independent, fully-closed
  connection *before* `DetectService`'s main connection opens, rather than
  overlapping with it -- against a server that only services one
  connection at a time, two simultaneous connections to the same probe
  left the second stuck in the accept queue until the first timed out.
- HTTP security posture inspection (`internal/service/http_posture.go`),
  surfaced as a new `HTTPPosture` on every `-sV` result for a web port
  (`80`/`443`/`8080`/`8443`/`8000`/`8888`): flags missing security response
  headers (`Content-Security-Policy`, `X-Frame-Options`,
  `X-Content-Type-Options`, `Referrer-Policy`, and `Strict-Transport-Security`
  when the connection is actually TLS -- it's meaningless over plain HTTP,
  so it's only checked there) and whether a small set of well-known
  sensitive paths (`.git/HEAD`, `.git/config`, `.env`) are genuinely
  exposed. Each sensitive-path check requires a body-content signature
  match on top of a `200` status (e.g. `.git/HEAD`'s body must actually
  contain `ref:`), not a bare status-code check -- a lot of real sites (SPA
  routers, custom error/fallback pages) return `200` for literally any
  path, which would otherwise flag every single one of them. Uses its own
  `net/http` client (correct header/redirect/chunked-encoding handling,
  redirects disabled since the check is about *this* host's own response)
  rather than hand-parsing the existing raw-socket banner grab, and -- same
  reasoning and same fix as the TLS probe above -- runs to full completion
  before `DetectService`'s main connection opens, never overlapping it.
- `--max-retries <n>` (default 2): a stateless probe (SYN/ACK/Window/FIN/
  NULL/Xmas/UDP, over both the raw-socket and AF_XDP paths) is resent up to
  `n` times before the target is reported filtered, instead of a single
  packet loss silently misclassifying an open port. Each retry's wait is
  sized from the shared RTT estimator's RFC 6298-style RTO once it has
  real samples (`RTTEstimator.RTO`, previously computed but never used),
  falling back to the `-T` timing template's fixed timeout until then.
- Randomized scan dispatch order (`internal/scan/permute.go`): the
  target*port job queue is now fed through an O(1)-memory full-period LCG
  permutation (the same cycle-walking technique `RandomCIDRGenerator`
  already used for a single CIDR) instead of strict list order, so a scan
  interrupted partway through has sampled an unbiased slice of the whole
  target list instead of only the first few hosts. Final results are
  unaffected (`engine.go` still sorts by IP then port). `--no-randomize`
  restores the old strict list-order dispatch.
- Expanded service detection (`internal/service/engine.go`): passive banner
  recognition for VNC (`RFB ...`), POP3 (`+OK`), IMAP (`* OK`/`* PREAUTH`),
  and MySQL (parses the server version straight out of the protocol-10
  handshake packet MySQL sends unprompted on connect); active protocol
  probes for services that stay silent until spoken to -- Redis (`INFO`,
  parsing `redis_version`), Memcached (`version`), PostgreSQL (an
  `SSLRequest` frontend message, confirming the protocol and whether TLS
  is offered pre-auth), SMB (an SMB2 `NEGOTIATE` request, reporting the
  server's chosen dialect from 2.0.2 through 3.1.1), and RDP (an X.224
  Connection Request carrying an RDP Negotiation Request, reporting the
  security layer -- Standard/TLS/CredSSP -- the server selects). Every new
  prober fails closed: a rejected or unrecognized reply just falls back to
  the existing port-based name guess, never worse than before.
- Expanded OS fingerprint database (`internal/osdetect/fingerprint.go`):
  grew from 4 to 9 curated TCP/IP stack signatures -- split the combined
  "Cisco IOS / Solaris" entry into two (Cisco's minimal MSS-only stack vs.
  Solaris's full SACK+Timestamps option set, both at TTL 255), and added
  Linux 2.x (no timestamps, smaller default window/scale than 3.x+),
  Windows XP/Server 2003 (SACK but no window scaling at all), OpenBSD
  (timestamps off by default), and IBM AIX. Every new entry was checked to
  actually score higher against its own signature than every other table
  entry does, so the larger table can't introduce ties that make `Match`'s
  result depend on iteration order instead of the observed signature.
- Expanded offline vulnerability database (`internal/vuln/offline.go`):
  grew from 4 CVE entries across 3 products to 13 entries across 6
  (apache, nginx, openssh, redis, mysql, vsftpd), covering well-known,
  publicly documented CVEs -- e.g. Apache's CVE-2021-42013 (the RCE bypass
  of CVE-2021-41773's incomplete fix, affecting both 2.4.49 and 2.4.50),
  OpenSSH's CVE-2024-6387 ("regreSSHion") and CVE-2023-38408, Redis's
  CVE-2022-24735/24736 Lua sandbox escapes, and vsftpd 2.3.4's well-known
  backdoor (CVE-2011-2523). This is still a hand-picked seed list, not a
  full mirror of the NVD -- `UpdateOfflineDB`/`AddSoftwareToOfflineDB`
  remain the way to layer a fuller feed into the user's own copy of the
  database.
- ARP-based local subnet discovery, layered onto the existing AF_XDP host
  discovery path: `DiscoverHostsXDP` now also fires a raw ARP request for
  any candidate IP that falls inside the scanning interface's own subnet
  (tracked via a new `localSubnet` alongside the existing `localIP`), and
  `xdpRxLoop` recognizes ARP replies (EtherType `0x0806`) instead of
  silently dropping every non-IPv4 frame as before. A host with every
  routable probe (ICMP/TCP/UDP) firewalled off still has to answer ARP to
  receive any traffic at all on its own local segment, so this catches
  hosts the existing ICMP/SYN/ACK probes would otherwise miss.
- Multi-queue AF_XDP: `InitXDPEngine` no longer hardcodes `queueID := 0`.
  It now reads the interface's actual RX queue count from sysfs
  (`getInterfaceRXQueueCount`) and binds one AF_XDP socket per queue, each
  mapped into `xsks_map` at its own index, with one `xdpRxLoop` goroutine
  per queue feeding the same shared results maps. Previously, a NIC with
  RSS enabled (routine on multi-core cloud VMs and real server hardware)
  would spread inbound replies across several hardware queues by flow
  hash, and a socket bound to queue 0 alone only ever saw whichever
  fraction happened to land there -- the rest were never delivered to
  user space at all, not merely dropped after arriving. Falls back to a
  single queue (today's exact behavior) wherever the count can't be read
  or a later queue's socket fails to bind, so this can't turn into a
  regression on a single-queue NIC or in a container.
- IPv6 target support for the connect scan, UDP scan, and service
  detection paths (`internal/target`): `ParseTarget` now accepts literal
  IPv6 addresses directly instead of silently dropping them via a
  leftover `.To4()` filter, and falls back to a hostname's AAAA records
  when it has no A records instead of erroring with "no IPv4 address
  found". `expandCIDR` now expands IPv6 CIDRs too, capped at 20 host bits
  (~1M addresses, e.g. a /108) since a wider IPv6 prefix has vastly more
  addresses than any scan -- or this process's memory -- could hold,
  unlike IPv4's bounded 32-bit space. `-sT`, `-sU`, and `-sV` need no
  changes themselves; they already dialed generically via
  `net.JoinHostPort`/`net.Dial`. Also fixed the evasion `CustomDialer`'s
  `--ttl` option, which set `IP_TTL` (the IPv4 sockopt) unconditionally
  and so silently no-op'd on an IPv6 connection; it now sets
  `IPV6_UNICAST_HOPS` when dialing over IPv6.
  The raw-socket scan techniques (`-sS/-sA/-sW/-sN/-sF/-sX`) and `--ebpf`
  remain IPv4-only -- their packet-crafting layers would need a genuinely
  new IPv6 header/checksum implementation this couldn't be validated
  without live IPv6 network testing -- but now say so clearly
  ("raw-socket scans ... only support IPv4; use -sT or -sU for an IPv6
  target") instead of the previous bare "invalid IPv4 address".
- AF_XDP-accelerated host discovery (`internal/scan/xdp_discovery.go`):
  `DiscoverHostsXDP` fires ICMP Echo, TCP SYN/443, and TCP ACK/80 probes
  over the existing zero-copy AF_XDP path instead of shelling out to `ping`
  and blocking on sequential TCP dials; `cmd/tcpcat` uses it automatically
  whenever the eBPF/XDP engine is active.
- Automatic RST on the AF_XDP SYN scan path: `xdpRxLoop` now closes out a
  half-open connection immediately after recording its SYN/ACK, instead of
  leaving it in the target's backlog until its own retransmit timer expires.
- Structured OS fingerprinting (`internal/osdetect/fingerprint.go`): a small
  curated signature database (Linux, Windows, macOS/BSD, Cisco/Solaris)
  scored on TTL bucket, window scale, MSS, SACK/timestamps, and TCP option
  order, surfaced as a best-guess name and confidence alongside the existing
  raw signature string.
- Adaptive timing (`internal/scan/adaptive_rate.go`): a lock-free RTT
  estimator (RFC 6298-style SRTT/RTTVAR EWMA) and an AIMD rate controller,
  enabled with the new `--adaptive-rate` flag to pace scans from observed
  loss instead of a fixed `--rate`.
- `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and issue/PR templates.
- Static analysis (`go vet`, `golangci-lint`), a `gosec` security scan, and
  `govulncheck` dependency scanning in CI, in addition to the existing
  build-and-test job.

### Removed
- `--capture` is gone. It was registered and documented as "enable raw packet
  capture and storage for offline analysis" while `opts.PacketCapture` was
  read nowhere and no capture machinery exists anywhere in the tree -- a flag
  that silently does nothing is worse than an absent one. It now errors as
  unrecognized rather than being accepted and ignored.
- Dead code in `internal/scan/deep_inspect.go`: `DeepInspectPacket` (a
  wrapper that only called `RunDeepInspect`), `AnalyzeProtocolSequence` (a
  duplicate of the live `printProtocolTrace`), `PrintTimelineAnalysis`, and
  the `PacketAnalysis` type they alone referenced.

### Fixed
- `internal/scan/engine.go`: **`-sT --ebpf` was silently promoted to a raw
  XDP SYN scan.** The AF_XDP gate excluded the *other* raw scan types
  (`-sA/-sW/-sN/-sF/-sX`) but never checked for an explicit `-sT`
  (`ConnectScan`), so `!isOtherRawScan` was true and the connect scan a
  user asked for got redirected into raw SYN crafting instead of a real
  three-way handshake through the kernel. Against a loopback target this
  is actively harmful: AF_XDP frames are always addressed to the
  gateway's MAC on the physical interface, so `-sT --ebpf 127.0.0.1`
  pushed a martian packet (`dst=127.0.0.1`) out onto the wire instead of
  routing it locally. New `xdpEligible(ip, opts)` gate: an explicit
  `-sT`, or any loopback target (`127.0.0.0/8`, `::1`), now always falls
  through to the kernel stack even with `--ebpf` active. `cmd/tcpcat`
  also now warns when `--ebpf` is used on Linux at all, since generic/SKB
  mode (no zero-copy on most virtualized NICs) hooks *all* RX traffic on
  the auto-detected interface -- typically the same one the operator's
  own SSH session uses, and a fast scan can starve it.
- `internal/scan/engine.go`, `adaptive_rate.go`: **the rate limiter paced
  jobs, not packets**, so the real TX rate ran at a multiple of `--rate`.
  A single job on the raw-socket / AF_XDP path emits `probeAttempts()`
  retransmits (3 by default) plus one frame per `--decoy`, and the old
  per-job `time.Ticker` charged exactly one slot for all of them -- a
  "1000 pps" scan actually put ~3000+ SYN/s on the wire, and the decoy
  frames escaped the limit entirely. On a fast NIC this turns a large scan
  into an RX-side packet storm (every SYN draws a SYN-ACK/RST back). The
  fixed and adaptive paths are now one lock-free evenly-spaced pacer
  (`AdaptiveRateLimiter.WaitN`; a fixed rate is the AIMD controller pinned
  with `min==max`), and each job reserves its true packet count
  (`attempts + decoys`) up front. An evenly-spaced pacer is used rather
  than a token bucket on purpose: the goal is to *smooth* the returning
  flood, and a token bucket's burst-up-to-capacity allowance would just
  recreate it in chunks.
- `internal/scan/raw_tcp.go`: **on Linux, the raw-socket SYN/ACK/Window/
  NULL/FIN/Xmas scan path (`-sS/-sA/-sW/-sN/-sF/-sX`) could never actually
  see a reply.** Every probe's socket was opened with `IPPROTO_RAW`, which
  Linux documents as send-only (`raw(7)`) -- it implies `IP_HDRINCL` for
  crafting a custom header on the way out, but the kernel gives it no
  receive queue at all, so every reply, including a genuine SYN-ACK from
  an open port, was silently invisible and every scan bottomed out at
  `filtered`/timeout regardless of the real target state. This had nothing
  to do with target reachability or timing -- it reproduced 100% of the
  time against a target confirmed open by nmap from the same host. Fixed
  by receiving through a dedicated shared socket opened with
  `IPPROTO_TCP` instead (sending is unaffected, still `IPPROTO_RAW`); that
  socket now demultiplexes replies to whichever in-flight probe is
  waiting for them (keyed by target IP + probed port + our source port),
  the same shared-receiver design `internal/scan/xdp.go`'s `xdpRxLoop`
  already used for the AF_XDP path. This also fixes a real concurrency
  gap the old per-job-socket code had: a raw socket receives a copy of
  *all* matching traffic on the interface regardless of which job opened
  it, and the old per-socket filter never checked the reply's source IP,
  so two concurrent probes to the same port on different hosts could
  cross-match. Verified against real raw sockets in a `--cap-add=NET_RAW`
  Docker container (this machine has no interactive `sudo`) with a live
  listener on one side and `-sS/-sA/-sW/-sN/-sF` from the other, cross-
  checked against `nmap`'s own result for the same target/port. As a side
  effect of no longer keeping one raw socket open per concurrent worker,
  a scan's wall-clock time also stops scaling with worker count for a
  reason unrelated to network conditions -- previously every open raw
  socket received (and had to filter) a copy of all matching traffic on
  the interface, so N concurrent workers meant N-times the per-packet
  filtering overhead system-wide.
- `config/options.go`: `--max-retries <n>` wasn't registered in the CLI's
  custom `valueFlags` pairing table (unlike `--rate`/`-T`/etc.), so its
  pre-parser left `<n>` as a bare positional argument and shifted whatever
  flag followed `--max-retries` into its place -- `--max-retries 0 -T 5`
  failed with `invalid value "-T" for flag -max-retries: parse error`
  instead of setting `MaxRetries=0` and `Timing=5`.
- `internal/scan/deep_inspect.go`: build the dial target with
  `net.JoinHostPort` so IPv6 targets are addressed correctly.
- `internal/scan/xdp.go`: avoid dereferencing `opts.RelayServer` before the
  existing `opts != nil` guard in `ScanXDPPort`/`ScanXDPUDPPort`; also
  record latency and a best-guess OS on successful SYN scans, which were
  previously left unset.
- `cmd/tcpcat/main.go`: report a lookup error instead of silently continuing
  when both the OSV and offline vulnerability scanners fail.
- `internal/service/engine.go`: implement the previously empty nginx
  `<center>nginx/...</center>` banner-signature fallback.
- `internal/evasion/fragment.go`: handle odd-length buffers in
  `computeIPChecksum` instead of risking an out-of-range slice access.
- `internal/web/web.go`: serve the local web UI with read/write/idle
  timeouts instead of `http.ListenAndServe`'s unbounded defaults.
- Tightened generated scan-report and offline vulnerability database file
  permissions from world-readable (`0644`/`0755`) to owner-only
  (`0600`/`0700`); extended the same tightening to the previously-missed
  `internal/output/grepable.go`, `normal.go`, and `script_kiddie.go`
  exporters.
- Checked ~30 previously-ignored error returns (mostly `Close()` on
  connections, files, and archive readers, plus a few unchecked
  `fmt.Fprintf` writes) flagged by `golangci-lint`'s default `errcheck` and
  `staticcheck` linters after upgrading to golangci-lint v2; simplified a
  few `if`/`else if` chains into tagged `switch` statements per
  `staticcheck`'s `QF1003`.
- `internal/discovery/ping.go` and `internal/scan/deep_inspect.go`: two more
  dial targets built with `fmt.Sprintf("%s:%d", ...)` instead of
  `net.JoinHostPort`, same IPv6-breaking pattern as the `deep_inspect.go`
  fix above.
- Split `internal/scan/xdp_craft.go`: the AF_XDP frame builders
  (`constructSYNFrame` and friends) are Linux-only and now live in the new,
  `//go:build linux`-tagged `internal/scan/xdp_frames.go`; the shared
  `xdpChecksum` helper (also used by the cross-platform raw-socket scanner)
  stays behind with no build tag.

### Changed
- CI: `golangci-lint-action` v6 → v9, which pulls golangci-lint v2 by
  default; the Go toolchain used for linting is `"stable"` again instead of
  pinned to `"1.25"`, since v2 (unlike the old v1.64.x prebuilt binary) can
  read the export data of current Go compilers.
- Bumped `actions/checkout` v4 → v7, `actions/setup-go` v5 → v7, and
  `goreleaser/goreleaser-action` v6 → v7 across both workflows; bumped
  `golang.org/x/sys` v0.43.0 → v0.48.0 and `github.com/tetratelabs/wazero`
  v1.7.2 → v1.12.0, which raises this module's minimum Go version to
  `1.26.0`.
- `release.yml`: the `macos-installers` job now has `timeout-minutes: 20`
  and `continue-on-error: true`, so a GitHub-side macOS runner queue stall
  (observed repeatedly on this project) no longer requires a manual cancel
  and can no longer mark an otherwise-successful release as failed; the
  Linux/macOS/Windows archives and Linux packages from the `goreleaser` job
  are unaffected either way.

## [1.0.1]

- CI/release pipeline improvements: GoReleaser v2, Linux/macOS installer
  publishing, and Windows release build support.

## [1.0.0]

- Initial public release: multi-protocol port scanning (TCP/UDP/ICMP),
  service/version fingerprinting, offline and OSV-backed vulnerability
  correlation, eBPF/AF_XDP high-throughput scanning on Linux, IDS/IPS
  visibility-testing controls, and a WASM-based scripting engine for custom
  detectors and exploit modules.

[Unreleased]: https://github.com/NycolazSec/tcpcat/compare/v1.15.1...HEAD
[1.15.1]: https://github.com/NycolazSec/tcpcat/compare/v1.15.0...v1.15.1
[1.15.0]: https://github.com/NycolazSec/tcpcat/compare/v1.14.0...v1.15.0
[1.14.0]: https://github.com/NycolazSec/tcpcat/compare/v1.13.0...v1.14.0
[1.13.0]: https://github.com/NycolazSec/tcpcat/compare/v1.12.1...v1.13.0
[1.12.1]: https://github.com/NycolazSec/tcpcat/compare/v1.12.0...v1.12.1
[1.12.0]: https://github.com/NycolazSec/tcpcat/compare/v1.11.0...v1.12.0
[1.11.0]: https://github.com/NycolazSec/tcpcat/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/NycolazSec/tcpcat/compare/v1.9.0...v1.10.0
[1.9.0]: https://github.com/NycolazSec/tcpcat/compare/v1.8.1...v1.9.0
[1.8.1]: https://github.com/NycolazSec/tcpcat/compare/v1.8.0...v1.8.1
[1.8.0]: https://github.com/NycolazSec/tcpcat/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/NycolazSec/tcpcat/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/NycolazSec/tcpcat/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/NycolazSec/tcpcat/compare/v1.4.4...v1.5.0
[1.4.4]: https://github.com/NycolazSec/tcpcat/compare/v1.4.3...v1.4.4
[1.4.3]: https://github.com/NycolazSec/tcpcat/compare/v1.4.2...v1.4.3
[1.4.2]: https://github.com/NycolazSec/tcpcat/compare/v1.4.1...v1.4.2
[1.4.1]: https://github.com/NycolazSec/tcpcat/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/NycolazSec/tcpcat/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/NycolazSec/tcpcat/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/NycolazSec/tcpcat/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/NycolazSec/tcpcat/compare/v1.1.0-beta.2...v1.1.0
[1.0.1]: https://github.com/NycolazSec/tcpcat/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/NycolazSec/tcpcat/releases/tag/v1.0.0
