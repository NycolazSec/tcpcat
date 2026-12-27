# tcpcat's AI

tcpcat's AI reads a scan and tells you, in plain English or French (or another
language, see [Translations](../internal/ai/locales/README.md)), what is
exposed, how serious it is, why, and what to do. It runs **offline, inside the
binary**: no account, no API key, and nothing about your network leaves your
machine.

```bash
sudo tcpcat -sV --ai 203.0.113.10                # judge a scan as it finishes
tcpcat -sV -j scan.json 203.0.113.10             # or keep the scan...
tcpcat ai explain scan.json --lang fr            # ...and judge it later, in French
tcpcat ai policy scan.json -o exposure.yaml      # draft the exposure policy
tcpcat ai identify "SSH-2.0-OpenSSH_9.6" --port 2222
tcpcat ai model                                  # what it knows, how it was trained
```

`tcpcat ai explain` exits `1` when something should be fixed, so it can gate a
CI job.

## What it says

Each open port becomes one finding with a **verdict**:

- **to fix** (`fix`): it should not be reachable from where the scan ran, or
  it has a serious or actively exploited vulnerability;
- **to review** (`review`): acceptable when limited or hardened, like SSH on
  the internet, or something it could not identify;
- **as expected** (`ok`): a website, a game server, a VPN endpoint.

A finding also has a severity, a title, a **why**, a **fix**, and the
**evidence** it rests on. The rule is simple: no statement without evidence
from the scan. When a service is identified by its port number alone, the
finding says so. When several services share that port, it says which ones,
and the severity is capped at medium.

The verdict depends on **where the scan ran from**. A database reachable from
the internet must be fixed; the same database reachable from inside the
network is expected. The default vantage is `internal` when every scanned
address is private, and `internet` otherwise. Change it with `--from` (or with
`--ai-from` on a scan).

## Thorough analysis (`--ai-deep`)

The quick analysis judges what the scan saw. The thorough one takes the time
a careful administrator would:

```bash
sudo tcpcat -sV --ai-deep 203.0.113.10       # scan, then analyse in depth
tcpcat ai explain scan.json --deep           # or analyse a saved scan in depth
```

1. **It verifies its hypotheses** with read-only follow-up probes on the
   ports that were open. A probe asks what any client may ask and never sends
   a credential:
   - SSH: which login methods are offered, so it can tell whether bots can
     guess passwords. It also lists the weak algorithms and gives the exact
     `sshd_config` lines to remove them. Pterodactyl's SFTP is the exception:
     players log in there with their panel password by design, so the advice
     changes. It says whether the server offers a post-quantum key exchange,
     and if not, why: an OpenSSH older than 8.9 needs an upgrade, a newer one
     had it removed by a `KexAlgorithms` line.
   - The kubelet and the Kubernetes API: does it answer anonymous requests?
   - The Docker API, Elasticsearch and Redis: does it answer without
     authentication?
   - An alternate web port: is it Pterodactyl Wings? Wings answers with its
     own error message.
   - Port 80: does it redirect to HTTPS?
   - Certificates: self-signed, expiring, or Traefik's default certificate.

   When a probe gets no answer, the finding says so ("could not be verified:
   nothing answered in SSH") instead of reading like a verified one.
2. **It works out what the machine is** from everything that answered, for
   example: "a web server, under Kubernetes (k3s), behind the Traefik reverse
   proxy, on Debian 12".
3. **It says what is fine**, for example that none of the sensitive ports it
   tested is reachable, or that SSH and TLS 1.3 offer a post-quantum key
   exchange.
4. **It ends with a plan**, ordered by severity, with the exact command or
   setting for each step. The plan also covers patterns across ports, such
   as three SSH entry points facing the internet.

While it works, a spinner shows what it is doing and for how long. The
spinner is drawn only on a terminal, so a pipe or a CI log gets plain lines.

The thorough analysis contacts the scanned hosts again, a few seconds per
port. The SSH check leaves one failed login by user `tcpcat` in the server's
log, with no password sent. Run it only against hosts you are allowed to
scan.

## How the scan went, and what blocks it

Both analyses start with how the scan went, host by host. A port that does
not answer is not one fact but several: the machine said it is closed (a
reset), a firewall threw the packet away (no answer), a firewall refused it
out loud (an ICMP error), or something accepted the connection and then
said nothing. Read together, they say what filters the machine:
- a firewall that lets only the open ports through and drops the rest (the
  right setup);
- closed ports that answer with a reset: nothing filters them, or a firewall
  rejects them with a reset, which looks the same from outside;
- a firewall with ports left open to nothing (maybe forgotten rules);
- a firewall that rejects instead of dropping;
- open ports answering close to the timeout, so "filtered" ports may only be
  slow (`-T2` waits longer).

It also says when the scan cannot be trusted:
- **every port tested is filtered**: the machine is off, or it ignores the
  scanner's address. Closed sensitive ports are then not reported as good
  news. When the scan went through a VPN, it says so: a VPN service may drop
  a scan's connections (many limit how many a client opens, some forbid
  scans), so the scan should be run again without it;
- **every open port accepts connections, but no service answers**: something
  on the path (an anti-DDoS, a SYN proxy) may be answering for the machine;
- **the scan runs from a Kubernetes node**: the cluster's firewall may trust
  that node, so cluster ports found open are "to be confirmed" from outside
  the cluster rather than critical.

The thorough analysis (`--ai-deep`) then checks this on the network,
read-only, before verifying anything else:
1. It connects again to the ports that were open. If none answers any more,
   the machine or its protection (fail2ban, CrowdSec, an anti-DDoS) blocked
   the scanner's address during the scan.
2. It waits 15 seconds and tries again. An answer means a temporary limit
   set off by the pace of the scan (scan more slowly, or allow-list the
   scanner); no answer means a ban.
3. On a host where everything was filtered, it tries a few common ports one
   slow connection at a time. An answer means it was the pace that got
   blocked.
4. On a silent open port, it waits up to 8 seconds for the service to
   speak. A banner that comes late is reported with its delay (for SSH:
   `UseDNS`, `MaxStartups`, or an anti-DDoS holding connections back) and
   then used to identify the service. A server that should speak first and
   never does is reported too.

These checks add up to about 30 seconds on a blocked host, and nothing on a
normal one beyond one connection per open port.

It also recognizes an **SSH tarpit** (such as endlessh) on the SSH port: a
server that trickles random lines and never sends an SSH version. That is a
deliberate trap for bots, reported as such, not as a broken SSH server.

### The hardened lab

[`test/ailab`](../test/ailab) puts the AI in front of hardened machines. Each
scenario builds a target in its own Linux network namespace, defended by real
nftables rules and lab services, scans it with `--ai-deep` from a second
namespace, and checks that the AI names the defense, and no other:

| Target | What the AI must say |
|---|---|
| allow-list firewall | only the open ports get through, the right setup |
| no firewall | the closed ports answer with a reset |
| ICMP rejects | the firewall refuses some ports out loud |
| open ports that never answer (SYN proxy, anti-DDoS) | something on the path may be answering |
| SSH banner after 2 s | the delay, its usual causes, then OpenSSH |
| ban for 10 s after the scan | blocked during the scan, then a temporary limit |
| ban for 10 min after the scan | blocked during the scan, then a ban |
| SSH tarpit | a trap for bots, public as expected |
| nothing reachable (VPN only, port knocking) | the scan cannot tell, even slowly |

It runs in CI on every change to the AI or the scanner
([AI lab workflow](../.github/workflows/ai-lab.yml)), and anywhere with root,
iproute2 and nft, as [`test/ailab/doc.go`](../test/ailab/doc.go) explains.

## Vint, for the ports the dictionary does not know

Some open ports run a service the dictionary does not know: the AI can only
say so. When [Vint](../cmd/tcpcat/aivint.go), tcpcat's assistant (a small
language model, a separate program), is installed, `--ai` and
`tcpcat ai explain` ask it about up to three such ports (ten
with `--ai-deep`). It looks each one up in the IANA registry and the RFCs and
says what to make of it. Its answer is part of the report, on a line marked
`vint` under the port it is about:

```text
  [ok] 127.0.0.1:5355         Unknown service on port 5355
     vint     The IANA registry assigns port 5355/tcp to "llmnr". That is an
              official assignment, not a guarantee: any software can listen
              on this port. [...] (a single try, which its tools do not contradict)

0 to fix, 0 to review, 1 fine.
Lines marked vint: Vint, tcpcat's assistant (a small language model), on the
ports the dictionary does not know. Check what it says before acting on it;
the verdicts are the AI's.
```

`--ai` uses Vint's quick profile, Pulse: one try, checked against what its
tools returned and made again if they contradict it. `--ai-deep` uses Astral,
which tries several times and compares. A name the IANA registry does not
give the port is refused, and so is "no known service" on a port that has
one. After each answer, the report says what backs it:

| Note | Meaning |
|---|---|
| `backed by its sources` | most of what it says is in its sources |
| `2 of its 2 tries agree` | nothing contradicts it, and that many tries say it |
| `a single try, which its tools do not contradict` | the same, with one try (`--ai`) |
| `quoted from its documents` | its own tries failed the checks: these are extracts, quoted |
| `unsure: ...` | its tools do not confirm it, or its tries disagree |

Vint never changes a verdict or the counts: those stay the AI's. Its answers
also go into the JSON report (`tcpcat ai explain -j`), in each finding's
`assistant` field: `status` (`answered`, `unknown`, `contradicted` or
`no_answer`), `text` and `backing`. Vint is not asked about ports the
dictionary knows: it reads only the port number, so on a port whose banner
says something else (SSH on 2222, say) it would describe what the IANA
registry assigns instead. It takes about a second a port. `--ai-vint=false` (or `tcpcat ai explain -vint=false`)
leaves it out.

When Vint cannot answer, the report says why, in its language, after the
AI's verdicts, which stay the same:

| Situation | What the report says |
|---|---|
| no `vint` installed | one gray line naming the ports it would have been asked about; `--ai-vint=false` hides it |
| `TCPCAT_VINT` names something that is not a program | `[!] TCPCAT_VINT=... is not a program`, and Vint is not asked |
| Vint takes longer than its time limit (40 seconds a question, 2 minutes at least) | `[!] Vint did not answer within ...`; tcpcat stops it and goes on |
| Vint's answer contradicts what its tools returned | the answer is left out, and the report gives what the tools say |
| Vint exits with an error | `[!] Vint failed:` and the last line it wrote on its error output |

Vint is not released yet. It will be once it has learned from answers
written by people, which anyone can contribute in
[the `qa/` folder of its repository](https://github.com/NycolazSec/vint/tree/main/qa).
`--ai` finds it in `TCPCAT_VINT`, then as `vint` on the `PATH`.

### How tcpcat talks to Vint

tcpcat runs `vint --json --model pulse --max-time 30` (`--model astral` with
`--ai-deep`) and writes one question per line on its standard input: in
French when the report is in French, in English otherwise.

```text
My scan shows 47999/tcp open. What should I make of it?
```

It reads one JSON object per line on Vint's standard output:

```json
{"question": "My scan shows 47999/tcp open. What should I make of it?", "status": "ok", "answer": "...", "calls": [{"call": "port(47999)", "result": "..."}], "tries": 2, "agree": 2, "check": "ok", "notes": []}
```

`status` is `ok`, `unsure` or `unknown` (it does not know the port); `check`
is what backs the answer: `verified`, `ok`, `sourced`, `clarify`,
`unconfirmed`, `unsure`, `cannot_confirm` or `no_answer`. `tries` and `agree`
count its tries and how many reach the answer, `notes` holds what it could
not confirm, and `verification.contradictions` what its tools contradict.
tcpcat sends Vint only port numbers, never the target's
address or its banners, and never lets it go online (`--online` is not
passed).

## How it works

The AI has four parts.

1. **The dictionary** ([`internal/ai/kb/services.yaml`](../internal/ai/kb/services.yaml)).
   It covers about a hundred network services, from SSH, Redis and the
   Kubernetes API to Minecraft, Pterodactyl Wings and Modbus. For each one it
   records:
   - what the service is;
   - whether it belongs on the internet (`public`, `restricted` or `private`);
   - how serious exposing it is;
   - why;
   - how to stop it, in English and French.

   Products inherit from their protocol (`openssh` from `ssh`), and groups
   share their text (every database has the same "why"). The file is
   reviewed like code: its statements are shown to users as the reasons
   behind a finding.

2. **The banner model** ([`internal/ai/model`](../internal/ai/model)). This is
   a small trained classifier with two parts:
   - a logistic regression over the banner: its character n-grams, its
     words, its first characters and its shape (`SSH-2.0-` around any
     product);
   - a table of the ports each service was seen on, with a weight fitted on
     held-out data: how much a port number says once the banner has spoken.

   It names the service behind a port and says how sure it is. It weighs
   375 KB and answers in microseconds.

3. **Recog's fingerprints** ([`internal/ai/recog`](../internal/ai/recog)).
   About 1,000 exact patterns from
   [Rapid7 Recog](https://github.com/rapid7/recog) for SSH, FTP, SMTP, POP3,
   IMAP, Telnet, web servers and MySQL. Where one matches, it names the
   product, often its version, and the operating system the banner reveals:
   `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3` is OpenSSH 9.2p1 on Debian
   Linux 12. The model generalizes to banners no pattern covers; the
   patterns are exact where they apply. A Server header, a MySQL version or
   a Telnet prompt carries no greeting that says its protocol, so those
   patterns are only tried when the rest of the analysis already knows
   what the port speaks.

4. **The reasoning** ([`internal/ai/ai.go`](../internal/ai/ai.go)). It joins
   the scan, the dictionary, the fingerprints and the model:
   - A protocol probe's answer comes first, because the probe spoke the
     protocol. A matching fingerprint makes it more precise (OpenSSH rather
     than SSH) and adds the version and the system.
   - A matching fingerprint comes next: it says exactly what the banner is.
   - The model reading the banner comes next.
   - The dictionary's port conventions come last.
   - A generic answer is narrowed down by the port: SSH on 2022 is
     Pterodactyl's SFTP.
   - Vulnerabilities raise the verdict. Those in CISA's catalog of exploited
     flaws become critical. Flaws of a product's client programs (OpenSSH's
     `ssh`, `scp`, `sftp`) are left out, because they do not make a server
     vulnerable.
   - A port that answers far faster than the rest of its host is flagged as
     answered by something on the network path (a home router's FTP helper,
     a transparent proxy), not by the host.

## Training under network conditions

The model learns from four sources:
- the 2,097 banner examples of
  [Rapid7 Recog](https://github.com/rapid7/recog) (BSD-2-Clause, see
  [NOTICE](../NOTICE)), each framed the way its protocol presents it: Recog's
  `OpenSSH_9.6` reaches tcpcat as `SSH-2.0-OpenSSH_9.6`, a MySQL error as the
  packet that carries it;
- about 7,300 banners generated from the patterns of Recog's fingerprints:
  new versions, hostnames and free text around what each pattern fixes, so
  the model learns what identifies the software rather than one example's
  version number;
- the examples in the dictionary;
- binary noise, as examples of a service the dictionary does not know.

Every example is degraded under each of nine **network conditions** before
tcpcat's own sanitizer stores it:
- the whole banner;
- a banner cut by a read deadline;
- only the first bytes;
- binary noise (Telnet negotiation, framing);
- different formatting;
- a non-standard port;
- a rebranded banner: the product name replaced (a custom SSH version
  string, an SMTP greeting with only the hostname);
- a server that keeps talking in the same read (the SSH key exchange right
  after the banner, a legal notice before the FTP greeting);
- truncated, noisy and on a non-standard port at once.

During training, a random 70 % of each banner's features are hidden at
every pass (dropout), so the model cannot rely on one memorized detail. An
L1 penalty removes the weights that do not help, which keeps the model
small.

The split is by fingerprint, so near-identical banners never sit on both
sides:
- 60 % train (and only these fingerprints feed the generator);
- 20 % stop the training, and calibrate the port weight and the confidence.
  The training settings were also chosen on this part;
- 20 % are held out: only real banners, judged once.

Results on held-out banners, compared with the previous model (naive Bayes,
tcpcat 1.9.0) and with the scanner's signatures and port fallback, on the
same banners:

| Condition | AI | Previous model | Detector alone |
|---|---:|---:|---:|
| Standard port: clean, truncated, first bytes, noise, reformatted | 100 % | 99.8 to 100 % | 96 % |
| Server keeps talking after the banner | 100 % | 97.4 % | 96 % |
| Rebranded banner | 99.6 % | 100 % | 96 % |
| Non-standard port | 95.7 % | 87.2 % | 21 % |
| Truncated + noisy + non-standard port | 91.1 % | 79.9 % | 16 % |

It also names the exact product more often: 98.9 % instead of 96.5 % on a
clean banner, and 92.9 % instead of 79.4 % on a non-standard port. When it
says it is sure (50 % or more), it is right 98.8 to 100 % of the time.
The full table, regenerated at each training, is in
[`internal/ai/model/EVALUATION.md`](../internal/ai/model/EVALUATION.md).

To retrain, fetch Recog at the commit pinned in
[`internal/ai/aitrain/recog.lock`](../internal/ai/aitrain/recog.lock):

```bash
commit=$(awk '/^recog_commit:/ {print $2}' internal/ai/aitrain/recog.lock)
git init -q /tmp/recog
git -C /tmp/recog fetch -q --depth 1 https://github.com/rapid7/recog "$commit"
git -C /tmp/recog checkout -q FETCH_HEAD
go run ./internal/ai/aitrain -recog /tmp/recog
```

Training takes about 15 seconds. To change the training settings (`-l1`,
`-dropout`, `-generate`...) without looking at the test split:

```bash
go run ./internal/ai/aitrain -recog /tmp/recog -sweep -out /dev/null -report /dev/null
go run ./internal/ai/aitrain -recog /tmp/recog -confusion unusual-port -out /dev/null -report /dev/null
```

`-sweep` prints the accuracy on the calibration split, and `-confusion`
prints the mistakes made there under one condition.

### Checking the model you run

The model is compiled into tcpcat, so you should not have to take its
weights on trust. Three things make them checkable:
- **Pinned data.** `recog.lock` records the Recog commit and the SHA-256 of
  every file the trainer reads. The trainer refuses any other data;
  `-update-lock` accepts newer data deliberately, in a reviewed change.
- **Reproducible training.** For the same data, dictionary and Go release
  (also in the lock), training gives the same bytes: the provenance written
  into the model comes from the lock, not from the clock. Linux and macOS,
  x86 and ARM, give the same file.
- **An offline rebuild on every change.** The
  [AI model workflow](../.github/workflows/ai-model.yml) fetches the pinned
  data, trains in a network namespace with no network at all, as an
  unprivileged user, and fails unless the result matches the committed
  `weights.bin`, `EVALUATION.md` and Recog fingerprints
  (`internal/ai/recog/fingerprints.json`, written by the same trainer from
  the same pinned files) byte for byte. On `main` it also signs a
  provenance attestation, which you can check:

  ```bash
  gh attestation verify internal/ai/model/weights.bin --repo NycolazSec/tcpcat
  ```

## Limits

- It judges what the scan saw. A port that answered nothing identifiable
  stays "unknown", with the command to find what listens on it.
- The dictionary covers common services, not every product. An unlisted
  service is reported as such, never guessed.
- It is not a chat assistant. It explains findings and writes policies. It
  does not hold a conversation.
