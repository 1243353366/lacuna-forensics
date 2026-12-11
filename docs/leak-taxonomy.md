# All-layers leak taxonomy

What a connection, a visit, or a probe discloses beyond the obvious
IP address, username, or browser fingerprint — and what Lacuna is and
is not allowed to do with that. Encryption protects content; it does
not make a connection invisible. Timing, metadata, protocol behavior,
infrastructure choices, and mistakes leak at every layer.

Three situations, kept separate because the observer, the consent, and
the legitimate response differ in each:

1. **Hacking / probing** — what an operator reveals while interacting
   with a target they do not own.
2. **Visiting** — what a browser, device, and user disclose simply by
   loading a page.
3. **Listening** — what a passive observer infers without decrypting.

## 1. Hacking / probing: traces an operator leaves

| Leaked | What it can reveal |
|---|---|
| IP address | Network origin or intermediary (VPN/proxy exit, CGNAT) |
| Source port | Connection-level behavior of the client stack |
| TCP fingerprint | OS / network-stack characteristics |
| TLS fingerprint (ClientHello shape) | Client software and implementation family |
| SSH handshake metadata | Client implementation and version |
| User-Agent | *Claimed* browser/OS/version — a claim, not a fact |
| DNS queries | Infrastructure and domains being contacted |
| Certificate interactions | TLS implementation and connection behavior |
| Request timing / intervals | Automation patterns, activity windows |
| Error messages | Client libraries, configuration, versions |
| Authentication failures | Account-naming patterns, auth behavior |
| Protocol violations | Malformed clients, implementation bugs, unusual tooling |
| Repeated request patterns | Automation, scripts, recurring workflows |

Implementation fingerprints are the underrated category: two operators
on the same OS, browser, and VPN still differ in client libraries,
protocol implementations, and configuration. Behavior identifies
*tooling* far more readily than it identifies a person.

## 2. Visiting: what loading a page discloses

| Observable | What it can disclose |
|---|---|
| IP address | Provider, approximate location |
| DNS resolution | Domains resolved (observer-dependent) |
| User-Agent / client hints | Browser and OS claims |
| Accept-Language | Language preferences |
| Timezone | Geographic or configuration clues |
| Screen dimensions | Display characteristics |
| Fonts, canvas, WebGL, audio | Rendering/processing fingerprint signals |
| Referrer | Previous page, subject to referrer policy |
| Cookies / local storage | Persistent identifiers, session state |
| Permissions state | Which capabilities are available/granted |
| Connection timing | Network and application behavior |
| Resource requests | Page components and third-party services loaded |

Less obvious: referrer leakage (URLs expose more than expected),
third-party requests (analytics/fonts/scripts receive connection
metadata too), browser inconsistencies (claimed browser vs rendering
or protocol behavior), persistent identifiers surviving cookie
deletion, and developer artifacts — source maps, internal paths,
endpoint names, staging references, architecture comments.

## 3. Listening: inference without decryption

| Observable | Possible inference |
|---|---|
| Packet sizes | Activity type, application behavior |
| Timing patterns | Interactive vs automated activity |
| Connection frequency / duration | Usage patterns |
| DNS requests | Domain lookup activity |
| Destination IPs | Infrastructure contacted |
| TLS handshake metadata | Client and server characteristics |
| Retransmissions | Network quality, congestion |
| Traffic direction / volume | Which side transmits more |
| Certificate metadata | Server identity, certificate configuration |
| Unencrypted protocols | Potentially readable content |

Traffic analysis is probabilistic. A packet pattern is not proof of
what someone was doing; it supports a hypothesis with named
alternatives, or it supports nothing.

## 4. Leaks through mistakes

Verbose errors, debug mode, stack traces, misconfigured CORS, public
repositories (secrets, history, internal docs), exposed deployment
metadata, excessive logging, wrong cache controls, unprotected API
docs, forgotten test environments. A publicly accessible endpoint is
not automatically a vulnerability — context, authorization, and
intended behavior decide. See `docs/breadcrumbs.md` and
`docs/ai-breadcrumbs.md` for the artifact-level version of this.

## 5. Five forensic categories

1. **Temporal** — when connections happen, how often, how activity
   changes over time. High forensic value.
2. **Implementation** — how software behaves vs what it claims to be.
   High forensic value.
3. **Infrastructure** — repeated relationships between domains,
   certificates, services, network infrastructure. High value.
4. **Behavioral** — recurring request sequences, interaction patterns,
   activity rhythms. Context-dependent.
5. **Accidental disclosure** — debug artifacts, repo history, exposed
   configuration, verbose errors. Often overlooked.

## 6. Attribution levels — never collapse

Identifying each of these is a different claim requiring different
evidence. Collapsing them is the central failure mode of leak
forensics:

1. **Connection** — this flow/session occurred.
2. **Device / client implementation** — this stack/tooling produced it.
3. **Network provider** — this ISP/VPN/host carried it.
4. **Infrastructure relationship** — these domains/certs/services are
   linked.
5. **Operator** — a human directed this activity.
6. **Person responsible** — this named individual did it.

An IP address is not a person. A TLS fingerprint is not a person. A
VPN exit node is not proof of an operator's identity. Shared IPs,
VPNs, proxies, and CGNAT mean level 1–3 evidence routinely points at
people who did nothing. Correlating independent observations raises
confidence *within* a level; it does not by itself jump levels.
Lacuna findings state their level and stop there — `verdict: null`,
no identity attribution, ever (see `docs/epistemology.md`).

## 7. Cross-layer correlation: observed vs inferred

The research direction: an unremarkable observation at one layer
(a TLS implementation, a request interval, an error shape, a DNS
pattern) means little alone; together, independent layers may support
a hypothesis about a client implementation or automated workflow.
Discipline required:

- **Observed** facts (directly present in supplied records) stay
  separate from **inferred** explanations, labelled per
  `docs/epistemology.md`.
- Corroboration counts *independent* sources only. The same signal
  repeated, copied, or re-derived from one capture is one observation.
- Every correlation ships with ordinary competing explanations
  (shared infrastructure, default library behavior, coincidence,
  clock/timezone artifacts) and a falsifier: what observation would
  kill the hypothesis.
- Preserve originals: logs, timestamps with clock offsets, captures,
  hashes. A hash establishes integrity after capture, not truth.

Investigation questions by layer: network (what did the connection
disclose), protocol (what does the implementation reveal), behavioral
(what recurs), browser (what is disclosed passively), application
(what did the server expose), infrastructure (what relationships are
independently verifiable), temporal (what does ordering establish),
integrity (can it be reproduced).

## 8. Bounds: what Lacuna's analyzer may use

This taxonomy describes what *can* leak. It is not a collection
license. Lacuna's own surfaces are bounded:

- **Request-side signals only, sent to our own endpoint.** Analysis
  uses records the operator supplies (logs, snapshots, public
  artifacts) and, in the web UI, public `api.github.com` responses
  fetched from the visitor's browser. The API host necessarily sees
  the visitor address to answer; that is disclosed on the page.
- **No fingerprinting visitors beyond disclosed.** No canvas/WebGL/
  audio/font probing, no persistent identifier, no tracking, no
  storage by the page beyond what the page discloses. The taxonomy
  above is documented so visitors know what a page *could* collect —
  and can check that this one does not.
- **No active probing of subjects.** No scanning, no connecting to a
  subject's systems, no reverse lookups to enrich an identity, no
  retaliation. The one bounded exception is authorized
  reconnaissance of the operator's own explicitly approved assets
  (`docs/recon.md`): exact declared assets only, rate/request caps,
  stop on instability, discovery permission separate from testing
  permission, and no exploitation/enumeration/bypass ever. Everyone
  else: passive, supplied, public evidence only.
- **Attribution stops at the evidenced level** (section 6), with
  competing explanations ordinary-first and `verdict: null`.

Cross-reference: Strata/Chimera threat model
(https://github.com/1243353366/strata-agents/blob/main/docs/threat-model.md)
covers the agent-side classes (hijacking, tool abuse, provider
disclosure); this document covers what the network itself discloses
to whoever is positioned to observe it.
