# HTTP Request Smuggling: an argument between two parsers, and the users lose

Two proxies, one diagram: the finding on two CDN-fronted estates where the desync lived for years -- internal proxies stacked during a migration, both kept "temporarily," never tested as a pair. Smuggling is the one web vulnerability class that is a property of the architecture, not the application. Every request crosses at least two HTTP parsers, and the RFCs leave enough ambiguity for them to disagree about where a request ends. When they disagree, I can hide a second request inside the body of the first, and that smuggled request executes on a connection shared with other users. Smuggling is a structural risk inherited with every proxy layer, and the modern stack -- HTTP/2 termination, service meshes, layered WAFs -- multiplies parser count faster than parser tests.

## The parser pact: a mental model

Call it the parser pact: every hop in the request path is a pair of programs that must agree byte for byte on where each message ends. The pact is never written down, never tested as a pair, and exists only while both parsers resolve every framing ambiguity identically. Smuggling is what happens when the pact breaks, and the model explains three things clients otherwise find confusing. First, why the same app is safe yesterday and vulnerable today: nobody changed the app -- one parser got patched, and the pair's consensus silently changed. Second, why severity scales with connection sharing: a back-end connection reused by hundreds of users carries one attacker's desync into hundreds of victims. Third, why the fix is never at the application layer: the app is not a party to the pact; it receives whatever the last hop forwarded. When I review an architecture, I count the pact pairs -- edge to CDN, CDN to WAF, WAF to LB, LB to origin -- and each pair is a test target.

## The mechanics, stated precisely

Content-Length and Transfer-Encoding are both declarations of where the body ends, and the classic variants fall out of which layer honors which. CL.TE: the front end trusts Content-Length, the back end trusts Transfer-Encoding; I send a chunked body whose chunks contain a complete second request, the front end forwards it as one request, the back end parses two -- and the second one is prepended to the next user's traffic on that connection. TE.CL is the mirror image. TE.TE is the obfuscation family: duplicated or malformed Transfer-Encoding headers (leading spaces, wrong casing, `Transfer-Encoding: xchunked` then a real one, `Transfer-Encoding: chunked` repeated) where the layers disagree about which malformed header wins. The canonical CL.TE probe looks like this on the socket:

```
POST / HTTP/1.1
Host: target.example
Content-Type: application/x-www-form-urlencoded
Content-Length: 33
Transfer-Encoding: chunked

0

GET /404check HTTP/1.1
X: 
```

If the next request on the connection gets the 404check response, the back end parsed my second request out of the body -- desync confirmed. The craft is in the payload design: the smuggled prefix must land so the victim's own headers complete it -- the classic capture appends the victim's `Cookie` and `Authorization` to a request whose path I control, turning a desync into credential capture, not just a WAF bypass.

## The HTTP/2 downgrade problem

The frontier is H2.CL and H2.TE: a modern edge accepts HTTP/2 then re-serializes to HTTP/1.1 for origins that do not speak h2, and the downgrade implementation is where ambiguity is reborn. if the downgrade honors a client-supplied Content-Length header while rebuilding the framing, or if a CRLF inside a header value survives serialization, the attacker controls the boundary again. James Kettle's browser-powered desync research formalized the client-side half -- a browser can be made to desync itself from a vulnerable server, which makes the attack usable against real victims rather than only in Burp. Apache's mod_proxy had a concrete instance of the class (CVE-2023-25690, where HTTP/2-to-HTTP/1.1 rewriting in some RewriteRule configurations enabled request smuggling), and 2023's HTTP/2 Rapid Reset flood (CVE-2023-44487) is the reminder that the protocol transition itself is attack surface. The point I put in every report: your vendors' interoperability matrix is your attack surface, and no application security process -- not SAST, not DAST, not dependency scanning -- covers product-pair behavior.

## The operator decision path

Smuggling work forks early and the forks are where engagements go wrong. Fork one: probe loudly or time quietly. The tempting option is the differential probe -- smuggle `/404check` and read the answer directly, one round trip, done. On a staging pair, it is the right move. On a production CDN, it is the wrong turn: that probe poisons a live back-end connection, and the next real user on the connection receives a response for a request they did not make -- you have manufactured the exact incident the client hired you to prevent. The correct sequencing is timing probes first (they stall a connection but deliver nothing), differentials only after, on paths the client has agreed are safe. Fork two: assume the classic CL.TE/TE.CL matrix or map the actual parse. Tempting option: run the automated probe matrix, get no hits, declare clean. Wrong turn, twice over -- TE.TE obfuscations (`Transfer-Encoding:` with a tab, duplicate headers) each need their own probe, and the matrix tests a handful while the ambiguity space is a combinatorial zoo. The right move is to fingerprint each layer's parser behavior separately -- send deliberately malformed framing to the edge alone, then to the origin alone through a direct route if one exists -- and only then construct probes for the disagreements you can name. Fork three: on a hit, demonstrate capture immediately or contain it? The tempting option is the credential-capture payload, because it converts a curiosity into a critical. The wrong turn is doing it against shared connections with real users on them. Containment rule I use: capture proof only on a connection I opened and completed myself, with victim-role requests replayed by my own client -- the mechanism is identical, the victim is me.

## The arithmetic of connection pools

The severity math is pool math, and it is worth doing in front of the client. A typical edge-to-origin pool keeps 10 to 200 concurrent HTTP/1.1 connections serving tens of thousands of users; if each back-end connection handles on the order of 100 requests per minute and the pool is 50 connections, the fleet turns over roughly 5,000 requests per minute -- so a single smuggled prefix left on one connection reaches a new victim every fraction of a second until the connection closes, which for keep-alive timeouts of 60-300 seconds means dozens to hundreds of poisoned requests from one 60-byte payload. The probe economics are just as favorable: a CL.TE probe is about 130 bytes; the full TE.TE obfuscation matrix (say 12 variants) is under 2 KB of traffic to map a whole edge. On the defense side, the numbers explain the vulnerability's persistence: normalizing framing at one choke point costs one config line, but estates in my experience run 3 to 6 parser hops, each owned by a different team, so "normalize everywhere" is an organizational problem with 6 owners and zero shared ticket queue. And the forensic math is the grimmest: a desync leaves no payload artifact at all -- the smuggled request is reassembled from legitimate bytes -- so the total durable evidence is the divergence between two log streams, which is why I insist both layers log framing headers verbatim before any testing starts.

## Impact chains: severity lives in what shares the connection

A desync by itself is a curiosity; severity comes from the chain, and the chain options rank cleanly:

| Chain | Mechanism | Victim count | Evidence artifact |
|---|---|---|---|
| Cache poisoning | smuggled request writes attacker content into a cached URL | every subsequent visitor of that URL | cached response diff |
| ACL bypass | smuggled request arrives at origin without edge headers (X-Forwarded-For, client-cert assertions) | admin surfaces | origin log vs edge log |
| Credential capture | victim headers appended to smuggled request I control the path of | one per poisoned connection | captured header in my endpoint |
| Response-queue poisoning | smuggled request desyncs responses; victims receive each other's responses | bounded but total on the connection | session crossover proof |
| WAF bypass | WAF sees request 1, origin executes request 2 | targeted | two logs, one packet stream |

Cache poisoning is the highest-value chain: one request becomes mass compromise; I demonstrate it only on a cache path designated safe by the client, or on staging with matching proxy versions. Credential capture I demonstrate exclusively against accounts I control. The triage rule I hold: never let a smuggling test become the incident -- the class is powerful enough that the restraint is the professionalism.

## Opsec and cost accounting

Every technique in this class has a cost in other people's traffic, and honest accounting changes the test plan. The timing probe is the cheapest: it wedges one back-end connection for the duration of a stall (typically 10 to 60 seconds) and delivers nothing to anyone -- cost is one degraded connection out of a pool, effectively invisible. The differential probe is one step louder: it puts a fake request into origin logs and, on a poisoned shared connection, can serve anomalous content to a real user -- cost is a possible user-facing incident, which is why it is gated behind client agreement. Cache-chain demonstration is the loudest step in the chain by a wide margin: a poisoned cache entry serves attacker content to every visitor of that URL until eviction or purge -- on a popular URL that is thousands of victims in minutes, so I stage it or use a designated throwaway path with the client watching the purge button. Response-queue poisoning sits in between: bounded to the connection, but its victims experience account crossover, a reportable incident in any regulated estate. The engagement design that falls out: baseline the proxy logs first, agree the demonstration surfaces in writing, and keep one loud step in reserve for the report-writing phase -- you only get one clean demonstration of a cache chain before the client's CDN team is watching your source IP.

## Failure modes: how the probes lie

Smuggling testing fails in characteristic ways and most of them read as false negatives. The timing probe "fails" with a timeout that is just a slow origin: back ends under load stall for reasons that have nothing to do with desync, and operators either give up or worse, report a desync from ordinary latency. The honest recovery is differential-in-time: same probe, same connection state, ten repetitions; a real desync stalls every time, load stalls sometimes. The TE.TE family fails the opposite way: a probe variant the edge normalizes away returns a clean response and the operator marks the vector dead, when a different byte-level obfuscation still splits the pair -- the recovery is per-layer parser fingerprinting, the wrong one is trusting a single negative probe. Confirmation is flaky by nature: connection reuse means the smuggled prefix may land on a connection that closes before a victim arrives, so a working desync can miss five times in a row; the wrong recovery is "not reproducible, drop it," the right one is scripted repetition until the statistics separate signal from connection churn. And the nastiest failure is the self-poisoned tester: your own subsequent requests on the same connection receive the desynced responses, your tooling reports garbage, and you debug your client when the server is the problem -- which is why I run smuggling work on raw sockets with per-request connections, never through a pipeline that reuses connections silently.

## What defenders should actually do

Normalization at a single choke point is the only structural fix: every proxy in the chain should reject ambiguous requests -- both headers present, duplicate Transfer-Encoding, header whitespace anomalies, Content-Length with non-digit characters -- rather than trying to interpret them, because interpretation is what creates the disagreement:

```nginx
# reject, do not interpret: the choke-point posture
if ($http_transfer_encoding ~* ".*chunked.*") { set $bad_tce 1; }
if ($http_content_length)                     { set $bad_tce "${bad_tce}1"; }
# modern defaults that help: nginx proxy_request_buffering on (default),
# HAProxy: http-reuse never on untrusted pools
```

Modern versions of the major proxies and CDNs enforce canonical parsing, so exposure concentrates in the version-skew case: an old load balancer in front of a new nginx, a WAF appliance that predates the hardening, a service mesh sidecar added by a platform team without the security team. The durable control is an inventory of every parser pair in the path, because the audit target is not the application's front door -- it is the least recently updated parser in the path, and it usually belongs to an infrastructure team that did not know they were a security boundary.

## Detection surface for the SOC

What remains observable when a desync is being exploited: response-queue anomalies (users receiving responses for requests they did not send -- the strongest user-report signal in this whole class), edge-versus-origin log divergence (a request in origin logs whose corresponding edge entry is absent or structurally different), and the WAF's own blind spot -- requests the origin logged that never crossed the WAF's counters. Concrete telemetry: alert on origin-side 500/400 bursts correlated with connection reuse counts; alert on cache objects whose stored response headers differ from what the edge forwarded (CDN cache-tag telemetry); where the proxy supports it, enable desync protection modes by name -- HAProxy's `http-reuse never` on untrusted pools, Envoy's `normalize_path` and header-sanitization settings -- and alert on the rejections, because a stream of rejected ambiguous requests is reconnaissance for this class in progress.

| Signal | Observable | Meaning | Noise |
|---|---|---|---|
| rejected ambiguous framing | proxy rejection counters | active probing | low |
| origin request with no edge entry | log differential | desync mid-flight | very low |
| user-reported response crossover | support tickets | queue poisoning live | none |
| cache object header mismatch | CDN cache telemetry | poisoned cache | low |
| 400/500 bursts on one back-end | origin metrics | wedged connections | medium |

And log the framing-relevant headers (Content-Length, Transfer-Encoding, Connection, Content-Encoding) verbatim at both layers, because the differential between the two logs is the only durable forensic record a desync leaves.

The lesson from those two stacked internal proxies generalizes: every undocumented proxy layer is an unaudited parser pair, and migrations are where they breed. If nobody can name every HTTP parser between the browser and your origin, that list -- not the application -- is your attack surface.

**I will defend this line anywhere: HTTP request smuggling is not an application vulnerability -- it is an argument between two of your proxies, and the users lose.**

## The dialectic: the strongest anti-smuggling posture, honestly

The strongest version of this defense is real: HTTP/2 end-to-end with no downgrade, strict RFC 7230 parsing at every hop that rejects rather than interprets ambiguity, connection reuse disabled on untrusted pools, and -- the part everyone skips -- a documented inventory of every parser pair with a named owner. Modern Envoy, nginx, HAProxy, and the major CDNs ship hardened framing parsers; a greenfield estate on current versions has to work to be vulnerable, and the two estates I test where it is fully implemented bounce every probe I own. The bypass evolution concentrated where hardening is newest and skew is oldest: an appliance EOL in 2019 behind a 2024 mesh sidecar, and the downgrade path itself -- half of origin fleets still speak only HTTP/1.1, and CVE-2023-25690 is published proof that re-serialization is where consensus dies. The second evolution is organizational: hardened defaults get disabled for a legacy integration -- "Content-Length must pass through for the payment partner" -- and the pact breaks at exactly one pair, quietly. Where it genuinely holds: any pair of current parsers negotiating plain HTTP/1.1. Where it does not: estates terminating HTTP/2 at pre-2023 edges, and every path where a business exception punched a hole in normalization. I lose probes to that defense regularly, and the losses are the finding: they name which pairs to re-test after the next upgrade.

## End-to-end trace: one request, two parsers, one victim

Follow one artifact: a 130-byte CL.TE probe, then the same mechanism wearing a victim's traffic. Hop 1: my request leaves with `Content-Length: 33` and `Transfer-Encoding: chunked` both present -- an ambiguity, not yet an attack. Hop 2: the edge parses it, honors Content-Length, and forwards one complete request. Transition: parser A resolves the ambiguity; the disagreement is latent. Hop 3: the origin parses the same bytes, honors chunked, ends the body at the `0\r\n\r\n` terminator -- and the remaining 33 bytes are a new request in its read buffer. Transition: body becomes request; the pact is broken. Hop 4: the next request on that pooled connection is appended after my prefix; the origin executes `GET /404check` with the victim's Cookie and Authorization attached. Hop 5: the response, built for a request the victim never sent, lands in the victim's slot, and the queue stays offset until the connection dies. Five hops, one packet capture; the only durable artifact is the disagreement between two log streams. Every defense control maps to one hop -- reject-at-edge kills hop 2's tolerance, no-downgrade kills hop 3's second parser, `http-reuse never` kills hop 4's pool -- which is why partial deployments leak: each control covers one hop and nothing else.

## Actor tiers on the same desync

Script kiddie: runs the Burp smuggler extension's default matrix at a bug bounty target, gets a timing anomaly, submits "possible smuggling" with no victim demonstration. Defenders see rejection-counter noise and one confusing ticket. Organized intrusion set: uses the desync surgically -- one ACL-bypass request reaching an admin surface with edge headers stripped, timed to a maintenance window, then never touches the pair again. Advanced/resourced actor: does not smuggle at all; they watch vendor release notes for the version pairs that re-open the ambiguity and hold the capability until a target shows the skew -- at which point the exploitation reads as a legitimate request stream. What each tier predicts: noise, then one anomalous origin log line, then an incident whose RCA finds two parsers that disagreed for months. The middle tier's origin-log differential is the only reliable early signal -- the dual-layer framing log above matters more than any WAF rule here.

## Detection engineering: the origin-without-edge differential

```yaml
title: Origin Request With No Matching Edge Log Entry
id: 9d4f7b23-6c1e-48a5-b8f2-3e7c0a9d1b56
status: experimental
logsource:
    category: webserver
detection:
    selection_origin:
        cs-method: 'GET'
    correlation:
        request_id_field: 'x-request-id'
        missing_in: 'edge_access_log'
    timeframe: 5m
    condition: selection_origin and correlation
```

Rendered against dual-ingested edge and origin logs keyed on the edge-injected request ID. False-positive budget: request-ID loss on internal retries, health checks, and header-stripping proxies -- I budget 2-5% of origin requests as ID-less on an unnormalized estate, which is why the rule is deployable only after header preservation is verified; normalized estates drop below 0.1% and the alert turns high-signal. I accept the tuning cost because the miss case is credential capture on shared connections.

## What I would hunt next

Three adjacent surfaces this topic implies that nobody in my engagements has scoped. First, internal HTTP/2 meshes: east-west microservice traffic is a dense web of parser pairs nobody inventories, and the same framing consensus applies. Second, WebSocket upgrades: the Upgrade handshake is another boundary a proxy can mis-frame, and h2c smuggling is the published cousin. Third, the retry layer: SDKs and meshes retry on connection failure, so a desync-induced wedge magnifies one smuggled prefix into a request storm -- an availability event nobody attributes to parsing.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
