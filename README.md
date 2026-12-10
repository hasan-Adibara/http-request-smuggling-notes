# HTTP Request Smuggling: an argument between two parsers, and the users lose

Two proxies, one diagram. That is what I found on two separate CDN-fronted estates where the desync lived for years -- the client's own internal proxies stacked during a migration, both kept "temporarily," never tested as a pair. Smuggling is the one web vulnerability class that is a property of the architecture, not the application. Every request I send crosses at least two HTTP parsers, and the RFCs leave enough ambiguity that the two parsers can disagree about where a request ends. When they disagree, I can hide a second request inside the body of the first, and that smuggled request executes on a connection shared with other users. From running this class against CDN-fronted estates: smuggling is a structural risk you inherit every time you add a proxy layer, and the modern stack -- HTTP/2 termination, service meshes, layered WAFs -- multiplies the parser count faster than it multiplies the parser tests.

## The parser pact: a mental model

Call it the parser pact: every hop in the request path is a pair of programs that must agree, byte for byte, on where each message ends. The pact is never written down, never tested as a pair, and exists only as long as both parsers resolve every framing ambiguity the same way. Smuggling is what happens when the pact breaks, and the model explains three things clients otherwise find confusing. First, why the same application is safe yesterday and vulnerable today: nobody changed the app -- one parser got patched or replaced, and the pair's consensus silently changed. Second, why severity scales with connection sharing: the pact is per-connection, so a back-end connection reused by hundreds of users carries one attacker's desync into hundreds of victims. Third, why the fix is never at the application layer: the application is not a party to the pact; it just receives whatever the last hop agreed to forward. When I review an architecture, I count the pact pairs -- edge to CDN, CDN to WAF, WAF to LB, LB to origin -- and each pair is a test target.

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

If the next request on the connection receives the 404check response, the back end parsed my second request out of the body -- desync confirmed. The payload design is where the craft lives: the smuggled prefix must land on a victim's request such that the victim's own headers complete the smuggled request -- the classic capture is the victim's `Cookie` and `Authorization` headers appended into a request whose path I control, which turns a desync into credential capture, not just a WAF bypass.

## The HTTP/2 downgrade problem

The current frontier is H2.CL and H2.TE. A modern edge accepts HTTP/2, then must re-serialize the request as HTTP/1.1 to talk to an origin that does not speak h2, and the downgrade implementation is where ambiguity is reborn: if the downgrade honors a client-supplied Content-Length header while rebuilding the framing, or if a CRLF inside a header value survives serialization, the attacker controls the boundary again. James Kettle's browser-powered desync research formalized the client-side half -- a browser can be made to desync itself from a vulnerable server, which makes the attack usable against real victims rather than only in Burp. Apache's mod_proxy had a concrete instance of the class (CVE-2023-25690, where HTTP/2-to-HTTP/1.1 rewriting in some RewriteRule configurations enabled request smuggling), and 2023's HTTP/2 Rapid Reset flood (CVE-2023-44487) is the reminder that the protocol transition itself is attack surface. The point I put in every report: your vendors' interoperability matrix is your attack surface, and no application security process -- not SAST, not DAST, not dependency scanning -- covers product-pair behavior.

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

Cache poisoning is the highest-value chain because one request becomes mass compromise; I demonstrate it only on a cache path designated safe by the client, or on staging with matching proxy versions. Credential capture I demonstrate exclusively against accounts I control. The triage rule I hold: never let a smuggling test become the incident -- the class is powerful enough that the restraint is the professionalism.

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

And log the full framing-relevant headers (Content-Length, Transfer-Encoding, Connection, Content-Encoding) verbatim at both layers, because the differential between the two logs is the only durable forensic record a desync leaves.

The lesson from those two stacked internal proxies generalizes: every undocumented proxy layer is an unaudited parser pair, and migrations are where they breed. If nobody can name every HTTP parser between the browser and your origin, that list -- not the application -- is your attack surface.

**I will defend this line anywhere: HTTP request smuggling is not an application vulnerability -- it is an argument between two of your proxies, and the users lose.**

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
