# HTTP Request Smuggling: an argument between two parsers, and the users lose

Two proxies, one diagram. That is what I found on two separate CDN-fronted estates where the desync lived for years -- the client's own internal proxies stacked during a migration, both kept "temporarily," never tested as a pair. Smuggling is the one web vulnerability class that is a property of the architecture, not the application. Every request I send crosses at least two HTTP parsers -- the edge proxy and the origin server -- and the RFCs leave enough ambiguity that the two parsers can disagree about where a request ends. When they disagree, I can hide a second request inside the body of the first, and that smuggled request executes on a connection shared with other users. From running this class against CDN-fronted estates: smuggling is not a bug you find, it is a structural risk you inherit every time you add a proxy layer, and the modern stack -- HTTP/2 termination, service meshes, layered WAFs -- multiplies the parser count faster than it multiplies the parser tests.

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

If the next request on the connection receives the 404check response, the back end parsed my second request out of the body -- desync confirmed. The payload design is where the craft lives: the smuggled prefix must land on a victim's request such that the victim's own headers complete the smuggled request -- the classic capture is the victim's `Cookie` and `Authorization` headers appended into a request whose path I control, which turns a desync into credential capture, not just a WAF bypass. What the class really says: the "request" is a fiction negotiated between parsers, and any place the negotiation is ambiguous is a line of trust that exists only when both parsers agree.

## The HTTP/2 downgrade problem

The current frontier is H2.CL and H2.TE. A modern edge accepts HTTP/2, then must re-serialize the request as HTTP/1.1 to talk to an origin that does not speak h2, and the downgrade implementation is where ambiguity is reborn: if the downgrade honors a client-supplied Content-Length header while rebuilding the framing, or if a CRLF inside a header value or a pseudo-header conflict survives serialization into the HTTP/1.1 stream, the attacker controls the boundary again. James Kettle's browser-powered desync research formalized the client-side half -- a browser can be made to desync itself from a vulnerable server, which makes the attack usable against real victims rather than only in Burp. Apache's mod_proxy had a concrete instance of the class (CVE-2023-25690, where HTTP/2-to-HTTP/1.1 rewriting in some RewriteRule configurations enabled request smuggling), and 2023's HTTP/2 Rapid Reset flood (CVE-2023-44487) is the reminder that the protocol transition itself is attack surface. The point I put in every report: your vendors' interoperability matrix is your attack surface. Every pair of products between the browser and the origin is a potential parser disagreement, and no application security process -- not SAST, not DAST, not dependency scanning -- covers product-pair behavior.

## Detection: timing first, differential confirmation second

Why does the operational method matter so much here? Because smuggling detection done loudly can wedge a shared proxy for real users. The safe primary technique is timing differential: send an ambiguous request whose smuggled second half forces the back end to wait for a body that never arrives -- a smuggled request with a large Content-Length and no payload -- and measure whether the next request on the connection stalls. A stalled response after a poisoned connection is strong evidence of desync. Then confirm with a differential: smuggle a request whose effect you can observe -- one that hits a path only the origin knows (`/404check`-class), or one that stores content into a cacheable path -- and check whether the effect appears where only a desynced back-end request could have put it. Burp's HTTP Request Smuggler extension automates the probe matrix; the manual loop is per architecture pair, not per application:

```bash
# timing probe: does the connection stall after the ambiguous request?
printf 'POST / HTTP/1.1\r\nHost: target\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nZ\r\nQ\r\n\r\nPOST / HTTP/1.1\r\nHost: target\r\nContent-Length: 10\r\n\r\n' | timeout 20 nc target.example 443 --ssl
```

Same proxy, different back ends, different results -- that is the finding's real shape: "smuggling is possible through this edge to this origin class," never "the app is vulnerable." The testing discipline point: a careless desync probe on a production CDN can deliver attacker content to real users, so I scope differential testing to paths that cannot poison popular cached URLs and coordinate with the client's CDN contacts before the confirmation phase.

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

## What defenders should actually do

Normalization at a single choke point is the only structural fix: every proxy in the chain should reject ambiguous requests -- both headers present, duplicate Transfer-Encoding, header whitespace anomalies, Content-Length with non-digit characters -- rather than trying to interpret them, because interpretation is what creates the disagreement. Modern versions of the major proxies and CDNs enforce canonical parsing, so exposure concentrates in the version-skew case: an old load balancer in front of a new nginx, a WAF appliance that predates the hardening, a service mesh sidecar added by a platform team without the security team. Concretely: nginx plus `proxy_request_buffering on` (default) neutralizes most CL.TE front-end behavior; Envoy and modern F5 builds reject dual framing headers; the durable control is an inventory of every parser pair in the path, because the audit target is not the application's front door -- it is the least recently updated parser in the path, and it usually belongs to an infrastructure team that did not know they were a security boundary.

## Detection surface for the SOC

What remains observable when a desync is being exploited: response-queue anomalies (users receiving responses for requests they did not send -- the strongest user-report signal in this whole class), edge-versus-origin log divergence (a request in origin logs whose corresponding edge entry is absent or structurally different), and the WAF's own blind spot -- requests the origin logged that never crossed the WAF's counters. Concrete telemetry: alert on origin-side 500/400 bursts correlated with connection reuse counts; alert on cache objects whose stored response headers differ from what the edge forwarded (CDN cache-tag telemetry); where the proxy supports it, enable desync protection modes by name -- nginx `proxy_strip_headers`-era hardening, HAProxy's `http-reuse never` on untrusted pools, Envoy's `normalize_path` and header-sanitization settings -- and alert on the rejections, because a stream of rejected ambiguous requests is reconnaissance for this class in progress. And log the full framing-relevant headers (Content-Length, Transfer-Encoding, Connection, Content-Encoding) verbatim at both layers, because the differential between the two logs is the only durable forensic record a desync leaves.

The lesson from those two stacked internal proxies generalizes: every undocumented proxy layer is an unaudited parser pair, and migrations are where they breed. If nobody can name every HTTP parser between the browser and your origin, that list -- not the application -- is your attack surface.

I will defend this line anywhere: HTTP request smuggling is not an application vulnerability -- it is an argument between two of your proxies, and the users lose.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
