# Offensive Infrastructure and Attribution Evasion

{{#include ../banners/hacktricks-training.md}}

An operator rarely obtains meaningful anonymity from a single proxy. Real campaigns build a **separation graph**: the operator reaches an access node, traversal nodes hide that node from the exit, redirectors protect the real C2, and disposable names point to the public edge.

Use the [Anonymous Internet Access Technique Catalog](anonymous-internet-access-techniques.md) for a normalized pros/cons/deployment/detection view of every path. This page goes deeper into adversarial infrastructure composition.

```text
operator -> access relay -> traversal mesh -> exit/redirector -> target
                |                 |                |
          account/provider   relay operator   target telemetry
```

The last address seen by a target is therefore evidence of a path, not proof of who controlled the keyboard. MITRE maps the major components to Acquire Infrastructure (T1583), Compromise Infrastructure (T1584), Proxy (T1090), Dynamic Resolution (T1568) and Web Service (T1102).<sup>[[1]](#references)</sup>

## Infrastructure classes

| Class | Why an actor uses it | Durable exposure | Defender's best pivot |
|---|---|---|---|
| Rented VPS/cloud | Fast, predictable, routable, easy to rebuild | tenant, billing, console, source-login and image history | account/control-plane events and repeated server fingerprint |
| Commercial VPN/Tor | Large shared egress set; no server administration | provider/guard visibility and end-to-end timing | destination behavior, endpoint evidence and flow correlation |
| Residential/mobile proxy | Consumer ASN and geographic plausibility | broker/customer records; proxyware or infected-host behavior | impossible travel, proxy protocols and address churn by session |
| Compromised server/router/IoT | Borrows victim reputation and jurisdiction | implant, management flow and repeated upstream controller | device telemetry and ORB topology, not one exit IP |
| CDN/redirector | Separates public edge from back-end C2 | TLS/HTTP grammar, certificate, routing and cloud-account artifacts | edge-to-origin correlation and request-shape clustering |
| Legitimate web service | Blends into allowed GitHub/cloud/social traffic | API token, tenant/object identifiers and unusual process lineage | endpoint process plus service/API semantics |
| Physical/cellular/satellite path | Changes the apparent physical origin | RF, carrier, subscriber, device and location records | radio/physical and network evidence combined |

## Operational relay box networks

An **ORB network** is a managed proxy fleet used as an intermediate service. Mandiant divides them into provisioned networks of leased servers, non-provisioned networks of compromised routers/IoT, and hybrids. A mature topology has four logical roles:<sup>[[2]](#references)</sup>

1. **Administration server (ACOS):** maintains inventory, credentials, health and routing policy.
2. **Access/relay node:** authenticates customers or operators; it is the stable entry to a changing mesh.
3. **Traversal nodes:** one or more leased or compromised systems relay opaque connections.
4. **Exit/staging node:** presents the final source address to reconnaissance, exploitation or C2 targets.

The mesh can select exits by country, ASN, latency or availability and rotate unhealthy nodes. Multiple threat groups may rent the same network. Mandiant observed an IPv4 address remain associated with some ORBs for as little as 31 days; it therefore recommends treating the **network as an evolving actor-like entity**, rather than blocking a stale list of IPs.<sup>[[2]](#references)</sup>

### What this buys—and what it leaks

- The target sees an exit that may be geographically nearby and apparently residential.
- The exit sees the target and the preceding hop, not necessarily the operator.
- The access service sees the customer and the route request. An independently managed mesh may keep the customer separated from the exits, but it creates a powerful counterparty record.
- Repeated ports, handshake order, server banners, certificates, uptime windows and controller relationships can expose the fleet even while IPs rotate.
- A compromised router frequently lacks endpoint telemetry, but its ISP still has subscriber and flow data; a seizure exposes implant/configuration artifacts.

{% hint style="info" %}
For an authorized exercise, reproduce the topology with organization-owned VMs or routers and keep the controller's attribution map. Do not recruit open proxies or third-party devices. The [lab guide](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain) creates the same defender-visible hop structure without victimizing an intermediary.
{% endhint %}

## Residential and mobile proxy networks

Residential proxy services assign sessions to consumer broadband addresses; mobile proxies egress through carrier NAT pools. Supply can come from expressly enrolled appliances, SDK/proxyware bundled into consumer applications, resellers, or malware. These origins are not equivalent: lack of informed consent turns a privacy service into compromised infrastructure.

Rotation modes affect detection:

- **per-request rotation** produces rapid IP and ASN/geography discontinuities while higher-layer identity remains stable;
- **sticky sessions** keep an exit for minutes or hours, resembling an ordinary subscriber;
- **backconnect gateways** expose one broker endpoint to the customer and choose exits internally;
- **mobile pools** place many genuine subscribers behind a small set of carrier NAT addresses, making an IP block costly.

Defenders should correlate the IP with authenticated session, TLS/client fingerprint, HTTP ordering, device cookie and behavior. A supposedly local residential login followed by another country while all higher-layer features remain identical is stronger than reputation alone. Conversely, address sharing and mobile handoff create legitimate churn, so never treat residential/proxy classification as a verdict.

### Proxyware control planes and reseller overlap

Do not model a residential pool as a flat list of exits. Analysis of the IPIDEA ecosystem exposed a reusable **two-tier control plane**: an embedded SDK first reports device/enrollment metadata to a Tier One domain and receives scheduling plus Tier Two `connect`/`proxy` IP:port pairs. The node periodically polls the Tier Two connect port for an encoded task, opens a second connection to the paired proxy port, and relays the supplied bytes to the requested destination. Nominally different SDKs and proxy brands had separate discovery domains but converged on shared Tier Two infrastructure and overlapping exit pools through common ownership and reseller relationships.<sup>[[13]](#references)</sup>

```text
enrolled node -> Tier One domain        -> Tier Two IP:port pairs
enrolled node -> Tier Two connect port  -> destination + connection ID
enrolled node -> Tier Two proxy port   <-> customer bytes -> destination
```

This produces more durable hunting pivots than a residential IP block:<sup>[[13]](#references)</sup>

- an unexpected utility, VPN, game or embedded-device process sends a stable device ID/customer key and receives a changing server list;
- the endpoint polls a direct IP on an unusual port, then connects to another port on the same address immediately before opening a new destination socket;
- several apparent brands share Tier Two addresses, protocol grammar, SDK code or exit-node overlap;
- distinct applications contacting different Tier One domains receive addresses from the same Tier Two pool.

The overlap also limits attribution: seeing an IP in one vendor's advertised pool does not establish which reseller, customer or threat actor used it at the relevant time. Preserve flow timestamps, process lineage, Tier One response bodies and Tier Two task identifiers.<sup>[[13]](#references)</sup> In an authorized exercise, emulate this hierarchy only with organization-owned endpoints; never enroll consumer devices or third-party proxyware.

## Multi-hop proxy chains

MITRE distinguishes external proxies from **multi-hop proxies (T1090.003)**. The important property is not hop count but separation of knowledge and administration.<sup>[[3]](#references)</sup>

```text
operator --encrypted--> entry A --encrypted/relayed--> exit B --> target
              sees source                         sees destination
```

If one party operates A and B, shared logs or flow timing can reconstruct the circuit. Adding sequential commercial VPNs from the same endpoint/account may add latency while leaving common identity, payment and timing evidence. Tor reduces this problem with independently selected relays and a shared client design, but a low-latency interactive network cannot promise resistance to an observer that measures both ends.

Common failures are DNS or IPv6 bypass, applications opening their own sockets, management traffic reaching relays directly, synchronized activity, reused SSH keys, and logging into identifying accounts. The correct verification is a failure test: stop every relay in turn and show that the workload cannot fall back to a clear path.

### Tunnel collapse and upstream leakage

A relay architecture is often most attributable when it fails. Unit 42 documented a multi-tier espionage path using victim-facing VPSs, relay VPSs, residential proxies, Tor and other proxy services; when a tunnel was omitted or collapsed, hidden upstream infrastructure connected directly to relay and victim-facing systems. The same investigation also used an X.509 certificate briefly exposed on upstream infrastructure as a cross-tier pivot.<sup>[[14]](#references)</sup>

Keep the **data plane** (`victim <-> exit`) separate from the **control plane** (`operator/upstream -> relay administration`). Retain ingress and authentication logs at every owned tier, certificate histories and short failed connections—not only successful C2 sessions. A source that appears only during relay outages or directly administers multiple victim-facing nodes is a stronger upstream candidate than an ordinary exit, but its ASN/geolocation is still a hypothesis, not proof of an operator's identity.

An authorized lab should make the workload fail closed. For a workload isolated in a Linux network namespace, the first route must use the tunnel; after removing it, both the request and route lookup must fail rather than select the physical uplink:

```bash
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: dev wg0
ip -n workload link set wg0 down
ip netns exec workload curl --fail --connect-timeout 3 \
  --resolve "$OWNED_TEST_HOST:443:$OWNED_TEST_IP" "https://$OWNED_TEST_HOST/health"
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: unreachable
```

Repeat the test for DNS and IPv6 and at each relay boundary. If any probe succeeds, record the actual interface/source address before repairing policy routing or the firewall; that observation is the attribution leak an investigator would see.

## Redirector tiers and traffic shaping

A public **redirector** accepts traffic that matches an operation-specific grammar and forwards it to a protected team server. Everything else can be rejected or served innocuous content.

```text
implant/browser -> CDN or redirector -> relay -> team server
                       |
                 request policy
           host + path + method + header + time
```

Multiple tiers limit exposure: burning a public domain need not expose the team server. CDNs add anycast capacity and a reputable outer domain, but the CDN account and edge logs become attribution points. TLS fingerprints, certificate histories, distinctive paths/header order, response sizes, redirect behavior and origin allowlists can cluster supposedly unrelated fronts.

For detection, record reverse-proxy fields before normalization, compare SNI/Host/authority, inspect rare header combinations, cluster response bodies and TLS fingerprints, and search cloud/CDN audit logs for configuration overlap. For authorized red teams, avoid copying a real brand or placing credential collection behind an unrelated third party.

## Domain fronting and domainless fronting

With classic **domain fronting (T1090.004)**, the TLS connection advertises an allowed front domain in SNI while the encrypted HTTP `Host` or HTTP/2 `:authority` requests a different back-end domain. A cooperating CDN routes on the inner value. A network observer without TLS decryption sees the front; the CDN sees both values and the origin. In domainless variants, SNI may be empty while another routing field selects the destination.<sup>[[4]](#references)</sup>

This is not magic impersonation: it works only when the intermediary intentionally or accidentally permits the mismatch and knows how to route the inner name. Major providers have restricted cross-account fronting. Encrypted ClientHello (ECH) changes what an on-path observer can see but does not erase CDN, endpoint or application records.

Detection points include:

- endpoint process ancestry and destination not expected for that application;
- SNI versus HTTP authority mismatch where TLS inspection is lawful and available;
- CDN logs showing one tenant/front routing to another authority/origin;
- unusual long-lived or periodic sessions to a normally interactive service;
- stable encrypted flow sizes and cadence across changing front domains.

The safe lab simulates the routing mismatch on an owned reverse proxy; it does not abuse a public CDN.

## Dynamic resolution: DDNS, DGA and fast flux

Dynamic resolution decouples a logical service from fixed infrastructure:

- **DDNS:** an authenticated client updates a stable name after its address changes.
- **DGA:** the endpoint derives domain names from a seed, often time or a key but sometimes mutable public content; the operator arranges DNS for the active name.<sup>[[17]](#references)</sup>
- **Fast flux:** a name returns a rapidly changing set of compromised/proxy addresses, often with low TTLs.
- **Double flux:** both service addresses and authoritative name-server addresses rotate, hiding the control layer too.

Fast flux is a load-distribution pattern used adversarially, not merely “many DNS answers.” Stronger evidence combines low TTL, high unique-address count, wide ASN/geography dispersion, short node lifetime, repeated application behavior and suspicious registration history. CDNs legitimately share several of those properties. MITRE recommends correlating DNS behavior with the process and subsequent connections.<sup>[[5]](#references)</sup>

A DGA can be detected through lexical entropy, consonant/digit patterns, NXDOMAIN bursts, synchronized first-seen domains and process context. Wordlist DGAs and generative models defeat simple entropy rules, making fleet-wide temporal clustering and endpoint lineage more important.

### Mutable image seed for a wordlist DGA

A DGA need not depend on time. One loader fetches a public Telegram channel page, reads the `src` of its `tgme_page_photo_image` element, downloads that profile image, and hashes its **last 50 file bytes** rather than its decoded pixels. Four hash seeds select an adjective, noun, verb and number. Changing the image changes the derived DNS name without shipping a new client. Keep the exact downloaded image bytes and the same word-list order on both sides; re-encoding the image or reordering a list produces different names.<sup>[[17]](#references)</sup>

With the word lists recovered from the client, this reproduces the name-selection step. The source's byte-wise hash uses a 64-bit accumulator, multiplier `0x1000193`, and separate seeds for each component:<sup>[[17]](#references)</sup>

<details>
<summary>Reproduce the image-seeded wordlist name selection</summary>

```python
def wordlist_domain(image: bytes, adjectives: list[str], nouns: list[str], verbs: list[str], suffix: str) -> str:
    if len(image) < 50:
        raise ValueError("Image must contain at least 50 bytes")
    tail = image[-50:]
    def hashed(seed: int) -> int:
        value = seed
        for byte in tail:
            value = ((value ^ byte) * 0x1000193) & 0xFFFFFFFFFFFFFFFF
        return value
    a = adjectives[hashed(0x811C9DC5) % len(adjectives)]
    n = nouns[hashed(0xAF0154A5) % len(nouns)]
    v = verbs[hashed(0xFE5439E4) % len(verbs)]
    digit = hashed(0xFFA7471A) % 1000
    return f"{a}-{n}-{v}-{digit}.{suffix}"
```

</details>

Unlike a [dead-drop resolver](#web-services-and-dead-drop-resolvers) that publishes the endpoint itself, the public object here only supplies a mutable seed; the client derives the endpoint locally.

The generated name is then queried for a DNS TXT record through `https://dns.google/resolve?name=<domain>&type=TXT`. The client Base64-decodes the JSON response's `data` field, verifies an Ed25519 signature with its embedded public key, and only then AES-ECB-decrypts the command. The observed plaintext begins with a method selector and a URL for an encrypted payload. The signature check means a resolvable TXT record alone cannot supply accepted tasking.<sup>[[17]](#references)</sup>

## Compromised domains and domain shadowing

An actor may hijack a registrar/DNS account, take over a dangling subdomain, or add records beneath an otherwise reputable domain. **Domain shadowing** preserves the legitimate apex while large numbers of attacker-controlled subdomains point at changing delivery or C2 hosts. It borrows age and reputation and may evade domain-wide blocking.<sup>[[6]](#references)</sup>

Defenders need registrar and authoritative-DNS audit logs, MFA, registry/registrar locks, alerts for new delegations/API tokens/name servers, certificate-transparency monitoring, and an inventory of cloud resources referenced by DNS. Investigate a subdomain's resolution and certificate history independently of the apex reputation.

## Web services and dead-drop resolvers

A **dead-drop resolver (T1102.001)** stores an encoded pointer to current C2 inside a legitimate post, profile, document, repository, cloud object or blockchain field. Malware fetches the public object, decodes a domain/IP and contacts the next stage. Bidirectional variants exchange commands or files through service APIs.<sup>[[7]](#references)</sup>

One GitHub-specific resolver variation uses the Issues Search API only when an authenticated repository channel fails. The client searches for issues matching the current date, repository and issue type, follows each issue's comments URL, and extracts ciphertext between `<!--` and `-->` markers. After per-host, date-derived decryption, fields such as `Owner`, `LicRepo` and `LicToken` replace the primary repository owner, path and token. This lets the operator rotate credentials and endpoints without replacing the client; the issue comment is a resolver, while the repository files remain the tasking channel.<sup>[[15]](#references)</sup>

An Android variant selects one of two public Telegram pages at startup and extracts ciphertext between two occurrences of a marker embedded in the APK. It Base64URL-decodes the value and decrypts it with AES-128-CBC: the first 16 bytes of `SHA-256(marker)` are the key and the remaining 16 bytes are the IV. The plaintext is the actual C2 base URL, not the Telegram page URL. Preserve the page content and exact marker when reproducing resolution; changing the public page rotates the endpoint without rebuilding the APK.<sup>[[16]](#references)</sup>

This provides resilience and hides back-end C2 from static binary analysis. It also creates stable object, tenant, repository, API and access-pattern identifiers. Defenders should join:

1. the process that contacted the service;
2. exact API path/object and response hash;
3. decoding or string-processing activity;
4. the new outbound connection shortly afterward; and
5. identical behavior elsewhere in the fleet.

Blocking all GitHub, cloud storage or social media is rarely viable. Service-aware egress policy and process-level correlation outperform domain-only blocking.

## Personas, accounts and procurement compartments

Infrastructure anonymity fails when a persona, recovery email, phone, payment, browser or admin IP bridges compartments. State-linked operations have cultivated social profiles, email identities and cloud accounts long before use; ATT&CK records this as Establish Accounts (T1585), including social, email and cloud sub-techniques.<sup>[[8]](#references)</sup>

A defender or investigator builds a graph from:

- creation and first-login time, locale, time zone and working schedule;
- recovery fields, MFA devices, identity documents and payment instruments;
- browser/TLS fingerprints and source-network history;
- avatar reuse, image provenance, writing style and social-graph growth;
- shared domain registrant, name server, certificate, analytics ID or repository commit;
- management-plane actions that bypass the public relay architecture.

For an authorized red team, synthetic personas should be documented to the exercise controller, use organization-owned recovery/payment channels, avoid impersonating real uninvolved people, and have a planned retirement. The SOC may remain blind; the operation must not become unaccountable.

## Victim-hosted passive HTTP command endpoint

A compromised public web server can serve as the **operator-facing C2 endpoint** without an outbound beacon or separate attacker-controlled domain. In the observed Exchange case, a .NET `HttpListener` waited on HTTPS URI prefixes under OWA, Autodiscover, and ActiveSync-like paths. A request was only treated as a command after format, decryption, and integrity checks; invalid requests were redirected to an Exchange-style error page. The server's ordinary public address remained the ingress point, so this is not the same as a [dead-drop resolver](#web-services-and-dead-drop-resolvers) that merely publishes another endpoint.<sup>[[18]](#references)[[19]](#references)</sup>

The operational constraint is that `HttpListener` does not provide TLS itself: HTTPS needs an SSL certificate already bound to the port by the operating system. On the compromised Exchange servers, the existing HTTPS setup met that requirement. This design needs post-compromise code execution on the server and an operator able to reach the inbound URL; disguising a path alone does not grant access. The related [Exchange transport-agent in-memory hook](../network-services-pentesting/pentesting-smtp/exchange-transport-agent-hijacking.md) is a separate mail-collection technique.<sup>[[18]](#references)[[19]](#references)</sup>

## Emerging compound patterns to threat-model

The following are **defender-driven compositions**, not claims that a named actor has deployed each exact design. They combine already observed primitives and are useful purple-team hypotheses.

### Asymmetric one-way tasking

Commands arrive through a public, broadcast or append-only source while results leave through an unrelated channel after a delay. Examples of the primitive include web-service one-way communication and dead drops. Separation prevents a single flow from looking bidirectional and frustrates simple request/response correlation.<sup>[[9]](#references)</sup>

**Detection:** preserve object-level reads, then correlate process state changes and later outbound transfers across a wider window. Hunt for a rare process reading the same public object even when no immediate reply follows.

### Multi-stage channel promotion

A quiet first stage performs inventory and only promotes selected systems to an unrelated second-stage channel. The second endpoint, protocol and process may share no infrastructure with the first. This limits exposure of capable infrastructure and is explicitly modeled as ATT&CK T1104.<sup>[[10]](#references)</sup>

**Detection:** join `first network process -> downloaded/configured state -> new process or injection -> unrelated destination`; do not close the incident after blocking the first domain.

### Cross-protocol relay translation

Different hops translate HTTPS, QUIC, WebSocket, DNS, SSH or a message-queue API rather than transparently forwarding packets. Translation removes a single end-to-end protocol fingerprint but creates gateways with distinctive timing, buffering and semantic conversion. Protocol tunneling (T1572) can be combined with proxies and service impersonation.<sup>[[11]](#references)</sup>

**Detection:** look for gateway hosts that receive one protocol and initiate another with tightly coupled byte/time behavior; compare endpoint intent to the protocol actually carried.

### Passive activation on edge devices

Instead of beaconing, an implant monitors traffic already reaching a router/VPN and activates only on a magic value, source-port pattern or authenticated token. Normal traffic continues to the real service. ATT&CK calls this Traffic Signaling (T1205), with documented network-device and APT examples.<sup>[[12]](#references)</sup>

**Detection:** firmware/file integrity, raw packet capture during an authorized hunt, unexpected socket filters and differential service behavior. Absence of a periodic beacon does not prove an edge device is clean.

### Serverless and ephemeral origin rotation

A front keeps a stable logical identity while short-lived functions/containers handle individual stages in several regions/accounts. This reduces disk lifetime and fixed origin IPs, but control-plane creation, image/layer, role, secret, request ID and billing telemetry become the durable graph.

**Detection:** retain cloud audit and invocation logs outside the workload; cluster deployment templates, roles, environment keys and front-to-origin relationships.

### Privacy-layer diversity

An operation may deliberately avoid one homogeneous chain: for example, one channel uses a leased relay, tasking uses a public object, an exit comes from an owned lab cellular link, and administration uses a separate organization network. This reduces the value of compromising one provider but increases cross-layer timing and operational-error risk.

**Detection:** build campaign timelines across identity, DNS, SaaS, network and cloud sensors. Search for synchronized state transitions rather than identical indicators.

### Decentralized or transparency-log dead drops

An actor can place a small encrypted pointer in any durable public append-only system, content-addressed store or transparency-like feed. The public object is resilient, but its exact index/content hash and the client polling behavior become stable identifiers.

**Detection:** record full API/object identifiers and response hashes; alert on nonstandard processes polling immutable objects followed by decoding or new connections.

### Delayed store-and-forward operations

Interactive C2 creates strong timing correlation. A store-and-forward design batches encrypted jobs and returns results minutes or hours later through a different queue or physical transfer. It sacrifices responsiveness for weaker end-to-end timing.

**Detection:** lengthen correlation windows, model periodic queue access and examine endpoint staging. Batching moves the signal from packet timing to scheduled process/file behavior; it does not erase it.

## Design review: think in observers

For every path, fill this table before deployment and after collection:

| Layer | Sees source? | Sees destination? | Sees content? | Stable identifiers | Retention/legal owner |
|---|---:|---:|---:|---|---|
| local network/carrier | | | | | |
| entry/access service | | | | | |
| traversal operator(s) | | | | | |
| exit/redirector/CDN | | | | | |
| authoritative DNS/registrar | | | | | |
| target | | | | | |
| account/payment provider | | | | | |

If one ordinary provider can fill every column, the architecture provides concealment from the target but not robust separation. If no internal controller can map activity back to an engagement, it is unsuitable for professional red teaming.

## References

- [1] [MITRE ATT&CK — Acquire Infrastructure (T1583), Compromise Infrastructure (T1584), and Proxy (T1090)](https://attack.mitre.org/techniques/T1584/)
- [2] [Google Cloud/Mandiant — China-nexus espionage actors use ORB networks](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [3] [MITRE ATT&CK — Multi-hop Proxy (T1090.003)](https://attack.mitre.org/techniques/T1090/003/)
- [4] [MITRE ATT&CK — Domain Fronting (T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [5] [MITRE ATT&CK — Fast Flux DNS (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [6] [MITRE ATT&CK — Compromise Infrastructure: Domains (T1584.001)](https://attack.mitre.org/techniques/T1584/001/)
- [7] [MITRE ATT&CK — Web Service: Dead Drop Resolver (T1102.001)](https://attack.mitre.org/techniques/T1102/001/)
- [8] [MITRE ATT&CK — Establish Accounts (T1585)](https://attack.mitre.org/techniques/T1585/)
- [9] [MITRE ATT&CK — Web Service: One-Way Communication (T1102.003)](https://attack.mitre.org/techniques/T1102/003/)
- [10] [MITRE ATT&CK — Multi-Stage Channels (T1104)](https://attack.mitre.org/techniques/T1104/)
- [11] [MITRE ATT&CK — Protocol Tunneling (T1572)](https://attack.mitre.org/techniques/T1572/)
- [12] [MITRE ATT&CK — Traffic Signaling (T1205)](https://attack.mitre.org/techniques/T1205/)
- [13] [Google Threat Intelligence Group — Disrupting the World's Largest Residential Proxy Network](https://cloud.google.com/blog/topics/threat-intelligence/disrupting-largest-residential-proxy-network)
- [14] [Unit 42 — The Shadow Campaigns: Uncovering Global Espionage](https://unit42.paloaltonetworks.com/shadow-campaigns-uncovering-global-espionage/)
- [15] [Unit 42 - Blinder Tunnel Campaign Targets Iraqi Infrastructure](https://unit42.paloaltonetworks.com/blinder-tunnel-targets-critical-infrastructure/)
- [16] [RemControl: AI Built the Overlays. Victims Lose their PINs](https://www.group-ib.com/blog/remcontrol-android-banking-trojan/)
- [17] [Check Point Research — Tricks from the Past Deployed via Signed ChatGPT and Claude Binaries](https://research.checkpoint.com/2026/tricks-from-the-past-deployed-via-signed-chatgpt-and-claude-binaries/)
- [18] [ESET Research – Cereal technical white paper](https://web-assets.esetstatic.com/wls/en/papers/white-papers/turla-cereal-tricks.pdf)
- [19] [ESET Research – Exchange for breakfast](https://www.welivesecurity.com/en/eset-research/exchange-for-breakfast-turlas-cereal-tricks-are-not-for-kids/)

{{#include ../banners/hacktricks-training.md}}
