# CDN Handling in Whitelist Generation

## Overview

Content Delivery Networks (CDNs) present a unique challenge for network whitelisting. CDN providers like Fastly, Cloudflare, Amazon CloudFront, and Akamai serve thousands of different domains from shared IP address pools. A single IP address may serve `malicious-site.com` one moment and `trusted-bank.com` the next.

This document explains how the whitelist generation system handles CDN traffic to balance security with operational compatibility across different deployment environments.

## The CDN Problem

### Shared IP Infrastructure

When you connect to `github.com`, your traffic may be served by Fastly's CDN infrastructure. The IP address you connect to (e.g., `185.199.111.133`) is shared across potentially thousands of other domains also served by Fastly.

If we whitelist this IP address without associating it with a specific domain, we inadvertently whitelist all traffic to any domain served by that CDN endpoint. This creates a significant security gap.

### Domain Resolution Methods

The system uses several methods to resolve which domain a network session is actually accessing:

| Method | Source | Reliability | Availability |
|--------|--------|-------------|--------------|
| Forward DNS | DNS answers observed in the captured traffic | High | Wherever the capture runs (macOS, Linux, Windows) |
| SNI | TLS ClientHello | High | Wherever the capture runs |
| Reverse DNS | PTR record lookup | Variable | Wherever the capture runs |

**Forward DNS** reads the DNS answers seen in the captured traffic (e.g., the answer to "What is the IP for github.com?") and names a session's address after the last answer observed for it on this host. This provides the domain the application asked for, without any lookup of our own.

**SNI (Server Name Indication)** extracts the hostname from the TLS handshake. When a client connects to an HTTPS server, it sends the target hostname in the ClientHello message. This is reliable and platform-independent, and it still works when the name was resolved over DNS over HTTPS. A destination named from its own ClientHello keeps that name.

**Reverse DNS** performs a PTR lookup on the destination IP address. The response often reflects infrastructure naming rather than the requested domain. For example:
- Requested: `github.com`
- Reverse DNS result: `cdn-185-199-111-133.github.com` or `lb-140-82-112-21-iad.github.com`

## CDN Filtering Strategy

### Identified CDN Providers

The system reads a published list of CDN/cloud provider keywords, `shared_infrastructure_owners` in `shared-infrastructure-db.json` (embedded snapshot `shared_infrastructure_db.rs`). The list shipped with this release is:

```
akamai, amazon, aws, azure, cdn, cloudflare, cloudfront, edgecast, fastly, google, highwinds, imperva, incapsula, limelight, microsoft, stackpath
```

Sessions are identified as CDN traffic when the name of the destination's network contains any of these keywords, case-insensitively, or its AS number is one of `shared_infrastructure_networks` (`is_shared_infrastructure` in `whitelists.rs`; `shared_infrastructure_owners` returns the keywords in force). The list is read strictly: a published file with an entry that is not a lowercase printable ASCII keyword, or with an empty list, is refused whole and the list in force stays, because a keyword skipped would let an address-only entry cover named destinations on that provider. The code calls these networks shared infrastructure: CDNs and the cloud front ends (object storage, load balancers, edge caches), where an address names the provider, not the destination.

### Reverse DNS Pattern Detection

Reverse DNS responses from CDN infrastructure often follow predictable patterns that indicate infrastructure names rather than the actual requested domain:

| Pattern | Example | Description |
|---------|---------|-------------|
| IP octets in subdomain | `cdn-185-199-111-133.github.com` | CDN edge node identifier |
| Load balancer naming | `lb-140-82-112-21-iad.github.com` | Load balancer with datacenter code |
| Cloud compute patterns | `ec2-54-171-230-55.eu-west-1.compute.amazonaws.com` | AWS EC2 instance |
| Google Cloud patterns | `51.241.186.35.bc.googleusercontent.com` | GCP reverse DNS |
| Letter-prefixed octets | `a23-46-189-51.deploy.static.akamaitechnologies.com` | Akamai edge node |
| Octets as labels | `static.93.97.180.157.clients.your-server.de` | Four numeric labels anywhere in the name |
| Google front ends | `pnorda-am-in-f14.1e100.net` | Any name under `1e100.net` |
| Reverse zones | `1.2.3.4.in-addr.arpa` | Names under `in-addr.arpa` and `ip6.arpa` |

These patterns are detected (`dns_patterns::is_reverse_dns_pattern`) and flagged as unreliable for whitelisting purposes: a name built from the address says nothing the address does not, so it does not count as a name, whoever owns the address. A provider-hosted name that is not built from the address, such as an Azure storage account (`productionresultssa19.blob.core.windows.net`), is a real name and is kept.

### Decision Matrix

The whitelist generation (`Whitelists::new_from_sessions`) applies the following logic for each session. A destination has an identifying name when its domain is set, is not a resolver placeholder (`Unknown`, `Resolving`) and is not a reverse DNS pattern (`is_identifying_domain`); the name can come from forward DNS, SNI, or a reverse lookup that returned a real name.

| Identifying name? | CDN Provider? | Action |
|-------------------|---------------|--------|
| Yes | No | Include with domain; the address is kept as the stand-in for sessions without a name |
| Yes | Yes | Include with domain only; the shared address is **not learned** |
| No | Yes | Include the network (AS number, owner, country) with `unresolved_only: true`; no address |
| No | No | Include IP-only |

Every entry carries the port and the protocol, and the AS fields when the session has them.

The key insight: **no session is skipped for being on a CDN, and an address on a CDN is never learned**. A named destination is learned by name; unnamed traffic to a CDN is learned by network, for unnamed sessions only, so a learned CDN never admits a named destination. Matching reads the entries the same way: domain first, an address only for sessions without a name (see [WHITELISTS.md](WHITELISTS.md), "Matching").

## Platform Considerations

### Linux with eBPF

On Linux systems with eBPF support, the system can additionally:
- Record which process sent each DNS query, keyed by the query's source port (`dns_ebpf`)
- Map network 4-tuples to local processes in near real time (`l7_ebpf`), one source of the process names that process-scoped entries (`include_process`) need

The names themselves do not depend on eBPF: DNS answers and TLS ClientHellos are read from the captured traffic on every platform. eBPF adds attribution, not names.

### Windows, macOS, and Containers

On platforms without eBPF support the same three resolution methods apply. On any platform a destination can still end up without an identifying name:
- Its DNS answer was not observed, for instance because the connection was opened before the capture started
- No TLS ClientHello was seen for the session
- Reverse DNS failed, resulting in an "Unknown" domain, or returned a name built from the address

To support these cases, sessions without a name to CDN providers are **included** by network, with `unresolved_only: true`, instead of by address. This is less precise than domain-based whitelisting, but it ensures that whitelist generation remains functional without admitting every domain behind a shared address.

### Security Trade-offs

| What was observed | Entry learned | What it admits afterwards |
|-------------------|---------------|---------------------------|
| A named destination | Domain | That name; sessions without a name to its address too, when the address is not on a CDN |
| Unnamed traffic to a CDN | Network, `unresolved_only: true` | Sessions without a name to that network on that port and protocol; never a named destination |
| Unnamed traffic elsewhere | Address | That address on that port and protocol |

The remaining imprecision is the network entry: it admits any unnamed session to the same provider network on the same port. The reverse DNS pattern filtering keeps address-built names from being learned as domains, which would stop matching as soon as the CDN answers from another address.

## Examples

### Session: Forward DNS Resolution

```
Source: 192.168.1.100:54321
Destination: 185.199.111.133:443
Domain: github.com (Forward DNS)
ASN Owner: FASTLY
Resolution Type: Forward

Action: INCLUDE with domain "github.com", no address
Reason: The name identifies the destination; the address is on a CDN and is not learned
```

### Session: SNI Resolution

```
Source: 192.168.1.100:54322
Destination: 104.16.0.1:443
Domain: example.com (SNI)
ASN Owner: CLOUDFLARE
Resolution Type: SNI

Action: INCLUDE with domain "example.com", no address
Reason: The name identifies the destination; the address is on a CDN and is not learned
```

### Session: Reverse DNS Pattern to CDN

```
Source: 192.168.1.100:54323
Destination: 185.199.111.133:443
Domain: cdn-185-199-111-133.github.com (Reverse DNS)
ASN Owner: FASTLY
Resolution Type: Reverse

Action: INCLUDE the FASTLY network with unresolved_only: true, no domain, no address
Reason: The name is built from the address, so the destination has no identifying name
```

### Session: Unresolved Domain to CDN

```
Source: 192.168.1.100:54324
Destination: 104.16.0.1:443
Domain: Unknown
ASN Owner: CLOUDFLARE
Resolution Type: None

Action: INCLUDE the CLOUDFLARE network with unresolved_only: true, no address
Reason: An address on a CDN identifies nothing; the entry covers sessions without a name only
```

### Session: Non-CDN with Unresolved Domain

```
Source: 192.168.1.100:54325
Destination: 203.0.113.10:443
Domain: Unknown
ASN Owner: EXAMPLE-HOSTING
Resolution Type: None

Action: INCLUDE with IP only
Reason: Not a CDN provider, the address identifies the destination
```

### Session: Non-CDN with Resolved Domain

```
Source: 192.168.1.100:54326
Destination: 140.82.112.5:443
Domain: api.github.com (Forward DNS)
ASN Owner: GITHUB
Resolution Type: Forward

Action: INCLUDE with domain "api.github.com" and address 140.82.112.5
Reason: Not a CDN provider, the address stands in for later sessions without a name
```

## Configuration

The CDN filtering behavior is automatic and does not require configuration. The system:

1. Identifies CDN providers based on ASN owner keywords
2. Detects reverse DNS patterns using heuristic matching
3. Chooses what to learn for each destination (domain, network or address) based on the matrix above

### Process-Based Whitelisting

When `include_process` is enabled during whitelist creation, an additional constraint applies: sessions must have a resolved process name, and a session without one is skipped. This provides defense-in-depth by ensuring whitelist entries are scoped to specific applications.

## Implications for Supply Chain Security

The CDN filtering strategy directly impacts supply chain attack detection:

1. **Legitimate CDN traffic** with proper domain resolution creates precise whitelist entries
2. **Compromised dependencies** contacting CDN infrastructure with unresolved domains may create network entries, which cover sessions without a name only
3. **New malicious connections** to a named destination on a CDN will be flagged as exceptions, even when it answers on an address the whitelist already saw: against a learned whitelist, a named session on a CDN matches by domain only

For maximum security in CI/CD environments:
- Use Linux runners with eBPF support when possible (process attribution)
- Enable `include_process` for process-scoped whitelisting
- Review whitelist exceptions carefully during the learning phase
- Review the `unresolved_only` entries of a learned whitelist: each admits unnamed traffic to a whole provider network on its ports and protocol

## References

- [Fastly IP Ranges](https://api.fastly.com/public-ip-list)
- [Cloudflare IP Ranges](https://www.cloudflare.com/ips/)
- [AWS IP Ranges](https://ip-ranges.amazonaws.com/ip-ranges.json)
- [RFC 1035: Domain Names](https://www.rfc-editor.org/rfc/rfc1035)
- [RFC 6066: TLS Extensions (SNI)](https://www.rfc-editor.org/rfc/rfc6066)

