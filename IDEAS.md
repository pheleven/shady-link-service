# shady.link utility ideas

The product direction is: tools that help people examine shady things without turning `shady.link` into shady infrastructure.

## Recommended first bundle

### 1. Link Interrogator (`/inspect`)

Parse a URL and expose:

- Punycode and Unicode representations
- Mixed-script and visually confusable hostnames
- Misleading subdomains
- Embedded credentials
- Nonstandard ports
- Encoded paths and query values
- Tracking parameters
- Defanged output suitable for reports and tickets
- Optional Google Web Risk lookup with qualified results

Most analysis should run client-side. Reputation lookup should reuse the isolated reputation Worker without giving it storage or arbitrary fetch capabilities.

### 2. QR Reveal (`/qr`)

Decode an uploaded or camera-captured QR code locally, show the decoded value prominently, and analyze URLs before offering navigation.

- No automatic navigation
- Local image decoding
- URL anatomy and confusable-domain checks
- Optional reputation lookup
- Explicit user action before opening a destination

Camera access should be opt-in and limited to the active page session.

### 3. Tracking Cleaner (`/clean`)

Remove recognized marketing and tracking parameters while showing the exact transformation.

- Preserve the original URL for comparison
- Explain each removed parameter
- Allow users to restore individual parameters
- Feed the cleaned URL into the existing shortener
- Avoid claiming that parameter removal guarantees privacy

### 4. Agent Permission Auditor (`/agent-check`)

Analyze an agent or tool manifest and visualize meaningful capability combinations:

- Filesystem read and write scope
- Network and egress access
- Identity and account access
- Secret availability
- Destructive operations
- Persistence mechanisms
- Human approval boundaries
- Exposure to untrusted instructions or retrieved content

The most valuable findings should describe capability interactions. For example, untrusted instructions combined with sensitive file reads and arbitrary outbound HTTP create a plausible exfiltration path even when each permission appears defensible in isolation.

Input should remain client-side unless the user explicitly chooses to submit a sanitized artifact.

## Additional low-risk utilities

### Defang / Refang

Convert URLs, domains, IP addresses, and email addresses between operational and safe IOC notation. Keep this entirely client-side and provide copy-ready output.

### Header Detective

Analyze pasted HTTP request or response headers for:

- CSP weaknesses
- Missing or malformed HSTS
- Cookie security attributes
- CORS behavior
- Cache policy
- Information disclosure
- Clickjacking controls

V1 should analyze pasted text only and must not fetch arbitrary sites from the server.

### JWT Autopsy

Decode JWT headers and claims, identify surprising algorithms or timestamps, and optionally verify signatures using a user-supplied public key. Processing should remain local. The interface must warn users not to paste live bearer tokens or production credentials.

### Secret Sweeper

Scan pasted text or dropped files for common credential formats, private keys, high-entropy strings, and likely API tokens. Files and content must remain in the browser and must not be logged, uploaded, or retained.

### Hash Lab

Calculate SHA-256 and SHA-512 hashes, compare checksums, identify common hash formats, and generate checksum manifests. Perform all operations locally.

### CSP Workshop

Build, explain, and lint Content Security Policy headers. Show which example resources a policy would permit or deny without loading those resources.

### Certificate Decoder

Parse pasted PEM certificates and display SANs, validity, issuers, key parameters, fingerprints, and notable weaknesses. Keep parsing client-side. Do not expand this into a remote TLS scanner in the initial architecture.

### Threat Model Generator

Provide a guided threat-modeling workflow for small services and agentic systems, with Markdown export. Include assets, trust boundaries, actors, assumptions, abuse cases, mitigations, and residual risk.

## Educational and brand-oriented features

### Phishing Anatomy

Use inert examples to demonstrate:

- Homograph and confusable-domain attacks
- Misleading subdomain placement
- URL encoding tricks
- Fake login flows
- QR phishing patterns
- Why reputation services can produce false positives and false negatives

Examples must use reserved or controlled domains and must not collect credentials.

### Prompt Injection Lab

Build a deliberately isolated exercise demonstrating how retrieved content can influence an agent and why superficial controls fail.

Requirements:

- Synthetic data only
- No real credentials or account access
- No general outbound network access
- No access to the main site, shortener state, or production identity
- Explicit reset between sessions
- Auditable scenarios and expected outcomes

This should be treated as a separate security boundary, not merely another route in the personal site.

## Suggested user workflow

```text
Inspect suspicious link
        ↓
Clean or defang it
        ↓
Create an expiring short URL
        ↓
Generate or safely decode its QR
```

The agent permission auditor stands beside this workflow as a differentiated utility supporting the site's agentic AI safety research.

## Architecture tiers

### Tier 1: Static and browser-only

Appropriate for the personal site's static hosting boundary:

- Defang/refang
- URL parsing and confusable detection
- QR decoding
- Tracking cleanup
- Header analysis
- JWT decoding
- Secret scanning
- Hashing
- CSP generation
- Certificate parsing
- Threat-model generation
- Agent manifest analysis

These utilities should avoid transmitting user input and should work without server-side state.

### Tier 2: Narrow lookup services

Deploy as separate Workers with purpose-specific credentials and no access to personal-site content:

- Google Web Risk lookups
- Curated vulnerability or threat-intelligence lookups
- Other bounded, non-fetching reputation checks

Apply rate limits, response caching where licensing permits, cost alerts, and explicit provider attribution.

### Tier 3: Active interaction with destinations

Do not place these capabilities in the main site, redirect Worker, or creator Worker. If eventually justified, use dedicated accounts or projects, restrictive egress, hard quotas, disposable execution, and independent logging:

- Redirect-chain traversal
- Remote page fetching
- Screenshots or previews
- TLS or network scanning
- File detonation
- Prompt-injection demonstrations with executable tools

## Features to avoid initially

- Arbitrary redirect-chain following
- Server-side screenshots or page previews
- Port scanning, DNS brute forcing, or public vulnerability scanning
- Public webhook or callback collectors
- File detonation or malware sandboxing
- Canary tokens that collect unnecessary personal content
- Password, seed phrase, TOTP, or private-key storage

These features create SSRF, abuse, privacy, egress, and cost exposure disproportionate to their early product value.

## Possible delivery order

1. Link Interrogator and Defang/Refang
2. QR Reveal
3. Tracking Cleaner integration with the shortener
4. Agent Permission Auditor
5. Header Detective and CSP Workshop
6. Threat Model Generator
7. Isolated Prompt Injection Lab, only after a separate containment design and abuse review
