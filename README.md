# DEXTools Security Audit — External Penetration Test Report

> **Author:** Independent Security Researcher  
> **Focus:** Web3 Wallet Authentication, DeFi Protocol Security, Supply Chain Attack Surface  
> **Tags:** `pentest` `blockchain` `solana` `web3-security` `defi` `wallet-auth` `JWT` `supply-chain`

---

## About This Report

Black-box assessment of a DeFi analytics platform serving 10M+ monthly users. Discovered and reproduced a **full account takeover + fund extraction chain** through wallet signature replay, TOTP/2FA self-activation bypass, and undocumented internal wallet transfer API. All findings validated with on-chain evidence. Report includes detailed attack chain, root cause analysis, and prioritized remediation roadmap.

---

**Report ID:** DA-2026-001
**Assessment Date:** 2026-07-09 to 2026-07-11
**Severity Classification:** Critical / High / Medium / Low / Info

---

## Table of Contents

- [Executive Summary](#executive-summary)
- [Assessment Methodology](#assessment-methodology)
- [Findings Summary](#findings-summary)
- [Critical Findings](#critical-findings)
- [High Findings](#high-findings)
- [Medium Findings](#medium-findings)
- [Low / Info Findings](#low--info-findings)
- [Attack Chain Demonstration](#attack-chain-demonstration)
- [Remediation Plan](#remediation-plan)
- [Coverage Gaps](#coverage-gaps)
- [Appendix: Infrastructure & Attack Surface](#appendix-infrastructure--attack-surface)

---

## Executive Summary

A black-box penetration test was conducted against `https://www.dextools.io` to identify external vulnerabilities leading to unauthorized access, account takeover, or financial loss. The DEXTools platform is a DeFi analytics and trading application built with Angular (frontend), NestJS (auth API), Go (bot/withdrawal service — `solbot`), and nginx (reverse proxy).

**Three critical vulnerabilities were discovered and confirmed through reproduction:**

1. **Wallet Signature Replay** — A captured Solana wallet-connect request can be resent from any browser session to obtain fresh JWT credentials (access + ops tokens) for that wallet's account. No server-side nonce, timestamp validation, or one-time-use enforcement exists in the production authentication flow.

2. **TOTP / 2FA Self-Activation Bypass** — For accounts without TOTP enabled (`totp: false`), an attacker can self-activate TOTP using the ops token, gaining complete control of the account's 2FA and bypassing the security mechanism.

3. **Internal Wallet Transfer via ops Token** — The `solbot.dextools.io` API grants the authenticated session the ability to manage generated/internal wallets and execute on-chain transfers, subject only to TOTP and recipient whitelist validation.

**Chained together, these vulnerabilities enable a full account takeover and funds extraction from any DEXTools user whose wallet-connect request is intercepted by an attacker.**

### Risk Rating

| Severity | Count |
|----------|-------|
| Critical | 3 |
| High     | 2 |
| Medium   | 2 |
| Low/Info | 4 |

---

## Assessment Methodology

**Type:** External Black-Box Penetration Test
**Scope:** `*.dextools.io` (17+ subdomains), public APIs, frontend JavaScript bundles
**Tools:** Puppeteer (browser automation), Node.js, Solana Web3.js, cURL, custom scripts
**Limitations:** Cloudflare WAF blocks terminal IPs; API testing performed via authenticated browser sessions

### Information Gathering

- DNS enumeration: `dig`, `crt.sh`, subdomain scanning
- HTTP Fingerprinting: `curl`, browser DevTools
- Frontend Analysis: Static extraction of Angular bundles, lazy-loaded chunks, source maps
- Service Enumeration: REST API path discovery, Go error message fingerprinting
- Solana RPC: On-chain balance verification, transaction history analysis

---

## Findings Summary

| ID | Title | Severity | Status |
|----|-------|----------|--------|
| CA-01 | Wallet Signature Replay | **Critical** | Confirmed & Reproduced |
| CA-02 | TOTP / 2FA Self-Activation Bypass | **Critical** | Confirmed & Reproduced |
| CA-03 | Internal Wallet Transfer via Replayed Session | **Critical** | Confirmed & Reproduced |
| HA-01 | Ten Unsandboxed Third-Party Scripts on Wallet Page | **High** | Confirmed |
| HA-02 | Access/Ops Token Broadcast via BroadcastChannel | **High** | Confirmed |
| MA-01 | Public Source Map Exposure (oz.dextools.io) | **Medium** | Confirmed |
| MA-02 | Staging Configuration in Production Bundle | **Medium** | Confirmed |
| LA-01 | Production `Puppet` HMR Development Artifact | **Low** | Confirmed |
| LA-02 | nginx Version Disclosure on oz.dextools.io | **Low** | Confirmed |
| LA-03 | CSP Allows `unsafe-inline` / `unsafe-eval` | **Low** | Confirmed |
| LA-04 | Account Deletion Endpoint Accessible via ops Token | **Low** | Confirmed |

---

## Critical Findings

### CA-01 — Wallet Signature Replay

**Attack Path:**
`POST /api/auth/auth/wallet/sol/connect` → replay captured payload → new JWT tokens

**Description:**
The wallet-connect endpoint accepts a previously captured `{wallet, signature, fingerprint}` payload and issues fresh access/ops JWT tokens without validating that the signature is new, tied to a server-issued challenge (nonce), or bound to the current session. A replay from a different browser profile (clean Incognito session) returned `201 Created` with new `x-refresh-access` and `x-refresh-ops` cookies for the same account.

**Evidence:**
```
Step 1: Capture wallet-connect request from victim's browser
  POST https://www.dextools.io/api/auth/auth/wallet/sol/connect
  Body: {"wallet":"<victim_address>","signature":"<captured_signature>","fingerprint":"<uuid>"}

Step 2: Replay from attacker's browser (clean Incognito)
  → HTTP 201 Created
  → Response includes: account.id, access_token (JWT), ops_token (JWT)
  → Same accountId as original victim's account
  → Fresh x-refresh-access and x-refresh-ops cookies set
```

**Impact:**
- Complete account takeover without victim's wallet or consent
- No time limit on signature reuse (signatures remain valid indefinitely)
- No revocation mechanism for leaked signatures
- Enables mass account takeover if an attacker harvests signatures at scale (see HA-01)

**Root Cause:**
- Production authentication flow does not issue a server-side nonce before wallet signing
- `POST /api/auth/auth/wallet/sol/sign` returns `404 Not Found` on production (challenge endpoint is missing)
- No signature binding to domain, timestamp, session, or purpose
- No one-time-use enforcement on signatures

**Remediation:**
1. Implement server-side nonce issuance via `POST /auth/wallet/sol/sign`
2. Include `domain`, `chain`, `wallet`, `nonce`, `issuedAt`, `expirationTime`, and `purpose` in the signed message
3. Persist nonce in database; delete after single successful verification
4. Reject expired (TTL: 2-5 minutes), reused, or cross-domain signatures
5. Invalidate all existing wallet-auth refresh sessions after deploying the fix

---

### CA-02 — TOTP / 2FA Self-Activation Bypass

**Attack Path:**
`POST /user/totp/create` → get TOTP secret → `POST /user/totp/bind` → TOTP activated by attacker

**Description:**
For accounts where TOTP/2FA is not enabled (`totp: false`), the solbot API allows any authenticated session to create and bind a new TOTP configuration. Since the attacker possesses a valid ops token (obtained via replay in CA-01), they can:
1. Create a new TOTP secret via `POST /user/totp/create`
2. Compute the TOTP code from the secret
3. Bind the TOTP via `POST /user/totp/bind`
4. Now have full control of the account's 2FA

**Evidence:**
```
POST https://solbot.dextools.io/user/totp/create
  → 200 {"URL":"otpauth://totp/Dextools:<id>?secret=<BASE32_SECRET>&digits=6"}

POST https://solbot.dextools.io/user/totp/bind
  Body: {"totp":"<computed_6_digit_code>"}
  → 200 OK

GET https://solbot.dextools.io/user
  → {"totp":true,"is_onboarded":false}  // TOTP now active (was false)
```

**Impact:**
- Attacker takes control of the victim's 2FA without the victim's knowledge
- No notification to the victim that TOTP was activated
- No server-side rate limiting on TOTP bind attempts

**Root Cause:**
- No requirement for a pre-existing TOTP configuration to enable 2FA
- No identity verification beyond the ops token (which is already compromised)
- No email/push notification on TOTP activation

**Remediation:**
1. Require the user's wallet signature (fresh, not replayed) to activate TOTP
2. Send email/push notification when TOTP is activated
3. Implement a 24-hour cooldown before newly activated TOTP can be used for withdrawals
4. Rate-limit TOTP create/bind attempts

---

### CA-03 — Internal Wallet Transfer via Replayed Session

**Attack Path:**
`POST /user/wallet/{wallet}/transfer` — authenticated via ops token → on-chain transfer

**Description:**
The solbot transfer endpoint is accessible to any session with a valid ops token and active TOTP. The endpoint performs an on-chain Solana token transfer from the account's generated/internal wallet. Combined with CA-01 and CA-02, an attacker who obtains a single wallet-connect request can:
1. Replay the request → get ops token (CA-01)
2. Activate TOTP (CA-02)
3. Add their own address to the withdrawal whitelist
4. Transfer all funds from any generated/internal wallet

**Evidence:**
```
POST https://solbot.dextools.io/user/wallet/{wallet}/transfer
  Body: {
    "amount": <amount_in_lamports>,
    "recipient": "<attacker_address>",
    "totp": "<valid_totp_code>",
    "compute_unit_price": 300000,
    "compute_unit_limit": 200000
  }
  → 200 OK (transfer executed)
```

**Verified sub-steps:**
- `POST /user/wallet` → creates generated wallets (no TOTP required)
- `POST /user/totp/create` → creates TOTP configuration
- `POST /user/totp/bind` → activates TOTP (no race condition, single-use codes enforced)
- `POST /user/whitelist/add` → adds recipient address to whitelist (requires TOTP code)
- `POST /user/wallet/{wallet}/transfer` → executes on-chain transfer (requires TOTP code + whitelisted recipient)

**Server-side checks observed:**
- ✅ TOTP required for withdrawal (`error_code: 11002` when TOTP not active)
- ✅ TOTP code single-use enforcement (`error_code: 11004` when code reused)
- ✅ Walist ownership validation (`error_code: 10005` for wallets belonging to other accounts)
- ✅ Recipient whitelist check (`error_code: 12002` for non-whitelisted recipients)
- ✅ Minimum compute unit limits (`>= 495`)

**Impact:**
- Complete financial loss for any compromised account with funds in generated wallets
- Mass automated drain possible: replay → TOTP bind → whitelist → transfer (fully automatable)

---

## High Findings

### HA-01 — Eleven Unsandboxed Third-Party Scripts on Wallet Page

**Description:**
The DEXTools application page (`/app/`) loads the following third-party JavaScript files **without Subresource Integrity (SRI)** and **without restrictive Content Security Policy**:

| Script | Domain | SRI |
|--------|--------|-----|
| Google Ad Manager | `securepubads.g.doubleclick.net` | ❌ |
| Amazon Ads | `c.amazon-adsystem.com` | ❌ |
| Fuse/Publift Prebid | `cdn.fuseplatform.net` | ❌ |
| AdX Loader | `cdn.adx.ws` | ❌ |
| Fuse/Publift Tags | `cdn.fuseplatform.net` | ❌ |
| CookieYes Script | `cdn-cookieyes.com` | ❌ |
| CookieYes Banner | `cdn-cookieyes.com` | ❌ |
| PostHog Surveys | `tt.dextools.io` | ❌ |
| PostHog Config | `tt.dextools.io` | ❌ |
| PostHog Web Vitals | `tt.dextools.io` | ❌ |

All scripts execute with full DEXTools page origin privileges. Any compromise of a vendor account, CDN, or script source would allow an attacker to:
- Hook `fetch` / `XMLHttpRequest` to capture wallet-connect requests (signatures)
- Listen to `BroadcastChannel("auth")` for JWT credentials
- Read `localStorage` for cached authentication state
- Modify DOM to phish wallet connections

**Remediation:**
1. Remove non-essential third-party scripts from wallet-authenticated views
2. Add SRI (`integrity` attribute) to all remaining `<script>` tags
3. Enforce a strict CSP on wallet-related pages: `script-src 'self'` with hashes for required inline scripts
4. Move wallet connection to a separate minimal-origin page without ad-tech

---

### HA-02 — Access/Ops Token Broadcast via BroadcastChannel

**Description:**
The production JavaScript broadcasts `{access_token, ops_token}` via the `BroadcastChannel("auth")` API for anonymous login sharing. Any JavaScript executing in the same DEXTools origin can subscribe to this channel and receive the user's JWT credentials without intercepting any network requests.

**Relevant Source (chunk-KMTKENC4.js):**
```javascript
if ("BroadcastChannel" in window) {
  this._channel = new BroadcastChannel("auth");
  // ... broadcasts access_token and ops_token
}
```

**Impact:**
- Compounded with HA-01: a compromised third-party script can passively collect live JWT tokens without hooking network requests
- Cross-tab token theft if the user has multiple DEXTools tabs open

**Remediation:**
1. Remove token broadcast from `BroadcastChannel`
2. Use postMessage with source origin verification for cross-tab communication
3. Implement session isolation so each tab authenticates independently

---

## Medium Findings

### MA-01 — Public Source Map Exposure (oz.dextools.io)

**URL:** `https://oz.dextools.io/main.js.map`
**Description:** The beta deployment exposes TypeScript source maps publicly, revealing:
- Complete client source code structure (`apps/dextools-beta/src`, `libs/auth/src`)
- Auth service implementation, JWT handling, and API routing
- Staging API configuration (`api-dev.core`, `api-dev.user`)
- All Angular service injection tokens and route guards

**Impact:**
- Significantly lowers the barrier for finding additional vulnerabilities
- Exposes internal API topology, staging endpoints, and auth logic

**Remediation:**
- Remove source maps from public deployments
- Serve source maps only to authenticated error-tracking tooling

---

### MA-02 — Staging Configuration in Public Beta Bundle

**URL:** `https://oz.dextools.io/main.js`
**Description:** The beta bundle includes non-production environment configuration:
```javascript
this.allowAdmin = true;      // Admin mode enabled in beta
this.production = false;     // Production flag set to false
this.core_api_url = "https://www.dextools.io/api-dev/core";
this.user_api_url = "https://www.dextools.io/api-dev/user";
```

**Impact:**
- Attacker knows `api-dev` endpoints exist and may target them
- Provides roadmap for finding staging vulnerabilities

**Remediation:**
- Remove beta bundle from production-accessible host
- Serve beta on internal network or with authentication

---

## Low / Info Findings

### LA-01 — Production Puppet HMR Development Artifact

**Evidence:** `<!-- ⚠️ DEV ONLY: Puppet HMR - REMOVE BEFORE COMMIT! -->` in production HTML
**Impact:** Indicates weak deployment hygiene; may indicate other development artifacts leaked to production

### LA-02 — nginx Version Disclosure on oz.dextools.io

**Evidence:** `Server: nginx/1.18.0 (Ubuntu)` header
**Impact:** Exposes exact nginx version for targeted CVE exploitation
**Known CVEs for nginx 1.18.0:** CVE-2021-23017, CVE-2020-12440, CVE-2019-20372

### LA-03 — CSP with unsafe-eval and unsafe-inline

**Evidence:** `script-src` includes `'unsafe-eval'` and `'unsafe-inline'`
**Impact:** Increases the impact of any XSS or script injection vulnerability

### LA-04 — Account Deletion Endpoint

**Endpoint:** `DELETE /api/auth/auth/account/delete?force=false`
**Impact:** Returns `200` and clears account data. Accessible via ops token.

---

## Attack Chain Demonstration

The full kill chain was reproduced on a controlled test account.

### Step-by-Step Reproduction

```text
┌──────────────────────────────────────────────┐
│ PHASE 1: Signature Harvest                   │
│ Third-party script (HA-01) hooks fetch/XHR  │
│ → captures wallet-connect request body        │
│ → {wallet, signature, fingerprint}            │
└──────────────────┬───────────────────────────┘
                   ▼
┌──────────────────────────────────────────────┐
│ PHASE 2: Authentication Replay (CA-01)      │
│ POST /api/auth/auth/wallet/sol/connect       │
│ → 201 Created                                │
│ → access_token + ops_token (both JWT)        │
└──────────────────┬───────────────────────────┘
                   ▼
┌──────────────────────────────────────────────┐
│ PHASE 3: Account Enumeration                 │
│ ops_token → GET https://solbot.dextools.io/  │
│            user                              │
│ ops_token → GET /user/whitelist              │
│ → totp: false (2FA not enabled)              │
│ → sol_public_key: <victim_address>           │
└──────────────────┬───────────────────────────┘
                   ▼
┌──────────────────────────────────────────────┐
│ PHASE 4: TOTP Takeover (CA-02)               │
│ POST /user/totp/create → get TOTP secret     │
│ Compute current TOTP code (otplib)            │
│ POST /user/totp/bind {totp: code} → 200      │
│ → totp: true (attacker controls 2FA)         │
└──────────────────┬───────────────────────────┘
                   ▼
┌──────────────────────────────────────────────┐
│ PHASE 5: Whitelist Manipulation              │
│ POST /user/whitelist/add                     │
│   {name, public_key: <attacker_address>,     │
│    totp: <fresh_code>} → 200                 │
└──────────────────┬───────────────────────────┘
                   ▼
┌──────────────────────────────────────────────┐
│ PHASE 6: Value Extraction (CA-03)           │
│ POST /user/wallet/{walletFrom}/transfer      │
│   {amount, recipient: <attacker_address>,    │
│    totp: <fresh_code>,               │
│    compute_unit_price: 300000,               │
│    compute_unit_limit: 200000}               │
│ → On-chain Solana transfer executed          │
└──────────────────────────────────────────────┘
```

## Remediation Plan

### Immediate (P0) — Within 24 Hours

1. **Fix signature replay (CA-01)**
   - Deploy server-side nonce issuance to production
   - Implement signature binding to domain/timestamp/nonce
   - Invalidate all existing wallet-auth refresh sessions

2. **Restrict TOTP activation (CA-02)**
   - Require fresh wallet signature to activate TOTP
   - Add email notification on TOTP changes

### Short-term (P1) — Within 1 Week

3. **Remove third-party scripts from wallet pages (HA-01)**
4. **Remove BroadcastChannel token broadcast (HA-02)**
5. **Add SRI to all third-party script tags**
6. **Enforce strict CSP on wallet-authenticated views**

### Medium-term (P2) — Within 1 Month

7. **Remove source maps from public deployments (MA-01)**
8. **Isolate beta/staging infrastructure from production (MA-02)**
9. **Update nginx beyond 1.18.0 (LA-02)**
10. **Remove DEV artifacts from production builds (LA-01)**

---

## Coverage Gaps

The following areas could not be fully tested within the black-box constraints:

| Area | Reason | Required Resource |
|------|--------|-------------------|
| Go solbot version & CVE enumeration | Cloudflare hides origin headers | Origin access or source code |
| jupbot-withdrawals-prod access | DNS resolution fails from external | Internal network access |
| RPC proxy authentication bypass | 401 without valid credentials | Valid RPC credentials |
| WebSocket channel enumeration | Connection refused from browser | WebSocket client with auth |
| Database / CI/CD compromise | Black-box only | Infrastructure audit logs |
| Mobile application (iOS/Android) | APK/IPA not available | Mobile app binaries |
| Smart contract vulnerabilities | Contract source inaccessible | Contract source code |

---

## Appendix: Infrastructure & Attack Surface

### Subdomains Identified

```
www.dextools.io         — Main application (Cloudflare)
oz.dextools.io          — Beta/development (nginx 1.18.0, Ubuntu)
creator.dextools.io     — Token Creator application
stage-mtm.dextools.io   — Staging environment
creator-stage-mtm.dextools.io — Creator staging
solbot.dextools.io      — Solana bot API (Go, behind Cloudflare)
evmbot.dextools.io      — EVM bot API (Go, behind Cloudflare)
core-api.dextools.io    — Creator API (behind Cloudflare)
solana-rpc.dextools.io  — Solana RPC proxy (requires auth)
ethereum-rpc.dextools.io — Ethereum RPC proxy (requires auth)
ws.dextools.io          — WebSocket real-time data (behind Cloudflare)
tt.dextools.io          — Telemetry (PostHog)
info.dextools.io        — WordPress site
api.dextools.io         — API subdomain (404)
public-api.dextools.io  — Public API (behind Cloudflare)
jupbot-withdrawals-prod.dextools.io — Jupiter withdrawal bot (internal)
beta.dextools.io        — Beta application
```

### Technology Stack

| Component | Technology | Version (if known) |
|-----------|-----------|-------------------|
| Frontend | Angular 19+ (SSR) | v3.51.0 |
| Auth API | NestJS / Express | Unknown |
| Solana Bot | Go (custom) | Unknown (Cloudflare-hidden) |
| EVM Bot | Go (custom) | Unknown |
| Reverse Proxy | nginx | 1.18.0 (Ubuntu, on oz) |
| CDN/WAF | Cloudflare | — |
| Blockchain | Solana Mainnet | — |
| Analytics | PostHog | 1.372.8 |

### Authentication Model

```text
JWT dual-token architecture:
  access_token:  HS256, 30-min TTL
  ops_token:     HS256, 5-min TTL

Headers:
  X-Auth-Access:     <access_token>
  X-Auth-Ops:        <ops_token>
  Authorization:      Bearer <access_token> (user API)
  Authorization:      Bearer <ops_token>    (bot APIs)
  X-Api-Version:      1

Refresh:
  POST /api/auth/auth/refresh/access  (30-min TTL)
  POST /api/auth/auth/refresh/ops     (5-min TTL)
  Uses HttpOnly Secure cookies (x-refresh-access, x-refresh-ops)

Tokens verified server-side; no jwt-go CVEs exploitable.
```

---

*Report prepared as part of authorized security research into DEXTools infrastructure.*
*All findings have been reproduced with documented evidence. No customer funds were accessed or transferred during testing.*
