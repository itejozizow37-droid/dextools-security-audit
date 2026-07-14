# External Assessment Summary

## Verified: Wallet Authentication Signature Replay

`POST /api/auth/auth/wallet/sol/connect` accepted a previously captured wallet-connect request from a fresh Chrome Incognito profile without connecting or signing with the wallet in that profile.

Evidence collected on 2026-07-10:
- The copied request included a previously issued Solana `wallet`, `signature`, and `fingerprint`.
- The fresh profile received `201 Created`.
- The response set new `x-refresh-access` and `x-refresh-ops` cookies for the same account.

Impact:
- Anyone who obtains a valid connect request can mint a new authenticated session for that wallet account until the signature becomes invalid or is revoked.
- This is an account-takeover primitive. It does not alone prove access to every account or a withdrawal path.

Required remediation:
- Issue a random server-side nonce before wallet signing.
- Include domain, URI, chain, wallet, nonce, issued-at, expiry, and purpose in the signed message.
- Persist the nonce and atomically consume it after the first successful verification.
- Reject expired, reused, malformed, or cross-environment signatures.
- Invalidate existing wallet-auth refresh sessions after deploying the fix.

Additional production check:
- `POST /api/auth/auth/wallet/sol/sign` returned `404 Cannot POST /auth/wallet/sol/sign` from the live production application.
- The beta source map contains a client call for that route, so the beta flow is stale or diverged from production.
- Production therefore exposes no observed server-issued signing challenge in this flow; the replayed connect payload remains the only demonstrated auth artifact.

## Verified: Production Client Exposes Sensitive API Surface

The production frontend bundle exposes the auth and wallet-management routes. This is expected for a browser client, but it provides a precise external map that must be protected server-side.

Evidence:
- `/tmp/dextools_main_beautified.js:3299` lists wallet connect, app/web connect, token refresh, and anonymous fingerprint routes.
- `/tmp/dextools_main_beautified.js:3311-3319` identifies operations requiring `x-auth-ops`: wallet add/remove, revoke, Telegram removal, referral link, and account deletion.
- `/tmp/dextools_main_beautified.js:3367-3393` shows access and ops tokens are attached by the client.

Risk:
- Any missing server-side authorization check on these operations is directly reachable by an external user session.
- No balance-mutation or withdrawal route appeared in the inspected bundles.

## Low-Risk Hardening Findings

- Production CSP reportedly permits `unsafe-inline` and `unsafe-eval`; this increases the impact of any future HTML or script injection.
- `oz.dextools.io` exposes `nginx/1.18.0 (Ubuntu)` in the Server header.
- Production HTML includes a DEV-only Puppet HMR artifact reference.

## Verified: Public Beta Source Map and Staging Configuration Exposure

`https://oz.dextools.io/main.js.map` is publicly available and exposes TypeScript source paths, client auth interception behavior, API hostnames, and staging configuration.

Evidence from the public map:
- Beta build `dextools-beta` is marked `production=false`, `isLocal=true`, and `allowAdmin=true`.
- It references `https://www.dextools.io/api-dev/core` and `https://www.dextools.io/api-dev/user`.
- It exposes local/beta service topology including `local.dextools.io` ports, `beta.dextools.io/back`, `/shared`, `/cz`, and a non-TLS WebSocket URL for the local environment.
- It exposes client source roots under `apps/dextools-beta/src` and `libs/auth/src`.

Impact:
- This is a high-value roadmap for attackers looking for stale staging endpoints, alternate API versions, and auth behavior. It is not proof that the referenced local or staging hosts are reachable from the Internet.

Required remediation:
- Remove source maps from public production and beta deployments, or serve them only to authenticated error-reporting tooling.
- Verify `api-dev` and beta infrastructure are isolated from production identity, session, database, signing keys, and bot credentials.
- Disable beta hosts not explicitly required.

## Verified: Third-Party Script Execution Surface

The frontend dynamically loads CookieYes from `cdn-cookieyes.com`. Current and historical application HTML also includes Cloudflare analytics; historical HTML referenced deferred Coinzilla ad-tech. Public scripts execute with the DEXTools page origin privileges.

Impact:
- A compromise of a remotely loaded script, its vendor account, or the application script loader can observe wallet-connect requests before they are sent. That would provide the material needed for the verified wallet-signature replay issue.
- No evidence was found that these vendors currently exfiltrate wallet signatures.

Required remediation:
- Remove nonessential third-party JavaScript from wallet-authenticated views.
- Pin third-party resources with SRI where technically possible and enforce a restrictive CSP.
- Keep wallet connection and custody operations on a minimal-origin application without ad-tech or analytics scripts.

## Verified: Wallet-Authenticated Page Executes Multiple Unsandboxed Ad-Tech Scripts

Puppeteer captured the live script list from `https://www.dextools.io/app/`. The page executes the following third-party scripts without Subresource Integrity:

- `securepubads.g.doubleclick.net/tag/js/gpt.js`
- `c.amazon-adsystem.com/aax2/apstag.js`
- `cdn.fuseplatform.net/prebid/...js`
- `cdn.adx.ws/scripts/loader.js`
- `cdn.fuseplatform.net/publift/tags/.../fuse.js`
- `cdn-cookieyes.com/.../script.js`
- `cdn-cookieyes.com/.../banner.js`
- `tt.dextools.io/static/surveys.js`
- `tt.dextools.io/.../config.js`
- `tt.dextools.io/static/web-vitals.js`

Only the Cloudflare beacon had an `integrity` attribute. These scripts execute in the DEXTools application origin and can read DOM/browser state, hook `fetch` or `XMLHttpRequest`, and observe wallet-connect requests before they leave the browser.

This is the strongest externally observable candidate for mass collection of reusable wallet-connect signatures. It is not proof that a particular vendor was compromised.

## Not Findings / Not Yet Proven

- Anonymous `/auth/app/connect` sessions and JWT issuance may be an intentional guest flow. No unauthorized access impact was established.
- The production client `allowAdmin = false` setting is UI-only and is not evidence of server-side admin bypass.
- The observed `403` responses from refresh/revoke cannot be classified as a revocation defect without a controlled valid-session reproduction.
- The public `GET /api/user/account/wallet/solana/{address}/native-balance` route is read-only and queries a public on-chain balance; it cannot zero internal records.

## Incident Gap

The publicly observed wallet replay explains a single-account takeover, not a mass zeroing of all internal balances. No public client route for withdrawal, credit, debit, batch update, or ledger mutation was found. A mass event therefore requires evidence from a withdrawal service, privileged API, database, worker, or its audit logs before the exact root cause can be established.

## Verified: Publicly Exposed Internal Wallet and Transfer API Map

The public beta bundle exposes the client calls used for generated/internal wallets:

- `POST https://solbot.dextools.io/user/wallet`
- `POST https://solbot.dextools.io/user/wallet/{wallet}/revoke`
- `POST https://solbot.dextools.io/user/wallet/{address}/update`
- `POST https://solbot.dextools.io/user/wallet/{walletFrom}/transfer`
- `GET https://solbot.dextools.io/user/whitelist`
- `POST https://solbot.dextools.io/user/whitelist/add`
- `POST https://solbot.dextools.io/user/whitelist/remove`
- `POST https://solbot.dextools.io/user/totp/create|bind|remove`

The equivalent EVM operations use `https://evmbot.dextools.io`.

The transfer client payload is:

```json
{
  "amount": "caller supplied",
  "recipient": "caller supplied",
  "compute_unit_price": "caller supplied",
  "compute_unit_limit": "caller supplied",
  "totp": "caller supplied",
  "chain_id": "EVM only"
}
```

The source code performs no client-side check that the recipient is whitelisted, the TOTP is present or valid, the source wallet belongs to the caller, or the amount is valid. These controls must therefore be enforced by the bot backend.

Impact:
- The verified replay issue mints the `opsToken` used by the browser for bot APIs.
- If bot backend authorization, source-wallet ownership, TOTP, whitelist, or idempotency validation is missing, replayed sessions can become an internal-wallet transfer path.
- Backend behavior was not mutated or tested, so this remains a high-priority verification target rather than a confirmed transfer bypass.

## Verified: Access and Ops Token Broadcast Across Same-Origin Tabs

The current production bundle stores access and ops JWTs in the in-memory auth store and uses `BroadcastChannel("auth")` for session sharing. The channel messages include credential material when anonymous-login sharing is enabled.

Impact:
- Any script executing in the DEXTools origin can subscribe to that channel and receive session credentials.
- This compounds the third-party script exposure: an injected or compromised script does not need to hook a specific wallet-connect request if it can receive session broadcasts.

## Current Production Client Review: Ruled Out or Unproven

- No private key, mnemonic, or seed was found in the current production JS capture.
- No application-specific server-side SSRF request sink was identified in the captured client routes.
- No client-side route that elevates an account to admin or superAdmin was found.
- A `safeHtml` helper calls Angular `bypassSecurityTrustHtml`, but no attacker-controlled data source reaching that helper was demonstrated. This remains an XSS candidate, not a finding.
- Device linking endpoints (`/device/link/session`, `/device/link/code`) are exposed in the client. Their proof-of-possession, binding, entropy, and expiry rules are backend-only and remain unverified.
