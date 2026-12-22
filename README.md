# Stvor

Pre-execution verification for agent payments. Bind a payment's intent to its
execution, and mint a **Trust Receipt** anyone can verify **offline** — for an
ALLOW *and* for a DENY.

When the API receives a payment payload that differs from the recorded intent, it can return a signed DENY. Verify receipt signatures offline using the trusted keyset and, for agent-committed receipts, the included agent proof.

**Status.** This repository contains the public payment verification implementation. [Site source](https://github.com/sapogeth/pr_stvor) · [Hackathon prototype](https://github.com/sapogeth/nous-stvor) · [Earlier messaging research](https://github.com/sapogeth/stvor)

The verifier records an intent and returns a decision and signed receipt. The calling application enforces that decision and executes payment on its own rail. Offline verification checks the receipt against a trusted public key. Settlement evidence depends on what the integration supplies.

## Packages

| Package | What it is |
|---|---|
| `stvor-core` | RFC 8785 canonicalization, ES256 / P-256 signing, offline receipt verification. Zero network. |
| `stvor-api` | The verification service (Fastify + SQLite). `commit → verify → settle`. |
| `stvor-sdk` | `@stvor/client` — TypeScript client (commit/verify/settle + fail mode). |
| `stvor-verify` | `stvor-verify` CLI — offline receipt checker. |
| `verifier/` | Single-page browser verifier (paste receipt + key → verdict, fully client-side). |
| `examples/orbserv` | Reference partner integration (~20 lines). |

## Quickstart

```bash
bun install --frozen-lockfile
bun run --cwd stvor-api dev     # local dev (STVOR_DEV=1 open mode)
bun run example:orbserv         # in another terminal, with the API running
bun test
```

## The flow

```
commit(payment, agentKey)      # freeze intent, signed by the agent, before funds move
  → verify(intent, commitmentId)   # a swapped destination → DENY + signed DENY receipt
    → wallet.send()                # execute on your own rails (only on ALLOW)
      → settle(id, txHash)         # attach the on-chain tx → settlement receipt
        → verifyReceipt(r, { keys })   # anyone verifies offline
```

## Client behavior during API outages

The TypeScript client defaults to `onError: "allow"` for transport failures and marks the returned decision `degraded: true` with `receipt: null`. Payment integrations that require a verified decision should configure `onError: "deny"` or `onError: "throw"` and require a valid receipt before executing the transfer. [Client tests](stvor-sdk/test/failmode.test.ts)

## Docs

- **[CONTRACT.md](CONTRACT.md)** — the frozen wire contract. Build against this.
- **[DEPLOY.md](DEPLOY.md)** — Fly.io deployment, top to bottom.
- **[fixtures/](fixtures/)** — published test vectors (self-check your serializer before going live).

## Signing

ES256 / P-256 / IEEE-P1363, frozen. Any standard JOSE / WebCrypto verifier
accepts a Trust Receipt from the published JWK. Keys rotate via an append-only
keyset (`/.well-known/stvor-keys.json`), so old receipts keep verifying.
