# Stvor Core

A Fastify and SQLite service for checking agent-payment intent before execution and issuing receipts that can be verified offline.

<picture>
  <source media="(max-width: 600px) and (prefers-reduced-motion: reduce)" srcset="docs/visuals/workflow-mobile.png">
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/visuals/workflow.png">
  <source media="(max-width: 600px)" srcset="docs/visuals/workflow-mobile.gif">
  <img src="docs/visuals/workflow.gif" alt="Record intended payment, compare the live payload, then verify the signed receipt offline." width="1200">
</picture>

[Contract](CONTRACT.md) · [Test vectors](fixtures/) · [Deployment](DEPLOY.md) · [Stvor website](https://stvor.xyz)

## Quick start

```sh
bun install --frozen-lockfile
bun test
```

The local review passed **59 tests** at `93088d0`, including receipt vectors, API and client behavior, and the offline CLI. For an integration rehearsal, start the local API with `bun run --cwd stvor-api dev`, then run `bun run example:orbserv` in another terminal.

## Architecture

The service records an intent and returns a decision and signed receipt when the caller verifies the live payload. The calling application enforces the decision and pays on its own rail. The published verifier checks receipts offline against trusted public keys. The API contract documents the optional settlement step and the client’s degraded response during outages. [Wire contract](CONTRACT.md)

## Packages

| Package | What it is |
|---|---|
| `stvor-core` | RFC 8785 canonicalization, ES256 / P-256 signing, offline receipt verification. Zero network. |
| `stvor-api` | The verification service (Fastify + SQLite). `commit → verify → settle`. |
| `stvor-sdk` | `@stvor/client` — TypeScript client (commit/verify/settle + fail mode). |
| `stvor-verify` | `stvor-verify` CLI — offline receipt checker. |
| `verifier/` | Single-page browser verifier (paste receipt + key → verdict, fully client-side). |
| `examples/orbserv` | Reference partner integration (~20 lines). |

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

### Related Stvor work

[Website source](https://github.com/sapogeth/pr_stvor) · [Hackathon prototype](https://github.com/sapogeth/nous-stvor) · [Earlier messaging research](https://github.com/sapogeth/stvor)
