# ADR-0014: Account Identity Key Custody, Recovery, and Auth Separation

- Status: Accepted
- Date: 2026-12-22

## Context

If login authentication (password reset, email magic link, admin CLI) can silently authorize a new E2EE device key, a compromised server or password-reset flow breaks end-to-end authentication.

## Decision

1. **Separate authorities:**
   - **Auth authority** (password, invite, TOTP, future passkey) grants *mailbox/transport access only*.
   - **E2EE identity authority** is a long-lived **Ed25519 account identity keypair** whose private key never resides on the server in plaintext.
2. **Device certificates:** each device generates its own Ed25519 signing keypair and receives a domain-separated `DeviceCertificate` signed by the account identity key. Contacts pin `(account_id, identity_pk)` and raise a key-change alert whenever an identity key changes or an uncertified device appears.
3. **Recovery:** when losing all devices, users restore the account identity seed from an opaque server-stored backup encrypted client-side with a key derived from a recovery passphrase + Argon2id (`XChaCha20-Poly1305`).

## Consequences

A password reset or malicious admin CLI cannot silently mint a valid `DeviceCertificate` under the user's pinned identity key. Key Transparency remains post-1.0, so initial discovery relies on TOFU + safety-number QR verification.
