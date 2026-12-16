# Changelog

## 4.0.3

### Security

- `encode` and `decode` now recognize PEM markers consistently in strings
  and Buffers, including after blank lines or explanatory text. Both
  functions reject keys matching the PEM pattern for HMAC. If the PEM
  key is unusable for RS256, they return a `JWTError` with the message
  `Invalid PEM key!`, a null value and no header.
- RS256 signing and verification now require an RSA key that supports
  PKCS#1 v1.5 signatures. Both operations reject RSA-PSS-only keys and
  non-RSA keys such as EC keys.

### Upgrading to 4.0.3

- If your HMAC secret matches the [PEM pattern](./README.md#security-notes),
  rotate the secret across all issuers and verifiers and reissue affected
  tokens.
- If you used an incompatible key with RS256, switch to a compatible RSA
  key pair and reissue affected tokens.
- Pin the expected algorithm for each key in trusted configuration using
  the [`algorithms` option](./README.md#locking-decode-to-a-specific-algorithm)
  on `decode`.

The synchronous API, supported algorithms and TypeScript declarations
are unchanged. Applications remain responsible for enforcing key strength.

## 4.0.2

### Security

- `encode` and `decode` now accept only algorithm names defined by the
  library. Names inherited from JavaScript's object prototype return a
  `JWTError` with `value: null`. Previously, a malformed token could cause
  `decode` to throw during PEM verification. An uncaught exception could
  interrupt service.
- Both functions now reject zero-length Buffer keys with the same
  mandatory-input error as empty strings. Earlier versions could sign
  and verify HMAC tokens with an empty Buffer.

### Upgrading

If your application used an empty Buffer as a secret, treat tokens signed
with that key as untrusted. Configure a new, securely generated secret on
all issuers and verifiers, invalidate affected sessions and reissue tokens
after authentication.

The supported algorithms, synchronous API and TypeScript declarations
are unchanged.
