# Changelog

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
