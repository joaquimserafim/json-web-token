# json-web-token

[![CI](https://github.com/joaquimserafim/json-web-token/actions/workflows/ci.yml/badge.svg)](https://github.com/joaquimserafim/json-web-token/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/json-web-token.svg)](https://www.npmjs.com/package/json-web-token)

Sign and verify JSON Web Tokens (JWTs) on Node.js 18 or later. The library
has zero runtime dependencies and a synchronous result-object API.

**4.0.3 security update.** Both `encode` and `decode` now recognize PEM
markers consistently in strings and Buffers, even after explanatory text.
RS256 rejects RSA-PSS-only keys and non-RSA keys. Review the
[4.0.3 upgrade notes](./CHANGELOG.md#upgrading-to-403) and
[security policy](./SECURITY.md).

## Install

```sh
npm install json-web-token
# or
pnpm add json-web-token
# or
yarn add json-web-token
```

## Quick start

This example generates a fresh HS256 key for one run. In production,
load a securely stored key shared by the issuer and verifier.

```js
import { randomBytes } from "node:crypto";
import { encode, decode } from "json-web-token";

// CommonJS equivalents
// const { randomBytes } = require("node:crypto");
// const { encode, decode } = require("json-web-token");

const secret = randomBytes(32);
const payload = { iss: "me", aud: "you", iat: Math.floor(Date.now() / 1000) };

const { error, value: token } = encode(secret, payload);
if (error) throw error;

const { error: verifyError, value: decoded, header } = decode(secret, token, {
  algorithms: ["HS256"],
});
if (verifyError) throw verifyError;
console.log(decoded, header);
```

Check `error` before using the result. In a request handler, reject the
request on failure. Verify the claims your application relies on before
granting access.

### Custom headers

```js
const signingKey = randomBytes(64);
const { error: signError, value: customToken } = encode(signingKey, {
  payload: { iss: "me", aud: "you" },
  header: { kid: "my-key-id" },
}, "HS512");
if (signError) throw signError;
```

The library sets `typ` and `alg`. When you use the wrapper, put all claims
inside `payload`. A non-null top-level `payload` selects this form even when
you omit `header`.

### Locking decode to a specific algorithm

For an RS256 token, supply the issuer's RSA public key or certificate as
`publicKey` and the received token as `rsaToken`.

```js
const result = decode(publicKey, rsaToken, { algorithms: ["RS256"] });
if (result.error) throw result.error;
```

Choose the expected algorithm from trusted configuration. The verifier
rejects unsupported or excluded algorithms before checking the signature.

## API

```ts
function encode(
  key: string | Buffer,
  data: unknown,
  algorithm?: string,           // defaults to "HS256"
): EncodeResult;

function decode(
  key: string | Buffer,
  token: string,
  options?: DecodeOptions,
): DecodeResult;

interface DecodeOptions {
  algorithms?: string[];        // optional allowlist; rejects header.alg outside the list
}

function getAlgorithms(): string[];   // ["HS256","HS384","HS512","RS256"]
class    JWTError extends Error { }
```

`EncodeResult` is `{ error: JWTError | null; value: string | null }`.
`DecodeResult` is `{ error: JWTError | null; value: unknown; header?: JWTHeader }`.

### Key and token formats

Pass a nonempty primitive string or Node.js `Buffer` as the key to
`encode` and `decode`. Pass the token to `decode` as a nonempty primitive
string. A `Buffer` containing token text is rejected. The library does
not trim or coerce these inputs.

JavaScript callers that passed keys as `KeyObject`, `ArrayBuffer`,
`DataView` or non-Buffer typed arrays must migrate from these undocumented
inputs. Validate the key and its intended use before converting it. The
container alone cannot identify its purpose.

- **RSA keys and certificates** must be PEM text, supplied as a string or
  a `Buffer` containing that text. Convert DER and other non-PEM sources
  to the appropriate PEM format or reject the configuration. Pinning RS256
  does not convert key formats.
- **HMAC secrets** must be independent of asymmetric keys. Preserve the
  exact secret bytes when converting to a `Buffer`. The library treats a
  key that falls outside the [PEM detection rule](#security-notes) as an
  HMAC secret. This can include raw DER bytes.

Choose one expected algorithm per key from trusted configuration and
[pin it during verification](#locking-decode-to-a-specific-algorithm).

## Security notes

- **Algorithm selection.** Pin the expected algorithm for each key with
  `decode`'s `algorithms` option. Both entry points reject `none` and unknown
  algorithm names.
- **RSA.** [RS256](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.3)
  requires an RSA key that supports PKCS#1 v1.5 signatures. Use at least
  2048 bits. Sign with the private key and verify with the public key or
  certificate. Set `algorithms: ["RS256"]`.
  Signing and verification now reject RSA-PSS-only keys and non-RSA keys
  such as EC with `Invalid PEM key!`. If you used these keys with RS256,
  switch to a compatible RSA key pair and reissue affected tokens.
- **PEM detection.** For strings and Buffers, the library reserves the
  case-sensitive bytes `-----BEGIN` followed by an ASCII space at the start
  of the key or after LF, CRLF or CR. A line may start with JavaScript
  `trimStart()` whitespace, including a byte order mark. A marker after
  other text on the same line does not count. Even an incomplete marker
  reserves the key for asymmetric operations. Node receives the original
  bytes and must be able to use them for the requested operation.
- **HMAC.** Use a randomly generated secret of at least 32 bytes for HS256,
  48 bytes for HS384 or 64 bytes for HS512. These are [JWA key requirements](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.2).
  Your application must enforce key strength. The library checks for empty
  keys and compares HMAC signatures using `crypto.timingSafeEqual`. If your
  secret matches the PEM rule, rotate it and reissue affected tokens.
- **Verification failures.** Discard both `value` and `header` on error.
  A key-family mismatch or `Invalid PEM key!` returns a null value and no
  header. A failed signature check (`Invalid key!`) can still return
  unverified data.
- **Claims.** Check the payload shape and validate required claims such as
  `exp`, `nbf`, `iss` and `aud` in your application. JWT timestamps use
  [seconds since the Unix epoch](https://www.rfc-editor.org/rfc/rfc7519.html#section-2).

## Supported algorithms

`HS256`, `HS384`, `HS512`, `RS256`.

## Upgrading to 4.0.3

Check your keys against the [security notes](#security-notes). If an HMAC
secret matches the PEM pattern, rotate it across all issuers and verifiers.
If you used an incompatible key with RS256, switch to an RSA key pair that
supports PKCS#1 v1.5 signatures. In either case, reissue affected tokens.
[Pin the expected algorithm](#locking-decode-to-a-specific-algorithm) for
each key.

## Upgrading to 4.0.2

Version 4.0.2 rejects inherited algorithm names and empty Buffer keys.
If you are upgrading from an earlier version and used an empty Buffer,
follow the [4.0.2 upgrade notes](./CHANGELOG.md#upgrading).

If you used callbacks in v3 or 4.0.0, switch to the synchronous return
values shown in the [quick start](#quick-start). Callback support ended
in 4.0.1. The package provides both ESM and CommonJS entry points with
TypeScript declarations.

## Size

Each 4.0.3 runtime entry point is about 1.8 kB gzipped (1,833 bytes for
ESM and 1,839 bytes for CommonJS). The npm package also includes source
maps, type declarations and documentation.

## License

ISC © [@joaquimserafim](https://github.com/joaquimserafim)
