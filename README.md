# json-web-token

[![CI](https://github.com/joaquimserafim/json-web-token/actions/workflows/ci.yml/badge.svg)](https://github.com/joaquimserafim/json-web-token/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/json-web-token.svg)](https://www.npmjs.com/package/json-web-token)

Sign and verify JSON Web Tokens (JWTs) on Node.js 18 or later. The library
has zero runtime dependencies and a synchronous result-object API.

**Upgrading to 4.1.0.** `encode` and `decode` now return an error for some
input that they used to ignore or drop silently. Review the
[upgrade guide](#upgrading-to-410), the
[4.1.0 release notes](./CHANGELOG.md#410) and the
[security policy](./SECURITY.md).

## Install

```sh
npm install json-web-token
# or
pnpm add json-web-token
# or
yarn add json-web-token
```

TypeScript projects also need `@types/node`. In TypeScript 6 or later, or if
your `tsconfig.json` already sets `types`, add `"node"` to `types`. Without
Node's types, TypeScript reports an error in this package's types or, with
`skipLibCheck`, accepts only text as the key.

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
if (error || token === null) throw error;

const { error: verifyError, value: decoded, header } = decode(secret, token, {
  algorithms: ["HS256"],
});
if (verifyError) throw verifyError;
console.log(decoded, header);
```

`token` is `null` only when there is an `error`. Strict TypeScript needs the
`token === null` check to know that `token` is text.

Check `error` before using the result. On any error, discard all returned
data, including `value` and `header`. In a request handler, reject the request
on failure. Verify the claims your application relies on before granting access.

If any claim names can come from outside your code, for example when you
merge a user profile into the claims, always sign with
`encode(secret, { payload: claims })`. Otherwise an outside `payload` key
can make `encode` return an error, or sign the outside payload instead of
your claims.

### Custom headers

```js
const signingKey = randomBytes(64);
const { error: signError, value: customToken } = encode(signingKey, {
  payload: { iss: "me", aud: "you" },
  header: { kid: "my-key-id" },
}, "HS512");
if (signError || customToken === null) throw signError;

const verified = decode(signingKey, customToken, { algorithms: ["HS512"] });
if (verified.error) throw verified.error;
```

Put all claims inside `payload`. A top-level `payload` key selects this wrapper
form, even if you omit `header`. If that key is `undefined`, or is `null`
beside a header with a value, and there are no keys besides `payload` and
`header`, `encode` returns a `JWTError` with the message
`The key and payload are mandatory!`.

`encode` signs the whole object as claims when:

- it has no `payload` key
- it is `{ payload: null }` without a header
- `payload` is `null` or `undefined` beside any key other than `header`

In the wrapper form, only `header` may sit beside `payload`. Any other key that
`Object.keys` lists, even one set to `undefined`, returns a `JWTError` with
the message `Only a header is allowed beside the payload key!`. Pass the
algorithm as the third argument, and put claims such as `exp` inside
`payload`.

`header` must be a plain object such as `{ kid }` or `{}`, or another object with
enumerable fields of its own. Text, arrays, functions, and other objects without
such fields, such as a `Map` or a `Date`, return a `JWTError` with the message
`The header must be a plain object!`. Only the header's own enumerable fields
are signed, so private fields and getters on a class are left out. Any falsy
header, such as `undefined`, `null` or `""`, means no custom header.

`encode` sets `typ: "JWT"` and the selected `alg` after merging custom
fields. If a `toJSON` method replaces the header, the serialized result
must still be a JSON object with both values intact. `decode` accepts a
header without `typ`.

Both functions reject any top-level `crit` or `b64` member in the serialized
protected header, even `b64: true`, `false` or `null`. These names remain
available in nested objects and payload claims.

### Payload serialization

`encode` refuses an object with no enumerable keys of its own as empty,
unless it is an array or has a `toJSON` method.

After validation, `encode` serializes the selected payload once. If
`JSON.stringify` returns JavaScript `undefined`, for example when a
`toJSON` method returns `undefined`, the result contains a `JWTError`
with the message `The payload is not JSON serializable!` and a null value.

A `toJSON` method returning `null` produces valid JSON text `null`, which
`encode` signs. Passing `null` directly as the data fails the mandatory-input
check. So does a `null` payload beside a header with a value, unless there are
other keys. If serialization throws, the exception propagates.
Handle exceptions from circular references, BigInt values, getters and
custom `toJSON` methods as well as checking the returned `error`.

### Locking decode to a specific algorithm

For an RS256 token, supply the issuer's PEM-encoded RSA public key or
certificate as `publicKey` and the received token as `rsaToken`.

```js
const result = decode(publicKey, rsaToken, { algorithms: ["RS256"] });
if (result.error) throw result.error;
```

Choose the expected algorithm from trusted configuration. The verifier
rejects unsupported or excluded algorithms before checking the signature.

- `algorithms: undefined`, or no options, means no restriction.
- `algorithms: []` rejects every token.
- Unusable values return a `JWTError`. Examples are options that are `null`,
  text or a list, and `algorithms` set to `null`, `false` or a `Set`. So does
  `algorithm` used instead of `algorithms`.
- Other option names, such as `issuer`, are ignored. `decode` does not check
  claims.

A missing setting is `undefined`, so it removes the restriction. If the list
comes from configuration, check it when your application starts. A misspelled
algorithm name would otherwise reject valid tokens.

```js
import { getAlgorithms } from "json-web-token";

const { algorithms } = config;
const supported = getAlgorithms();
const isUsable =
  Array.isArray(algorithms) &&
  algorithms.length > 0 &&
  algorithms.every((name) => supported.some((known) => known === name));
if (!isUsable) throw new Error("Set algorithms to a list of supported names");
```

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
  algorithms?: readonly string[]; // optional allowlist; rejects header.alg outside the list
                                  // undefined: no restriction; []: rejects everything
}

function getAlgorithms(): ("HS256" | "HS384" | "HS512" | "RS256")[];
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
  `decode`'s `algorithms` option. A missing list means no restriction, so
  [check your configuration](#locking-decode-to-a-specific-algorithm) at
  startup. Both entry points reject `none` and unknown algorithm names.
- **Claims from outside data.** Always use `encode(key, { payload: claims })`
  when claim names can come from outside your code. The error for extra keys
  beside `payload` is a safety net, not full protection. If your code adds no
  key of its own other than `header`, an outside `{ payload, header }` looks
  like a real wrapper and is still signed.
- **RSA.** [RS256](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.3)
  requires an RSA key that supports PKCS#1 v1.5 signatures. Use at least
  2048 bits. Sign with the private key and verify with the public key or
  certificate. Set `algorithms: ["RS256"]`.
  Signing and verification now reject RSA-PSS-only keys and non-RSA keys
  such as EC with `Invalid PEM key!`. If you used these keys with RS256,
  switch to a compatible RSA key pair and reissue affected tokens.
- **Certificates.** `decode` uses only the public key in a certificate. It does
  not check the certificate's validity dates, issuer or revocation status, so
  an expired certificate still verifies tokens. Check the certificate before
  you pass it to `decode`.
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
  A key-family mismatch, `Invalid PEM key!` or `The payload is not valid JSON!`
  returns a null value and no header. A failed signature check
  (`Invalid key!`) can still return unverified data.
- **Claims.** Check the payload shape and validate required claims such as
  `exp`, `nbf`, `iss` and `aud` in your application. JWT timestamps use
  [seconds since the Unix epoch](https://www.rfc-editor.org/rfc/rfc7519.html#section-2).

## Supported algorithms

`HS256`, `HS384`, `HS512`, `RS256`.

## Upgrading to 4.1.0

Some calls that succeeded before now return an error. Check `error` after
every call, and review these points before you upgrade:

1. **Claims.** When `payload` has a value, only `header` may sit beside it.
   Put claims such as `exp` inside `payload`, and pass the algorithm as the
   third argument. An `algorithm` key beside `payload` used to be ignored, so
   those tokens were signed with HS256 unless a third argument was passed. To
   keep signing with HS256, leave the third argument out. If you now pass a
   different algorithm, first update any verifier that accepts only HS256 to
   accept both, and remove HS256 once no old tokens are in use. RS256 also
   needs its own key, so check old tokens with the old secret and `["HS256"]`,
   and new ones with the public key and `["RS256"]`.
   `{ payload: undefined }` is refused, and so is a `null` payload beside a
   header.
2. **[Custom headers](#custom-headers).** Pass a plain object such as `{ kid }`.
   Text, arrays and a `Map` are refused.
3. **[Options for `decode`](#locking-decode-to-a-specific-algorithm).**
   `algorithms` must be a list. Values such as `null` or `false` used to
   remove the restriction and now return an error. So do two mistakes that
   also applied no restriction: `algorithm` instead of `algorithms`, and a
   list passed directly as the third argument. Pass a list such as
   `{ algorithms: ["HS256"] }`. The restriction then takes effect, so first
   check which algorithms your existing tokens are really signed with, and list
   those. Leave `algorithms` out, or set it to `undefined`, for no restriction.
4. **Signed content that isn't JSON.** `decode` now returns an error for it,
   even when the signature is valid.
5. **TypeScript.** You may see new type errors for the key or for
   `algorithms`. See [Install](#install) for the Node.js types you need.

`encode` also accepts objects that it used to refuse as empty, if they have a
`toJSON` method.

See the [4.1.0 release notes](./CHANGELOG.md#410) for more cases and how to
fix them. If you are upgrading from a version before 4.0.4, follow the next
sections too.

## Upgrading to 4.0.4

1. **Check the issuer first.** For RS256, emit a nonempty signature segment
   in canonical base64url without `=` padding, whitespace or standard base64
   characters `+` and `/`. The new check applies only to the signature segment.
   Reissue affected tokens at the issuer. Verifiers should reject failures
   without rewriting the token or retrying verification.
2. **Review [custom headers](#custom-headers).** Omit `b64: true` when using
   standard encoded payloads. If you rely on critical extensions or unencoded
   payloads, use a library that supports those features. Check that custom
   serializers preserve the header defaults and produce
   [valid payload JSON](#payload-serialization).
3. **Check [key and token formats](#key-and-token-formats).** Pass token
   text as a primitive string. If your transport supplies bytes, validate
   the encoding and decode them to text before calling `decode`. Validate
   key purpose separately, convert asymmetric keys to supported PEM or
   reject the configuration, and keep HMAC secrets independent. Pin the
   expected algorithm for each key from trusted configuration.

See the [4.0.4 upgrade notes](./CHANGELOG.md#upgrading-to-404) for details.

## Upgrading to 4.0.3

Check your keys against the [security notes](#security-notes). If an HMAC
secret matches the PEM pattern, rotate it across all issuers and verifiers.
If you used an incompatible key with RS256, switch to an RSA key pair that
supports PKCS#1 v1.5 signatures. In either case, reissue affected tokens.
[Pin the expected algorithm](#locking-decode-to-a-specific-algorithm) for
each key. See the [4.0.3 upgrade notes](./CHANGELOG.md#upgrading-to-403).

## Upgrading to 4.0.2

Version 4.0.2 rejects inherited algorithm names and empty Buffer keys.
If you are upgrading from an earlier version and used an empty Buffer,
follow the [4.0.2 upgrade notes](./CHANGELOG.md#upgrading).

If you used callbacks in v3 or 4.0.0, switch to the synchronous return
values shown in the [quick start](#quick-start). Callback support ended
in 4.0.1. The package provides both ESM and CommonJS entry points with
TypeScript declarations.

## Size

Each 4.1.0 runtime entry point is about 2.5 kB gzipped (2,456 bytes for
ESM and 2,463 bytes for CommonJS). The npm package also includes source
maps, type declarations and documentation.

## License

ISC © [@joaquimserafim](https://github.com/joaquimserafim)
