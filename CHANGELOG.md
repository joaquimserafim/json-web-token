# Changelog

## 4.1.0

### Compatibility

- `decode` now returns a `JWTError` with the message
  `The payload is not valid JSON!`, a null value and no header when the
  signature is valid but the payload is not JSON. Previously, it returned a
  null value without an error, exactly like a signed JSON `null`, which
  remains valid. This affects callers that use `decode` only to check
  signatures on content that is not JSON. Sign JSON instead. For text,
  `encode(key, text)` signs it as a JSON string.
- `encode` no longer refuses an object as empty when it has a `toJSON` method,
  such as a class that keeps its data in private fields. It signs what `toJSON`
  returns. This includes `Date` and `URL` objects, which are signed as JSON
  strings, or as `null` for an invalid `Date`. If `toJSON` throws, `encode` now
  throws that error instead of returning `The payload is an empty object!`.
- `encode` now returns a `JWTError` with the message
  `Only a header is allowed beside the payload key!` when the data has a
  `payload` that is neither `null` nor `undefined` and `Object.keys` lists
  anything besides `payload` and `header`. Previously, it signed only
  `payload` and dropped the other keys without an error, so outside data merged
  into the claims could replace them. Plain `{ payload }` and
  `{ payload, header }` objects are unaffected by this check. For example,
  these calls succeeded before and now fail:
  - Options beside `payload`, such as `{ payload, algorithm }`,
    `{ payload, exp }` or `{ payload, kid }`. Pass the algorithm as the third
    argument, put `exp` in the claims and put `kid` in `header`.
    The `algorithm` key was ignored, so those tokens were signed with HS256
    unless a third argument was passed. Passing a different algorithm now
    changes the token's `alg`, so first update any verifier that accepts only
    HS256 to accept both, and remove HS256 once no old tokens are in use.
    RS256 also needs its own key, so check old tokens with the old secret and
    `["HS256"]`, and new ones with the public key and `["RS256"]`.
  - Claims that include one called `payload`. Wrap them as
    `{ payload: claims }`.
  - Extra keys set to `undefined`. Remove them.
  - Class instances with a `payload` and public fields other than `payload`
    and `header`, such as the field behind a `payload` getter. Pass
    `{ payload: instance.payload }`, and add `header: instance.header` if the
    instance has one.
- `encode` now returns `The key and payload are mandatory!` when the data
  has a `payload` key that is `undefined`, or is `null` beside a header with a
  value, and no keys besides `payload` and `header`. Previously, it signed an
  empty object, or signed the header as if it were a claim. `{ payload: null }`
  without a header is still signed. For example, these calls succeeded before
  and now fail:
  - `{ payload: claims }` when `claims` is `undefined`. Pass the claims.
  - Claims named only `payload` and `header`, with a `null` payload. Wrap them
    as `{ payload: claims }`.
  - Objects with a `toJSON` method and a `payload` field or getter that is
    `undefined`, or is `null` beside a header. Pass `{ payload: instance }`.
- `encode` now returns a `JWTError` with the message
  `The header must be a plain object!` when a custom header has a value but is
  not an object, or is an object that would lose its contents. Previously, it
  signed the token without that header and gave no error. For example, these
  calls succeeded before and now fail:
  - Text, arrays and other headers that are not objects. Pass an object such as
    `{ kid }`.
  - A `Map`. Pass `Object.fromEntries(header)`.
  - A `Headers` object. Build a plain object with the exact field names, such as
    `{ kid: headers.get("kid") }`. `Headers` lists its names in lowercase, so
    copying them would turn `x5t#S256` into `x5t#s256`.
  - Other objects with no enumerable fields of their own, such as a class that
    keeps its data in private fields. Build a plain object from them. An empty
    `{}` still works.

  A falsy header, such as `""` or `null`, still means no custom header.
- `decode` now returns a `JWTError` for unusable options such as those below.
  Previously, most of them applied no algorithm restriction. The messages are
  `The options must be a plain object!`,
  `The algorithms option must be an array!` and
  `Use the algorithms option, not algorithm!`. The check that the key type
  matches the algorithm always applied and has not changed. For example, these
  calls succeeded before and now fail:
  - `algorithms` set to `null`, `""`, `false` or `0`. Pass a list, or
    `undefined` for no restriction.
  - `algorithms` set to an object with its own `includes` method, including a
    `String` object. Pass a list of names, such as `["HS256"]`.
  - An algorithm or a list as the third argument, such as
    `decode(key, token, ["HS256"])`. Pass `{ algorithms: ["HS256"] }`. The
    restriction then takes effect, so first check which algorithms your
    existing tokens are really signed with, and list those.
  - Any other third argument that is not an object, such as `false`. Leave it
    out for no restriction. For a class or function with an `algorithms`
    property, pass `{ algorithms: Config.algorithms }` to keep its restriction.
  - `tokens.map(decode.bind(null, key))`, because `map` passes the index as the
    options. Use `tokens.map((token) => decode(key, token))`.
  - `{ algorithm: "HS256" }`. Pass `{ algorithms: ["HS256"] }`. The restriction
    then takes effect, so first check which algorithms your existing tokens are
    really signed with, and list those.
  - A `Set`, `Map`, promise or other object with no fields of its own as the
    options, unless it has an `algorithms` value. Pass a plain object, and
    `await` a promise first. An empty `{}` still works.

  `null` options, and `algorithms` values such as `true` or a `Set`, used to
  throw a `TypeError`. They now return one of these errors, so code that only
  catches exceptions must also check `error`.
- With `skipLibCheck`, TypeScript now checks the key in projects that don't load
  Node's types, for example with `types: []`, or with no `types` setting in
  TypeScript 6 or later. Previously, any value was accepted as the key there. A
  key typed as `string | undefined`, `unknown` or `Uint8Array` can now have a
  type error. Check that the key is set. To pass bytes, load Node's types as the
  README describes, and convert them with `Buffer.from(bytes)`.
- `algorithms` in `DecodeOptions` is now `readonly string[]`, so a list declared
  with `as const` is accepted. Code that changes `options.algorithms` in place,
  or reads it as `string[]`, now has a type error. Build the list first, or copy
  it with `[...list]`. Nothing changes when the code runs.

### Robustness

- `decode` now refuses a token with too many parts without splitting all of
  it. Previously, a token made of about 140 MB of dots could crash the process.

The synchronous API, the four algorithms and the supported Node.js versions
are unchanged. If you are upgrading from a version before 4.0.4, also follow
the [4.0.4 upgrade notes](#upgrading-to-404).

## 4.0.4

### Security and compatibility

- `decode` now requires a nonempty, canonical, unpadded base64url signature
  segment for RS256. With a valid RSA key, alternate encodings of the same
  signature bytes return `Invalid key!`. Discard both `value` and `header`
  on any error, even when they are present.
- Both functions now enforce the documented key types at runtime. Keys must
  be nonempty primitive strings or Node.js Buffers. Tokens passed to
  `decode` must be nonempty primitive strings.
- `encode` and `decode` reject top-level `crit` and `b64` in the protected
  header with `Unsupported JOSE header!`, including explicit `b64: true`.
  On signing, the serialized header must be a JSON object that retains
  the selected `alg` and `typ: "JWT"`. On verification, `typ` remains optional.
- If `JSON.stringify` returns JavaScript `undefined` for the selected payload,
  `encode` returns a `JWTError` with the message
  `The payload is not JSON serializable!` and a null value. JSON text
  `null` remains valid. Exceptions thrown during serialization still propagate.

### Upgrading to 4.0.4

- Check issuers before updating verifiers. Emit canonical RS256 signatures
  and omit redundant `b64: true`. Reissue affected tokens. If a protocol
  requires critical extensions or unencoded payloads, use an implementation
  that supports them. Never strip fields from a received token.
- Migrate undocumented key containers using the
  [key and token format guide](./README.md#key-and-token-formats).
  A Buffer cannot establish key purpose. Validate and convert asymmetric
  keys to supported PEM or reject the configuration. Use independent HMAC
  secrets and pin each key's expected algorithm from trusted configuration.
- Review custom `toJSON` methods and handle both returned errors and
  [serialization exceptions](./README.md#payload-serialization).

The synchronous API, algorithms and TypeScript declarations are unchanged.
CI now enforces full coverage and checks the installed package through ESM
and CommonJS on Node.js 18, 20, 22 and 24.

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
