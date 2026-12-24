/**
 * json-web-token — JWT encode/decode with zero runtime dependencies.
 *
 * v4 highlights:
 *   - Fixes CVE-2023-48238 (algorithm confusion). The library now
 *     rejects any token whose algorithm family does not match the
 *     key it was handed. PEM-encoded keys can only be used with the
 *     asymmetric algorithms; plain secrets can only be used with the
 *     HMAC algorithms. Optional `algorithms` allowlist on `decode`
 *     adds a second layer for safety-conscious callers.
 *   - Zero runtime deps (Node's `crypto` + `Buffer` only). Drops
 *     base64-url, is.object, json-parse-safe, xtend.
 *   - HMAC verification uses `crypto.timingSafeEqual` instead of a
 *     plain `===` compare, so an attacker can't timing-leak which
 *     prefix bytes of the signature match.
 *   - `alg: 'none'` and unknown algorithms continue to be rejected.
 *   - Synchronous result-object API only — callbacks dropped:
 *       encode(key, data, [algorithm])  →  { error, value }
 *       decode(key, token, [options])   →  { error, value, header? }
 *     Wrap in a Promise yourself if you want async ergonomics.
 */

import {
	createHmac,
	createPrivateKey,
	createPublicKey,
	createSign,
	createVerify,
	type KeyObject,
	timingSafeEqual,
} from "node:crypto";

const algorithms = {
	HS256: { hash: "sha256", type: "hmac" },
	HS384: { hash: "sha384", type: "hmac" },
	HS512: { hash: "sha512", type: "hmac" },
	RS256: { hash: "RSA-SHA256", type: "sign" },
} as const;

type AlgorithmName = keyof typeof algorithms;
type AlgorithmSpec = (typeof algorithms)[AlgorithmName];

export class JWTError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "JWTError";
	}
}

export interface JWTHeader {
	typ?: string;
	alg?: string;
	[key: string]: unknown;
}

export interface EncodeResult {
	error: JWTError | null;
	value: string | null;
}

export interface DecodeResult {
	error: JWTError | null;
	value: unknown;
	header?: JWTHeader;
}

export interface DecodeOptions {
	/**
	 * Optional whitelist of acceptable algorithms (e.g. `["RS256"]`).
	 * When provided, `decode` rejects any token whose `header.alg` is
	 * not in the list. `undefined` means no restriction, `[]` rejects
	 * every token, and an unusable value such as `null` returns an error.
	 * The key-type vs algorithm-type guard runs regardless of this option.
	 */
	algorithms?: readonly string[];
}

// Node's Buffer type, or never when the project doesn't load Node's types.
// Naming Buffer directly would let TypeScript accept any key there.
type NodeBuffer = typeof globalThis extends {
	Buffer: { isBuffer(value: unknown): value is infer B };
}
	? B
	: never;
type Key = string | NodeBuffer;

interface EncodeInput {
	payload: unknown;
	header?: unknown;
	hasExtraKeys: boolean;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
	return value !== null && typeof value === "object" && !Array.isArray(value);
}

type KeyKind = "asymmetric" | "secret";

/**
 * Reserve even incomplete PEM markers at the start of a CR/LF-delimited
 * line. Allow trimStart whitespace without scanning across line breaks.
 * Inspect UTF-8 text only for classification. Crypto gets the original key.
 */
function inferKeyKind(key: Key): KeyKind {
	const text = Buffer.isBuffer(key) ? key.toString("utf8") : key;
	return /(?:^|[\r\n])[^\S\r\n]*-----BEGIN /u.test(text)
		? "asymmetric"
		: "secret";
}

function resolveAlgorithm(
	name: unknown
): { name: AlgorithmName; spec: AlgorithmSpec } | null {
	if (typeof name !== "string" || !Object.hasOwn(algorithms, name)) {
		return null;
	}
	const alg = name as AlgorithmName;
	return { name: alg, spec: algorithms[alg] };
}

function algorithmMatchesKey(alg: AlgorithmSpec, kind: KeyKind): boolean {
	return (
		(alg.type === "hmac" && kind === "secret") ||
		(alg.type === "sign" && kind === "asymmetric")
	);
}

// Reads a wrapper's fields once each, so a changing getter can't skip a check.
function readEncodeInput(data: unknown): EncodeInput {
	const claims = { payload: data, hasExtraKeys: false };
	if (!isPlainObject(data) || !("payload" in data)) return claims;

	const { payload } = data;
	// Extra keys usually mean outside data was merged into the claims.
	const hasExtraKeys = Object.keys(data).some(
		(key) => key !== "payload" && key !== "header"
	);
	if (payload == null && hasExtraKeys) return claims;

	const { header } = data;
	if (payload === null && !header) return claims;
	return { payload, header, hasExtraKeys };
}

// Refuses objects such as a Map, whose contents can't be read as fields.
function isFieldObject(value: unknown): value is Record<string, unknown> {
	if (!isPlainObject(value)) return false;
	const prototype = Object.getPrototypeOf(value);
	return (
		Object.keys(value).length > 0 ||
		prototype === null ||
		Object.getPrototypeOf(prototype) === null
	);
}

function hasUnsupportedHeaderFields(header: Record<string, unknown>): boolean {
	return Object.hasOwn(header, "crit") || Object.hasOwn(header, "b64");
}

function serializeHeader(
	header: Record<string, unknown>,
	algorithm: AlgorithmName
): string | null {
	// A toJSON hook can replace the merged header. Check exactly what we sign.
	const json = JSON.stringify(header);
	if (json === undefined) return null;
	const wire: unknown = JSON.parse(json);
	if (
		!isPlainObject(wire) ||
		!Object.hasOwn(wire, "alg") ||
		wire.alg !== algorithm ||
		!Object.hasOwn(wire, "typ") ||
		wire.typ !== "JWT" ||
		hasUnsupportedHeaderFields(wire)
	) {
		return null;
	}
	return json;
}

function fail(message: string): EncodeResult {
	return { error: new JWTError(message), value: null };
}

function failDecode(message: string): DecodeResult {
	return { error: new JWTError(message), value: null };
}

export function getAlgorithms(): AlgorithmName[] {
	return Object.keys(algorithms) as AlgorithmName[];
}

export function encode(
	key: Key,
	data: unknown,
	algorithm: string = "HS256"
): EncodeResult {
	const { payload, header, hasExtraKeys } = readEncodeInput(data);

	const validationError = encodeValidations(key, payload);
	if (validationError) return fail(validationError);

	const resolved = resolveAlgorithm(algorithm);
	if (!resolved) return fail("The algorithm is not supported!");
	const algSpec = resolved.spec;
	if (!algorithmMatchesKey(algSpec, inferKeyKind(key))) {
		return fail(
			algSpec.type === "hmac"
				? "Algorithm/key mismatch: HMAC algorithm requires a plain secret, not an asymmetric key."
				: "Algorithm/key mismatch: asymmetric algorithm requires a PEM-encoded key, not a plain secret."
		);
	}

	if (hasExtraKeys) {
		return fail("Only a header is allowed beside the payload key!");
	}

	const customHeader = header || {};
	if (!isFieldObject(customHeader)) {
		return fail("The header must be a plain object!");
	}

	const headerJson = serializeHeader(
		{ ...customHeader, typ: "JWT", alg: algorithm },
		resolved.name
	);
	if (headerJson === null) return fail("Unsupported JOSE header!");
	const headerPart = encodeBase64Url(headerJson);
	const payloadJson = JSON.stringify(payload);
	if (payloadJson === undefined) {
		return fail("The payload is not JSON serializable!");
	}
	const payloadPart = encodeBase64Url(payloadJson);
	const signingInput = `${headerPart}.${payloadPart}`;
	const signature = sign(algSpec, key, signingInput);
	if (signature === null) return fail("Invalid PEM key!");
	return { error: null, value: `${signingInput}.${signature}` };
}

// Returns the reason to refuse the algorithm, or null when it is allowed.
function checkAllowlist(options: unknown, name: AlgorithmName): string | null {
	if (!isPlainObject(options)) return "The options must be a plain object!";

	const { algorithms } = options;
	if (algorithms === undefined) {
		if (!isFieldObject(options))
			return "The options must be a plain object!";
		return options.algorithm === undefined
			? null
			: "Use the algorithms option, not algorithm!";
	}

	// Text still works for existing callers, but only a list is documented.
	const isText = typeof algorithms === "string" && algorithms.length > 0;
	if (!isText && !Array.isArray(algorithms)) {
		return "The algorithms option must be an array!";
	}
	return algorithms.includes(name)
		? null
		: "The algorithm is not in the allowlist.";
}

export function decode(
	key: Key,
	token: string,
	options: DecodeOptions = {}
): DecodeResult {
	if (
		!isNonemptyKey(key) ||
		typeof token !== "string" ||
		token.length === 0
	) {
		return failDecode("The key and token are mandatory!");
	}

	const parts = token.split(".", 4);
	if (parts.length !== 3) {
		return failDecode("The JWT should consist of three parts!");
	}

	const header = parseJSON(decodeBase64Url(parts[0] as string));

	if (!isPlainObject(header)) {
		return failDecode("The algorithm is not supported!");
	}

	const resolved = resolveAlgorithm(header.alg);
	if (!resolved) return failDecode("The algorithm is not supported!");

	const allowlistError = checkAllowlist(options, resolved.name);
	if (allowlistError) return failDecode(allowlistError);

	// CVE-2023-48238 fix: refuse to verify when the algorithm family
	// disagrees with the key kind. This blocks the classic RS256→HS256
	// confusion attack where an attacker re-signs a token with HMAC
	// using the server's RSA public key as the secret.
	const algorithm = resolved.spec;
	if (!algorithmMatchesKey(algorithm, inferKeyKind(key))) {
		return failDecode(
			algorithm.type === "hmac"
				? "Algorithm/key mismatch: refusing to verify an HMAC signature with an asymmetric key."
				: "Algorithm/key mismatch: refusing to verify an asymmetric signature with a plain secret."
		);
	}

	if (hasUnsupportedHeaderFields(header)) {
		return failDecode("Unsupported JOSE header!");
	}

	const ok = verify(
		algorithm,
		key,
		`${parts[0]}.${parts[1]}`,
		parts[2] as string
	);
	if (ok === null) return failDecode("Invalid PEM key!");

	const payload = parseJSON(decodeBase64Url(parts[1] as string));
	if (ok && payload === undefined) {
		return failDecode("The payload is not valid JSON!");
	}
	return {
		error: ok ? null : new JWTError("Invalid key!"),
		value: payload ?? null,
		header: header as JWTHeader,
	};
}

function isNonemptyKey(key: unknown): boolean {
	return (typeof key === "string" || Buffer.isBuffer(key)) && key.length > 0;
}

function encodeValidations(key: Key, payload: unknown): string | null {
	if (!isNonemptyKey(key) || payload == null) {
		return "The key and payload are mandatory!";
	}
	if (
		isPlainObject(payload) &&
		Object.keys(payload).length === 0 &&
		typeof payload.toJSON !== "function"
	) {
		return "The payload is an empty object!";
	}
	return null;
}

function hmac(hash: string, key: Key, input: string): string {
	return createHmac(hash, key).update(input).digest("base64url");
}

function withPemKey<T>(
	key: Key,
	parse: (key: Key) => KeyObject,
	operation: (key: KeyObject) => T
): T | null {
	let parsed: KeyObject;
	try {
		parsed = parse(key);
	} catch {
		return null;
	}

	// RS256 requires PKCS#1 v1.5 signatures, which RSA-PSS-only keys forbid.
	if (parsed.asymmetricKeyType !== "rsa") return null;
	return operation(parsed);
}

function sign(alg: AlgorithmSpec, key: Key, input: string): string | null {
	if (alg.type === "hmac") return hmac(alg.hash, key, input);

	const signer = createSign(alg.hash).update(input);
	return withPemKey(key, createPrivateKey, (privateKey) =>
		signer.sign(privateKey, "base64url")
	);
}

function verify(
	alg: AlgorithmSpec,
	key: Key,
	input: string,
	signature: string
): boolean | null {
	if (alg.type === "hmac") {
		const expected = hmac(alg.hash, key, input);
		const a = Buffer.from(expected, "utf8");
		const b = Buffer.from(signature, "utf8");
		if (a.length !== b.length) return false;
		return timingSafeEqual(a, b);
	}
	return withPemKey(key, createPublicKey, (publicKey) => {
		// Node's decoder accepts multiple spellings of the same bytes.
		const bytes = Buffer.from(signature, "base64url");
		if (bytes.length === 0 || bytes.toString("base64url") !== signature) {
			return false;
		}
		return createVerify(alg.hash).update(input).verify(publicKey, bytes);
	});
}

function encodeBase64Url(input: string): string {
	return Buffer.from(input, "utf8").toString("base64url");
}

function decodeBase64Url(input: string): string {
	return Buffer.from(input, "base64url").toString("utf8");
}

/** Returns undefined for invalid JSON, so it differs from JSON null. */
function parseJSON(input: string): unknown {
	try {
		return JSON.parse(input);
	} catch {
		return undefined;
	}
}
