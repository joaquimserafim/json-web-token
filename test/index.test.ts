import crypto, {
	createHmac,
	createPrivateKey,
	createPublicKey,
	createSecretKey,
	generateKeyPairSync,
	Hmac,
	Sign,
	sign,
	Verify,
	verify,
} from "node:crypto";
import { readFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import ts from "typescript";
import { assert, describe, expect, it, vi } from "vitest";
import {
	type DecodeOptions,
	decode,
	encode,
	getAlgorithms,
	JWTError,
	type JWTHeader,
} from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const pem = readFileSync(join(here, "fixtures/test.pem"), "ascii");
const crt = readFileSync(join(here, "fixtures/test.crt"), "ascii");

const secret = "TOPSECRETTTTT";
const payload = {
	iss: "my_issurer",
	aud: "World",
	iat: 1400062400223,
	typ: "/online/transactionstatus/v2",
	request: {
		myTransactionId: "[myTransactionId]",
		merchantTransactionId: "[merchantTransactionId]",
		status: "SUCCESS",
	},
};

describe("module surface", () => {
	it("exposes JWTError as a class producing Error instances", () => {
		expect(typeof JWTError).toBe("function");
		expect(new JWTError("x")).toBeInstanceOf(Error);
		expect(new JWTError("x").name).toBe("JWTError");
	});

	it("returns the supported algorithms list", () => {
		expect(getAlgorithms()).toEqual(["HS256", "HS384", "HS512", "RS256"]);
	});
});

describe("encode", () => {
	it("produces a 3-part HMAC token by default (HS256)", () => {
		const { error, value } = encode(secret, payload);
		expect(error).toBeNull();
		expect((value as string).split(".")).toHaveLength(3);
	});

	it("produces a 3-part token for each HMAC variant", () => {
		for (const alg of ["HS256", "HS384", "HS512"] as const) {
			const { error, value } = encode(secret, payload, alg);
			expect(error).toBeNull();
			expect((value as string).split(".")).toHaveLength(3);
		}
	});

	it("produces a 3-part RS256 token from a PEM key", () => {
		const { error, value } = encode(pem, payload, "RS256");
		expect(error).toBeNull();
		expect((value as string).split(".")).toHaveLength(3);
	});

	it("rejects unsupported algorithm", () => {
		const { error } = encode(secret, payload, "wow");
		expect(error).toBeInstanceOf(JWTError);
		expect(error?.message).toBe("The algorithm is not supported!");
	});

	it("rejects null payload", () => {
		const { error } = encode(secret, null);
		expect(error?.message).toBe("The key and payload are mandatory!");
	});

	it("rejects empty payload", () => {
		const { error } = encode(secret, {});
		expect(error?.message).toBe("The payload is an empty object!");
	});

	it("rejects null key", () => {
		const { error } = encode(null as unknown as string, payload);
		expect(error?.message).toBe("The key and payload are mandatory!");
	});

	it("merges {payload, header} wrappers (defaults still win on conflict)", () => {
		const { value } = encode(
			pem,
			{ payload, header: { kid: "K1", typ: "should-be-overridden" } },
			"RS256"
		);
		const { header } = decode(crt, value as string);
		expect(header?.kid).toBe("K1");
		expect(header?.typ).toBe("JWT");
		expect(header?.alg).toBe("RS256");
	});
});

describe("decode", () => {
	it("round-trips HMAC payload", () => {
		const { value: token } = encode(secret, payload);
		const { error, value } = decode(secret, token as string);
		expect(error).toBeNull();
		expect(value).toEqual(payload);
	});

	it("round-trips RS256 payload (decode with cert)", () => {
		const { value: token } = encode(pem, payload, "RS256");
		const { error, value } = decode(crt, token as string);
		expect(error).toBeNull();
		expect(value).toEqual(payload);
	});

	it("returns the header on successful decode", () => {
		const { value: token } = encode(
			pem,
			{ payload, header: { kid: "TestKeyId" } },
			"RS256"
		);
		const { error, value, header } = decode(crt, token as string);
		expect(error).toBeNull();
		expect(value).toEqual(payload);
		expect((header as JWTHeader).kid).toBe("TestKeyId");
	});

	it("returns the header even when the signature fails", () => {
		const { value: token } = encode(secret, payload);
		const parts = (token as string).split(".");
		const tampered = [parts[0], parts[1], "bad-sig"].join(".");
		const { error, header } = decode(secret, tampered);
		expect(error?.message).toBe("Invalid key!");
		expect(header?.alg).toBe("HS256"); // header is still surfaced for diagnostics
	});

	it("rejects bogus algorithm in header", () => {
		const { value: good } = encode(secret, payload);
		const parts = (good as string).split(".");
		const badHeader = Buffer.from(
			JSON.stringify({ typ: "JWT", alg: "wow" })
		).toString("base64url");
		const tampered = [badHeader, parts[1], parts[2]].join(".");
		const { error } = decode(secret, tampered);
		expect(error?.message).toBe("The algorithm is not supported!");
	});

	it("rejects a tampered payload (invalid signature)", () => {
		const { value: good } = encode(secret, payload);
		const parts = (good as string).split(".");
		const tampered = [parts[0], "bad-payload-here", parts[2]].join(".");
		const { error } = decode(secret, tampered);
		expect(error?.message).toBe("Invalid key!");
	});

	it("rejects a token signed with a different secret", () => {
		const { value: token } = encode(secret, payload);
		const { error } = decode("wrong-secret", token as string);
		expect(error?.message).toBe("Invalid key!");
	});

	it("rejects null key", () => {
		const { error } = decode(null as unknown as string, "a.b.c");
		expect(error?.message).toBe("The key and token are mandatory!");
	});

	it("rejects a token without three parts", () => {
		const { error } = decode(secret, "only.two");
		expect(error?.message).toBe("The JWT should consist of three parts!");
	});

	it("rejects a token whose header is not a JSON object", () => {
		const { value: good } = encode(secret, payload);
		const parts = (good as string).split(".");
		const scalarHeader =
			Buffer.from('"not an object"').toString("base64url");
		const tampered = [scalarHeader, parts[1], parts[2]].join(".");
		const { error } = decode(secret, tampered);
		expect(error?.message).toBe("The algorithm is not supported!");
	});

	it("rejects a token whose header.alg is not a string", () => {
		const { value: good } = encode(secret, payload);
		const parts = (good as string).split(".");
		const numericAlgHeader = Buffer.from(
			JSON.stringify({ typ: "JWT", alg: 123 })
		).toString("base64url");
		const tampered = [numericAlgHeader, parts[1], parts[2]].join(".");
		const { error } = decode(secret, tampered);
		expect(error?.message).toBe("The algorithm is not supported!");
	});
});

describe.each([
	{ name: "empty string", key: "" },
	{ name: "zero-length Buffer", key: Buffer.alloc(0) },
])("mandatory inputs with key type $name", ({ key }) => {
	it("encode rejects the key with a nonempty payload", () => {
		const { error, value } = encode(key, payload);
		expect(error).toBeInstanceOf(JWTError);
		expect(error?.message).toBe("The key and payload are mandatory!");
		expect(value).toBeNull();
	});

	it("decode rejects the key with a known-good token", () => {
		const { value: token } = encode(secret, payload);
		assert(token);
		expect(decode(secret, token)).toMatchObject({
			error: null,
			value: payload,
		});

		const { error, value } = decode(key, token);
		expect(error).toBeInstanceOf(JWTError);
		expect(error?.message).toBe("The key and token are mandatory!");
		expect(value).toBeNull();
	});
});

function tokenWithAlgorithm(alg: unknown): string {
	const header = Buffer.from(JSON.stringify({ alg })).toString("base64url");
	const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
	return `${header}.${body}.signature`;
}

function expectUnsupported(result: {
	error: JWTError | null;
	value: unknown;
}): void {
	expect(result.error).toBeInstanceOf(JWTError);
	expect(result.error?.message).toBe("The algorithm is not supported!");
	expect(result.value).toBeNull();
}

describe.each([
	{ family: "secret", signingKey: secret, verificationKey: secret },
	{ family: "PEM", signingKey: pem, verificationKey: crt },
])(
	"algorithm resolution with a $family key",
	({ signingKey, verificationKey }) => {
		describe.each(Object.getOwnPropertyNames(Object.prototype))(
			"inherited algorithm %s",
			(alg) => {
				const token = tokenWithAlgorithm(alg);

				it("encode rejects the inherited name", () => {
					expectUnsupported(encode(signingKey, payload, alg));
				});

				it("decode rejects it without an allowlist", () => {
					expectUnsupported(decode(verificationKey, token));
				});

				it("decode rejects it before an RS256-only allowlist", () => {
					expectUnsupported(
						decode(verificationKey, token, {
							algorithms: ["RS256"],
						})
					);
				});

				it("decode rejects it even when explicitly allowed", () => {
					expectUnsupported(
						decode(verificationKey, token, {
							algorithms: ["RS256", alg],
						})
					);
				});
			}
		);
	}
);

describe("algorithm validation order", () => {
	it("rejects non-string algorithms without coercing them to HS256", () => {
		const alg = ["HS256"];
		expectUnsupported(encode(secret, payload, alg as unknown as string));
		expectUnsupported(decode(secret, tokenWithAlgorithm(alg)));
	});

	it("checks mandatory inputs before unsupported algorithms", () => {
		expect(encode(secret, null, "constructor").error?.message).toBe(
			"The key and payload are mandatory!"
		);
		expect(
			decode("", tokenWithAlgorithm("constructor")).error?.message
		).toBe("The key and token are mandatory!");
	});
});

function inspectToken(
	token: string | null,
	alg: string
): { token: string; input: string; signature: string } {
	assert(token);
	const [header, body, signature] = token.split(".");
	assert(header && body && signature);
	const decoded = JSON.parse(Buffer.from(header, "base64url").toString());
	expect(decoded).toEqual({ typ: "JWT", alg });
	return { token, input: `${header}.${body}`, signature };
}

describe("supported algorithm signatures", () => {
	it.each([
		["HS256", "sha256"],
		["HS384", "sha384"],
		["HS512", "sha512"],
	])(
		"verifies %s independently with string and binary secrets",
		(alg, hash) => {
			for (const key of [secret, Buffer.from([0, 0xff, 1, 2])]) {
				const { token, input, signature } = inspectToken(
					encode(key, payload, alg).value,
					alg
				);
				expect(signature).toBe(
					createHmac(hash, key).update(input).digest("base64url")
				);
				expect(decode(key, token)).toMatchObject({
					error: null,
					value: payload,
				});
			}
		}
	);

	it("defaults to HS256", () => {
		expect(encode(secret, payload)).toEqual(
			encode(secret, payload, "HS256")
		);
	});

	it("verifies RS256 independently with the certificate", () => {
		const { token, input, signature } = inspectToken(
			encode(pem, payload, "RS256").value,
			"RS256"
		);
		expect(
			verify(
				"RSA-SHA256",
				Buffer.from(input),
				crt,
				Buffer.from(signature, "base64url")
			)
		).toBe(true);
		expect(decode(crt, token)).toMatchObject({
			error: null,
			value: payload,
		});
	});
});

describe("alg: none vulnerability — both encode and decode reject it", () => {
	it("encode refuses to issue an alg:none token", () => {
		const { error } = encode(secret, payload, "none");
		expect(error?.message).toBe("The algorithm is not supported!");
	});

	it("decode refuses to accept a tampered alg:none token", () => {
		const { value: token } = encode(secret, payload);
		const parts = (token as string).split(".");
		const noneHeader = Buffer.from(
			JSON.stringify({ typ: "JWT", alg: "none" })
		).toString("base64url");
		const tampered = [noneHeader, parts[1], parts[2]].join(".");
		const { error } = decode(secret, tampered);
		expect(error?.message).toBe("The algorithm is not supported!");
	});
});

describe("CVE-2023-48238 — algorithm/key-type confusion is rejected", () => {
	it("blocks the RS256→HS256 confusion attack", () => {
		// Real-world attack: attacker has the server's RSA public key
		// (the `crt` cert) and forges a token with alg:HS256 whose
		// signature is an HMAC keyed by that public key string. The
		// server, expecting RS256, calls decode(crt, attackerToken).
		const forgedHeader = Buffer.from(
			JSON.stringify({ typ: "JWT", alg: "HS256" })
		).toString("base64url");
		const payloadPart = Buffer.from(
			JSON.stringify({ admin: true, sub: "attacker" })
		).toString("base64url");
		const signingInput = `${forgedHeader}.${payloadPart}`;
		const forgedSig = createHmac("sha256", crt)
			.update(signingInput)
			.digest("base64url");
		const attackerToken = `${signingInput}.${forgedSig}`;

		const { error } = decode(crt, attackerToken);
		expect(error).toBeInstanceOf(JWTError);
		expect(error?.message).toMatch(/Algorithm\/key mismatch/);
	});

	it("encode refuses HS256 with a PEM key", () => {
		const { error } = encode(pem, payload, "HS256");
		expect(error?.message).toMatch(/Algorithm\/key mismatch/);
	});

	it("encode refuses RS256 with a plain secret", () => {
		const { error } = encode(secret, payload, "RS256");
		expect(error?.message).toMatch(/Algorithm\/key mismatch/);
	});

	it("decode refuses an HS256 token when the caller passed a PEM key", () => {
		const { value: hmacToken } = encode(secret, payload, "HS256");
		const { error } = decode(crt, hmacToken as string);
		expect(error?.message).toMatch(/Algorithm\/key mismatch/);
	});

	it("decode refuses an RS256 token when the caller passed a plain secret", () => {
		const { value: rsaToken } = encode(pem, payload, "RS256");
		const { error } = decode("plain-secret", rsaToken as string);
		expect(error?.message).toMatch(/Algorithm\/key mismatch/);
	});
});

describe("decode — optional `algorithms` allowlist", () => {
	it("accepts a token whose alg is in the allowlist", () => {
		const { value: token } = encode(pem, payload, "RS256");
		const { error, value } = decode(crt, token as string, {
			algorithms: ["RS256"],
		});
		expect(error).toBeNull();
		expect(value).toEqual(payload);
	});

	it("rejects a token whose alg is not in the allowlist", () => {
		const { value: token } = encode(secret, payload, "HS256");
		const { error } = decode(secret, token as string, {
			algorithms: ["RS256"],
		});
		expect(error?.message).toBe("The algorithm is not in the allowlist.");
	});
});

describe("key accepted as a Buffer (HMAC)", () => {
	it("encodes and decodes with a Buffer-typed secret", () => {
		const bufSecret = Buffer.from("a-32-byte-secret-string-here!!", "utf8");
		const { value: token } = encode(bufSecret, payload);
		const { error, value } = decode(bufSecret, token as string);
		expect(error).toBeNull();
		expect(value).toEqual(payload);
	});
});

describe("HMAC verification rejects incorrect signatures", () => {
	it("rejects a forged signature that is the wrong length", () => {
		const { value: token } = encode(secret, payload);
		const parts = (token as string).split(".");
		const shortSig = (parts[2] as string).slice(0, 10);
		const tampered = [parts[0], parts[1], shortSig].join(".");
		const { error } = decode(secret, tampered);
		expect(error?.message).toBe("Invalid key!");
	});

	it("rejects a forged signature of correct length but wrong bytes", () => {
		const { value: token } = encode(secret, payload);
		const parts = (token as string).split(".");
		const sig = parts[2] as string;
		const tampered = [
			parts[0],
			parts[1],
			sig.slice(0, -2) + (sig.slice(-2) === "AA" ? "BB" : "AA"),
		].join(".");
		const { error } = decode(secret, tampered);
		expect(error?.message).toBe("Invalid key!");
	});
});

const publicPem = createPublicKey(pem)
	.export({ type: "spki", format: "pem" })
	.toString();
const rsaHeader = { typ: "JWT", alg: "RS256" };
const rsaInput = [rsaHeader, payload]
	.map((part) => Buffer.from(JSON.stringify(part)).toString("base64url"))
	.join(".");
const rsaSignature = sign("RSA-SHA256", Buffer.from(rsaInput), pem);
const rsaToken = [rsaInput, rsaSignature.toString("base64url")].join(".");
const rsaOnly = { algorithms: ["RS256"] };

function keyForms([name, text]: readonly [string, string]): {
	name: string;
	form: string;
	key: string | Buffer;
}[] {
	return [
		{ name, form: "string", key: text },
		{ name, form: "Buffer", key: Buffer.from(text) },
	];
}

function expectRejected(
	result: { error: JWTError | null; value: unknown },
	message: string
): void {
	expect(result.error).toBeInstanceOf(JWTError);
	expect(result.error?.message).toBe(message);
	expect(result.value).toBeNull();
	expect(result).not.toHaveProperty("header");
}

describe("runtime key and token inputs", () => {
	const key = Buffer.from(secret);
	const bytes = Uint8Array.from(key);
	const header = { typ: "JWT", alg: "HS256" };
	const input = [header, payload]
		.map((part) => Buffer.from(JSON.stringify(part)).toString("base64url"))
		.join(".");
	const signature = createHmac("sha256", bytes)
		.update(input)
		.digest("base64url");
	const token = `${input}.${signature}`;
	const encodeError = "The key and payload are mandatory!";
	const decodeError = "The key and token are mandatory!";

	function expectValidPair(): void {
		expect(encode(key, payload)).toEqual({ error: null, value: token });
		expect(decode(key, token)).toEqual({
			error: null,
			value: payload,
			header,
		});
	}

	function unexpectedAccess(): never {
		throw new Error("Unexpected coercion or token splitting");
	}

	// Exercise JavaScript callers without widening the public TypeScript API.
	const invalid: { name: string; value: unknown }[] = [
		{ name: "undefined", value: undefined },
		{ name: "null", value: null },
		{ name: "empty string", value: "" },
		{ name: "empty Buffer", value: Buffer.alloc(0) },
		{ name: "false", value: false },
		{ name: "true", value: true },
		{ name: "zero", value: 0 },
		{ name: "nonzero number", value: 42 },
		{ name: "NaN", value: Number.NaN },
		{ name: "bigint", value: 1n },
		{ name: "symbol", value: Symbol("input") },
		{ name: "array", value: [secret] },
		{ name: "object", value: {} },
		{ name: "boxed number", value: Object(42) },
		{ name: "boxed string", value: Object(secret) },
		{
			name: "object with hooks",
			value: {
				[Symbol.toPrimitive]: unexpectedAccess,
				split: unexpectedAccess,
			},
		},
		{ name: "Uint8Array", value: bytes },
		{ name: "Int8Array", value: new Int8Array(bytes.buffer) },
		{ name: "ArrayBuffer", value: bytes.buffer },
		{ name: "DataView", value: new DataView(bytes.buffer) },
		{ name: "secret KeyObject", value: createSecretKey(key) },
		{ name: "private KeyObject", value: createPrivateKey(pem) },
		{ name: "public KeyObject", value: createPublicKey(crt) },
	];

	describe.each(invalid)("$name", ({ value }) => {
		it("rejects the encode key with a nonempty payload", () => {
			expectValidPair();
			expectRejected(encode(value as string, payload), encodeError);
		});

		it("rejects the decode key with a verified token", () => {
			expectValidPair();
			expectRejected(decode(value as string, token), decodeError);
		});

		it("rejects the token with a valid Buffer key", () => {
			expectValidPair();
			expectRejected(decode(key, value as string), decodeError);
		});
	});

	it("accepts a Buffer key but rejects the same token text in a Buffer", () => {
		expectValidPair();
		expectRejected(
			decode(key, Buffer.from(token) as unknown as string),
			decodeError
		);
	});

	it("rejects a boxed copy of a verified token", () => {
		expectValidPair();
		expectRejected(decode(key, Object(token)), decodeError);
	});

	it("rejects a private KeyObject in place of the signing PEM", () => {
		expect(encode(pem, payload, "RS256")).toEqual({
			error: null,
			value: rsaToken,
		});
		expectRejected(
			encode(
				createPrivateKey(pem) as unknown as string,
				payload,
				"RS256"
			),
			encodeError
		);
	});

	it("rejects a public KeyObject in place of the certificate", () => {
		expect(decode(crt, rsaToken, rsaOnly)).toEqual({
			error: null,
			value: payload,
			header: rsaHeader,
		});
		expectRejected(
			decode(
				createPublicKey(crt) as unknown as string,
				rsaToken,
				rsaOnly
			),
			decodeError
		);
	});

	const invalidKey = bytes as unknown as string;

	it("checks the key before an empty object payload", () => {
		expectRejected(encode(invalidKey, {}), encodeError);
	});

	it("checks the key before an unsupported signing algorithm", () => {
		expectRejected(encode(invalidKey, payload, "none"), encodeError);
	});

	it("checks the key before token shape", () => {
		expectRejected(decode(invalidKey, "only.two"), decodeError);
	});

	it("checks the key before an unsupported verification algorithm", () => {
		expectRejected(
			decode(invalidKey, tokenWithAlgorithm("none")),
			decodeError
		);
	});

	it.each([" ", "only.two", "one.two.three.four"])(
		"preserves the token shape error for %j",
		(text) => {
			expectRejected(
				decode(key, text),
				"The JWT should consist of three parts!"
			);
		}
	);

	it("checks the algorithm for a three-part token", () => {
		expectRejected(
			decode(key, tokenWithAlgorithm("none")),
			"The algorithm is not supported!"
		);
	});
});

const hmacAlgorithms = ["HS256", "HS384", "HS512"];

function testHmacRejection(key: string | Buffer): void {
	it.each(hmacAlgorithms)("rejects %s signing", (alg) => {
		expectRejected(
			encode(key, payload, alg),
			"Algorithm/key mismatch: HMAC algorithm requires a plain secret, not an asymmetric key."
		);
	});

	it.each(hmacAlgorithms)("rejects %s verification", (alg) => {
		const { value: token } = encode(secret, payload, alg);
		assert(token);
		const options = { algorithms: [alg] };
		expect(decode(secret, token, options)).toMatchObject({
			error: null,
			value: payload,
		});
		expectRejected(
			decode(key, token, options),
			"Algorithm/key mismatch: refusing to verify an HMAC signature with an asymmetric key."
		);
	});
}

const validPemCases = [
	{ role: "private key", canonical: pem },
	{ role: "public key", canonical: publicPem },
	{ role: "certificate", canonical: crt },
].flatMap(({ role, canonical }) =>
	(
		[
			["canonical", canonical],
			["CRLF", canonical.replace(/\r?\n/g, "\r\n")],
			["blank line", `\n${canonical}`],
			["explanatory line", `Key follows\n${canonical}`],
		] as const
	)
		.flatMap(keyForms)
		.map((entry) => ({ role, canonical, ...entry }))
);

describe.each(validPemCases)(
	"valid PEM $role / $name / $form",
	({ role, canonical, key }) => {
		it("accepts the equivalent key for RS256", () => {
			if (role === "private key") {
				expect(
					createPrivateKey(key).equals(createPrivateKey(canonical))
				).toBe(true);
				const result = encode(key, payload, "RS256");
				expect(result.error).toBeNull();
				const { input, signature } = inspectToken(
					result.value,
					"RS256"
				);
				expect(input).toBe(rsaInput);
				expect(
					verify(
						"RSA-SHA256",
						Buffer.from(input),
						publicPem,
						Buffer.from(signature, "base64url")
					)
				).toBe(true);
			} else {
				expect(
					createPublicKey(key).equals(createPublicKey(canonical))
				).toBe(true);
				for (const options of [undefined, rsaOnly]) {
					expect(decode(key, rsaToken, options)).toEqual({
						error: null,
						value: payload,
						header: rsaHeader,
					});
				}
			}
		});

		testHmacRejection(key);
	}
);

const incompletePem = "-----BEGIN ";
const malformedPem =
	"-----BEGIN PRIVATE KEY-----\nbad\n-----END PRIVATE KEY-----";
const unusablePemCases = (
	[
		["incomplete", incompletePem],
		["malformed", malformedPem],
		["indented", ` \t${incompletePem}`],
		["Unicode whitespace", `\u2003${incompletePem}`],
		["BOM", `\uFEFF${incompletePem}`],
		["text and LF", `note\n \t${incompletePem}`],
		["text and CRLF", `note\r\n\u2003${incompletePem}`],
		["text and CR", `note\r\uFEFF ${incompletePem}`],
		["malformed after text", `note\n${malformedPem}`],
	] as const
).flatMap(keyForms);

describe.each(unusablePemCases)("reserved PEM $name / $form", ({ key }) => {
	testHmacRejection(key);

	it("reports unusable PEM for RS256 signing", () => {
		expectRejected(encode(key, payload, "RS256"), "Invalid PEM key!");
	});

	it("reports unusable PEM for allowed RS256 verification", () => {
		expectRejected(decode(key, rsaToken, rsaOnly), "Invalid PEM key!");
	});
});

describe("RS256 RSA encodings", () => {
	const { privateKey, publicKey } = generateKeyPairSync("rsa", {
		modulusLength: 2048,
	});
	const input = Buffer.from(rsaInput);
	const signature = sign("RSA-SHA256", input, privateKey);
	const token = `${rsaInput}.${signature.toString("base64url")}`;
	const privateForms = (["pkcs1", "pkcs8"] as const).flatMap((type) =>
		keyForms([type, privateKey.export({ type, format: "pem" }).toString()])
	);
	const publicForms = (["pkcs1", "spki"] as const).flatMap((type) =>
		keyForms([type, publicKey.export({ type, format: "pem" }).toString()])
	);

	it.each(privateForms)("signs with a $name $form", ({ key }) => {
		expect(createPrivateKey(key).asymmetricKeyType).toBe("rsa");
		const result = encode(key, payload, "RS256");
		expect(result.error).toBeNull();
		const issued = inspectToken(result.value, "RS256");
		expect(issued.input).toBe(rsaInput);
		expect(
			verify(
				"RSA-SHA256",
				input,
				publicKey,
				Buffer.from(issued.signature, "base64url")
			)
		).toBe(true);
	});

	it.each([
		...publicForms,
		...privateForms.map((entry) => ({
			...entry,
			name: `derived from private ${entry.name}`,
		})),
	])("verifies an independent signature with $name $form", ({ key }) => {
		expect(createPublicKey(key).asymmetricKeyType).toBe("rsa");
		for (const options of [undefined, rsaOnly]) {
			expect(decode(key, token, options)).toEqual({
				error: null,
				value: payload,
				header: rsaHeader,
			});
		}
	});
});

describe.each([
	{
		type: "ec",
		pair: generateKeyPairSync("ec", { namedCurve: "prime256v1" }),
	},
	{
		type: "rsa-pss",
		pair: generateKeyPairSync("rsa-pss", { modulusLength: 2048 }),
	},
	{ type: "x25519", pair: generateKeyPairSync("x25519") },
])("RS256 incompatible key type $type", ({ type, pair }) => {
	const privateKey = pair.privateKey.export({ type: "pkcs8", format: "pem" });
	const publicKey = pair.publicKey.export({ type: "spki", format: "pem" });

	it.each(keyForms(["private", privateKey.toString()]))(
		"rejects a $form before signing",
		({ key }) => {
			expect(createPrivateKey(key).asymmetricKeyType).toBe(type);
			const spy = vi.spyOn(Sign.prototype, "sign");
			try {
				expect(encode(pem, payload, "RS256")).toEqual({
					error: null,
					value: rsaToken,
				});
				expect(spy).toHaveBeenCalledOnce();
				spy.mockClear();
				const result = encode(key, payload, "RS256");
				expect.soft(spy.mock.calls.length).toBe(0);
				expectRejected(result, "Invalid PEM key!");
			} finally {
				spy.mockRestore();
			}
		}
	);

	describe.each([
		{ mode: "default", options: undefined },
		{ mode: "RS256 only", options: rsaOnly },
	])("$mode", ({ options }) => {
		it.each(keyForms(["public", publicKey.toString()]))(
			"rejects a $form before verification",
			({ key }) => {
				expect(createPublicKey(key).asymmetricKeyType).toBe(type);
				const spy = vi.spyOn(Verify.prototype, "verify");
				try {
					expect(decode(publicPem, rsaToken, options)).toEqual({
						error: null,
						value: payload,
						header: rsaHeader,
					});
					expect(spy).toHaveBeenCalledOnce();
					spy.mockClear();
					const result = decode(key, rsaToken, options);
					expect.soft(spy.mock.calls.length).toBe(0);
					expectRejected(result, "Invalid PEM key!");
				} finally {
					spy.mockRestore();
				}
			}
		);
	});
});

describe("RS256 signature encoding", () => {
	const { privateKey, publicKey } = generateKeyPairSync("rsa", {
		modulusLength: 2048,
	});
	// Preserve the original JSON whitespace in the signed segments.
	const input = [rsaHeader, payload]
		.map((part) =>
			Buffer.from(JSON.stringify(part, null, 2)).toString("base64url")
		)
		.join(".");
	const controls = [
		{
			name: "generated public key",
			key: publicKey.export({ type: "spki", format: "pem" }).toString(),
			signingInput: input,
			bytes: sign("RSA-SHA256", Buffer.from(input), privateKey),
		},
		{
			name: "fixture certificate",
			key: crt,
			signingInput: rsaInput,
			bytes: rsaSignature,
		},
	];

	describe.each(controls)("$name", ({ name, key, signingInput, bytes }) => {
		const canonical = bytes.toString("base64url");
		const alphabet =
			"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
		// Flip one unused bit in the final sextet for either signature length.
		const last = alphabet.indexOf(canonical.slice(-1));
		const equivalents = [
			{
				kind: "padding",
				text: canonical.padEnd(
					Math.ceil(canonical.length / 4) * 4,
					"="
				),
			},
			{ kind: "whitespace", text: `\t${canonical}\r\n` },
			{ kind: "extra punctuation", text: `${canonical}!` },
			{
				kind: "unused bits",
				text: canonical.slice(0, -1) + alphabet.charAt(last ^ 1),
			},
		];
		// The fixed fixture contains both URL-specific characters.
		if (bytes === rsaSignature) {
			equivalents.push(
				{
					kind: "standard base64 plus",
					text: canonical.replace("-", "+"),
				},
				{
					kind: "standard base64 slash",
					text: canonical.replace("_", "/"),
				}
			);
		}

		describe.each(keyForms([name, key]))("$form", ({ key }) => {
			describe.each([
				{ mode: "default", options: undefined },
				{ mode: "RS256 only", options: rsaOnly },
			])("$mode", ({ options }) => {
				function expectInvalidSignature(text: string): void {
					const token = `${signingInput}.${text}`;
					expect(
						token.slice(0, token.lastIndexOf(".")) === signingInput
					).toBe(true);
					const result = decode(key, token, options);
					expect(result.error).toBeInstanceOf(JWTError);
					expect(result.error?.message).toBe("Invalid key!");
					expect(result.header).toEqual(rsaHeader);
					expect(result.value).toEqual(payload);
				}

				it("verifies the independently signed original input", () => {
					const spy = vi.spyOn(Verify.prototype, "verify");
					try {
						expect(
							decode(key, `${signingInput}.${canonical}`, options)
						).toEqual({
							error: null,
							header: rsaHeader,
							value: payload,
						});
						expect(spy).toHaveBeenCalledOnce();
					} finally {
						spy.mockRestore();
					}
				});

				it.each(equivalents)(
					"rejects equivalent bytes with $kind",
					({ text }) => {
						expect(text === canonical).toBe(false);
						expect(
							Buffer.from(text, "base64url").equals(bytes)
						).toBe(true);
						expectInvalidSignature(text);
					}
				);

				it("rejects invalid syntax with different decoded bytes", () => {
					const text = `=${canonical}`;
					expect(Buffer.from(text, "base64url").equals(bytes)).toBe(
						false
					);
					expectInvalidSignature(text);
				});

				it("rejects an empty signature", () => {
					expectInvalidSignature("");
				});

				it("rejects a canonical signature with one changed bit", () => {
					const wrong = Buffer.from(bytes);
					wrong.writeUInt8(wrong.readUInt8(0) ^ 1, 0);
					expectInvalidSignature(wrong.toString("base64url"));
				});
			});
		});
	});

	describe("precedence with a padded signature", () => {
		const padded = `${rsaToken}=`;
		const ec = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
			.publicKey.export({ type: "spki", format: "pem" })
			.toString();

		it("checks algorithm support before the allowlist", () => {
			const header = Buffer.from(
				JSON.stringify({ alg: "none" })
			).toString("base64url");
			const unsupported = header + padded.slice(padded.indexOf("."));
			expectRejected(
				decode(crt, unsupported, rsaOnly),
				"The algorithm is not supported!"
			);
		});

		it("checks the allowlist before key family", () => {
			expectRejected(
				decode(secret, padded, { algorithms: ["HS256"] }),
				"The algorithm is not in the allowlist."
			);
		});

		it("checks key family before signature encoding", () => {
			expectRejected(
				decode(secret, padded, rsaOnly),
				"Algorithm/key mismatch: refusing to verify an asymmetric signature with a plain secret."
			);
		});

		it.each([
			{ kind: "malformed", key: malformedPem },
			{ kind: "incompatible", key: ec },
		])("rejects a $kind PEM before signature encoding", ({ key }) => {
			expectRejected(decode(key, padded, rsaOnly), "Invalid PEM key!");
		});
	});
});

describe("RS256 key operations", () => {
	it("reports a parsed PEM key that cannot sign or verify", () => {
		const { privateKey, publicKey } = generateKeyPairSync("x25519", {
			privateKeyEncoding: { type: "pkcs8", format: "pem" },
			publicKeyEncoding: { type: "spki", format: "pem" },
		});
		expectRejected(
			encode(privateKey, payload, "RS256"),
			"Invalid PEM key!"
		);
		expectRejected(
			decode(publicKey, rsaToken, rsaOnly),
			"Invalid PEM key!"
		);
	});

	it("propagates an unrelated signing error with a valid private key", () => {
		const issue = () => encode(pem, payload, "RS256");
		expect(issue()).toEqual({ error: null, value: rsaToken });

		const failure = new Error("Internal signing error");
		const spy = vi
			.spyOn(Sign.prototype, "sign")
			.mockImplementationOnce(() => {
				throw failure;
			});
		try {
			expect(issue).toThrow(
				expect.toSatisfy((error) => error === failure)
			);
		} finally {
			spy.mockRestore();
		}
	});

	it("propagates an unrelated verification error with a valid public key", () => {
		const check = () => decode(publicPem, rsaToken, rsaOnly);
		expect(check()).toEqual({
			error: null,
			value: payload,
			header: rsaHeader,
		});

		const failure = new Error("Internal verification error");
		const spy = vi
			.spyOn(Verify.prototype, "verify")
			.mockImplementationOnce(() => {
				throw failure;
			});
		try {
			expect(check).toThrow(
				expect.toSatisfy((error) => error === failure)
			);
		} finally {
			spy.mockRestore();
		}
	});
});

describe("PEM validation order", () => {
	it("checks mandatory and empty payloads before signing", () => {
		expectRejected(
			encode(malformedPem, null, "RS256"),
			"The key and payload are mandatory!"
		);
		expectRejected(
			encode(malformedPem, {}, "RS256"),
			"The payload is an empty object!"
		);
	});

	it("checks token presence and shape before verification", () => {
		expectRejected(
			decode(malformedPem, ""),
			"The key and token are mandatory!"
		);
		expectRejected(
			decode(malformedPem, "only.two"),
			"The JWT should consist of three parts!"
		);
	});

	it("checks algorithm support and the allowlist before the key", () => {
		expectRejected(
			encode(malformedPem, payload, "none"),
			"The algorithm is not supported!"
		);
		expectRejected(
			decode(malformedPem, tokenWithAlgorithm("none")),
			"The algorithm is not supported!"
		);
		expectRejected(
			decode(malformedPem, rsaToken, { algorithms: ["HS256"] }),
			"The algorithm is not in the allowlist."
		);
	});

	it("rejects a public key for signing without exposing parser errors", () => {
		expectRejected(encode(publicPem, payload, "RS256"), "Invalid PEM key!");
	});

	it("retains unverified data only for a bad RS256 signature with a usable key", () => {
		expect(decode(publicPem, rsaToken, rsaOnly)).toEqual({
			error: null,
			value: payload,
			header: rsaHeader,
		});
		const changed = Buffer.from(rsaSignature);
		changed.reverse();
		const token = [rsaInput, changed.toString("base64url")].join(".");
		const result = decode(publicPem, token, rsaOnly);
		expect(result.error).toBeInstanceOf(JWTError);
		expect(result.error?.message).toBe("Invalid key!");
		expect(result.header).toEqual(rsaHeader);
		expect(result.value).toEqual(payload);
	});
});

const secretCases = (
	[
		["whitespace", " \t\n "],
		["embedded zero", "a\0b"],
		["mid-line marker", "data -----BEGIN SECRET"],
		["Unicode separator after text", "data\u2028-----BEGIN SECRET"],
		["lowercase marker", "-----begin SECRET"],
		["non-space delimiter", "-----BEGIN\tSECRET"],
	] as const
).flatMap(keyForms);

describe.each([
	...secretCases,
	{ name: "non-UTF-8", form: "Buffer", key: Buffer.from([0xff, 0, 0x80]) },
	{
		name: "high-bit marker",
		form: "Buffer",
		key: Buffer.from(
			Array.from(Buffer.from(incompletePem), (byte) => byte | 0x80)
		),
	},
])("HMAC secret $name / $form", ({ key }) => {
	it.each(hmacAlgorithms)("preserves every byte for %s", (alg) => {
		const original = Buffer.from(key);
		const { token, input, signature } = inspectToken(
			encode(key, payload, alg).value,
			alg
		);
		expect(signature).toBe(
			createHmac(`sha${alg.slice(2)}`, original)
				.update(input)
				.digest("base64url")
		);
		expect(decode(key, token)).toMatchObject({
			error: null,
			value: payload,
		});
		expect(Buffer.from(key)).toEqual(original);
	});
});

const unsupportedHeader = "Unsupported JOSE header!";
const reservedHeaders = [
	{ name: "unknown extension", fields: { crit: ["ext"], ext: 1 } },
	{ name: "empty list", fields: { crit: [] } },
	{ name: "malformed list", fields: { crit: [42] } },
	{ name: "registered name", fields: { crit: ["alg"] } },
	{ name: "string crit", fields: { crit: "ext" } },
	{ name: "null crit", fields: { crit: null } },
	{ name: "false crit", fields: { crit: false } },
	{ name: "true crit", fields: { crit: true } },
	{ name: "true b64", fields: { b64: true } },
	{ name: "false b64", fields: { b64: false } },
	{ name: "null b64", fields: { b64: null } },
	{ name: "nonboolean b64", fields: { b64: "true" } },
	{ name: "critical true b64", fields: { crit: ["b64"], b64: true } },
	{ name: "critical false b64", fields: { crit: ["b64"], b64: false } },
];

describe.each([
	{ alg: "HS256", signingKey: secret, verificationKey: secret },
	{ alg: "RS256", signingKey: pem, verificationKey: crt },
])("protected header $alg", ({ alg, signingKey, verificationKey }) => {
	const defaults = { typ: "JWT", alg };
	const custom = { kid: "key-1", nested: { crit: ["ext"], b64: false } };
	const claims = { sub: "control", crit: null, b64: true };
	const pinned = { algorithms: [alg] };

	function signed(header: unknown, indent?: number): string {
		const input = [header, claims]
			.map((part) =>
				Buffer.from(JSON.stringify(part, null, indent)).toString(
					"base64url"
				)
			)
			.join(".");
		const signature =
			alg === "HS256"
				? createHmac("sha256", secret).update(input).digest()
				: sign("RSA-SHA256", Buffer.from(input), pem);
		return [input, signature.toString("base64url")].join(".");
	}

	it("signs ordinary and nested fields and omits undefined members", () => {
		const header = { ...custom, crit: undefined, b64: undefined };
		const result = encode(signingKey, { header, payload: claims }, alg);
		expect(result.error).toBeNull();
		expect(result.value === signed({ ...custom, ...defaults })).toBe(true);
	});

	it("round-trips escaped text and a lone surrogate in a header field", () => {
		const header = { kid: 'quote" slash\\ newline\n nul\u0000 lone\uD800' };
		const expected = { ...header, ...defaults };
		const token = signed(expected);
		const result = encode(signingKey, { header, payload: claims }, alg);
		expect(result.error).toBeNull();
		expect(result.value === token).toBe(true);
		expect(decode(verificationKey, token, pinned)).toEqual({
			error: null,
			header: expected,
			value: claims,
		});
	});

	it("verifies the original signed input with optional typ and nested fields", () => {
		for (const header of [
			{ alg, ...custom },
			{ ...defaults, ...custom },
		]) {
			const token = signed(header, 2);
			for (const options of [undefined, pinned]) {
				expect(decode(verificationKey, token, options)).toEqual({
					error: null,
					value: claims,
					header,
				});
			}
		}
	});

	describe.each(reservedHeaders)("$name", ({ fields }) => {
		it("rejects the header on encode", () => {
			expectRejected(
				encode(signingKey, { header: fields, payload: claims }, alg),
				unsupportedHeader
			);
		});

		it("rejects an independently signed header on decode", () => {
			const control = signed(defaults);
			const token = signed({ ...defaults, ...fields });
			for (const options of [undefined, pinned]) {
				expect(decode(verificationKey, control, options)).toEqual({
					error: null,
					header: defaults,
					value: claims,
				});
				expectRejected(
					decode(verificationKey, token, options),
					unsupportedHeader
				);
			}
		});
	});

	it("signs the header replacement once when it removes reserved fields", () => {
		const replacement = { ...defaults, ...custom };
		const secondHook = vi.fn(() => ({ ...defaults, b64: true }));
		const toJSON = vi.fn(() => ({ ...replacement, toJSON: secondHook }));
		const header = { crit: ["b64"], b64: false, toJSON };
		const result = encode(signingKey, { header, payload: claims }, alg);
		expect(toJSON).toHaveBeenCalledOnce();
		expect(secondHook).not.toHaveBeenCalled();
		expect(result.error).toBeNull();
		expect(result.value === signed(replacement)).toBe(true);
	});

	it.each([
		{ name: "undefined", replacement: undefined },
		{ name: "null", replacement: null },
		{ name: "string", replacement: "header" },
		{ name: "incomplete JSON text", replacement: '{"kid":' },
		{
			name: "serialized header text",
			replacement: JSON.stringify(defaults),
		},
		{ name: "array", replacement: [defaults] },
		{ name: "missing alg", replacement: { typ: "JWT" } },
		{ name: "changed alg", replacement: { ...defaults, alg: "HS512" } },
		{ name: "missing typ", replacement: { alg } },
		{ name: "changed typ", replacement: { ...defaults, typ: "other" } },
		{ name: "added crit", replacement: { ...defaults, crit: null } },
		{ name: "added b64", replacement: { ...defaults, b64: true } },
	])("rejects toJSON output with $name after one call", ({ replacement }) => {
		const toJSON = vi.fn(() => replacement);
		const result = encode(
			signingKey,
			{ header: { toJSON }, payload: claims },
			alg
		);
		expect(toJSON).toHaveBeenCalledOnce();
		expectRejected(result, unsupportedHeader);
	});

	const circular: Record<string, unknown> = {};
	circular.self = circular;

	it.each([
		{ name: "a circular reference", value: circular },
		{ name: "a BigInt", value: 1n },
	])("throws before parsing a header containing $name", ({ value }) => {
		const data = { header: { extra: value }, payload: claims };
		expect(() => JSON.stringify(data.header)).toThrow(TypeError);
		const parse = vi.spyOn(JSON, "parse");
		try {
			expect(() => encode(signingKey, data, alg)).toThrow(TypeError);
			expect(parse).not.toHaveBeenCalled();
		} finally {
			parse.mockRestore();
		}
	});

	it("preserves the original header serialization exception", () => {
		const failure = new Error("header serialization failed");
		const toJSON = vi.fn(() => {
			throw failure;
		});
		expect(() =>
			encode(signingKey, { header: { toJSON }, payload: claims }, alg)
		).toThrow(expect.toSatisfy((error) => error === failure));
		expect(toJSON).toHaveBeenCalledOnce();
	});

	it("rejects before payload serialization and signing", () => {
		const toJSON = vi.fn(() => claims);
		const spy =
			alg === "HS256"
				? vi.spyOn(Hmac.prototype, "digest")
				: vi.spyOn(Sign.prototype, "sign");
		try {
			expect(encode(signingKey, claims, alg).error).toBeNull();
			expect(spy).toHaveBeenCalledOnce();
			spy.mockClear();
			const result = encode(
				signingKey,
				{ header: { crit: [] }, payload: { toJSON } },
				alg
			);
			expect.soft(toJSON).not.toHaveBeenCalled();
			expect.soft(spy.mock.calls.length).toBe(0);
			expectRejected(result, unsupportedHeader);
		} finally {
			spy.mockRestore();
		}
	});

	it("rejects before verification", () => {
		const control = signed(defaults);
		const token = signed({ ...defaults, b64: true });
		const spy =
			alg === "HS256"
				? vi.spyOn(Hmac.prototype, "digest")
				: vi.spyOn(Verify.prototype, "verify");
		try {
			expect(decode(verificationKey, control).error).toBeNull();
			expect(spy).toHaveBeenCalledOnce();
			spy.mockClear();
			const result = decode(verificationKey, token);
			expect.soft(spy.mock.calls.length).toBe(0);
			expectRejected(result, unsupportedHeader);
		} finally {
			spy.mockRestore();
		}
	});
});

describe("protected header precedence", () => {
	const header = { b64: true };
	const data = { header, payload };
	const part = Buffer.from(
		JSON.stringify({ ...rsaHeader, ...header })
	).toString("base64url");
	const input = `${part}.${Buffer.from(JSON.stringify(payload)).toString("base64url")}`;
	const signature = sign("RSA-SHA256", Buffer.from(input), pem);
	const token = `${input}.${signature.toString("base64url")}`;

	it("preserves mandatory input, empty payload and shape errors", () => {
		expectRejected(encode("", data), "The key and payload are mandatory!");
		expectRejected(
			encode(secret, { header, payload: {} }),
			"The payload is an empty object!"
		);
		expectRejected(decode("", token), "The key and token are mandatory!");
		expectRejected(
			decode(crt, part),
			"The JWT should consist of three parts!"
		);
	});

	it("checks algorithm support and the allowlist before header policy", () => {
		expectRejected(
			encode(secret, data, "none"),
			"The algorithm is not supported!"
		);
		for (const invalid of [{ alg: "none", ...header }, [header]]) {
			const encoded = Buffer.from(JSON.stringify(invalid)).toString(
				"base64url"
			);
			expectRejected(
				decode(crt, token.replace(part, encoded), rsaOnly),
				"The algorithm is not supported!"
			);
		}
		expectRejected(
			decode(crt, token, { algorithms: ["HS256"] }),
			"The algorithm is not in the allowlist."
		);
	});

	it("checks key family before header policy", () => {
		expectRejected(
			encode(secret, data, "RS256"),
			"Algorithm/key mismatch: asymmetric algorithm requires a PEM-encoded key, not a plain secret."
		);
		expectRejected(
			decode(secret, token, rsaOnly),
			"Algorithm/key mismatch: refusing to verify an asymmetric signature with a plain secret."
		);
	});

	it("rejects before parsing the signing key", () => {
		expectRejected(encode(malformedPem, data, "RS256"), unsupportedHeader);
	});

	it("rejects before parsing the verification key", () => {
		expectRejected(decode(malformedPem, token, rsaOnly), unsupportedHeader);
	});
});

const serializationError = "The payload is not JSON serializable!";

describe.each([
	{ alg: "HS256", key: secret },
	{ alg: "RS256", key: pem },
])("payload serialization $alg", ({ alg, key }) => {
	function expectSigned(data: unknown, json: string): void {
		const result = encode(key, data, alg);
		expect(result.error).toBeNull();
		const { input, signature } = inspectToken(result.value, alg);
		expect(input.split(".")[1]).toBe(
			Buffer.from(json).toString("base64url")
		);
		const bytes = Buffer.from(signature, "base64url");
		if (alg === "HS256") {
			const expected = createHmac("sha256", secret)
				.update(input)
				.digest();
			expect(bytes.equals(expected)).toBe(true);
		} else {
			expect(verify("RSA-SHA256", Buffer.from(input), crt, bytes)).toBe(
				true
			);
		}
	}

	describe.each([
		{ form: "direct", wrapped: false },
		{ form: "wrapped", wrapped: true },
	])("$form", ({ wrapped }) => {
		function data(value: unknown): unknown {
			return wrapped ? { payload: value } : value;
		}

		it.each([
			{ name: "function", value: () => 1 },
			{ name: "symbol", value: Symbol("payload") },
			{
				name: "undefined from toJSON",
				value: { toJSON: vi.fn(() => undefined) },
			},
		])("rejects $name without signing", ({ value }) => {
			const spy =
				alg === "HS256"
					? vi.spyOn(Hmac.prototype, "digest")
					: vi.spyOn(Sign.prototype, "sign");
			try {
				expect(encode(key, data("control"), alg).error).toBeNull();
				expect(spy).toHaveBeenCalledOnce();
				spy.mockClear();
				const result = encode(key, data(value), alg);
				expectRejected(result, serializationError);
				expect(spy).not.toHaveBeenCalled();
				if (typeof value === "object") {
					expect(value.toJSON).toHaveBeenCalledOnce();
				}
			} finally {
				spy.mockRestore();
			}
		});

		const shared = { id: 1 };
		it.each([
			{ name: "string", value: "hello", json: '"hello"' },
			{ name: "empty string", value: "", json: '""' },
			{ name: "boolean", value: false, json: "false" },
			{ name: "number", value: 0, json: "0" },
			{ name: "non-finite number", value: Number.NaN, json: "null" },
			{
				name: "array",
				value: [undefined, Infinity, Symbol("item"), () => 1],
				json: "[null,null,null,null]",
			},
			{
				name: "nested omissions",
				value: {
					a: { b: 1, c: undefined, d: () => 1, e: Symbol("field") },
				},
				json: '{"a":{"b":1}}',
			},
			{
				name: "repeated reference",
				value: [shared, shared],
				json: '[{"id":1},{"id":1}]',
			},
		])("signs the exact JSON for $name", ({ value, json }) => {
			expectSigned(data(value), json);
		});

		it("uses the result of one successful toJSON call", () => {
			const toJSON = vi.fn(() => null);
			expectSigned(data({ toJSON }), "null");
			expect(toJSON).toHaveBeenCalledOnce();
		});

		const cycle: Record<string, unknown> = {};
		cycle.self = cycle;
		it.each([
			{ name: "cycle", value: cycle },
			{ name: "BigInt", value: 1n },
		])("preserves native TypeError for $name", ({ value }) => {
			expect(() => JSON.stringify(value)).toThrow(TypeError);
			expect(() => encode(key, data(value), alg)).toThrow(TypeError);
		});

		it.each([
			{ name: "getter", failure: new Error("getter failed") },
			{ name: "toJSON", failure: new TypeError("hook failed") },
		])(
			"propagates the original $name exception once",
			({ name, failure }) => {
				const hook = vi.fn(() => {
					throw failure;
				});
				const withGetter = {
					get field() {
						return hook();
					},
				};
				const value = name === "getter" ? withGetter : { toJSON: hook };
				expect(() => encode(key, data(value), alg)).toThrow(
					expect.toSatisfy((error) => error === failure)
				);
				expect(hook).toHaveBeenCalledOnce();
			}
		);
	});

	it("keeps null payload properties and unwraps only once", () => {
		expectSigned({ payload: null }, '{"payload":null}');
		expectSigned({ payload: { payload: false } }, '{"payload":false}');
	});
});

describe("payload serialization precedence", () => {
	it("preserves missing and empty payload errors", () => {
		for (const value of [undefined, null]) {
			expectRejected(
				encode(secret, value),
				"The key and payload are mandatory!"
			);
		}
		expectRejected(
			encode(secret, { payload: {} }),
			"The payload is an empty object!"
		);
	});

	it("checks inputs, algorithm, key family and header before serialization", () => {
		const toJSON = vi.fn(() => undefined);
		const value = { toJSON };
		expectRejected(encode("", value), "The key and payload are mandatory!");
		expectRejected(
			encode(secret, value, "none"),
			"The algorithm is not supported!"
		);
		expectRejected(
			encode(secret, value, "RS256"),
			"Algorithm/key mismatch: asymmetric algorithm requires a PEM-encoded key, not a plain secret."
		);
		expectRejected(
			encode(secret, { header: { b64: true }, payload: value }),
			unsupportedHeader
		);
		expect(toJSON).not.toHaveBeenCalled();
	});

	it("checks the serialization result before parsing PEM", () => {
		const toJSON = vi.fn(() => undefined);
		expectRejected(
			encode(malformedPem, { toJSON }, "RS256"),
			serializationError
		);
		expect(toJSON).toHaveBeenCalledOnce();
	});

	it("reaches PEM parsing after successful serialization", () => {
		const toJSON = vi.fn(() => "control");
		expectRejected(
			encode(malformedPem, { toJSON }, "RS256"),
			"Invalid PEM key!"
		);
		expect(toJSON).toHaveBeenCalledOnce();
	});
});

// The tests below fail when a security check in src/index.ts is weakened.
// They sign tokens with node:crypto, so encode cannot hide a decode fault.
function signHmac(
	key: string | Buffer,
	alg: string,
	header = JSON.stringify({ typ: "JWT", alg }),
	claims: unknown = payload
): string {
	const input = [header, JSON.stringify(claims)]
		.map((part) => Buffer.from(part).toString("base64url"))
		.join(".");
	const signature = createHmac(`sha${alg.slice(2)}`, key)
		.update(input)
		.digest("base64url");
	return `${input}.${signature}`;
}

// Checks only the error: a failed signature may still return claims.
function expectInvalidKey({ error }: { error: JWTError | null }): void {
	expect(error).toBeInstanceOf(JWTError);
	expect(error?.message).toBe("Invalid key!");
}

function flipBit(signature: string, index: number, bit: number): string {
	const bytes = Buffer.from(signature, "base64url");
	bytes.writeUInt8(bytes.readUInt8(index) ^ bit, index);
	return bytes.toString("base64url");
}

const alteredSignatures: {
	change: string;
	alter: (signature: string) => string;
}[] = [
	{ change: "that is empty", alter: () => "" },
	{ change: "without its last character", alter: (s) => s.slice(0, -1) },
	{ change: "with a character added", alter: (s) => `${s}A` },
	{ change: "with padding added", alter: (s) => `${s}=` },
	{ change: "with a line break added", alter: (s) => `${s}\n` },
	{ change: "with its first bit changed", alter: (s) => flipBit(s, 0, 0x80) },
	{
		change: "with its last bit changed",
		alter: (s) => flipBit(s, Buffer.byteLength(s, "base64url") - 1, 1),
	},
	{
		change: "starting with a multi-byte character",
		alter: (s) => `é${s.slice(1)}`,
	},
];

const hmacKeyCases = hmacAlgorithms.flatMap((alg) =>
	keyForms(["secret", secret]).flatMap(({ form, key }) => [
		{ alg, form, key, list: "no allowlist", options: undefined },
		{ alg, form, key, list: "allowlist", options: { algorithms: [alg] } },
	])
);

describe.each(hmacKeyCases)(
	"altered $alg signature / $form key / $list",
	({ alg, key, options }) => {
		const token = signHmac(key, alg);
		const start = token.lastIndexOf(".") + 1;

		it("control: accepts the exact signature", () => {
			expect(decode(key, token, options)).toMatchObject({
				error: null,
				value: payload,
			});
		});

		it.each(alteredSignatures)(
			"rejects a signature $change",
			({ alter }) => {
				const altered =
					token.slice(0, start) + alter(token.slice(start));
				expectInvalidKey(decode(key, altered, options));
			}
		);
	}
);

describe("constant-time HMAC comparison", () => {
	it.each([
		{ kind: "valid", signer: secret, message: undefined },
		{ kind: "wrong", signer: "another secret", message: "Invalid key!" },
	])("uses timingSafeEqual for a $kind signature", ({ signer, message }) => {
		const spy = vi.spyOn(crypto, "timingSafeEqual");
		syncBuiltinESMExports();
		try {
			const { error } = decode(secret, signHmac(signer, "HS256"));
			expect(error?.message).toBe(message);
			expect(spy).toHaveBeenCalled();
		} finally {
			spy.mockRestore();
			syncBuiltinESMExports();
		}
	});
});

describe("unusable headers on correctly signed tokens", () => {
	it("control: accepts a header with only alg", () => {
		const token = signHmac(secret, "HS256", '{"alg":"HS256"}');
		expect(decode(secret, token).error).toBeNull();
	});

	it.each([
		{ kind: "text that is not JSON", header: "not JSON" },
		{ kind: "JSON null", header: "null" },
		{ kind: "no alg", header: '{"typ":"JWT"}' },
	])("rejects $kind", ({ header }) => {
		expectRejected(
			decode(secret, signHmac(secret, "HS256", header)),
			"The algorithm is not supported!"
		);
	});
});

describe("unsigned alg: none token", () => {
	it("rejects an empty signature", () => {
		const signed = signHmac(secret, "HS256", '{"typ":"JWT","alg":"none"}');
		const unsigned = signed.slice(0, signed.lastIndexOf(".") + 1);
		expectRejected(
			decode(secret, unsigned),
			"The algorithm is not supported!"
		);
	});
});

describe("allowlist contents for an HS256 token", () => {
	const token = signHmac(secret, "HS256");

	it.each([
		{ list: "HS256 first", algorithms: ["HS256", "HS512"] },
		{ list: "HS256 last", algorithms: ["HS512", "HS256"] },
	])("control: accepts $list", ({ algorithms }) => {
		expect(decode(secret, token, { algorithms }).error).toBeNull();
	});

	it.each([
		{ list: "an empty list", algorithms: [] },
		{ list: "only HS512", algorithms: ["HS512"] },
		{ list: "HS384 and HS512", algorithms: ["HS384", "HS512"] },
	])("rejects $list", ({ algorithms }) => {
		expectRejected(
			decode(secret, token, { algorithms }),
			"The algorithm is not in the allowlist."
		);
	});
});

describe("UTF-8 claims and headers", () => {
	// The note encodes to "-" and "_", which standard base64 does not use.
	const claims = { name: "José", city: "東京", note: "🔐 >>>???" };
	const header = { kid: "clé", typ: "JWT", alg: "HS256" };
	const token = signHmac(secret, "HS256", JSON.stringify(header), claims);

	it("encode matches an independently signed token", () => {
		expect(
			encode(secret, { payload: claims, header: { kid: "clé" } })
		).toEqual({ error: null, value: token });
	});

	it("decode reads an independently signed token", () => {
		expect(decode(secret, token)).toEqual({
			error: null,
			value: claims,
			header,
		});
	});
});

const longSecretStart = "s".repeat(199);

describe.each(
	hmacAlgorithms.flatMap((alg) => keyForms([alg, `${longSecretStart}a`]))
)("$name with a 200-byte $form secret", ({ name: alg, key }) => {
	it("control: accepts the same secret", () => {
		expect(decode(key, signHmac(key, alg)).error).toBeNull();
	});

	it("rejects a secret that differs only in the last byte", () => {
		expectInvalidKey(decode(key, signHmac(`${longSecretStart}b`, alg)));
	});
});

describe.each(
	keyForms(["certificate", `${"A line of text\n".repeat(80)}${crt}`])
)("PEM $name after 80 lines of text / $form", ({ key }) => {
	it("control: verifies RS256", () => {
		expect(decode(key, rsaToken, rsaOnly)).toMatchObject({
			error: null,
			value: payload,
		});
	});

	it("rejects an HS256 token signed with the certificate", () => {
		expectRejected(
			decode(key, signHmac(key, "HS256")),
			"Algorithm/key mismatch: refusing to verify an HMAC signature with an asymmetric key."
		);
	});
});

function signPayloadText(alg: string, text: string): string {
	const input = [JSON.stringify({ typ: "JWT", alg }), text]
		.map((part) => Buffer.from(part).toString("base64url"))
		.join(".");
	const signature =
		alg === "RS256"
			? sign("RSA-SHA256", Buffer.from(input), pem)
			: createHmac(`sha${alg.slice(2)}`, secret)
					.update(input)
					.digest();
	return `${input}.${signature.toString("base64url")}`;
}

describe.each([...hmacAlgorithms, "RS256"])("%s payload text", (alg) => {
	const key = alg === "RS256" ? crt : secret;

	it.each([
		{ kind: "plain text", text: "plain text" },
		{ kind: "an empty payload", text: "" },
		{ kind: "cut-off JSON", text: '{"sub":"user-1' },
		{ kind: "a nested JWT", text: signPayloadText("HS256", "{}") },
	])("rejects $kind with a valid signature", ({ text }) => {
		expectRejected(
			decode(key, signPayloadText(alg, text)),
			"The payload is not valid JSON!"
		);
	});

	it.each(["null", "false", "0", '""', "[]", '{"sub":"user-1"}'])(
		"control: accepts JSON %s",
		(text) => {
			expect(decode(key, signPayloadText(alg, text))).toEqual({
				error: null,
				value: JSON.parse(text),
				header: { typ: "JWT", alg },
			});
		}
	);

	it("checks the signature before the payload", () => {
		const [header, body] = signPayloadText(alg, "plain text").split(".");
		const [, , signature] = signPayloadText(alg, "other text").split(".");
		const result = decode(key, `${header}.${body}.${signature}`);
		expectInvalidKey(result);
		expect(result.value).toBeNull();
		expect(result.header).toEqual({ typ: "JWT", alg });
	});
});

it("reports an unusable PEM key before a payload that is not JSON", () => {
	expectRejected(
		decode(malformedPem, signPayloadText("RS256", "plain text")),
		"Invalid PEM key!"
	);
});

class PrivateFields {
	readonly #subject = "user-1";

	get subject(): string {
		return this.#subject;
	}
}

class PrivateFieldsWithToJSON extends PrivateFields {
	toJSON(): unknown {
		return { sub: this.subject };
	}
}

// The method is inherited, so the object has no keys of its own.
function inheritsToJSON(toJSON: unknown): unknown {
	return Object.create({ toJSON });
}

describe.each([
	{ form: "direct", wrap: (data: unknown) => data },
	{ form: "wrapped", wrap: (data: unknown) => ({ payload: data }) },
])("$form payload without keys", ({ wrap }) => {
	it.each([
		{
			kind: "a class with private fields and toJSON",
			data: new PrivateFieldsWithToJSON(),
			json: '{"sub":"user-1"}',
		},
		{
			kind: "a Date",
			data: new Date(0),
			json: '"1970-01-01T00:00:00.000Z"',
		},
		{
			kind: "a URL",
			data: new URL("https://example.com/"),
			json: '"https://example.com/"',
		},
		{
			kind: "toJSON returning an empty object",
			data: inheritsToJSON(() => ({})),
			json: "{}",
		},
		{
			kind: "toJSON returning null",
			data: inheritsToJSON(() => null),
			json: "null",
		},
	])("signs $kind", ({ data, json }) => {
		expect(encode(secret, wrap(data))).toEqual({
			error: null,
			value: signPayloadText("HS256", json),
		});
	});

	it("reports toJSON returning undefined as not serializable", () => {
		expectRejected(
			encode(secret, wrap(inheritsToJSON(() => undefined))),
			serializationError
		);
	});

	it("passes on an error thrown by toJSON", () => {
		const data = inheritsToJSON(() => {
			throw new Error("toJSON failed");
		});
		expect(() => encode(secret, wrap(data))).toThrow("toJSON failed");
	});

	it.each([
		{ kind: "a plain object", data: {} },
		{ kind: "a Map", data: new Map([["sub", "user-1"]]) },
		{ kind: "a class without toJSON", data: new PrivateFields() },
		{ kind: "a toJSON that is not a function", data: inheritsToJSON("x") },
	])("control: refuses $kind as empty", ({ data }) => {
		expectRejected(
			encode(secret, wrap(data)),
			"The payload is an empty object!"
		);
	});
});

it("reads toJSON only once for a payload with keys", () => {
	const read = vi.fn(() => undefined);
	const data = Object.defineProperty({ sub: "user-1" }, "toJSON", {
		get: read,
	});
	expect(encode(secret, data).error).toBeNull();
	expect(read).toHaveBeenCalledOnce();
});

it("calls toJSON only once for a payload without keys", () => {
	const toJSON = vi.fn(() => "text");
	expect(encode(secret, inheritsToJSON(toJSON)).error).toBeNull();
	expect(toJSON).toHaveBeenCalledOnce();
});

it("signs {} for a payload whose only value is undefined", () => {
	expect(encode(secret, { a: undefined })).toEqual({
		error: null,
		value: signPayloadText("HS256", "{}"),
	});
});

const parsedClaims = { sub: "parsed payload" };
const parsedPayload = JSON.stringify(parsedClaims);
const threePartsError = "The JWT should consist of three parts!";

function decodeAndRecordParsing(...args: Parameters<typeof decode>): {
	result: ReturnType<typeof decode>;
	parsed: string[];
} {
	const parse = vi.spyOn(JSON, "parse");
	try {
		const result = decode(...args);
		return { result, parsed: parse.mock.calls.map(([text]) => text) };
	} finally {
		parse.mockRestore();
	}
}

describe("payload parsing", () => {
	it.each([
		{
			name: "a header that is not an object",
			header: [],
			key: secret,
			message: "The algorithm is not supported!",
		},
		{
			name: "an unsupported algorithm",
			header: { alg: "none" },
			key: secret,
			message: "The algorithm is not supported!",
		},
		{
			name: "an algorithm outside the allowlist",
			header: { alg: "HS256" },
			key: secret,
			options: rsaOnly,
			message: "The algorithm is not in the allowlist.",
		},
		{
			name: "an HMAC algorithm with an asymmetric key",
			header: { alg: "HS256" },
			key: crt,
			message:
				"Algorithm/key mismatch: refusing to verify an HMAC signature with an asymmetric key.",
		},
		{
			name: "an asymmetric algorithm with a plain secret",
			header: { alg: "RS256" },
			key: secret,
			message:
				"Algorithm/key mismatch: refusing to verify an asymmetric signature with a plain secret.",
		},
		{
			name: "an unsupported header",
			header: { alg: "HS256", crit: ["ext"] },
			key: secret,
			message: unsupportedHeader,
		},
		{
			name: "an invalid PEM key",
			header: { alg: "RS256" },
			key: malformedPem,
			message: "Invalid PEM key!",
		},
	])("does not happen for $name", ({ header, key, options, message }) => {
		const { result, parsed } = decodeAndRecordParsing(
			key,
			signHmac(secret, "HS256", JSON.stringify(header), parsedClaims),
			options
		);
		expectRejected(result, message);
		expect(parsed).not.toContain(parsedPayload);
	});

	it("happens for a valid token", () => {
		const { result, parsed } = decodeAndRecordParsing(
			secret,
			signPayloadText("HS256", parsedPayload)
		);
		expect(result.error).toBeNull();
		expect(result.value).toEqual(parsedClaims);
		expect(parsed).toContain(parsedPayload);
	});
});

describe("token splitting", () => {
	it.each([".x", ".", "....."])("refuses a valid token plus %j", (extra) => {
		const token = signPayloadText("HS256", parsedPayload);
		expect(decode(secret, token).error).toBeNull();
		expectRejected(decode(secret, token + extra), threePartsError);
	});

	it("stops after four parts", () => {
		const token = ".".repeat(1000);
		const split = vi.spyOn(String.prototype, "split");
		try {
			const result = decode(secret, token);
			const parts = split.mock.results
				.filter(
					(_, call) => String(split.mock.contexts[call]) === token
				)
				.map(({ value }) => value.length);
			expectRejected(result, threePartsError);
			expect(parts).toEqual([4]);
		} finally {
			split.mockRestore();
		}
	});
});

const extraKeyError = "Only a header is allowed beside the payload key!";
const ownClaims = { sub: "user-1", role: "user" };
const outsideClaims = { sub: "other", role: "changed" };

class PayloadBackedByPublicField {
	readonly _payload = ownClaims;

	get payload(): unknown {
		return this._payload;
	}
}

class PayloadBackedByPrivateField {
	readonly #payload = ownClaims;

	get payload(): unknown {
		return this.#payload;
	}
}

describe("keys beside payload", () => {
	it.each([
		{
			name: "claims merged with an outside payload and header",
			data: {
				payload: outsideClaims,
				header: { kid: "other-key" },
				...ownClaims,
			},
		},
		{
			name: "claims beside a text payload",
			data: { ...ownClaims, payload: "data" },
		},
		{
			name: "claims beside a falsy payload",
			data: { ...ownClaims, payload: 0 },
		},
		{
			name: "claims on an object that inherits payload",
			data: Object.assign(
				Object.create({ payload: outsideClaims }),
				ownClaims
			),
		},
		{
			name: "an algorithm option",
			data: { payload: ownClaims, algorithm: "HS512" },
		},
		{
			name: "a key named like an Object.prototype member",
			data: { payload: ownClaims, constructor: 1 },
		},
		{
			name: "a misspelled header set to null",
			data: { payload: ownClaims, Header: null },
		},
		{
			name: "a key set to undefined",
			data: { payload: ownClaims, exp: undefined },
		},
		{
			name: "a toJSON method",
			data: { payload: ownClaims, toJSON: () => ownClaims },
		},
		{
			name: "a public field behind a payload getter",
			data: new PayloadBackedByPublicField(),
		},
	])("refuses $name", ({ data }) => {
		expectRejected(encode(secret, data), extraKeyError);
	});

	it("refuses an extra key before calling any toJSON", () => {
		const toJSON = vi.fn(() => ownClaims);
		const data = { payload: { toJSON }, header: { toJSON }, extra: 1 };
		expectRejected(encode(secret, data), extraKeyError);
		expect(toJSON).not.toHaveBeenCalled();
	});

	it.each([
		{
			name: "an unsupported header",
			key: secret,
			alg: "HS256",
			header: { crit: ["ext"] },
		},
		{ name: "an invalid PEM key", key: malformedPem, alg: "RS256" },
	])("reports an extra key before $name", ({ key, alg, header }) => {
		const data = { payload: ownClaims, header, extra: 1 };
		expectRejected(encode(key, data, alg), extraKeyError);
	});

	it.each([
		{ name: "payload alone", data: { payload: ownClaims } },
		{
			name: "an undefined header",
			data: { payload: ownClaims, header: undefined },
		},
		{
			name: "a payload getter over a private field",
			data: new PayloadBackedByPrivateField(),
		},
		{
			name: "a symbol key",
			data: { payload: ownClaims, [Symbol("extra")]: 1 },
		},
		{
			name: "an inherited key",
			data: Object.assign(Object.create({ extra: 1 }), {
				payload: ownClaims,
			}),
		},
		{
			name: "a non-enumerable key",
			data: Object.defineProperty({ payload: ownClaims }, "extra", {
				value: 1,
			}),
		},
	])("control: signs the payload with $name", ({ data }) => {
		expect(encode(secret, data)).toEqual({
			error: null,
			value: signHmac(secret, "HS256", undefined, ownClaims),
		});
	});

	it.each([null, undefined])(
		"control: signs every claim beside a payload of %s",
		(value) => {
			const claims = { ...ownClaims, payload: value };
			expect(encode(secret, claims)).toEqual({
				error: null,
				value: signHmac(secret, "HS256", undefined, claims),
			});
		}
	);

	it.each([
		{
			name: "an empty key",
			key: "",
			message: "The key and payload are mandatory!",
		},
		{
			name: "an empty payload",
			key: secret,
			claims: {},
			message: "The payload is an empty object!",
		},
		{
			name: "an unsupported algorithm",
			key: secret,
			alg: "none",
			message: "The algorithm is not supported!",
		},
		{
			name: "an HMAC algorithm with an asymmetric key",
			key: pem,
			message:
				"Algorithm/key mismatch: HMAC algorithm requires a plain secret, not an asymmetric key.",
		},
		{
			name: "an asymmetric algorithm with a plain secret",
			key: secret,
			alg: "RS256",
			message:
				"Algorithm/key mismatch: asymmetric algorithm requires a PEM-encoded key, not a plain secret.",
		},
	])(
		"control: reports $name before an extra key",
		({ key, claims = ownClaims, alg, message }) => {
			const data = { payload: claims, extra: 1 };
			expectRejected(encode(key, data, alg), message);
		}
	);
});

const missingPayloadError = "The key and payload are mandatory!";
const headerError = "The header must be a plain object!";
const kidHeader = { kid: "key-1" };

class PublicKeyId {
	readonly kid = "key-1";
}

class PrivateKeyId {
	readonly #kid = "key-1";

	get kid(): string {
		return this.#kid;
	}
}

class MissingPayloadField extends PrivateFieldsWithToJSON {
	readonly payload = undefined;
}

class NullPayloadWithHeader extends PrivateFieldsWithToJSON {
	readonly payload = null;
	readonly header = kidHeader;
}

class MissingPayloadGetter extends PrivateFieldsWithToJSON {
	get payload(): unknown {
		return undefined;
	}
}

class WrapperWithGetters {
	readonly #header: unknown;

	constructor(header: unknown) {
		this.#header = header;
	}

	get payload(): unknown {
		return ownClaims;
	}

	get header(): unknown {
		return this.#header;
	}
}

function expectSignedAs(data: unknown, claims: unknown, header = {}): void {
	const signedHeader = { ...header, typ: "JWT", alg: "HS256" };
	expect(encode(secret, data)).toEqual({
		error: null,
		value: signHmac(secret, "HS256", JSON.stringify(signedHeader), claims),
	});
}

describe("missing wrapper payload", () => {
	it.each([
		{ name: "undefined alone", data: { payload: undefined } },
		{
			name: "undefined beside an undefined header",
			data: { payload: undefined, header: undefined },
		},
		{
			name: "undefined beside a header",
			data: { payload: undefined, header: kidHeader },
		},
		{
			name: "undefined beside a text header",
			data: { payload: undefined, header: "key-1" },
		},
		{
			name: "null beside a header",
			data: { payload: null, header: kidHeader },
		},
		{
			name: "null beside an empty header",
			data: { payload: null, header: {} },
		},
		{
			name: "null beside a text header",
			data: { payload: null, header: "key-1" },
		},
		{
			name: "an undefined field on a class with toJSON",
			data: new MissingPayloadField(),
		},
		{
			name: "an undefined getter on a class with toJSON",
			data: new MissingPayloadGetter(),
		},
		{
			name: "null beside a header on a class with toJSON",
			data: new NullPayloadWithHeader(),
		},
		{
			name: "an inherited undefined",
			data: Object.create({ payload: undefined }),
		},
	])("refuses $name", ({ data }) => {
		expectRejected(encode(secret, data), missingPayloadError);
	});

	it.each([
		new MissingPayloadField(),
		new MissingPayloadGetter(),
		new NullPayloadWithHeader(),
	])(
		"control: signs what toJSON returns for { payload: instance } %#",
		(instance) => {
			expectSignedAs({ payload: instance }, { sub: "user-1" });
		}
	);

	it.each([
		{ payload: null },
		{ payload: null, header: undefined },
		{ payload: null, header: null },
		{ payload: null, header: "" },
		{ payload: null, header: 0 },
		{ payload: null, header: false },
		{ ...ownClaims, payload: null, header: kidHeader },
		{ ...ownClaims, payload: undefined, header: kidHeader },
		{ ...ownClaims, payload: undefined, header: "key-1" },
	])("control: signs every claim in %j", (claims) => {
		expectSignedAs(claims, claims);
	});
});

it("doesn't read the header of a claims object with a null payload", () => {
	const header = vi.fn(() => kidHeader);
	const data = Object.create({}, { header: { get: header } });
	const claims = { ...ownClaims, payload: null };
	expectSignedAs(Object.assign(data, claims), claims);
	expect(header).not.toHaveBeenCalled();
});

describe("custom header kinds", () => {
	it.each([
		{ name: "text", header: "key-1" },
		{ name: "a number", header: 1 },
		{ name: "true", header: true },
		{ name: "an array", header: ["key-1"] },
		{ name: "an empty Map", header: new Map() },
		{ name: "a Map with entries", header: new Map([["kid", "key-1"]]) },
		{ name: "a Date", header: new Date(0) },
		{ name: "a function", header: () => kidHeader },
		{ name: "a class with private fields", header: new PrivateKeyId() },
		{ name: "inherited fields only", header: Object.create(kidHeader) },
		{
			name: "a class with only a symbol field",
			header: Object.assign(new PrivateKeyId(), { [Symbol("id")]: 1 }),
		},
		{
			name: "a class with only a non-enumerable field",
			header: Object.defineProperty(new PrivateKeyId(), "id", {
				value: 1,
			}),
		},
	])("refuses $name", ({ header }) => {
		expectRejected(
			encode(secret, { payload: ownClaims, header }),
			headerError
		);
	});

	it.each([
		{ name: "a class with a public field", header: new PublicKeyId() },
		{
			name: "a null prototype",
			header: Object.assign(Object.create(null), kidHeader),
		},
		{
			name: "another realm",
			header: runInNewContext('({ kid: "key-1" })'),
		},
		{
			name: "a custom toStringTag",
			header: { ...kidHeader, [Symbol.toStringTag]: "KeyId" },
		},
	])("control: signs a header with $name", ({ header }) => {
		expectSignedAs({ payload: ownClaims, header }, ownClaims, kidHeader);
	});

	it.each([
		{ name: "{}", header: {} },
		{
			name: "an empty object without a prototype",
			header: Object.create(null),
		},
		{
			name: "an empty object from another realm",
			header: runInNewContext("({})"),
		},
		{ name: "null", header: null },
		{ name: "empty text", header: "" },
		{ name: "0", header: 0 },
		{ name: "NaN", header: Number.NaN },
		{ name: "false", header: false },
	])("control: adds nothing for $name", ({ header }) => {
		expectSignedAs({ payload: ownClaims, header }, ownClaims);
	});
});

it("control: signs a header from a class getter", () => {
	expectSignedAs(new WrapperWithGetters(kidHeader), ownClaims, kidHeader);
});

it("refuses a text header from a class getter", () => {
	const data = new WrapperWithGetters("key-1");
	expectRejected(encode(secret, data), headerError);
});

it("control: throws the error from a header getter", () => {
	const failure = new Error("header failed");
	const data = {
		payload: ownClaims,
		get header(): unknown {
			throw failure;
		},
	};
	expect(() => encode(secret, data)).toThrow(failure);
});

it("control: leaves the caller's header unchanged", () => {
	const header = { kid: "key-1" };
	expect(encode(secret, { payload: ownClaims, header }).error).toBeNull();
	expect(header).toEqual({ kid: "key-1" });
});

describe("custom header order", () => {
	it.each([
		{ name: "an empty key", key: "", message: missingPayloadError },
		{
			name: "an empty payload",
			key: secret,
			data: { payload: {} },
			message: "The payload is an empty object!",
		},
		{
			name: "an unsupported algorithm",
			key: secret,
			alg: "none",
			message: "The algorithm is not supported!",
		},
		{
			name: "an HMAC algorithm with an asymmetric key",
			key: pem,
			message:
				"Algorithm/key mismatch: HMAC algorithm requires a plain secret, not an asymmetric key.",
		},
		{
			name: "an asymmetric algorithm with a plain secret",
			key: secret,
			alg: "RS256",
			message:
				"Algorithm/key mismatch: asymmetric algorithm requires a PEM-encoded key, not a plain secret.",
		},
		{
			name: "an extra key",
			key: secret,
			data: { payload: ownClaims, extra: 1 },
			message: extraKeyError,
		},
	])(
		"reports $name before the header",
		({ key, data = { payload: ownClaims }, alg, message }) => {
			const kid = vi.fn(() => "key-1");
			const unread = Object.defineProperty({}, "kid", {
				enumerable: true,
				get: kid,
			});
			for (const header of ["key-1", unread]) {
				expectRejected(encode(key, { ...data, header }, alg), message);
			}
			expect(kid).not.toHaveBeenCalled();
		}
	);

	it("reports the header before an invalid PEM key", () => {
		const data = { payload: ownClaims, header: "key-1" };
		expectRejected(encode(malformedPem, data, "RS256"), headerError);
	});

	it("reports the header before calling the payload's toJSON", () => {
		const toJSON = vi.fn(() => ownClaims);
		const data = { payload: { toJSON }, header: "key-1" };
		expectRejected(encode(secret, data), headerError);
		expect(toJSON).not.toHaveBeenCalled();
	});
});

describe("changing wrapper getters", () => {
	function changingWrapper(
		payloads: unknown[],
		headers: unknown[]
	): { data: unknown; reads: string[] } {
		const reads: string[] = [];
		const data = {
			get payload(): unknown {
				reads.push("payload");
				return payloads.shift();
			},
			get header(): unknown {
				reads.push("header");
				return headers.shift();
			},
		};
		return { data, reads };
	}

	it("signs the first values and reads each once", () => {
		const { data, reads } = changingWrapper(
			[ownClaims, outsideClaims, outsideClaims],
			[kidHeader, "key-2", { kid: "key-2" }]
		);
		expectSignedAs(data, ownClaims, kidHeader);
		expect(reads).toEqual(["payload", "header"]);
	});

	it("refuses a payload that is undefined at first", () => {
		const { data, reads } = changingWrapper(
			[undefined, ownClaims, ownClaims],
			[kidHeader, kidHeader, kidHeader]
		);
		expectRejected(encode(secret, data), missingPayloadError);
		expect(reads).toEqual(["payload", "header"]);
	});

	it("refuses a header that is text at first", () => {
		const { data, reads } = changingWrapper(
			[ownClaims, ownClaims, ownClaims],
			["key-1", kidHeader, kidHeader]
		);
		expectRejected(encode(secret, data), headerError);
		expect(reads).toEqual(["payload", "header"]);
	});
});

const hs512Token = signHmac(secret, "HS512");
const optionsError = "The options must be a plain object!";
const optionNameError = "Use the algorithms option, not algorithm!";
const algorithmsError = "The algorithms option must be an array!";
const allowlistError = "The algorithm is not in the allowlist.";

class PrivateAlgorithms {
	readonly #algorithms: string[];

	constructor(algorithms: string[]) {
		this.#algorithms = algorithms;
	}

	get algorithms(): string[] {
		return this.#algorithms;
	}
}

class PrivateList {
	readonly #names = ["HS256"];

	get names(): string[] {
		return this.#names;
	}
}

class IssuerOptions {
	readonly issuer = "me";
}

// Untyped callers can pass anything as the options.
function decodeWithOptions(
	options: unknown,
	key: string = secret,
	token: string = hs512Token
): ReturnType<typeof decode> {
	return decode(key, token, options as DecodeOptions);
}

describe("unusable decode options", () => {
	it.each([
		{ name: "null", options: null },
		{ name: "text", options: "HS512" },
		{ name: "empty text", options: "" },
		{ name: "a list", options: ["HS512"] },
		{ name: "an empty list", options: [] },
		{ name: "0", options: 0 },
		{ name: "an index", options: 1 },
		{ name: "false", options: false },
		{ name: "true", options: true },
		{ name: "a function", options: () => ({ algorithms: ["HS512"] }) },
		{
			name: "a function with algorithms",
			options: Object.assign(() => null, { algorithms: ["HS512"] }),
		},
		{
			name: "a list with algorithms",
			options: Object.assign([], { algorithms: ["HS512"] }),
		},
		{
			name: "only an inherited algorithm",
			options: Object.create({ algorithm: "HS512" }),
		},
		{ name: "a Set", options: new Set(["HS512"]) },
		{ name: "a Map", options: new Map([["algorithms", ["HS512"]]]) },
		{ name: "a Date", options: new Date(0) },
		{ name: "a promise", options: Promise.resolve({}) },
		{ name: "a class with private fields", options: new PrivateList() },
	])("refuses $name as the options", ({ options }) => {
		expectRejected(decodeWithOptions(options), optionsError);
	});

	it.each([
		{ algorithm: "HS512" },
		{ algorithm: ["HS512"] },
		{ algorithm: null },
		{ algorithm: "" },
		{ algorithm: false },
		{ algorithms: undefined, algorithm: "HS512" },
	])("refuses the misspelled option in %j", (options) => {
		expectRejected(decodeWithOptions(options), optionNameError);
	});

	it.each([
		{ name: "null", algorithms: null },
		{ name: "empty text", algorithms: "" },
		{ name: "false", algorithms: false },
		{ name: "true", algorithms: true },
		{ name: "0", algorithms: 0 },
		{ name: "NaN", algorithms: Number.NaN },
		{ name: "1", algorithms: 1 },
		{ name: "an object", algorithms: {} },
		{ name: "a Set", algorithms: new Set(["HS512"]) },
		{
			name: "an object with includes",
			algorithms: { includes: () => true },
		},
		{ name: "a String object", algorithms: Object("HS512") },
		{ name: "a function", algorithms: () => ["HS512"] },
	])("refuses $name as algorithms", ({ algorithms }) => {
		expectRejected(decodeWithOptions({ algorithms }), algorithmsError);
	});

	it("refuses an inherited misspelled option beside another field", () => {
		const inherited = Object.create({ algorithm: "HS512" });
		const options = Object.assign(inherited, { issuer: "me" });
		expectRejected(decodeWithOptions(options), optionNameError);
	});

	it("reports unusable algorithms before a misspelled option", () => {
		const options = { algorithms: null, algorithm: "HS512" };
		expectRejected(decodeWithOptions(options), algorithmsError);
	});
});

describe("usable decode options", () => {
	it("control: accepts a token without options", () => {
		expect(decode(secret, hs512Token).error).toBeNull();
	});

	it.each([
		{ name: "undefined", options: undefined },
		{ name: "{}", options: {} },
		{ name: "undefined algorithms", options: { algorithms: undefined } },
		{ name: "undefined algorithm", options: { algorithm: undefined } },
		{ name: "only another name", options: { issuer: "me" } },
		{ name: "a class with another field", options: new IssuerOptions() },
		{ name: "another case", options: { Algorithms: ["HS256"] } },
		{ name: "no prototype", options: Object.create(null) },
		{ name: "another realm", options: runInNewContext("({})") },
	])("control: applies no restriction for $name", ({ options }) => {
		const { error, value } = decodeWithOptions(options);
		expect(error).toBeNull();
		expect(value).toEqual(payload);
	});

	it.each([
		{ name: "a list", make: (name: string) => ({ algorithms: [name] }) },
		{
			name: "a list beside another name",
			make: (name: string) => ({ algorithms: [name], issuer: "me" }),
		},
		{
			name: "a list beside algorithm",
			make: (name: string) => ({
				algorithms: [name],
				algorithm: "HS512",
			}),
		},
		{ name: "text", make: (name: string) => ({ algorithms: name }) },
		{
			name: "text with two names",
			make: (name: string) => ({ algorithms: `HS384,${name}` }),
		},
		{
			name: "a list with null",
			make: (name: string) => ({ algorithms: [null, name] }),
		},
		{
			name: "a frozen list",
			make: (name: string) =>
				Object.freeze({ algorithms: Object.freeze([name]) }),
		},
		{
			name: "options without a prototype",
			make: (name: string) =>
				Object.assign(Object.create(null), { algorithms: [name] }),
		},
		{
			name: "an inherited list",
			make: (name: string) => Object.create({ algorithms: [name] }),
		},
		{
			name: "a class getter",
			make: (name: string) => new PrivateAlgorithms([name]),
		},
		{
			name: "a list from another realm",
			make: (name: string) =>
				runInNewContext("({ algorithms: [name] })", { name }),
		},
	])("control: $name still restricts", ({ make }) => {
		expect(decodeWithOptions(make("HS512")).error).toBeNull();
		expectRejected(decodeWithOptions(make("HS256")), allowlistError);
	});

	it.each([
		[[]],
		[["hs512"]],
		[["HS"]],
		[[""]],
		[["HS512x"]],
		[["HS512 "]],
		[[["HS512"]]],
	])("control: %j rejects an HS512 token", (algorithms) => {
		expectRejected(decodeWithOptions({ algorithms }), allowlistError);
	});

	it.each([
		{ first: ["HS256"], second: ["HS512"], message: allowlistError },
		{ first: undefined, second: ["HS512"], message: undefined },
		{ first: ["HS512"], second: [], message: undefined },
		{ first: null, second: ["HS512"], message: algorithmsError },
	])("reads algorithms only once: $first", ({ first, second, message }) => {
		const read = vi
			.fn<() => unknown>(() => second)
			.mockReturnValueOnce(first);
		const options = Object.defineProperty({}, "algorithms", { get: read });
		expect(decodeWithOptions(options).error?.message).toBe(message);
		expect(read).toHaveBeenCalledOnce();
	});
});

describe.each([
	{ kind: "null options", options: null, optionError: optionsError },
	{
		kind: "a misspelled option",
		options: { algorithm: "HS256" },
		optionError: optionNameError,
	},
	{
		kind: "null algorithms",
		options: { algorithms: null },
		optionError: algorithmsError,
	},
])("order of the error for $kind", ({ options, optionError }) => {
	it.each([
		{
			name: "an empty key",
			key: "",
			token: hs512Token,
			message: "The key and token are mandatory!",
		},
		{
			name: "a malformed token",
			key: secret,
			token: "only.two",
			message: threePartsError,
		},
		{
			name: "an unsupported algorithm",
			key: secret,
			token: tokenWithAlgorithm("none"),
			message: "The algorithm is not supported!",
		},
	])("control: comes after $name", ({ key, token, message }) => {
		expectRejected(decodeWithOptions(options, key, token), message);
	});

	it.each([
		{ name: "a key of another kind", key: crt, token: hs512Token },
		{
			name: "an unsupported header",
			key: secret,
			token: signHmac(secret, "HS256", '{"alg":"HS256","crit":["ext"]}'),
		},
		{ name: "an invalid PEM key", key: malformedPem, token: rsaToken },
		{
			name: "a bad signature",
			key: secret,
			token: signHmac("another secret", "HS256"),
		},
	])("comes before $name", ({ key, token }) => {
		expectRejected(decodeWithOptions(options, key, token), optionError);
	});
});

// Vitest doesn't check types. The type check fails if one of these breaks.
describe("types for strict TypeScript users", () => {
	it("accepts a readonly list of algorithms", () => {
		const algorithms = ["HS512"] as const;
		expect(decode(secret, hs512Token, { algorithms }).error).toBeNull();
	});

	it("control: refuses a number as the key", () => {
		// @ts-expect-error A key must be a string or a Buffer.
		const encoded = encode(42, payload);
		expectRejected(encoded, "The key and payload are mandatory!");
		// @ts-expect-error A key must be a string or a Buffer.
		const decoded = decode(42, hs512Token);
		expectRejected(decoded, "The key and token are mandatory!");
	});

	it("refuses a number as the key without Node's types", () => {
		const file = fileURLToPath(
			new URL("no-node-types.ts", import.meta.url)
		);
		const options: ts.CompilerOptions = {
			module: ts.ModuleKind.ESNext,
			moduleResolution: ts.ModuleResolutionKind.Bundler,
			noEmit: true,
			strict: true,
			target: ts.ScriptTarget.ES2022,
			types: [],
		};
		const host = ts.createCompilerHost(options);
		const { readFile } = host;
		host.readFile = (name) =>
			name === file
				? 'import { encode } from "../src/index";\nencode(42, {});\nencode("key", {});\n'
				: readFile(name);
		const program = ts.createProgram([file], options, host);
		const errors = program.getSemanticDiagnostics(
			program.getSourceFile(file)
		);
		expect(errors.map(({ code }) => code)).toEqual([2345]);
	});
});
