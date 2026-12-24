import assert from "node:assert/strict";
import {
	createHmac,
	generateKeyPairSync,
	randomBytes,
	sign,
	verify,
} from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import * as esm from "json-web-token";

assert.equal(process.versions.node.split(".")[0], process.argv[2]);
const require = createRequire(import.meta.url);
const cjs = require("json-web-token");
const root = realpathSync(".");
const dist = join(root, "node_modules/json-web-token/dist");
assert.equal(
	realpathSync(fileURLToPath(import.meta.url)),
	join(root, "packed-smoke.mjs")
);
assert.equal(
	realpathSync(fileURLToPath(import.meta.resolve("json-web-token"))),
	join(dist, "index.mjs")
);
assert.equal(
	realpathSync(require.resolve("json-web-token")),
	join(dist, "index.cjs")
);

// A plain Buffer in the key type could let TypeScript accept any key.
const keyType =
	"type NodeBuffer = [0] extends [1 & Buffer] ? never : Buffer; type Key = string | NodeBuffer;";
for (const file of ["index.d.mts", "index.d.cts"]) {
	const types = readFileSync(join(dist, file), "utf8").replace(/\s+/g, " ");
	assert.ok(types.includes(keyType), file);
	for (const name of ["encode", "decode"]) {
		assert.ok(types.includes(`function ${name}(key: Key, `), file);
	}
}

const secret = randomBytes(32);
const { privateKey, publicKey } = generateKeyPairSync("rsa", {
	modulusLength: 2048,
	privateKeyEncoding: { type: "pkcs8", format: "pem" },
	publicKeyEncoding: { type: "spki", format: "pem" },
});
const payload = { sub: "consumer" };

function segment(value) {
	return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function hmac(input) {
	return createHmac("sha256", secret).update(input).digest("base64url");
}

// Build the decode fixtures independently of the package under test.
const hsInput = `${segment({ alg: "HS256" })}.${segment(payload)}`;
const hsToken = `${hsInput}.${hmac(hsInput)}`;
const rsHeader = { alg: "RS256" };
const rsInput = `${segment(rsHeader)}.${segment(payload)}`;
const rsSignature = sign("RSA-SHA256", Buffer.from(rsInput), privateKey);
const rsToken = `${rsInput}.${rsSignature.toString("base64url")}`;
const critInput = `${segment({ alg: "HS256", crit: [] })}.${segment(payload)}`;

// Forged with the public key, or signed over different content.
const forgedToken = `${hsInput}.${createHmac("sha256", publicKey).update(hsInput).digest("base64url")}`;
const otherInput = `${segment(rsHeader)}.${segment({ sub: "other" })}`;
const wrongHsToken = `${hsInput}.${hmac(otherInput)}`;
const wrongRsSignature = sign(
	"RSA-SHA256",
	Buffer.from(otherInput),
	privateKey
);
const wrongRsToken = `${rsInput}.${wrongRsSignature.toString("base64url")}`;

function check(api) {
	const { encode, decode, getAlgorithms, JWTError } = api;
	assert.deepEqual(Object.keys(api).sort(), [
		"JWTError",
		"decode",
		"encode",
		"getAlgorithms",
	]);
	assert.deepEqual(getAlgorithms().sort(), [
		"HS256",
		"HS384",
		"HS512",
		"RS256",
	]);

	function rejected(result, message) {
		assert.ok(result.error instanceof JWTError);
		assert.equal(result.error.message, message);
		assert.ok(result.value === null);
		assert.ok(!Object.hasOwn(result, "header"));
	}

	for (const [alg, key, token] of [
		["HS256", secret, hsToken],
		["RS256", publicKey, rsToken],
	]) {
		const decoded = decode(key, token, { algorithms: [alg] });
		assert.equal(decoded.error, null);
		assert.deepEqual(decoded.header, { alg });
		assert.deepEqual(decoded.value, payload);

		const encoded = encode(
			alg === "HS256" ? secret : privateKey,
			payload,
			alg
		);
		assert.equal(encoded.error, null);
		const parts = encoded.value.split(".");
		assert.equal(parts.length, 3);
		const [header, body, signature] = parts;
		assert.deepEqual(
			JSON.parse(Buffer.from(header, "base64url").toString()),
			{ typ: "JWT", alg }
		);
		assert.equal(body, segment(payload));
		const input = `${header}.${body}`;
		if (alg === "HS256") {
			assert.ok(signature === hmac(input));
		} else {
			assert.ok(
				verify(
					"RSA-SHA256",
					Buffer.from(input),
					publicKey,
					Buffer.from(signature, "base64url")
				)
			);
		}
	}

	const padded = decode(publicKey, `${rsToken}==`);
	assert.ok(padded.error instanceof JWTError);
	assert.equal(padded.error.message, "Invalid key!");
	assert.deepEqual(padded.header, rsHeader);
	assert.deepEqual(padded.value, payload);

	function rejectedSignature({ error }) {
		assert.ok(error instanceof JWTError);
		assert.equal(error.message, "Invalid key!");
	}

	rejected(
		decode(publicKey, forgedToken),
		"Algorithm/key mismatch: refusing to verify an HMAC signature with an asymmetric key."
	);
	rejectedSignature(decode(secret, wrongHsToken));
	rejectedSignature(decode(publicKey, wrongRsToken));
	rejected(
		decode(secret, hsToken, { algorithms: ["HS512"] }),
		"The algorithm is not in the allowlist."
	);

	rejected(
		encode(new Uint8Array(secret), payload),
		"The key and payload are mandatory!"
	);
	rejected(
		decode(secret, Buffer.from(hsToken)),
		"The key and token are mandatory!"
	);
	rejected(
		encode(secret, { header: { b64: true }, payload }),
		"Unsupported JOSE header!"
	);
	rejected(
		decode(secret, `${critInput}.${hmac(critInput)}`),
		"Unsupported JOSE header!"
	);
	rejected(
		encode(secret, { toJSON: () => undefined }),
		"The payload is not JSON serializable!"
	);
}

check(esm);
check(cjs);
console.log(`Node ${process.version} passed installed ESM and CommonJS checks`);
