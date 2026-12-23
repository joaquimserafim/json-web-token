/**
 * Every finding from the 4.0.4 review, one group per ID.
 *
 * Tests assert the correct behaviour. Red means the issue is still there.
 * Tests named "control:" pass today and guard against a false red.
 * Run with vitest.findings.config.ts, after a build.
 */

import { spawnSync } from "node:child_process";
import {
	createHmac,
	generateKeyPairSync,
	randomBytes,
	sign,
	X509Certificate,
} from "node:crypto";
import {
	cpSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	realpathSync,
	rmSync,
	symlinkSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
	type DecodeOptions,
	type DecodeResult,
	decode,
	type EncodeResult,
	encode,
	JWTError,
} from "../src/index.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let work = "";

beforeAll(() => {
	work = mkdtempSync(join(realpathSync(tmpdir()), "jwt-findings-"));
});

afterAll(() => {
	rmSync(work, { recursive: true, force: true });
});

function readRepo(path: string): string {
	return readFileSync(join(root, path), "utf8");
}

/** First capture group of every match. No match is an error, not a pass. */
function captureAll(text: string, pattern: RegExp, what: string): string[] {
	const found = [...text.matchAll(pattern)].map((match) => match[1] ?? "");
	if (found.length === 0) throw new Error(`Could not find ${what}.`);
	return found;
}

// Tokens are signed here, independently of the library under test.

type HmacName = "HS256" | "HS384" | "HS512";
const hmacHash = { HS256: "sha256", HS384: "sha384", HS512: "sha512" } as const;

const secret = randomBytes(64);
const { privateKey, publicKey } = generateKeyPairSync("rsa", {
	modulusLength: 2048,
	privateKeyEncoding: { type: "pkcs8", format: "pem" },
	publicKeyEncoding: { type: "spki", format: "pem" },
});
const claims = { sub: "user-1", role: "user", exp: 2_000_000_000 };
const claimsJson = JSON.stringify(claims);

function base64url(text: string): string {
	return Buffer.from(text, "utf8").toString("base64url");
}

function signingInput(alg: string, payload: string): string {
	return `${base64url(JSON.stringify({ typ: "JWT", alg }))}.${base64url(payload)}`;
}

function hmacToken(
	alg: HmacName,
	key: string | Buffer,
	payload: string
): string {
	const input = signingInput(alg, payload);
	const mac = createHmac(hmacHash[alg], key).update(input);
	return `${input}.${mac.digest("base64url")}`;
}

function rsaToken(key: string, payload: string): string {
	const input = signingInput("RS256", payload);
	const signature = sign("RSA-SHA256", Buffer.from(input), key);
	return `${input}.${signature.toString("base64url")}`;
}

/** Well-formed signature from the right key, but made for another payload. */
function withWrongSignature(make: (payload: string) => string, body: string) {
	const [header, payload] = make(body).split(".");
	const [, , signature] = make('{"another":"token"}').split(".");
	return `${header}.${payload}.${signature}`;
}

const signers = [
	{
		alg: "HS256",
		key: secret,
		make: (payload: string) => hmacToken("HS256", secret, payload),
	},
	{
		alg: "RS256",
		key: publicKey,
		make: (payload: string) => rsaToken(privateKey, payload),
	},
];

/** What encode signed, in a form that makes a failure readable. */
function encodeOutcome({ error, value }: EncodeResult) {
	const isJWTError = error instanceof JWTError;
	if (value === null) return { isJWTError, signed: null };
	const [header, payload] = value
		.split(".", 2)
		.map((part) => JSON.parse(Buffer.from(part, "base64url").toString()));
	return { isJWTError, signed: { header, payload } };
}

function expectEncodeRefused(result: EncodeResult): void {
	expect(encodeOutcome(result)).toEqual({ isJWTError: true, signed: null });
}

function expectSigned(result: EncodeResult, payload: unknown): void {
	expect(encodeOutcome(result)).toEqual({
		isJWTError: false,
		signed: { header: expect.anything(), payload },
	});
}

function expectClaimsKeptOrRefused(result: EncodeResult): void {
	if (result.error) {
		expectEncodeRefused(result);
	} else {
		expectSigned(result, expect.objectContaining(claims));
	}
}

function expectDecodeRefused(
	{ error, value }: DecodeResult,
	ErrorType: typeof JWTError = JWTError
): void {
	expect({ isJWTError: error instanceof ErrorType, value }).toEqual({
		isJWTError: true,
		value: null,
	});
}

describe("F-01 MEDIUM: a top-level payload key replaces all other claims", () => {
	it("keeps the claims when merged untrusted data has a payload", () => {
		const profile = {
			payload: { sub: "other", role: "changed" },
			header: { kid: "other-key" },
		};
		expectClaimsKeptOrRefused(encode(secret, { ...profile, ...claims }));
	});

	it("keeps the claims when payload is inherited", () => {
		const parsed: object = JSON.parse(
			'{"__proto__":{"payload":{"sub":"other","role":"changed"}}}'
		);
		expectClaimsKeptOrRefused(
			encode(secret, Object.assign({}, parsed, claims))
		);
	});

	it("keeps the claims beside an honest payload claim", () => {
		expectClaimsKeptOrRefused(
			encode(secret, { ...claims, payload: "data" })
		);
	});

	it("control: { payload: claims } keeps every claim", () => {
		const all = { ...claims, payload: "data", header: "data" };
		expectSigned(encode(secret, { payload: all }), all);
	});
});

describe("F-02 MEDIUM: the CVE-2023-48238 advisory gives the wrong fixed version", () => {
	const keys = [
		{
			form: "a Buffer starting with a newline",
			key: Buffer.from(`\n${publicKey}`),
		},
		{
			form: "a string with a text line first",
			key: `RSA public key\n${publicKey}`,
		},
	];

	async function loadRelease(
		tag: string
	): Promise<typeof import("../src/index.js")> {
		const { status, stdout, stderr } = spawnSync(
			"git",
			["show", `refs/tags/${tag}:src/index.ts`],
			{ cwd: root, encoding: "utf8" }
		);
		if (status !== 0) {
			throw new Error(
				`Cannot read ${tag}. Run "git fetch --tags". ${stderr}`
			);
		}
		const { outputText } = ts.transpileModule(stdout, {
			compilerOptions: {
				module: ts.ModuleKind.ESNext,
				target: ts.ScriptTarget.ES2022,
			},
		});
		const file = join(work, `${tag}.mjs`);
		writeFileSync(file, outputText);
		return import(pathToFileURL(file).href);
	}

	async function expectForgeryRefused(
		tag: string,
		key: string | Buffer
	): Promise<void> {
		const release = await loadRelease(tag);
		const forged = hmacToken("HS256", key, claimsJson);
		expectDecodeRefused(release.decode(key, forged), release.JWTError);
	}

	for (const tag of ["v4.0.0", "v4.0.1", "v4.0.2"]) {
		it.each(keys)(
			`${tag} rejects an HS256 token keyed by a public PEM, as $form`,
			({ key }) => expectForgeryRefused(tag, key)
		);
	}

	it.each(keys)(
		"control: v4.0.3 rejects an HS256 token keyed by a public PEM, as $form",
		({ key }) => expectForgeryRefused("v4.0.3", key)
	);

	it.todo("the published advisory names 4.0.3 as the fixed version");
});

describe("F-03 LOW: a signed payload that is not JSON is reported as success", () => {
	const payloads = [
		{ kind: "plain text", payload: "plain text" },
		{ kind: "empty", payload: "" },
		{ kind: "truncated JSON", payload: claimsJson.slice(0, -5) },
		{
			kind: "a nested JWT",
			payload: hmacToken("HS256", secret, claimsJson),
		},
	];

	for (const { alg, key, make } of signers) {
		it.each(payloads)(
			`${alg}: returns an error when the signed payload is $kind`,
			({ payload }) => expectDecodeRefused(decode(key, make(payload)))
		);
	}

	it("control: a signed JSON null succeeds", () => {
		const { error, value } = decode(
			secret,
			hmacToken("HS256", secret, "null")
		);
		expect({ error, value }).toEqual({ error: null, value: null });
	});

	it("control: a bad signature over plain text gives Invalid key!", () => {
		const make = (payload: string) => hmacToken("HS256", secret, payload);
		const result = decode(secret, withWrongSignature(make, "plain text"));
		expectDecodeRefused(result);
		expect(result.error?.message).toBe("Invalid key!");
	});
});

describe("F-04 LOW: unusable algorithms values silently disable the allowlist", () => {
	const token = hmacToken("HS512", secret, claimsJson);

	// Untyped configuration can hold any of these at runtime.
	const unusable: { label: string; options: unknown }[] = [
		{ label: "algorithms: null", options: { algorithms: null } },
		{ label: 'algorithms: ""', options: { algorithms: "" } },
		{ label: "algorithms: false", options: { algorithms: false } },
		{
			label: "algorithms: a Set",
			options: { algorithms: new Set(["HS256"]) },
		},
		{ label: '"HS256" as the third argument', options: "HS256" },
		{ label: '["HS256"] as the third argument', options: ["HS256"] },
		{ label: "null options", options: null },
	];

	it.each(unusable)("returns a JWTError for $label", ({ options }) =>
		expectDecodeRefused(decode(secret, token, options as DecodeOptions))
	);

	it("control: algorithms: [] rejects", () => {
		expectDecodeRefused(decode(secret, token, { algorithms: [] }));
	});

	it('control: algorithms: ["HS256"] rejects an HS512 token', () => {
		expectDecodeRefused(decode(secret, token, { algorithms: ["HS256"] }));
	});

	it("control: algorithms: undefined applies no restriction", () => {
		const { error, value } = decode(secret, token, {
			algorithms: undefined,
		});
		expect({ error, value }).toEqual({ error: null, value: claims });
	});
});

describe("F-05 LOW, next major: a failed signature still returns unverified claims", () => {
	it.each(signers)("$alg: returns a null value", ({ key, make }) =>
		expectDecodeRefused(decode(key, withWrongSignature(make, claimsJson)))
	);
});

describe("F-06 LOW: wrapper input is silently lost", () => {
	const header = { kid: "key-1" };

	it.each([
		{ label: "an undefined payload", data: { payload: undefined, header } },
		{ label: "a null payload", data: { payload: null, header } },
	])("returns an error for $label beside a header", ({ data }) =>
		expectEncodeRefused(encode(secret, data))
	);

	it.each([
		{ label: "a string", header: "key-1" },
		{ label: "an array", header: ["key-1"] },
		{ label: "a Map", header: new Map([["kid", "key-1"]]) },
	])("returns an error when the header is $label", (row) =>
		expectEncodeRefused(
			encode(secret, { payload: claims, header: row.header })
		)
	);

	it("control: a plain header is signed", () => {
		const result = encode(secret, { payload: claims, header });
		expect(encodeOutcome(result).signed).toEqual({
			header: { typ: "JWT", alg: "HS256", kid: "key-1" },
			payload: claims,
		});
	});

	it("control: { payload: null } alone still signs", () => {
		expectSigned(encode(secret, { payload: null }), { payload: null });
	});
});

describe("F-07 LOW: the empty-payload check inspects the wrong thing", () => {
	class Session {
		readonly #subject = "user-1";

		toJSON() {
			return { sub: this.#subject };
		}
	}

	it("signs a class with a private field and toJSON", () => {
		expectSigned(encode(secret, new Session()), { sub: "user-1" });
	});

	it("signs the same class inside a wrapper", () => {
		expectSigned(encode(secret, { payload: new Session() }), {
			sub: "user-1",
		});
	});

	it("control: {} is refused", () => {
		expectEncodeRefused(encode(secret, {}));
	});

	it.todo("decide whether { a: undefined }, which signs {}, is refused");
});

function replaceOnce(text: string, from: string, to: string): string {
	const pieces = text.split(from);
	if (pieces.length !== 2) {
		throw new Error(
			`Expected one match, found ${pieces.length - 1}: ${from}`
		);
	}
	return pieces.join(to);
}

/** A project with the built package installed, outside the checkout. */
function installBuild(name: string): string {
	if (!existsSync(join(root, "dist/index.mjs"))) {
		throw new Error('dist is missing. Run "pnpm build" first.');
	}
	const project = join(work, name);
	const installed = join(project, "node_modules/json-web-token");
	mkdirSync(installed, { recursive: true });
	cpSync(join(root, "dist"), join(installed, "dist"), { recursive: true });
	cpSync(join(root, "package.json"), join(installed, "package.json"));
	return project;
}

describe("F-08 LOW: tests miss weakened HMAC checks", () => {
	type Edit = readonly [from: string, to: string];
	interface SuiteResult {
		success: boolean;
		numTotalTests: number;
		numFailedTests: number;
	}

	// The nested run must not think it is a worker of this one.
	const nestedEnv = Object.fromEntries(
		Object.entries(process.env).filter(([name]) => !/^VITEST/.test(name))
	);

	/** Links each package, so Vitest's cache stays inside the copy. */
	function linkDependencies(copy: string): void {
		const installed = join(root, "node_modules");
		mkdirSync(join(copy, "node_modules"));
		for (const entry of readdirSync(installed)) {
			if (entry.startsWith(".vite")) continue;
			symlinkSync(
				join(installed, entry),
				join(copy, "node_modules", entry)
			);
		}
	}

	/** Runs the existing suite against a copy of the source. */
	function runSuite(name: string, edits: readonly Edit[]): SuiteResult {
		const copy = join(work, name);
		mkdirSync(copy);
		for (const path of [
			"src",
			"test",
			"package.json",
			"tsconfig.json",
			"vitest.config.ts",
		]) {
			cpSync(join(root, path), join(copy, path), { recursive: true });
		}
		linkDependencies(copy);

		const source = edits.reduce(
			(text, [from, to]) => replaceOnce(text, from, to),
			readRepo("src/index.ts")
		);
		writeFileSync(join(copy, "src/index.ts"), source);

		const { stdout, stderr } = spawnSync(
			process.execPath,
			[
				"node_modules/vitest/vitest.mjs",
				"run",
				"--configLoader=runner",
				"--reporter=json",
				"--outputFile=result.json",
			],
			{ cwd: copy, encoding: "utf8", env: nestedEnv }
		);
		const report = join(copy, "result.json");
		if (!existsSync(report)) {
			throw new Error(`The suite did not run.\n${stdout}\n${stderr}`);
		}
		return JSON.parse(readFileSync(report, "utf8"));
	}

	let unmodified: SuiteResult | undefined;
	function runUnmodifiedSuite(): SuiteResult {
		unmodified ??= runSuite("suite-unmodified", []);
		return unmodified;
	}

	/** How many existing tests fail because of the edit. */
	function countCatches(name: string, edits: readonly Edit[]): number {
		const clean = runUnmodifiedSuite();
		if (!clean.success) {
			throw new Error(
				"The unmodified suite fails, so no edit can be judged."
			);
		}
		const edited = runSuite(name, edits);
		if (edited.numTotalTests !== clean.numTotalTests) {
			throw new Error("The edit stopped the suite from loading.");
		}
		return edited.numFailedTests;
	}

	const weakened: { label: string; name: string; edits: Edit[] }[] = [
		{
			label: "=== replaces timingSafeEqual",
			name: "suite-plain-compare",
			edits: [
				[
					"return timingSafeEqual(a, b);",
					"return expected === signature;",
				],
			],
		},
		{
			label: "decoded HMAC bytes are compared",
			name: "suite-decoded-bytes",
			edits: [
				[
					'Buffer.from(expected, "utf8")',
					'Buffer.from(expected, "base64url")',
				],
				[
					'Buffer.from(signature, "utf8")',
					'Buffer.from(signature, "base64url")',
				],
			],
		},
		{
			label: "string length is compared",
			name: "suite-string-length",
			edits: [
				[
					"if (a.length !== b.length) return false;",
					"if (expected.length !== signature.length) return false;",
				],
			],
		},
		{
			label: "any HS384 or HS512 signature is accepted",
			name: "suite-accept-long-hmac",
			edits: [
				[
					"const expected = hmac(alg.hash, key, input);",
					'if (alg.hash !== "sha256") return true;\nconst expected = hmac(alg.hash, key, input);',
				],
			],
		},
		{
			label: "segments are decoded as latin1",
			name: "suite-latin1",
			edits: [
				[
					'Buffer.from(input, "base64url").toString("utf8")',
					'Buffer.from(input, "base64url").toString("latin1")',
				],
			],
		},
	];

	it("control: the unmodified suite passes", () => {
		const { success, numTotalTests } = runUnmodifiedSuite();
		expect(success).toBe(true);
		expect(numTotalTests).toBeGreaterThan(0);
	});

	it.each(weakened)("the suite fails when $label", ({ name, edits }) => {
		expect(
			countCatches(name, edits),
			"existing tests that catch this edit"
		).toBeGreaterThan(0);
	});

	it("control: the suite fails when every HMAC signature is accepted", () => {
		const catches = countCatches("suite-accept-all-hmac", [
			["return timingSafeEqual(a, b);", "return true;"],
		]);
		expect(catches).toBeGreaterThan(0);
	});

	/** Any exit other than a pass or a failed assertion is a setup error. */
	function runSmoke(project: string): "passed" | "failed an assertion" {
		cpSync(
			join(root, "test/packed-smoke.mjs"),
			join(project, "packed-smoke.mjs")
		);
		const major = process.versions.node.split(".")[0] ?? "";
		const { status, stderr } = spawnSync(
			process.execPath,
			["packed-smoke.mjs", major],
			{ cwd: project, encoding: "utf8" }
		);
		if (status === 0) return "passed";
		if (stderr.includes("ERR_ASSERTION")) return "failed an assertion";
		throw new Error(`The smoke test did not run.\n${stderr}`);
	}

	it("control: the smoke test passes on the real build", () => {
		expect(runSmoke(installBuild("smoke-real"))).toBe("passed");
	});

	it("the smoke test fails when the key-family guard is removed", () => {
		if (runSmoke(installBuild("smoke-baseline")) !== "passed") {
			throw new Error(
				"The smoke test fails on the real build, so no edit can be judged."
			);
		}
		const project = installBuild("smoke-no-guard");
		for (const file of ["index.mjs", "index.cjs"]) {
			const path = join(
				project,
				"node_modules/json-web-token/dist",
				file
			);
			const edited = replaceOnce(
				readFileSync(path, "utf8"),
				'return alg.type === "hmac" && kind === "secret" || alg.type === "sign" && kind === "asymmetric";',
				"return true;"
			);
			writeFileSync(path, edited);
		}
		expect(runSmoke(project)).toBe("failed an assertion");
	});
});

describe("F-09 LOW: type declarations give weak protection", () => {
	const numberAsKey =
		'import { encode } from "json-web-token";\nencode(42, { sub: "user-1" });\n';

	/** Strict type errors for a consumer of the built package. */
	function typeErrors(name: string, source: string, types: string[]) {
		const project = installBuild(name);
		const typeRoot = join(project, "node_modules/@types");
		symlinkSync(join(root, "node_modules/@types"), typeRoot);
		const file = join(project, "consumer.ts");
		writeFileSync(file, source);
		const program = ts.createProgram([file], {
			lib: ["lib.es2022.d.ts"],
			module: ts.ModuleKind.ESNext,
			moduleResolution: ts.ModuleResolutionKind.Bundler,
			noEmit: true,
			skipLibCheck: true,
			strict: true,
			target: ts.ScriptTarget.ES2022,
			typeRoots: [typeRoot],
			types,
		});
		return ts
			.getPreEmitDiagnostics(program)
			.map(
				({ code, messageText }) =>
					`TS${code}: ${ts.flattenDiagnosticMessageText(messageText, "\n")}`
			);
	}

	const wrongKeyType = [expect.stringMatching(/^TS2345: .*'number'/)];

	it("encode(42) is a type error without Node types", () => {
		expect(typeErrors("types-none", numberAsKey, [])).toEqual(wrongKeyType);
	});

	it("the README quick start compiles under strict", () => {
		const [quickStart = ""] = captureAll(
			readRepo("README.md"),
			/^## Quick start$[\s\S]*?^```(?:js|ts)\n([\s\S]*?)^```$/gm,
			"the README quick start"
		);
		expect(typeErrors("types-readme", quickStart, ["node"])).toEqual([]);
	});

	it("a readonly allowlist constant is accepted", () => {
		// Inline "as const" compiles today. Only a separate constant fails.
		const source = [
			'import { decode } from "json-web-token";',
			'const allowed = ["RS256"] as const;',
			'decode("key", "token", { algorithms: allowed });',
		].join("\n");
		expect(typeErrors("types-readonly", source, ["node"])).toEqual([]);
	});

	it("control: encode(42) is a type error with Node types", () => {
		expect(typeErrors("types-node", numberAsKey, ["node"])).toEqual(
			wrongKeyType
		);
	});
});

describe("F-10 LOW: the CVE fix is missing from the shipped changelog", () => {
	it("CHANGELOG.md names CVE-2023-48238", () => {
		const named = readRepo("CHANGELOG.md").match(/CVE-\d+-\d+/g) ?? [];
		expect(named).toContain("CVE-2023-48238");
	});

	it.each(["4.0.0", "4.0.1"])("CHANGELOG.md has a %s entry", (version) => {
		const entries = captureAll(
			readRepo("CHANGELOG.md"),
			/^## (\S+)$/gm,
			"changelog entries"
		);
		expect(entries).toContain(version);
	});
});

describe("F-11 LOW: docs do not say certificate validity is unchecked", () => {
	it("README.md says certificate validity is not checked", () => {
		// The wording is open: a paragraph about certificates must have a
		// sentence saying that validity or expiry is not checked.
		const paragraphs = readRepo("README.md")
			.split(/\n\n|\n(?=- )/)
			.map((paragraph) => paragraph.replace(/\s+/g, " "));
		const warnings = paragraphs
			.filter((paragraph) => /certificate/i.test(paragraph))
			.flatMap((paragraph) => paragraph.split(/(?<=\.) /))
			.filter(
				(sentence) =>
					/validity|expir/i.test(sentence) &&
					/(?:\bnot\b|\bnever\b|n't\b).*\b(?:check|enforce|inspect|validate|verif)/i.test(
						sentence
					)
			);
		expect(
			warnings,
			"README sentences saying certificate validity is not checked"
		).not.toEqual([]);
	});

	it("control: the fixture certificate, expired in 2015, verifies", () => {
		const certificate = readRepo("test/fixtures/test.crt");
		const { validTo } = new X509Certificate(certificate);
		expect(new Date(validTo).getUTCFullYear()).toBe(2015);

		const token = rsaToken(readRepo("test/fixtures/test.pem"), claimsJson);
		const { error, value } = decode(certificate, token);
		expect({ error, value }).toEqual({ error: null, value: claims });
	});
});

describe("F-12 LOW: CI and publish-gate gaps", () => {
	const workflow = ".github/workflows/ci.yml";

	it("the CI matrix includes Node 26", () => {
		const [matrix = ""] = captureAll(
			readRepo(workflow),
			/^\s+node: \[(.*)\]$/gm,
			"the Node matrix"
		);
		expect(matrix.match(/\d+/g)).toContain("26");
	});

	it.each(["checkout", "setup-node"])("actions/%s is past v4", (action) => {
		const refs = captureAll(
			readRepo(workflow),
			new RegExp(`uses: actions/${action}@(.+)$`, "gm"),
			`actions/${action} in CI`
		);
		// Actions are pinned by commit, with the version in a comment.
		// A pin without a readable version counts as not past v4.
		const notPastV4 = refs.filter((ref) => {
			const major = /(?:^|# )v(\d+)/.exec(ref)?.[1] ?? "0";
			return Number(major) <= 4;
		});
		expect(notPastV4).toEqual([]);
	});

	it("prepublishOnly runs the smoke test", () => {
		const { scripts }: { scripts: Record<string, string> } = JSON.parse(
			readRepo("package.json")
		);
		const gate = scripts.prepublishOnly ?? "";
		const steps = gate
			.split(" && ")
			.map(
				(step) => scripts[step.replace(/^pnpm (?:run )?/, "")] ?? step
			);
		expect(steps).toContainEqual(expect.stringContaining("smoke"));
	});
});

describe("F-13 LOW: loose repository settings", () => {
	it.todo("CI is required on main");
	it.todo("the default workflow token is read-only");
	it.todo("secret scanning and push protection are on");
	it.todo("the stale Travis webhook is removed");
});

describe("F-14 INFO: unnecessary parsing before rejection", () => {
	it("rejects an alg: none token without parsing its payload", () => {
		const parse = vi.spyOn(JSON, "parse");
		try {
			const token = `${signingInput("none", claimsJson)}.`;
			expectDecodeRefused(decode(secret, token));
			const parsed = parse.mock.calls.map(([text]) => text);
			expect(parsed).not.toContain(claimsJson);
		} finally {
			parse.mockRestore();
		}
	});
});

describe("F-15 INFO: open critical Vite alert, not reachable here", () => {
	it("pnpm-lock.yaml has no Vite 8.0.0 to 8.1.6", () => {
		const versions = captureAll(
			readRepo("pnpm-lock.yaml"),
			/^ {2}vite@([\d.]+)/gm,
			"Vite in the lockfile"
		);
		const affected = versions.filter((version) =>
			/^8\.(?:0\.\d+|1\.[0-6])$/.test(version)
		);
		expect(affected).toEqual([]);
	});
});

describe("F-16 INFO: housekeeping", () => {
	it("the licence year is not in the future", () => {
		const [year] = captureAll(
			readRepo("LICENSE"),
			/^Copyright \(c\) (\d{4})/gm,
			"the licence year"
		);
		expect(Number(year)).toBeLessThanOrEqual(new Date().getFullYear());
	});

	it("README.md shows the real getAlgorithms type", () => {
		const [shown] = captureAll(
			readRepo("README.md"),
			/^function getAlgorithms\(\): ([^;]+);/gm,
			"getAlgorithms in the README"
		);
		expect([
			"AlgorithmName[]",
			'("HS256" | "HS384" | "HS512" | "RS256")[]',
		]).toContain(shown);
	});

	it("CI uses an exact pnpm version", () => {
		// The action reads package.json when the workflow has no version.
		const versions = captureAll(
			readRepo(".github/workflows/ci.yml") + readRepo("package.json"),
			/(?:uses: pnpm\/action-setup@.*\n\s+with:\n\s+version: ["']?|"packageManager": "pnpm@)([^\s"'+]+)/g,
			"the pnpm version for CI"
		);
		const loose = versions.filter(
			(version) => !/^\d+\.\d+\.\d+$/.test(version)
		);
		expect(loose).toEqual([]);
	});

	it("Biome has no build approval", () => {
		const approved = captureAll(
			readRepo("pnpm-workspace.yaml"),
			/^ {2}["']?([^"':]+)["']?: true$/gm,
			"approved builds"
		);
		expect(approved).not.toContain("@biomejs/biome");
	});

	it.todo("GHSA-qwr6-g6f4-qfp2 is in the global advisory database");
	it.todo("npm releases have provenance");
});
