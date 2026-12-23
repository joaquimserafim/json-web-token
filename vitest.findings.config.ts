import { defineConfig } from "vitest/config";

// Shows the open findings of the 4.0.4 review. Red tests are expected.
// pnpm build && pnpm exec vitest run --config vitest.findings.config.ts
export default defineConfig({
	test: {
		include: ["test/findings.spec.ts"],
		reporters: ["verbose"],
		testTimeout: 60_000,
		hookTimeout: 60_000,
		// Print the whole wrong value in each failure message.
		chaiConfig: { truncateThreshold: 0 },
	},
});
