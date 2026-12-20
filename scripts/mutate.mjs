import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";

const mutants = [
  {
    name: "iv-offset",
    file: "src/primitives.ts",
    target: "iv.writeBigUInt64LE(this.nonce, 4);",
    replacement: "iv.writeBigUInt64LE(this.nonce, 0);",
    expectedMatches: 1,
  },
  {
    name: "skip-prologue",
    file: "src/nk.ts",
    target: "state.mixHash(prologue ?? EMPTY);",
    replacement: "",
    expectedMatches: 1,
  },
  {
    name: "swap-split",
    file: "src/nk.ts",
    target: "const [sending, receiving] = next.split();",
    replacement: "const [receiving, sending] = next.split();",
    expectedMatches: 1,
  },
  {
    name: "nonce-on-decrypt-fail",
    file: "src/primitives.ts",
    target: '    } catch {\n      throw new NoiseError("message failed authentication");\n    }',
    replacement: '    } catch {\n      this.nonce++;\n      throw new NoiseError("message failed authentication");\n    }',
    expectedMatches: 1,
  },
  {
    name: "skip-fail-closed",
    file: "src/nk.ts",
    target: "      next?.destroy();\n      this.fail();\n      throw error;",
    replacement: "      next?.destroy();\n      throw error;",
    expectedMatches: 2,
  },
  {
    name: "drop-destroyed-flag",
    file: "src/primitives.ts",
    target: "    this.key = null;\n    this.destroyed = true;",
    replacement: "    this.key = null;",
    expectedMatches: 1,
  },
];

const originals = new Map();
for (const m of mutants) {
  if (!originals.has(m.file)) {
    originals.set(m.file, fs.readFileSync(m.file, "utf-8"));
  }
}

function restoreAll() {
  for (const [file, content] of originals) {
    fs.writeFileSync(file, content, "utf-8");
  }
}

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    restoreAll();
    process.exit(1);
  });
}

try {
  for (const mutant of mutants) {
    const source = originals.get(mutant.file);
    const occurrences = source.split(mutant.target).length - 1;
    assert.equal(
      occurrences,
      mutant.expectedMatches,
      `${mutant.name}: expected ${mutant.expectedMatches} match(es) in ${mutant.file}, got ${occurrences}`,
    );

    const mutated = source.replaceAll(mutant.target, mutant.replacement);
    try {
      fs.writeFileSync(mutant.file, mutated, "utf-8");
      const result = spawnSync("npm", ["test"], {
        stdio: "pipe",
        encoding: "utf-8",
      });
      if (result.error) {
        throw result.error;
      }
      if (result.status === 0) {
        throw new Error(`mutant survived (test suite passed): ${mutant.name}`);
      }
      const output = `${result.stdout}${result.stderr}`;
      if (!/\d+ failed/.test(output)) {
        throw new Error(
          `${mutant.name}: the run failed without a failing test, so the mutant is not proven killed\n${output}`,
        );
      }
      console.log(`killed ${mutant.name}`);
    } finally {
      fs.writeFileSync(mutant.file, source, "utf-8");
    }
  }
} finally {
  restoreAll();
}

console.log(`all ${mutants.length} mutants killed`);
