#!/usr/bin/env node
/**
 * Smoke test for create-stentor-app.
 *
 * Scaffolds both `ui-kit` and `headless` templates into a temporary directory,
 * verifies files, substitutions, JSON validity, CLI error handling, and runs
 * TypeScript `--noEmit` against local workspace `@stentor/ui` / `@stentor/web`
 * sources when available (offline, zero network install).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PKG_ROOT = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(PKG_ROOT, "..", "..");
const CLI_PATH = path.join(PKG_ROOT, "bin", "create-stentor-app.mjs");

function runCli(args, cwd) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    encoding: "utf8",
  });
}

function collectFiles(dir, base = dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectFiles(full, base));
    } else {
      out.push(path.relative(base, full).replaceAll("\\", "/"));
    }
  }
  return out.sort();
}

function assertNoLeftoverPlaceholders(dir) {
  for (const rel of collectFiles(dir)) {
    const content = fs.readFileSync(path.join(dir, rel), "utf8");
    assert.ok(
      !content.includes("__STENTOR_"),
      `Leftover placeholder token found in ${rel}`
    );
  }
}

function verifyJsonFiles(dir) {
  for (const rel of collectFiles(dir)) {
    if (rel.endsWith(".json")) {
      const raw = fs.readFileSync(path.join(dir, rel), "utf8");
      JSON.parse(raw);
    }
  }
}

function toPosix(p) {
  return p.replaceAll("\\", "/");
}

function typecheckScaffold(appDir, template) {
  const uiTsc = path.join(REPO_ROOT, "ui", "node_modules", "typescript", "bin", "tsc");
  const webTsc = path.join(REPO_ROOT, "sdks", "web", "node_modules", "typescript", "bin", "tsc");
  const tscBin = fs.existsSync(uiTsc) ? uiTsc : fs.existsSync(webTsc) ? webTsc : null;

  if (!tscBin) {
    console.log(`  [skip] tsc not found in workspace for ${template}`);
    return;
  }

  const paths = {};
  const webIndex = path.join(REPO_ROOT, "sdks", "web", "src", "index.ts");
  if (fs.existsSync(webIndex)) {
    paths["@stentor/web"] = [toPosix(webIndex)];
    paths["@stentor/web/*"] = [toPosix(path.join(REPO_ROOT, "sdks", "web", "src")) + "/*"];
  }

  const uiIndex = path.join(REPO_ROOT, "ui", "src", "index.ts");
  if (template === "ui-kit" && fs.existsSync(uiIndex)) {
    paths["@stentor/ui"] = [toPosix(uiIndex)];
    paths["@stentor/ui/*"] = [toPosix(path.join(REPO_ROOT, "ui", "src")) + "/*"];
    const reactTypes = path.join(REPO_ROOT, "ui", "node_modules", "@types", "react");
    if (fs.existsSync(reactTypes)) {
      paths.react = [toPosix(reactTypes)];
      paths["react/*"] = [toPosix(reactTypes) + "/*"];
    }
    const reactDomTypes = path.join(REPO_ROOT, "ui", "node_modules", "@types", "react-dom");
    if (fs.existsSync(reactDomTypes)) {
      paths["react-dom"] = [toPosix(reactDomTypes)];
      paths["react-dom/*"] = [toPosix(reactDomTypes) + "/*"];
    }
  }

  const verifyConfigPath = path.join(appDir, "tsconfig.verify.json");
  const verifyConfig = {
    extends: "./tsconfig.json",
    compilerOptions: {
      baseUrl: ".",
      paths,
    },
    include: ["src"],
  };
  fs.writeFileSync(verifyConfigPath, JSON.stringify(verifyConfig, null, 2), "utf8");

  const res = spawnSync(process.execPath, [tscBin, "-p", verifyConfigPath, "--noEmit"], {
    cwd: appDir,
    encoding: "utf8",
  });
  fs.unlinkSync(verifyConfigPath);

  if (res.status !== 0) {
    console.error(res.stdout);
    console.error(res.stderr);
    assert.fail(`TypeScript check failed for template "${template}" (exit ${res.status})`);
  }
  console.log(`  [ok] tsc --noEmit passed for ${template}`);
}

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "stentor-scaffold-"));

try {
  // 1. CLI --help exits 0
  const helpRes = runCli(["--help"], tmpRoot);
  assert.equal(helpRes.status, 0, "--help should exit 0");
  assert.match(helpRes.stdout, /create-stentor-app/);

  // 2. Scaffold `ui-kit`
  const uiAppName = "acme-ui-chat";
  const uiRes = runCli(
    [
      "--name", uiAppName,
      "--template", "ui-kit",
      "--server-url", "https://chat.acme.example/",
      "--brand", "Acme & Co <Chat>",
      "--theme", "cyber-abyss",
    ],
    tmpRoot
  );
  assert.equal(uiRes.status, 0, `ui-kit scaffold failed: ${uiRes.stderr}`);

  const uiDir = path.join(tmpRoot, uiAppName);
  const uiFiles = collectFiles(uiDir);
  for (const expected of [
    ".gitignore",
    "README.md",
    "index.html",
    "package.json",
    "src/App.tsx",
    "src/config.ts",
    "src/main.tsx",
    "src/vite-env.d.ts",
    "tsconfig.json",
    "vite.config.ts",
  ]) {
    assert.ok(uiFiles.includes(expected), `Missing ui-kit file: ${expected}`);
  }
  assertNoLeftoverPlaceholders(uiDir);
  verifyJsonFiles(uiDir);

  const uiPkg = JSON.parse(fs.readFileSync(path.join(uiDir, "package.json"), "utf8"));
  assert.equal(uiPkg.name, "acme-ui-chat");
  assert.ok(uiPkg.dependencies["@stentor/ui"]);
  assert.ok(uiPkg.dependencies["@stentor/web"]);

  const uiConfigTs = fs.readFileSync(path.join(uiDir, "src/config.ts"), "utf8");
  assert.ok(uiConfigTs.includes('brandName: "Acme & Co <Chat>"'));
  assert.ok(uiConfigTs.includes('serverUrl: "https://chat.acme.example"'));
  assert.ok(uiConfigTs.includes('defaultTheme: "cyber-abyss"'));

  const uiHtml = fs.readFileSync(path.join(uiDir, "index.html"), "utf8");
  assert.ok(uiHtml.includes("<title>Acme &amp; Co &lt;Chat&gt;</title>"));
  assert.ok(uiHtml.includes('data-theme="cyber-abyss"'));

  typecheckScaffold(uiDir, "ui-kit");

  // 3. Scaffold `headless`
  const headlessName = "acme-headless";
  const headlessRes = runCli(
    [
      "--name", headlessName,
      "--template", "headless",
      "--server-url", "http://127.0.0.1:9443",
      "--brand", "Acme Headless",
      "--theme", "daylight-mint",
    ],
    tmpRoot
  );
  assert.equal(headlessRes.status, 0, `headless scaffold failed: ${headlessRes.stderr}`);

  const headlessDir = path.join(tmpRoot, headlessName);
  const headlessFiles = collectFiles(headlessDir);
  for (const expected of [
    ".gitignore",
    "README.md",
    "index.html",
    "package.json",
    "src/config.ts",
    "src/main.ts",
    "src/styles.css",
    "tsconfig.json",
    "vite.config.ts",
  ]) {
    assert.ok(headlessFiles.includes(expected), `Missing headless file: ${expected}`);
  }
  assertNoLeftoverPlaceholders(headlessDir);
  verifyJsonFiles(headlessDir);

  const headlessPkg = JSON.parse(fs.readFileSync(path.join(headlessDir, "package.json"), "utf8"));
  assert.equal(headlessPkg.name, "acme-headless");
  assert.ok(headlessPkg.dependencies["@stentor/web"]);
  assert.equal(headlessPkg.dependencies["@stentor/ui"], undefined);

  const headlessConfigTs = fs.readFileSync(path.join(headlessDir, "src/config.ts"), "utf8");
  assert.ok(headlessConfigTs.includes('brandName: "Acme Headless"'));
  assert.ok(headlessConfigTs.includes('serverUrl: "http://127.0.0.1:9443"'));
  assert.ok(headlessConfigTs.includes('defaultTheme: "daylight-mint"'));

  typecheckScaffold(headlessDir, "headless");

  // 4. Negative CLI validation checks
  const badTpl = runCli(["--name", "bad-tpl", "--template", "svelte"], tmpRoot);
  assert.notEqual(badTpl.status, 0, "Invalid template must fail");

  const badTheme = runCli(["--name", "bad-theme", "--theme", "neon-slop"], tmpRoot);
  assert.notEqual(badTheme.status, 0, "Invalid theme must fail");

  const badUrl = runCli(["--name", "bad-url", "--server-url", "ftp://example.com"], tmpRoot);
  assert.notEqual(badUrl.status, 0, "Non-HTTP(S) server URL must fail");

  const nonEmpty = runCli(["--name", uiAppName, "--template", "ui-kit"], tmpRoot);
  assert.notEqual(nonEmpty.status, 0, "Refuse to overwrite non-empty target dir");

  console.log("create-stentor-app smoke test PASSED (ui-kit + headless + CLI validation).");
} finally {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
}
