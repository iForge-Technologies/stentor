#!/usr/bin/env node
/**
 * Generate a CycloneDX 1.5 JSON Software Bill of Materials (SBOM) for Stentor.
 *
 * Zero external dependencies — uses only Node.js built-ins and `cargo metadata`.
 * Reads:
 *   - Full Cargo workspace dependency graph (`cargo metadata --format-version 1`)
 *   - Workspace npm manifests & lockfiles:
 *       sdks/web, ui, apps/reference-web, apps/admin-web, packages/create-stentor-app
 *
 * Usage:
 *   node scripts/generate-sbom.mjs --out <path>
 *   node scripts/generate-sbom.mjs               # writes JSON to stdout
 */

import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

const NPM_WORKSPACES = [
  "sdks/web",
  "ui",
  "apps/reference-web",
  "apps/admin-web",
  "packages/create-stentor-app",
];

function parseArgs(argv) {
  let outPath = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--out" || arg === "-o") {
      outPath = argv[i + 1] ?? null;
      if (!outPath) {
        throw new Error(`Missing path value for ${arg}`);
      }
      i += 1;
    } else if (arg === "--help" || arg === "-h") {
      process.stdout.write(
        "Usage: node scripts/generate-sbom.mjs [--out <path>]\n"
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return { outPath };
}

function resolveTimestamp() {
  const epoch = process.env.SOURCE_DATE_EPOCH;
  if (epoch && /^\d+$/.test(epoch)) {
    return new Date(Number(epoch) * 1000).toISOString();
  }
  return new Date().toISOString();
}

function makeNpmPurl(name, version) {
  const encodedName = name.startsWith("@")
    ? `%40${name.slice(1).split("/").map(encodeURIComponent).join("/")}`
    : encodeURIComponent(name);
  return `pkg:npm/${encodedName}@${encodeURIComponent(version)}`;
}

function makeCargoPurl(name, version) {
  return `pkg:cargo/${encodeURIComponent(name)}@${encodeURIComponent(version)}`;
}

function normalizeLicense(raw) {
  if (!raw || typeof raw !== "string") {
    return null;
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return null;
  }
  return [{ expression: trimmed }];
}

function extractNpmNameFromLockKey(lockKey) {
  const marker = "node_modules/";
  const idx = lockKey.lastIndexOf(marker);
  if (idx === -1) {
    return null;
  }
  return lockKey.slice(idx + marker.length);
}

function upsertComponent(map, component) {
  const key = component.purl;
  if (!map.has(key)) {
    map.set(key, component);
    return;
  }
  const existing = map.get(key);
  if (!existing.licenses && component.licenses) {
    existing.licenses = component.licenses;
  }
  if (!existing.description && component.description) {
    existing.description = component.description;
  }
  if (component.scope === "required" && existing.scope === "optional") {
    existing.scope = "required";
  }
}

function collectCargoComponents(componentMap) {
  const stdout = execFileSync(
    "cargo",
    ["metadata", "--format-version", "1"],
    {
      cwd: REPO_ROOT,
      encoding: "utf8",
      maxBuffer: 128 * 1024 * 1024,
    }
  );
  const metadata = JSON.parse(stdout);
  const workspaceSet = new Set(metadata.workspace_members ?? []);
  let rootVersion = "0.1.0";
  let count = 0;

  for (const pkg of metadata.packages ?? []) {
    if (!pkg.name || !pkg.version) {
      continue;
    }
    const isWorkspaceMember = workspaceSet.has(pkg.id);
    if (pkg.name === "stentor" && isWorkspaceMember) {
      rootVersion = pkg.version;
    }
    const purl = makeCargoPurl(pkg.name, pkg.version);
    const component = {
      type: "library",
      "bom-ref": purl,
      name: pkg.name,
      version: pkg.version,
      purl,
      scope: "required",
      properties: [
        { name: "stentor:ecosystem", value: "cargo" },
        {
          name: "stentor:origin",
          value: isWorkspaceMember ? "workspace" : "dependency",
        },
      ],
    };
    if (pkg.description) {
      component.description = String(pkg.description).trim();
    }
    const licenses = normalizeLicense(pkg.license);
    if (licenses) {
      component.licenses = licenses;
    }
    if (pkg.repository) {
      component.externalReferences = [
        { type: "vcs", url: String(pkg.repository) },
      ];
    }
    upsertComponent(componentMap, component);
    count += 1;
  }

  return { rootVersion, cargoPackagesSeen: count };
}

function collectNpmComponents(componentMap) {
  let manifestsSeen = 0;
  let lockEntriesSeen = 0;

  for (const relDir of NPM_WORKSPACES) {
    const absDir = path.join(REPO_ROOT, relDir);
    const pkgJsonPath = path.join(absDir, "package.json");
    if (!fs.existsSync(pkgJsonPath)) {
      continue;
    }
    const pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8"));
    manifestsSeen += 1;

    if (pkgJson.name && pkgJson.version) {
      const purl = makeNpmPurl(pkgJson.name, pkgJson.version);
      const component = {
        type: "library",
        "bom-ref": purl,
        name: pkgJson.name,
        version: pkgJson.version,
        purl,
        scope: "required",
        properties: [
          { name: "stentor:ecosystem", value: "npm" },
          { name: "stentor:origin", value: "workspace" },
          { name: "stentor:path", value: relDir },
        ],
      };
      if (pkgJson.description) {
        component.description = String(pkgJson.description).trim();
      }
      const licenses = normalizeLicense(pkgJson.license);
      if (licenses) {
        component.licenses = licenses;
      }
      upsertComponent(componentMap, component);
    }

    const lockPath = path.join(absDir, "package-lock.json");
    if (!fs.existsSync(lockPath)) {
      continue;
    }
    const lock = JSON.parse(fs.readFileSync(lockPath, "utf8"));
    const packages = lock.packages;
    if (!packages || typeof packages !== "object") {
      continue;
    }

    for (const [lockKey, entry] of Object.entries(packages)) {
      if (!lockKey || !entry || typeof entry !== "object") {
        continue;
      }
      if (entry.link) {
        continue;
      }
      const name = entry.name || extractNpmNameFromLockKey(lockKey);
      const version = entry.version;
      if (!name || !version) {
        continue;
      }
      const purl = makeNpmPurl(name, version);
      const component = {
        type: "library",
        "bom-ref": purl,
        name,
        version,
        purl,
        scope: entry.dev ? "optional" : "required",
        properties: [
          { name: "stentor:ecosystem", value: "npm" },
          { name: "stentor:origin", value: "dependency" },
          { name: "stentor:lockfile", value: `${relDir}/package-lock.json` },
        ],
      };
      const licenses = normalizeLicense(entry.license);
      if (licenses) {
        component.licenses = licenses;
      }
      upsertComponent(componentMap, component);
      lockEntriesSeen += 1;
    }
  }

  return { manifestsSeen, lockEntriesSeen };
}

function main() {
  const { outPath } = parseArgs(process.argv.slice(2));
  const componentMap = new Map();

  const cargoStats = collectCargoComponents(componentMap);
  const npmStats = collectNpmComponents(componentMap);

  const components = Array.from(componentMap.values()).sort((a, b) =>
    a.purl.localeCompare(b.purl)
  );

  const cargoUnique = components.filter((c) =>
    c.purl.startsWith("pkg:cargo/")
  ).length;
  const npmUnique = components.filter((c) =>
    c.purl.startsWith("pkg:npm/")
  ).length;

  const sbom = {
    $schema: "http://cyclonedx.org/schema/bom-1.5.schema.json",
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: resolveTimestamp(),
      tools: {
        components: [
          {
            type: "application",
            name: "stentor-generate-sbom",
            version: "1.0.0",
          },
        ],
      },
      component: {
        type: "application",
        "bom-ref": makeCargoPurl("stentor", cargoStats.rootVersion),
        name: "stentor",
        version: cargoStats.rootVersion,
        purl: makeCargoPurl("stentor", cargoStats.rootVersion),
        description:
          "Self-hosted, Rust-native end-to-end encrypted messenger framework (1.0-rc / audit-ready)",
        licenses: [{ expression: "MIT OR Apache-2.0" }],
      },
    },
    components,
  };

  const json = `${JSON.stringify(sbom, null, 2)}\n`;

  if (outPath) {
    const resolvedOut = path.resolve(process.cwd(), outPath);
    fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
    fs.writeFileSync(resolvedOut, json, "utf8");
    process.stdout.write(
      `Generated CycloneDX 1.5 SBOM: ${resolvedOut} (total=${components.length}, cargo=${cargoUnique}, npm=${npmUnique}, npm_manifests=${npmStats.manifestsSeen}, npm_lock_entries=${npmStats.lockEntriesSeen}, cargo_seen=${cargoStats.cargoPackagesSeen})\n`
    );
  } else {
    process.stdout.write(json);
  }
}

main();
