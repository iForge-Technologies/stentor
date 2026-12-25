#!/usr/bin/env node
/**
 * create-stentor-app — Zero-dependency Node ESM scaffolding CLI for Stentor.
 *
 * Usage:
 *   create-stentor-app --name my-app --template ui-kit|headless \
 *     --server-url http://127.0.0.1:8443 --brand "Acme Chat" --theme midnight-emerald
 */
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import readline from "node:readline/promises";
import { fileURLToPath } from "node:url";

const VALID_TEMPLATES = new Set(["ui-kit", "headless"]);

const VALID_THEMES = new Set([
  "midnight-emerald",
  "blood-moon",
  "cyber-abyss",
  "toxic-fallout",
  "abyssal-teal",
  "velvet-plum",
  "daylight-mint",
]);

const TEXT_EXTENSIONS = new Set([
  ".json",
  ".md",
  ".html",
  ".css",
  ".ts",
  ".tsx",
  ".js",
  ".mjs",
  ".svg",
  ".webmanifest",
]);

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const TEMPLATES_DIR = path.resolve(__dirname, "..", "templates");

function printHelp() {
  console.log(`create-stentor-app — Scaffold a branded Stentor web messenger

Usage:
  create-stentor-app [options]

Options:
  --name <dir>            Target directory path (e.g. my-messenger)
  --template <id>         Template: ui-kit | headless (default: ui-kit)
  --server-url <url>      Stentor server HTTP(S) URL (default: http://127.0.0.1:8443)
  --brand <name>          Application brand name (default: Stentor)
  --theme <theme-id>      Default @stentor/ui theme (default: midnight-emerald)
  -h, --help              Show this help message

Themes:
  ${Array.from(VALID_THEMES).join(", ")}
`);
}

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      opts.help = true;
      continue;
    }
    const eqIdx = arg.indexOf("=");
    if (arg.startsWith("--") && eqIdx !== -1) {
      const key = arg.slice(2, eqIdx);
      const val = arg.slice(eqIdx + 1);
      assignOption(opts, key, val);
      continue;
    }
    if (arg.startsWith("--")) {
      const key = arg.slice(2);
      const val = argv[i + 1];
      if (val === undefined || val.startsWith("--")) {
        throw new Error(`Missing value for --${key}`);
      }
      i += 1;
      assignOption(opts, key, val);
      continue;
    }
    if (!opts.name) {
      opts.name = arg;
      continue;
    }
    throw new Error(`Unexpected argument: ${arg}`);
  }
  return opts;
}

function assignOption(opts, key, val) {
  switch (key) {
    case "name":
      opts.name = val;
      break;
    case "template":
      opts.template = val;
      break;
    case "server-url":
      opts.serverUrl = val;
      break;
    case "brand":
      opts.brand = val;
      break;
    case "theme":
      opts.theme = val;
      break;
    default:
      throw new Error(`Unknown option: --${key}`);
  }
}

function validateServerUrl(raw) {
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`Invalid --server-url "${raw}": expected a valid http:// or https:// URL`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Invalid --server-url "${raw}": protocol must be http: or https:`);
  }
  return raw.replace(/\/+$/, "");
}

function sanitizePackageName(dirName) {
  const base = path.basename(dirName).toLowerCase();
  const slug = base
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^[._-]+/, "")
    .replace(/-+$/, "");
  return slug || "stentor-app";
}

function escapeHtml(value) {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function escapeJsString(value) {
  return value
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/\r/g, "\\r")
    .replace(/\n/g, "\\n");
}

function applySubstitutions(content, ext, vars) {
  const esc =
    ext === ".html"
      ? escapeHtml
      : ext === ".json" || ext === ".ts" || ext === ".tsx" || ext === ".js" || ext === ".mjs"
        ? escapeJsString
        : (v) => v;

  return content
    .replaceAll("__STENTOR_BRAND__", esc(vars.brand))
    .replaceAll("__STENTOR_SERVER_URL__", esc(vars.serverUrl))
    .replaceAll("__STENTOR_THEME__", esc(vars.theme))
    .replaceAll("__STENTOR_PKG_NAME__", esc(vars.pkgName));
}

function copyTemplateDir(srcDir, dstDir, vars) {
  fs.mkdirSync(dstDir, { recursive: true });
  const entries = fs.readdirSync(srcDir, { withFileTypes: true });
  for (const entry of entries) {
    const srcPath = path.join(srcDir, entry.name);
    const outName = entry.name === "_gitignore" ? ".gitignore" : entry.name;
    const dstPath = path.join(dstDir, outName);

    if (entry.isDirectory()) {
      copyTemplateDir(srcPath, dstPath, vars);
    } else if (entry.isFile()) {
      const ext = path.extname(outName).toLowerCase();
      if (TEXT_EXTENSIONS.has(ext) || outName === ".gitignore") {
        const raw = fs.readFileSync(srcPath, "utf8");
        const rendered = applySubstitutions(raw, ext, vars);
        fs.writeFileSync(dstPath, rendered, "utf8");
      } else {
        fs.copyFileSync(srcPath, dstPath);
      }
    }
  }
}

async function promptMissing(opts) {
  const isInteractive = Boolean(process.stdin.isTTY && process.stdout.isTTY);
  const rl = isInteractive
    ? readline.createInterface({ input: process.stdin, output: process.stdout })
    : null;

  try {
    const ask = async (label, fallback) => {
      if (!rl) return fallback;
      const answer = (await rl.question(`${label} [${fallback}]: `)).trim();
      return answer || fallback;
    };

    const name = opts.name ?? (await ask("Project directory", "stentor-app"));
    const template = opts.template ?? (await ask("Template (ui-kit | headless)", "ui-kit"));
    const serverUrl = opts.serverUrl ?? (await ask("Stentor server URL", "http://127.0.0.1:8443"));
    const brand = opts.brand ?? (await ask("Brand name", "Stentor"));
    const theme = opts.theme ?? (await ask("Theme ID", "midnight-emerald"));

    return { name, template, serverUrl, brand, theme };
  } finally {
    rl?.close();
  }
}

async function main() {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.help) {
    printHelp();
    return;
  }

  const resolved = await promptMissing(parsed);

  if (!resolved.name || !resolved.name.trim()) {
    throw new Error("Project directory (--name) must not be empty");
  }
  if (!VALID_TEMPLATES.has(resolved.template)) {
    throw new Error(
      `Invalid --template "${resolved.template}". Expected one of: ${Array.from(VALID_TEMPLATES).join(", ")}`
    );
  }
  if (!VALID_THEMES.has(resolved.theme)) {
    throw new Error(
      `Invalid --theme "${resolved.theme}". Expected one of: ${Array.from(VALID_THEMES).join(", ")}`
    );
  }

  const serverUrl = validateServerUrl(resolved.serverUrl);
  const brand = resolved.brand.trim();
  if (!brand) {
    throw new Error("Brand name (--brand) must not be empty");
  }

  const targetDir = path.resolve(process.cwd(), resolved.name);
  if (fs.existsSync(targetDir)) {
    const existing = fs.readdirSync(targetDir);
    if (existing.length > 0) {
      throw new Error(`Target directory "${targetDir}" already exists and is not empty`);
    }
  }

  const templateDir = path.join(TEMPLATES_DIR, resolved.template);
  if (!fs.existsSync(templateDir)) {
    throw new Error(`Template directory not found: ${templateDir}`);
  }

  const vars = {
    brand,
    serverUrl,
    theme: resolved.theme,
    pkgName: sanitizePackageName(targetDir),
  };

  copyTemplateDir(templateDir, targetDir, vars);

  console.log(`Created ${vars.brand} (${resolved.template}) in ${targetDir}`);
  console.log(`  Server URL : ${vars.serverUrl}`);
  console.log(`  Theme      : ${vars.theme}`);
  console.log("");
  console.log("Next steps:");
  console.log(`  cd ${resolved.name}`);
  console.log("  npm install");
  console.log("  npm run dev");
}

main().catch((err) => {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
