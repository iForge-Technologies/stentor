import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { expect, test } from "@playwright/test";

const OUT_DIR = path.resolve(
  import.meta.dirname,
  "..",
  "..",
  "..",
  "docs",
  "features",
  "assets",
  "ui-kit"
);

const ALL_THEMES = [
  { id: "midnight-emerald", code: "01", name: "Midnight Emerald" },
  { id: "blood-moon", code: "02", name: "Blood Moon" },
  { id: "cyber-abyss", code: "03", name: "Cyber Abyss" },
  { id: "toxic-fallout", code: "04", name: "Toxic Fallout" },
  { id: "abyssal-teal", code: "05", name: "Abyssal Teal" },
  { id: "velvet-plum", code: "06", name: "Velvet Plum" },
  { id: "daylight-mint", code: "07", name: "Daylight Mint" },
] as const;

interface ServerHandle {
  url: string;
  close: () => Promise<void>;
}

async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close();
        reject(new Error("failed to allocate free port"));
        return;
      }
      const { port } = addr;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
    srv.on("error", reject);
  });
}

function findStentorBinary(): string | null {
  const exe = process.platform === "win32" ? "stentor.exe" : "stentor";
  const repoRoot = path.resolve(import.meta.dirname, "..", "..", "..");
  const candidates = [
    path.join(repoRoot, "target", "release", exe),
    path.join(repoRoot, "target", "debug", exe),
  ];
  return candidates.find((c) => fs.existsSync(c)) ?? null;
}

async function waitForHealth(url: string, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${url}/healthz`);
      if (res.ok) return;
    } catch {
      // Server still booting.
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url}/healthz`);
}

async function startStentor(): Promise<ServerHandle> {
  const bin = findStentorBinary();
  if (!bin) throw new Error("stentor binary not found");
  const distDir = path.resolve(import.meta.dirname, "..", "dist");
  const port = await getFreePort();
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "stentor-uikit-doc-"));
  const url = `http://127.0.0.1:${port}`;
  const dbPath = path.join(dataDir, "stentor.db").replace(/\\/g, "/");
  const blobsPath = path.join(dataDir, "blobs").replace(/\\/g, "/");
  const cfgPath = path.join(dataDir, "stentor.toml");

  fs.writeFileSync(
    cfgPath,
    [
      "[server]",
      `listen = "127.0.0.1:${port}"`,
      `public_url = "${url}"`,
      "[storage]",
      `backend = "sqlite"`,
      `url = "sqlite://${dbPath}?mode=rwc"`,
      "[auth]",
      `registration = "open"`,
      `min_password_len = 8`,
      "[blobs]",
      `path = "${blobsPath}"`,
      "[calls]",
      `turn_enabled = false`,
      "[sfu]",
      `enabled = false`,
      "[observability]",
      `metrics_enabled = true`,
    ].join("\n"),
    "utf8"
  );

  const child: ChildProcess = spawn(bin, ["--config", cfgPath, "serve"], {
    env: { ...process.env, STENTOR_STATIC_UI_DIR: distDir },
    stdio: "pipe",
  });

  await waitForHealth(url);
  return {
    url,
    close: async () => {
      if (!child.killed) {
        child.kill();
        await new Promise<void>((resolve) => {
          child.once("exit", () => resolve());
          setTimeout(resolve, 2000);
        });
      }
      fs.rmSync(dataDir, { recursive: true, force: true });
    },
  };
}

test.describe("Stentor 7-Theme UI Kit Docs Capture", () => {
  test.beforeAll(() => {
    fs.mkdirSync(OUT_DIR, { recursive: true });
  });

  test("desktop 1440x900 all 7 themes + settings picker + auth", async ({ browser }) => {
    const server = await startStentor();
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    try {
      const page = await context.newPage();
      await page.goto(server.url, { waitUntil: "networkidle" });
      await page.screenshot({ path: path.join(OUT_DIR, "auth-desktop.png") });

      await page.getByRole("tab", { name: "Create account" }).click();
      await page.getByLabel("Display name").fill("Maya Lin");
      await page.getByLabel("Username").fill("maya");
      await page.getByLabel("Password", { exact: true }).fill("StrongPass!123");
      await page.getByRole("button", { name: "Create account" }).click();

      const rail = page.getByRole("navigation", { name: "Primary navigation" });
      await expect(rail.locator(".sts-rail-group .sts-rail-btn")).toHaveCount(5);

      await rail.getByRole("button", { name: "Settings" }).click();
      await expect(page.getByRole("heading", { name: "Appearance" })).toBeVisible();
      await page.waitForTimeout(160);
      await page.screenshot({ path: path.join(OUT_DIR, "settings-themes.png") });

      for (const t of ALL_THEMES) {
        await rail.getByRole("button", { name: "Settings" }).click();
        await page.getByRole("button", { name: new RegExp(t.name, "i") }).click();
        await expect(page.locator(".st-root")).toHaveAttribute("data-theme", t.id);
        await rail.getByRole("button", { name: "Chats" }).click();
        await page.waitForTimeout(160);
        await page.screenshot({ path: path.join(OUT_DIR, `${t.code}-${t.id}-desktop.png`) });
      }
    } finally {
      await context.close();
      await server.close();
    }
  });

  test("mobile 390x844 all 7 themes + auth", async ({ browser }) => {
    const server = await startStentor();
    const context = await browser.newContext({
      viewport: { width: 390, height: 844 },
      isMobile: true,
      hasTouch: true,
    });
    try {
      const page = await context.newPage();
      await page.goto(server.url, { waitUntil: "networkidle" });
      await page.screenshot({ path: path.join(OUT_DIR, "auth-mobile.png") });

      await page.getByRole("tab", { name: "Create account" }).click();
      await page.getByLabel("Username").fill("devon");
      await page.getByLabel("Password", { exact: true }).fill("strong-pass-456");
      await page.getByRole("button", { name: "Create account" }).click();

      const mobileNav = page.getByRole("navigation", { name: "Mobile navigation" });
      await expect(mobileNav.getByRole("button")).toHaveCount(5);

      for (const t of ALL_THEMES) {
        await mobileNav.getByRole("button", { name: "Settings" }).click();
        await page.getByRole("button", { name: "Appearance" }).click();
        await page.getByRole("button", { name: new RegExp(t.name, "i") }).click();
        await expect(page.locator(".st-root")).toHaveAttribute("data-theme", t.id);
        await mobileNav.getByRole("button", { name: "Chats" }).click();
        await page.waitForTimeout(160);
        await page.screenshot({ path: path.join(OUT_DIR, `${t.code}-${t.id}-mobile.png`) });
      }
    } finally {
      await context.close();
      await server.close();
    }
  });
});
