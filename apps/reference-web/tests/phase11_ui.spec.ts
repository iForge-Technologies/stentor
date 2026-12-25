import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { expect, test, type Page } from "@playwright/test";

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
  const distDir = path.resolve(import.meta.dirname, "..", "dist");
  const port = await getFreePort();
  const url = `http://127.0.0.1:${port}`;

  if (!bin) {
    const mime: Record<string, string> = {
      ".html": "text/html; charset=utf-8",
      ".js": "application/javascript; charset=utf-8",
      ".css": "text/css; charset=utf-8",
      ".json": "application/json; charset=utf-8",
      ".svg": "image/svg+xml",
      ".png": "image/png",
      ".webmanifest": "application/manifest+json",
    };
    const srv = http.createServer((req, res) => {
      const reqPath = (req.url ?? "/").split("?")[0];
      if (reqPath === "/healthz") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ status: "ok" }));
        return;
      }
      if (reqPath === "/v1/auth/register" || reqPath === "/v1/auth/login") {
        let body = "";
        req.on("data", (c) => {
          body += String(c);
        });
        req.on("end", () => {
          const parsed = JSON.parse(body || "{}") as { username?: string };
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              account_id: "acct-ui-test",
              username: parsed.username ?? "tester",
              device_id: "dev-ui-test",
              device_token: "tok-ui-test",
            })
          );
        });
        return;
      }
      const target = reqPath === "/" ? "/index.html" : reqPath;
      let filePath = path.join(distDir, target);
      if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        filePath = path.join(distDir, "index.html");
      }
      const ext = path.extname(filePath);
      res.writeHead(200, { "Content-Type": mime[ext] ?? "application/octet-stream" });
      fs.createReadStream(filePath).pipe(res);
    });
    await new Promise<void>((resolve) => srv.listen(port, "127.0.0.1", resolve));
    return {
      url,
      close: async () => {
        await new Promise<void>((resolve) => srv.close(() => resolve()));
      },
    };
  }

  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "stentor-phase11-ui-"));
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

async function signUp(page: Page, username: string) {
  await page.getByRole("tab", { name: "Create account" }).click();
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password", { exact: true }).fill("StrongPass!123");
  await page.getByRole("button", { name: "Create account" }).click();
}

async function assertNoHorizontalOverflow(page: Page, label: string) {
  const overflow = await page.evaluate(() => {
    return document.documentElement.scrollWidth - document.documentElement.clientWidth;
  });
  expect(overflow, `${label} horizontal overflow`).toBeLessThanOrEqual(1);
}

test.describe("Phase 11 UI — Channels, Communities, Call Links & RTL", () => {
  test.beforeAll(() => {
    fs.mkdirSync(OUT_DIR, { recursive: true });
  });

  test("desktop 1440x900 captures & interactive flows + RTL Arabic", async ({ browser }) => {
    const server = await startStentor();
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    try {
      const page = await context.newPage();
      await page.goto(server.url, { waitUntil: "networkidle" });
      await signUp(page, "maya");

      const rail = page.getByRole("navigation", { name: "Primary navigation" });
      await expect(rail.locator(".sts-rail-group .sts-rail-btn")).toHaveCount(5);

      // 1. Broadcast Channels
      await rail.getByRole("button", { name: "Broadcast" }).click();
      await expect(page.getByRole("heading", { name: "Engineering Updates" })).toBeVisible();
      await page.waitForTimeout(180);
      await assertNoHorizontalOverflow(page, "channels-desktop");
      await page.screenshot({ path: path.join(OUT_DIR, "channels-desktop.png") });

      // Test interactive follow toggle & mute toggle
      await page.getByRole("button", { name: "Following" }).click();
      await expect(page.getByRole("button", { name: "Follow" })).toBeVisible();
      await page.getByRole("button", { name: "Follow" }).click();

      // 2. Communities
      await rail.getByRole("button", { name: "Communities" }).click();
      await expect(page.getByRole("heading", { name: "Stentor Open Source" })).toBeVisible();
      await expect(page.getByText("Members & Roles (418)")).toBeVisible();
      await page.waitForTimeout(180);
      await assertNoHorizontalOverflow(page, "communities-desktop");
      await page.screenshot({ path: path.join(OUT_DIR, "communities-desktop.png") });

      // 3. Shareable Call Links
      await rail.getByRole("button", { name: "Calls" }).click();
      await expect(page.getByRole("heading", { name: "Create Shareable Call Link" })).toBeVisible();
      await expect(page.getByRole("heading", { name: "Active Call Links" })).toBeVisible();
      await page.waitForTimeout(180);
      await assertNoHorizontalOverflow(page, "call-links-desktop");
      await page.screenshot({ path: path.join(OUT_DIR, "call-links-desktop.png") });

      // Generate a new link & verify it appears
      await page.getByRole("button", { name: "Generate Link" }).click();
      await expect(page.getByText("Instant Encrypted Sync")).toBeVisible();

      // 4. RTL Arabic locale verification
      await page.goto(`${server.url}?lang=ar`, { waitUntil: "networkidle" });
      await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
      await expect(page.locator("html")).toHaveAttribute("lang", "ar");
      await signUp(page, "omar");

      const arRail = page.getByRole("navigation", { name: "التنقل الرئيسي" });
      await arRail.getByRole("button", { name: "المجتمعات" }).click();
      await expect(page.getByRole("heading", { name: "Stentor Open Source" })).toBeVisible();
      await page.waitForTimeout(180);
      await assertNoHorizontalOverflow(page, "rtl-communities-desktop");
      await page.screenshot({ path: path.join(OUT_DIR, "rtl-communities-desktop.png") });
    } finally {
      await context.close();
      await server.close();
    }
  });

  test("mobile 390x844 captures with zero overflow", async ({ browser }) => {
    const server = await startStentor();
    const context = await browser.newContext({
      viewport: { width: 390, height: 844 },
      isMobile: true,
      hasTouch: true,
    });
    try {
      const page = await context.newPage();
      await page.goto(server.url, { waitUntil: "networkidle" });
      await signUp(page, "devon");

      const mobileNav = page.getByRole("navigation", { name: "Mobile navigation" });
      await expect(mobileNav.getByRole("button")).toHaveCount(5);

      // 1. Broadcast Channels mobile (open active channel detail)
      await mobileNav.getByRole("button", { name: "Broadcast" }).click();
      await page.getByRole("listitem").first().click();
      await expect(page.getByRole("heading", { name: "Engineering Updates" })).toBeVisible();
      await page.waitForTimeout(180);
      await assertNoHorizontalOverflow(page, "channels-mobile");
      await page.screenshot({ path: path.join(OUT_DIR, "channels-mobile.png") });

      // 2. Communities mobile (open active community detail)
      await mobileNav.getByRole("button", { name: "Communities" }).click();
      await page.locator(".stcm-tree-root").first().click();
      await expect(page.getByRole("heading", { name: "Stentor Open Source" })).toBeVisible();
      await page.waitForTimeout(180);
      await assertNoHorizontalOverflow(page, "communities-mobile");
      await page.screenshot({ path: path.join(OUT_DIR, "communities-mobile.png") });

      // 3. Call Links mobile
      await mobileNav.getByRole("button", { name: "Calls" }).click();
      await expect(page.getByRole("heading", { name: "Create Shareable Call Link" })).toBeVisible();
      await page.waitForTimeout(180);
      await assertNoHorizontalOverflow(page, "call-links-mobile");
      await page.screenshot({ path: path.join(OUT_DIR, "call-links-mobile.png") });
    } finally {
      await context.close();
      await server.close();
    }
  });
});
