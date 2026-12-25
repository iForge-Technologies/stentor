import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { expect, test, type Page } from "@playwright/test";

interface GroupPeerStats {
  connectionState: RTCPeerConnectionState;
  outboundBytesSent: number;
  inboundBytesReceived: number;
  outboundPacketsSent: number;
  inboundPacketsReceived: number;
  activeLocalTracks: number;
  activeRemoteTracks: number;
  sframeMode: "script-transform" | "insertable-streams" | "unsupported";
  sframeEncryptedFrames: number;
  sframeDecryptedFrames: number;
  sframeDroppedFrames: number;
  sframeEncryptErrors: number;
  sframeWireDiffersFromPlaintext: boolean;
  remoteVideoTracks: {
    id: string;
    enabled: boolean;
    readyState: MediaStreamTrackState;
    contentHint: string;
  }[];
}

interface GroupAggregatedStats {
  peerCount: number;
  allClosed: boolean;
  outboundBytesSent: number;
  inboundBytesReceived: number;
  outboundPacketsSent: number;
  inboundPacketsReceived: number;
  activeLocalTracks: number;
  activeRemoteTracks: number;
  sframeModes: ("script-transform" | "insertable-streams" | "unsupported")[];
  sframeEncryptedFrames: number;
  sframeDecryptedFrames: number;
  sframeDroppedFrames: number;
  sframeEncryptErrors: number;
  sframeWireDiffersFromPlaintext: boolean;
  receivedScreenTracks: {
    peerId: string;
    trackId: string;
    contentHint: string;
    readyState: MediaStreamTrackState;
  }[];
  peers: Record<string, GroupPeerStats>;
}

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

function findLocalStentorBinary(): string | null {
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
      // Server still starting.
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`Timed out waiting for ${url}/healthz`);
}

async function resolveStentorServer(): Promise<ServerHandle | null> {
  const envUrl = process.env.STENTOR_TEST_URL;
  if (envUrl) {
    const clean = envUrl.replace(/\/$/, "");
    await waitForHealth(clean);
    return { url: clean, close: async () => undefined };
  }

  const bin = findLocalStentorBinary();
  if (!bin) {
    return null;
  }

  const port = await getFreePort();
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "stentor-group-e2e-"));
  const url = `http://127.0.0.1:${port}`;
  const dbPath = path.join(dataDir, "stentor.db").replace(/\\/g, "/");
  const blobsPath = path.join(dataDir, "blobs").replace(/\\/g, "/");
  const cfgPath = path.join(dataDir, "stentor.toml");
  fs.writeFileSync(
    cfgPath,
    [
      `[server]`,
      `listen = "127.0.0.1:${port}"`,
      `public_url = "${url}"`,
      `[storage]`,
      `backend = "sqlite"`,
      `url = "sqlite://${dbPath}?mode=rwc"`,
      `[blobs]`,
      `path = "${blobsPath}"`,
      `[auth]`,
      `registration = "open"`,
      `[calls]`,
      `turn_enabled = false`,
      `turns_mode = "off"`,
      `[sfu]`,
      `enabled = true`,
      `listen_udp = "127.0.0.1:0"`,
    ].join("\n"),
    "utf8"
  );
  let child: ChildProcess | null = spawn(
    bin,
    ["--config", cfgPath, "serve"],
    {
      stdio: "ignore",
      env: { ...process.env, RUST_LOG: "warn" },
    }
  );

  try {
    await waitForHealth(url);
  } catch (err) {
    child.kill();
    fs.rmSync(dataDir, { recursive: true, force: true });
    throw err;
  }

  return {
    url,
    close: async () => {
      if (child && !child.killed) {
        child.kill();
        await new Promise<void>((resolve) => {
          child?.once("exit", () => resolve());
          setTimeout(resolve, 2_000);
        });
      }
      child = null;
      fs.rmSync(dataDir, { recursive: true, force: true });
    },
  };
}

async function registerUser(
  serverUrl: string,
  username: string,
  password: string
): Promise<{ account_id: string; device_id: string; device_token: string }> {
  const res = await fetch(`${serverUrl}/v1/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username,
      password,
      device_label: "playwright-group-e2e",
    }),
  });
  if (!res.ok) {
    throw new Error(`register ${username} failed (${res.status}): ${await res.text()}`);
  }
  return (await res.json()) as {
    account_id: string;
    device_id: string;
    device_token: string;
  };
}

async function pumpIce(
  fromPage: Page,
  fromPeerId: string,
  toPage: Page,
  toPeerId: string
): Promise<void> {
  const candidates = await fromPage.evaluate(
    (pid) => window.__stentorGroupCall?.drainPeerIceCandidates(pid) ?? [],
    fromPeerId
  );
  for (const cand of candidates) {
    await toPage.evaluate(
      async ({ pid, c }) => {
        await window.__stentorGroupCall?.addPeerIceCandidate(pid, c);
      },
      { pid: toPeerId, c: cand }
    );
  }
}

async function connectPair(
  offerPage: Page,
  offerPeerId: string,
  answerPage: Page,
  answerPeerId: string
): Promise<void> {
  const offer = await offerPage.evaluate(async (pid) => {
    if (!window.__stentorGroupCall) throw new Error("__stentorGroupCall missing");
    return window.__stentorGroupCall.startPeerOffer(pid, {
      audio: true,
      video: true,
      simulcast: true,
    });
  }, offerPeerId);
  expect(offer.type).toBe("offer");
  expect(offer.sdp).toBeTruthy();

  const answer = await answerPage.evaluate(
    async ({ pid, sdp }) => {
      if (!window.__stentorGroupCall) throw new Error("__stentorGroupCall missing");
      return window.__stentorGroupCall.acceptPeerOffer(pid, sdp, {
        audio: true,
        video: true,
        simulcast: true,
      });
    },
    { pid: answerPeerId, sdp: offer.sdp! }
  );
  expect(answer.type).toBe("answer");
  expect(answer.sdp).toBeTruthy();

  await offerPage.evaluate(
    async ({ pid, sdp }) => {
      if (!window.__stentorGroupCall) throw new Error("__stentorGroupCall missing");
      await window.__stentorGroupCall.applyPeerAnswer(pid, sdp);
    },
    { pid: offerPeerId, sdp: answer.sdp! }
  );
}

async function renegotiatePair(
  offerPage: Page,
  offerPeerId: string,
  answerPage: Page,
  answerPeerId: string
): Promise<void> {
  const offer = await offerPage.evaluate(async (pid) => {
    if (!window.__stentorGroupCall) throw new Error("__stentorGroupCall missing");
    return window.__stentorGroupCall.renegotiatePeer(pid);
  }, offerPeerId);
  expect(offer.sdp).toBeTruthy();

  const answer = await answerPage.evaluate(
    async ({ pid, sdp }) => {
      if (!window.__stentorGroupCall) throw new Error("__stentorGroupCall missing");
      return window.__stentorGroupCall.acceptPeerOffer(pid, sdp);
    },
    { pid: answerPeerId, sdp: offer.sdp! }
  );
  expect(answer.sdp).toBeTruthy();

  await offerPage.evaluate(
    async ({ pid, sdp }) => {
      if (!window.__stentorGroupCall) throw new Error("__stentorGroupCall missing");
      await window.__stentorGroupCall.applyPeerAnswer(pid, sdp);
    },
    { pid: offerPeerId, sdp: answer.sdp! }
  );
}

test.describe("Phase 7 group calls with SFrame E2EE and screen share", () => {
  test("3 Chromium contexts exchange SFrame-encrypted media and screen share, then tear down cleanly", async ({
    browser,
  }) => {
    const server = await resolveStentorServer();
    test.skip(
      !server,
      "Neither STENTOR_TEST_URL nor a local stentor binary was found; build stentor or set STENTOR_TEST_URL to run live group call E2E"
    );

    const runId = Date.now();
    const roomId = `group-e2e-${runId}`;
    const exporterSecretHex = crypto.randomBytes(32).toString("hex");

    const contextA = await browser.newContext({
      permissions: ["camera", "microphone"],
    });
    const contextB = await browser.newContext({
      permissions: ["camera", "microphone"],
    });
    const contextC = await browser.newContext({
      permissions: ["camera", "microphone"],
    });

    try {
      // Authenticate all 3 participants against live `stentor serve`.
      const [authA, authB, authC] = await Promise.all([
        registerUser(server!.url, `alice_${runId}`, "StrongPass!123"),
        registerUser(server!.url, `bob_${runId}`, "StrongPass!123"),
        registerUser(server!.url, `carol_${runId}`, "StrongPass!123"),
      ]);
      expect(authA.device_token).toBeTruthy();
      expect(authB.device_token).toBeTruthy();
      expect(authC.device_token).toBeTruthy();

      const pageA = await contextA.newPage();
      const pageB = await contextB.newPage();
      const pageC = await contextC.newPage();
      const errors: string[] = [];
      pageA.on("pageerror", (e) => errors.push(`A: ${e.message}`));
      pageB.on("pageerror", (e) => errors.push(`B: ${e.message}`));
      pageC.on("pageerror", (e) => errors.push(`C: ${e.message}`));

      await Promise.all([pageA.goto("/"), pageB.goto("/"), pageC.goto("/")]);

      // Existing 1:1 call hook & status must remain intact.
      await expect(pageA.getByTestId("call-status")).toContainText("idle");
      await expect(pageB.getByTestId("call-status")).toContainText("idle");
      await expect(pageC.getByTestId("call-status")).toContainText("idle");

      // Create GroupCallClient peer links with SFrame encoded transforms required.
      const createPeerOn = async (
        page: Page,
        peerId: string,
        senderId: number
      ) => {
        await page.evaluate(
          ({ pid, gid, sid, secret }) => {
            if (!window.__stentorGroupCall) {
              throw new Error("__stentorGroupCall missing");
            }
            window.__stentorGroupCall.createPeer(pid, {
              groupId: gid,
              senderId: sid,
              epoch: 1,
              exporterSecretHex: secret,
              lastN: 4,
              requireSframe: true,
            });
          },
          { pid: peerId, gid: roomId, sid: senderId, secret: exporterSecretHex }
        );
      };

      await Promise.all([
        createPeerOn(pageA, "to-b", 1),
        createPeerOn(pageA, "to-c", 1),
        createPeerOn(pageB, "to-a", 2),
        createPeerOn(pageB, "to-c", 2),
        createPeerOn(pageC, "to-a", 3),
        createPeerOn(pageC, "to-b", 3),
      ]);

      // Establish full 3-way mesh over real RTCPeerConnections with SFrame transforms.
      await connectPair(pageA, "to-b", pageB, "to-a");
      await connectPair(pageA, "to-c", pageC, "to-a");
      await connectPair(pageB, "to-c", pageC, "to-b");

      const pumpAllIce = async () => {
        await Promise.all([
          pumpIce(pageA, "to-b", pageB, "to-a"),
          pumpIce(pageB, "to-a", pageA, "to-b"),
          pumpIce(pageA, "to-c", pageC, "to-a"),
          pumpIce(pageC, "to-a", pageA, "to-c"),
          pumpIce(pageB, "to-c", pageC, "to-b"),
          pumpIce(pageC, "to-b", pageB, "to-c"),
        ]);
      };

      const getStats = async (page: Page): Promise<GroupAggregatedStats> =>
        page.evaluate(async () => {
          if (!window.__stentorGroupCall) {
            throw new Error("__stentorGroupCall missing");
          }
          return window.__stentorGroupCall.getAggregatedStats();
        });

      // Wait until all 3 participants report live RTP flow + SFrame encrypt/decrypt.
      const mediaDeadline = Date.now() + 25_000;
      let statsA: GroupAggregatedStats | null = null;
      let statsB: GroupAggregatedStats | null = null;
      let statsC: GroupAggregatedStats | null = null;

      while (Date.now() < mediaDeadline) {
        await pumpAllIce();
        [statsA, statsB, statsC] = await Promise.all([
          getStats(pageA),
          getStats(pageB),
          getStats(pageC),
        ]);
        const ready = [statsA, statsB, statsC].every(
          (s) =>
            s.outboundBytesSent > 0 &&
            s.inboundBytesReceived > 0 &&
            s.sframeEncryptedFrames > 0 &&
            s.sframeDecryptedFrames > 0 &&
            s.sframeWireDiffersFromPlaintext
        );
        if (ready) break;
        await pageA.waitForTimeout(250);
      }

      for (const [label, st] of [
        ["A", statsA],
        ["B", statsB],
        ["C", statsC],
      ] as const) {
        if (st && (st.inboundBytesReceived === 0 || st.sframeDecryptedFrames === 0 || st.sframeDroppedFrames > 0)) {
          console.log(`DEBUG stats ${label}:`, JSON.stringify(st));
        }
        expect(st, `stats ${label} missing`).not.toBeNull();
        expect(st!.sframeModes.length, `${label} sframe mode`).toBeGreaterThan(0);
        expect(st!.sframeModes, `${label} must not be unsupported`).not.toContain(
          "unsupported"
        );
        expect(st!.outboundBytesSent, `${label} bytesSent`).toBeGreaterThan(0);
        expect(st!.inboundBytesReceived, `${label} bytesReceived`).toBeGreaterThan(
          0
        );
        expect(
          st!.sframeEncryptedFrames,
          `${label} encryptedFrames`
        ).toBeGreaterThan(0);
        expect(
          st!.sframeDecryptedFrames,
          `${label} decryptedFrames`
        ).toBeGreaterThan(0);
        expect(
          st!.sframeDroppedFrames,
          `${label} droppedFrames (tolerate initial pre-attach frame race)`
        ).toBeLessThanOrEqual(2);
        expect(st!.sframeEncryptErrors, `${label} encryptErrors`).toBe(0);
        expect(
          st!.sframeWireDiffersFromPlaintext,
          `${label} wire ciphertext differs from plaintext`
        ).toBe(true);
      }

      // Participant A publishes a synthetic canvas-based screen-share track (`contentHint = "detail"`).
      const shareB = await pageA.evaluate(async () => {
        return window.__stentorGroupCall!.startPeerScreenShare("to-b");
      });
      const shareC = await pageA.evaluate(async () => {
        return window.__stentorGroupCall!.startPeerScreenShare("to-c");
      });
      expect(shareB.contentHint).toBe("detail");
      expect(shareC.contentHint).toBe("detail");

      await renegotiatePair(pageA, "to-b", pageB, "to-a");
      await renegotiatePair(pageA, "to-c", pageC, "to-a");

      // Wait for both B and C to receive A's screen-share track.
      const shareDeadline = Date.now() + 15_000;
      let screenOnB = false;
      let screenOnC = false;
      while (Date.now() < shareDeadline) {
        await pumpAllIce();
        const [sb, sc] = await Promise.all([getStats(pageB), getStats(pageC)]);
        // Note: browsers may or may not propagate sender contentHint across SDP;
        // verify each receiver now sees at least 2 remote video tracks (camera + screen).
        screenOnB =
          sb.receivedScreenTracks.length > 0 ||
          Object.values(sb.peers).some((p) => p.remoteVideoTracks.length >= 2);
        screenOnC =
          sc.receivedScreenTracks.length > 0 ||
          Object.values(sc.peers).some((p) => p.remoteVideoTracks.length >= 2);
        if (screenOnB && screenOnC) break;
        await pageA.waitForTimeout(250);
      }
      expect(screenOnB, "B should receive A's screen-share video track").toBe(
        true
      );
      expect(screenOnC, "C should receive A's screen-share video track").toBe(
        true
      );

      // Clean Leave / teardown across all 3 contexts.
      await Promise.all([
        pageA.evaluate(() => window.__stentorGroupCall?.leaveAll()),
        pageB.evaluate(() => window.__stentorGroupCall?.leaveAll()),
        pageC.evaluate(() => window.__stentorGroupCall?.leaveAll()),
      ]);

      const [afterA, afterB, afterC] = await Promise.all([
        getStats(pageA),
        getStats(pageB),
        getStats(pageC),
      ]);
      for (const [label, st] of [
        ["A", afterA],
        ["B", afterB],
        ["C", afterC],
      ] as const) {
        expect(st.allClosed, `${label} all PCs closed`).toBe(true);
        expect(st.activeLocalTracks, `${label} 0 local tracks`).toBe(0);
        expect(st.activeRemoteTracks, `${label} 0 remote tracks`).toBe(0);
      }

      expect(errors).toEqual([]);
    } finally {
      await contextA.close();
      await contextB.close();
      await contextC.close();
      await server?.close();
    }
  });
});
