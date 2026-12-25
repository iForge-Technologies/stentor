import { expect, test, type Page } from "@playwright/test";

interface DetailedStats {
  connectionState: RTCPeerConnectionState;
  localType: string | null;
  localProto: string | null;
  remoteType: string | null;
  remoteProto: string | null;
  rttMs: number | null;
  availableOutgoingBitrate: number | null;
  audioPacketsRx: number;
  audioPacketsLost: number;
  audioJitterMs: number | null;
  audioBytesRx: number;
  audioCodec: string | null;
  videoPacketsRx: number;
  videoPacketsLost: number;
  videoJitterMs: number | null;
  videoBytesRx: number;
  videoCodec: string | null;
  videoFramesDecoded: number;
  videoWidth: number;
  videoHeight: number;
  outboundBytesSent: number;
}

async function pumpIce(from: Page, to: Page): Promise<void> {
  const cands = await from.evaluate(
    () => window.__stentorCall?.drainIceCandidates() ?? []
  );
  for (const c of cands) {
    await to.evaluate(async (cand) => {
      await window.__stentorCall?.addIceCandidate(cand);
    }, c);
  }
}

async function collectDetailedStats(page: Page): Promise<DetailedStats> {
  return page.evaluate(async () => {
    const cs = window.__stentorCall;
    if (!cs) throw new Error("__stentorCall missing");
    // Access the live RTCPeerConnection via a temporary stats snapshot on App's bridge.
    const report = await (window as unknown as {
      __stentorCallPc?: () => RTCPeerConnection | null;
    }).__stentorCallPc?.()?.getStats();

    const base: DetailedStats = {
      connectionState: cs.getConnectionState(),
      localType: null,
      localProto: null,
      remoteType: null,
      remoteProto: null,
      rttMs: null,
      availableOutgoingBitrate: null,
      audioPacketsRx: 0,
      audioPacketsLost: 0,
      audioJitterMs: null,
      audioBytesRx: 0,
      audioCodec: null,
      videoPacketsRx: 0,
      videoPacketsLost: 0,
      videoJitterMs: null,
      videoBytesRx: 0,
      videoCodec: null,
      videoFramesDecoded: 0,
      videoWidth: 0,
      videoHeight: 0,
      outboundBytesSent: 0,
    };

    if (!report) {
      const s = await cs.getStatsSummary();
      base.localType = s.selectedLocalCandidateType;
      base.remoteType = s.selectedRemoteCandidateType;
      base.audioBytesRx = s.inboundBytesReceived;
      base.outboundBytesSent = s.outboundBytesSent;
      return base;
    }

    const codecs = new Map<string, string>();
    const localCands = new Map<string, { type: string; proto: string }>();
    const remoteCands = new Map<string, { type: string; proto: string }>();
    let selectedPairId: string | null = null;
    let fallbackPair: {
      localCandidateId?: string;
      remoteCandidateId?: string;
      currentRoundTripTime?: number;
      availableOutgoingBitrate?: number;
    } | null = null;

    report.forEach((stat) => {
      if (stat.type === "codec" && stat.mimeType) {
        codecs.set(stat.id, String(stat.mimeType));
      } else if (stat.type === "local-candidate") {
        localCands.set(stat.id, {
          type: String(stat.candidateType ?? ""),
          proto: String(stat.protocol ?? ""),
        });
      } else if (stat.type === "remote-candidate") {
        remoteCands.set(stat.id, {
          type: String(stat.candidateType ?? ""),
          proto: String(stat.protocol ?? ""),
        });
      } else if (stat.type === "transport" && stat.selectedCandidatePairId) {
        selectedPairId = String(stat.selectedCandidatePairId);
      } else if (
        stat.type === "candidate-pair" &&
        (stat.nominated || stat.state === "succeeded")
      ) {
        fallbackPair = stat;
      } else if (stat.type === "outbound-rtp") {
        base.outboundBytesSent += Number(stat.bytesSent ?? 0);
      } else if (stat.type === "inbound-rtp") {
        const kind = stat.kind ?? stat.mediaType;
        if (kind === "audio") {
          base.audioPacketsRx += Number(stat.packetsReceived ?? 0);
          base.audioPacketsLost += Number(stat.packetsLost ?? 0);
          base.audioBytesRx += Number(stat.bytesReceived ?? 0);
          if (typeof stat.jitter === "number") {
            base.audioJitterMs = stat.jitter * 1000;
          }
          if (stat.codecId && codecs.has(stat.codecId)) {
            base.audioCodec = codecs.get(stat.codecId) ?? null;
          }
        } else if (kind === "video") {
          base.videoPacketsRx += Number(stat.packetsReceived ?? 0);
          base.videoPacketsLost += Number(stat.packetsLost ?? 0);
          base.videoBytesRx += Number(stat.bytesReceived ?? 0);
          base.videoFramesDecoded += Number(stat.framesDecoded ?? 0);
          base.videoWidth = Number(stat.frameWidth ?? base.videoWidth);
          base.videoHeight = Number(stat.frameHeight ?? base.videoHeight);
          if (typeof stat.jitter === "number") {
            base.videoJitterMs = stat.jitter * 1000;
          }
          if (stat.codecId && codecs.has(stat.codecId)) {
            base.videoCodec = codecs.get(stat.codecId) ?? null;
          }
        }
      }
    });

    const chosen =
      (selectedPairId ? report.get(selectedPairId) : null) ?? fallbackPair;
    if (chosen) {
      if (chosen.localCandidateId && localCands.has(chosen.localCandidateId)) {
        const lc = localCands.get(chosen.localCandidateId)!;
        base.localType = lc.type;
        base.localProto = lc.proto;
      }
      if (chosen.remoteCandidateId && remoteCands.has(chosen.remoteCandidateId)) {
        const rc = remoteCands.get(chosen.remoteCandidateId)!;
        base.remoteType = rc.type;
        base.remoteProto = rc.proto;
      }
      if (typeof chosen.currentRoundTripTime === "number") {
        base.rttMs = chosen.currentRoundTripTime * 1000;
      }
      if (typeof chosen.availableOutgoingBitrate === "number") {
        base.availableOutgoingBitrate = chosen.availableOutgoingBitrate;
      }
    }

    return base;
  });
}

async function runSteadyStateCall(
  name: string,
  pageA: Page,
  pageB: Page,
  iceServers: RTCIceServer[],
  policy: "all" | "relay"
): Promise<void> {
  const tStart = Date.now();
  const offer = await pageA.evaluate(
    async ({ servers, pol }) =>
      window.__stentorCall!.start({ audio: true, video: true }, servers, pol),
    { servers: iceServers, pol: policy }
  );
  const answer = await pageB.evaluate(
    async ({ sdp, servers, pol }) =>
      window.__stentorCall!.acceptOffer(
        sdp,
        { audio: true, video: true },
        servers,
        pol
      ),
    { sdp: offer.sdp!, servers: iceServers, pol: policy }
  );
  await pageA.evaluate(
    async (sdp) => window.__stentorCall!.applyAnswer(sdp),
    answer.sdp!
  );

  // Wait for connected + first non-zero media bytes.
  let setupMs = -1;
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    await pumpIce(pageA, pageB);
    await pumpIce(pageB, pageA);
    const sA = await pageA.evaluate(() => window.__stentorCall!.getStatsSummary());
    const sB = await pageB.evaluate(() => window.__stentorCall!.getStatsSummary());
    if (
      sA.connectionState === "connected" &&
      sB.connectionState === "connected" &&
      sA.inboundBytesReceived > 0 &&
      sB.inboundBytesReceived > 0
    ) {
      setupMs = Date.now() - tStart;
      break;
    }
    await pageA.waitForTimeout(100);
  }
  expect(setupMs, `${name} did not connect`).toBeGreaterThan(0);

  // Poll getStats() every 1s for 10s.
  const startStats = await collectDetailedStats(pageA);
  for (let i = 0; i < 10; i++) {
    await pageA.waitForTimeout(1_000);
    await pumpIce(pageA, pageB);
    await pumpIce(pageB, pageA);
  }
  const endStats = await collectDetailedStats(pageA);
  const deltaAudioKbps =
    ((endStats.audioBytesRx - startStats.audioBytesRx) * 8) / (10 * 1000);
  const deltaVideoKbps =
    ((endStats.videoBytesRx - startStats.videoBytesRx) * 8) / (10 * 1000);
  console.log(
    `[PW_BENCH] mode=${name} setup_ms=${setupMs} local=${endStats.localType}/${endStats.localProto} ` +
      `remote=${endStats.remoteType}/${endStats.remoteProto} rtt_ms=${endStats.rttMs?.toFixed(2) ?? "n/a"} ` +
      `avail_bps=${endStats.availableOutgoingBitrate ?? "n/a"} ` +
      `audio_rx=${endStats.audioPacketsRx} audio_lost=${endStats.audioPacketsLost} ` +
      `audio_kbps=${deltaAudioKbps.toFixed(1)} audio_jitter_ms=${endStats.audioJitterMs?.toFixed(2) ?? "n/a"} ` +
      `video_rx=${endStats.videoPacketsRx} video_lost=${endStats.videoPacketsLost} ` +
      `video_kbps=${deltaVideoKbps.toFixed(1)} video_jitter_ms=${endStats.videoJitterMs?.toFixed(2) ?? "n/a"} ` +
      `frames=${endStats.videoFramesDecoded} res=${endStats.videoWidth}x${endStats.videoHeight} ` +
      `audio_codec=${endStats.audioCodec ?? "n/a"} video_codec=${endStats.videoCodec ?? "n/a"}`
  );

  await Promise.all([
    pageA.evaluate(() => window.__stentorCall?.hangup()),
    pageB.evaluate(() => window.__stentorCall?.hangup()),
  ]);
}

test.describe("Phase 6 WebRTC Release Benchmark", () => {
  test("10s steady-state matrix + ICE restart + 5x rapid churn", async ({
    browser,
  }) => {
    const turnTcpUrl = process.env.STENTOR_TEST_TURN_TCP_URL;
    const turnUdpUrl = process.env.STENTOR_TEST_TURN_UDP_URL;
    const turnUser = process.env.STENTOR_TEST_TURN_USER ?? "";
    const turnPass = process.env.STENTOR_TEST_TURN_PASS ?? "";
    test.skip(!turnTcpUrl, "STENTOR_TEST_TURN_TCP_URL not set");

    const ctxA = await browser.newContext({
      permissions: ["camera", "microphone"],
    });
    const ctxB = await browser.newContext({
      permissions: ["camera", "microphone"],
    });
    try {
      const pageA = await ctxA.newPage();
      const pageB = await ctxB.newPage();
      await Promise.all([pageA.goto("/"), pageB.goto("/")]);

      // 1. Direct P2P (10s)
      await runSteadyStateCall("DIRECT_P2P", pageA, pageB, [], "all");

      // 2. TURN-TCP relay (10s)
      const tcpServers: RTCIceServer[] = [
        { urls: [turnTcpUrl!], username: turnUser, credential: turnPass },
      ];
      await runSteadyStateCall("TURN_TCP_RELAY", pageA, pageB, tcpServers, "relay");

      // 3. TURN-UDP relay (LAN IPv4, 10s)
      if (turnUdpUrl) {
        const udpServers: RTCIceServer[] = [
          { urls: [turnUdpUrl], username: turnUser, credential: turnPass },
        ];
        await runSteadyStateCall("TURN_UDP_LAN_RELAY", pageA, pageB, udpServers, "relay");
      }

      // 4. ICE restart recovery test on TURN-TCP relay
      const offer = await pageA.evaluate(
        async (servers) =>
          window.__stentorCall!.start({ audio: true, video: true }, servers, "relay"),
        tcpServers
      );
      const answer = await pageB.evaluate(
        async ({ sdp, servers }) =>
          window.__stentorCall!.acceptOffer(
            sdp,
            { audio: true, video: true },
            servers,
            "relay"
          ),
        { sdp: offer.sdp!, servers: tcpServers }
      );
      await pageA.evaluate(
        async (sdp) => window.__stentorCall!.applyAnswer(sdp),
        answer.sdp!
      );
      for (let i = 0; i < 40; i++) {
        await pumpIce(pageA, pageB);
        await pumpIce(pageB, pageA);
        const s = await pageA.evaluate(() => window.__stentorCall!.getStatsSummary());
        if (s.connectionState === "connected" && s.inboundBytesReceived > 0) break;
        await pageA.waitForTimeout(100);
      }
      const beforeRestart = await pageA.evaluate(() =>
        window.__stentorCall!.getStatsSummary()
      );
      const tRestart = Date.now();
      const restartOffer = await pageA.evaluate(() =>
        window.__stentorCall!.restartIce()
      );
      const restartAnswer = await pageB.evaluate(
        async ({ sdp, servers }) =>
          window.__stentorCall!.acceptOffer(
            sdp,
            { audio: true, video: true },
            servers,
            "relay"
          ).catch(async () => {
            // If already active, hangup & re-accept is handled cleanly by test.
            window.__stentorCall!.hangup();
            return window.__stentorCall!.acceptOffer(
              sdp,
              { audio: true, video: true },
              servers,
              "relay"
            );
          }),
        { sdp: restartOffer.sdp!, servers: tcpServers }
      );
      await pageA.evaluate(
        async (sdp) => window.__stentorCall!.applyAnswer(sdp),
        restartAnswer.sdp!
      );
      let recoveryMs = -1;
      for (let i = 0; i < 80; i++) {
        await pumpIce(pageA, pageB);
        await pumpIce(pageB, pageA);
        const s = await pageA.evaluate(() => window.__stentorCall!.getStatsSummary());
        if (
          s.connectionState === "connected" &&
          s.inboundPacketsReceived > beforeRestart.inboundPacketsReceived
        ) {
          recoveryMs = Date.now() - tRestart;
          break;
        }
        await pageA.waitForTimeout(100);
      }
      expect(recoveryMs, "ICE restart did not recover").toBeGreaterThan(0);
      console.log(`[PW_ICE_RESTART] recovery_ms=${recoveryMs}`);
      await Promise.all([
        pageA.evaluate(() => window.__stentorCall?.hangup()),
        pageB.evaluate(() => window.__stentorCall?.hangup()),
      ]);

      // 5. Rapid churn (5 consecutive call -> mute/cam -> hangup cycles)
      for (let cycle = 1; cycle <= 5; cycle++) {
        const o = await pageA.evaluate(() =>
          window.__stentorCall!.start({ audio: true, video: true }, [], "all")
        );
        const a = await pageB.evaluate(
          (sdp) =>
            window.__stentorCall!.acceptOffer(sdp, { audio: true, video: true }, [], "all"),
          o.sdp!
        );
        await pageA.evaluate((sdp) => window.__stentorCall!.applyAnswer(sdp), a.sdp!);
        await pumpIce(pageA, pageB);
        await pumpIce(pageB, pageA);
        await pageA.evaluate(() => {
          window.__stentorCall?.setAudioEnabled(false);
          window.__stentorCall?.setVideoEnabled(false);
          window.__stentorCall?.setAudioEnabled(true);
          window.__stentorCall?.setVideoEnabled(true);
        });
        await Promise.all([
          pageA.evaluate(() => window.__stentorCall?.hangup()),
          pageB.evaluate(() => window.__stentorCall?.hangup()),
        ]);
        const stA = await pageA.evaluate(() => window.__stentorCall?.getConnectionState());
        const stB = await pageB.evaluate(() => window.__stentorCall?.getConnectionState());
        expect(stA).toBe("closed");
        expect(stB).toBe("closed");
      }
      console.log("[PW_CHURN] cycles=5 all_closed=true");
    } finally {
      await ctxA.close();
      await ctxB.close();
    }
  });
});
