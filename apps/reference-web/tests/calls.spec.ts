import { expect, test, type Page } from "@playwright/test";

interface CallStatsSummary {
  connectionState: RTCPeerConnectionState;
  outboundBytesSent: number;
  inboundBytesReceived: number;
  outboundPacketsSent: number;
  inboundPacketsReceived: number;
  selectedLocalCandidateType: string | null;
  selectedRemoteCandidateType: string | null;
  audioTracks: { enabled: boolean; readyState: MediaStreamTrackState }[];
  videoTracks: { enabled: boolean; readyState: MediaStreamTrackState }[];
}

async function pumpIceCandidates(from: Page, to: Page): Promise<number> {
  const candidates = await from.evaluate(
    () => window.__stentorCall?.drainIceCandidates() ?? []
  );
  for (const candidate of candidates) {
    await to.evaluate(async (cand) => {
      await window.__stentorCall?.addIceCandidate(cand);
    }, candidate);
  }
  return candidates.length;
}

async function waitForConnectedAndRtp(
  pageA: Page,
  pageB: Page,
  timeoutMs = 20_000
): Promise<{ statsA: CallStatsSummary; statsB: CallStatsSummary }> {
  const deadline = Date.now() + timeoutMs;
  let statsA: CallStatsSummary | null = null;
  let statsB: CallStatsSummary | null = null;

  while (Date.now() < deadline) {
    await pumpIceCandidates(pageA, pageB);
    await pumpIceCandidates(pageB, pageA);

    statsA = await pageA.evaluate(async () => {
      if (!window.__stentorCall) throw new Error("__stentorCall missing");
      return window.__stentorCall.getStatsSummary();
    });
    statsB = await pageB.evaluate(async () => {
      if (!window.__stentorCall) throw new Error("__stentorCall missing");
      return window.__stentorCall.getStatsSummary();
    });

    if (
      statsA.connectionState === "connected" &&
      statsB.connectionState === "connected" &&
      statsA.outboundBytesSent > 0 &&
      statsA.inboundBytesReceived > 0 &&
      statsB.outboundBytesSent > 0 &&
      statsB.inboundBytesReceived > 0
    ) {
      return { statsA, statsB };
    }

    await pageA.waitForTimeout(200);
  }

  throw new Error(
    `Timed out waiting for connected RTP flow. statsA=${JSON.stringify(statsA)} statsB=${JSON.stringify(statsB)}`
  );
}

test.describe("Phase 6 1:1 WebRTC calls", () => {
  test("direct P2P fake-media 1:1 call connects with RTP flow, mute/camera toggle, and clean hangup", async ({
    browser,
  }) => {
    const contextA = await browser.newContext({
      permissions: ["camera", "microphone"],
    });
    const contextB = await browser.newContext({
      permissions: ["camera", "microphone"],
    });

    try {
      const pageA = await contextA.newPage();
      const pageB = await contextB.newPage();
      const errors: string[] = [];
      pageA.on("pageerror", (err) => errors.push(`A: ${err.message}`));
      pageB.on("pageerror", (err) => errors.push(`B: ${err.message}`));

      await Promise.all([pageA.goto("/"), pageB.goto("/")]);
      await expect(pageA.getByTestId("call-status")).toContainText("idle");
      await expect(pageB.getByTestId("call-status")).toContainText("idle");

      const offer = await pageA.evaluate(async () => {
        if (!window.__stentorCall) throw new Error("__stentorCall missing");
        return window.__stentorCall.start({ audio: true, video: true }, [], "all");
      });
      expect(offer.type).toBe("offer");
      expect(offer.sdp).toBeTruthy();

      const answer = await pageB.evaluate(async (offerSdp) => {
        if (!window.__stentorCall) throw new Error("__stentorCall missing");
        return window.__stentorCall.acceptOffer(
          offerSdp,
          { audio: true, video: true },
          [],
          "all"
        );
      }, offer.sdp!);
      expect(answer.type).toBe("answer");
      expect(answer.sdp).toBeTruthy();

      await pageA.evaluate(async (answerSdp) => {
        if (!window.__stentorCall) throw new Error("__stentorCall missing");
        await window.__stentorCall.applyAnswer(answerSdp);
      }, answer.sdp!);

      const { statsA, statsB } = await waitForConnectedAndRtp(pageA, pageB);
      expect(statsA.connectionState).toBe("connected");
      expect(statsB.connectionState).toBe("connected");
      expect(statsA.outboundBytesSent).toBeGreaterThan(0);
      expect(statsA.inboundBytesReceived).toBeGreaterThan(0);
      expect(statsB.outboundBytesSent).toBeGreaterThan(0);
      expect(statsB.inboundBytesReceived).toBeGreaterThan(0);

      // Verify mute & camera toggles affect real MediaStreamTracks.
      await pageA.evaluate(() => {
        window.__stentorCall?.setAudioEnabled(false);
        window.__stentorCall?.setVideoEnabled(false);
      });
      const toggledOff = await pageA.evaluate(() =>
        window.__stentorCall!.getStatsSummary()
      );
      expect(toggledOff.audioTracks.length).toBeGreaterThan(0);
      expect(toggledOff.videoTracks.length).toBeGreaterThan(0);
      expect(toggledOff.audioTracks.every((t) => t.enabled === false)).toBe(true);
      expect(toggledOff.videoTracks.every((t) => t.enabled === false)).toBe(true);

      await pageA.evaluate(() => {
        window.__stentorCall?.setAudioEnabled(true);
        window.__stentorCall?.setVideoEnabled(true);
      });
      const toggledOn = await pageA.evaluate(() =>
        window.__stentorCall!.getStatsSummary()
      );
      expect(toggledOn.audioTracks.every((t) => t.enabled === true)).toBe(true);
      expect(toggledOn.videoTracks.every((t) => t.enabled === true)).toBe(true);

      // Verify clean hangup closes RTCPeerConnection on both peers.
      await Promise.all([
        pageA.evaluate(() => window.__stentorCall?.hangup()),
        pageB.evaluate(() => window.__stentorCall?.hangup()),
      ]);
      const stateA = await pageA.evaluate(() =>
        window.__stentorCall?.getConnectionState()
      );
      const stateB = await pageB.evaluate(() =>
        window.__stentorCall?.getConnectionState()
      );
      expect(stateA).toBe("closed");
      expect(stateB).toBe("closed");
      await expect(pageA.getByTestId("call-status")).toContainText("ended");
      await expect(pageB.getByTestId("call-status")).toContainText("ended");
      expect(errors).toEqual([]);
    } finally {
      await contextA.close();
      await contextB.close();
    }
  });

  test("TURN-relayed call with iceTransportPolicy: relay", async ({
    browser,
  }) => {
    const turnUrl = process.env.STENTOR_TEST_TURN_URL;
    const turnUser = process.env.STENTOR_TEST_TURN_USER ?? "";
    const turnPass = process.env.STENTOR_TEST_TURN_PASS ?? "";

    test.skip(
      !turnUrl,
      "STENTOR_TEST_TURN_URL not set; skipping TURN relay E2E until embedded TURN server is available"
    );

    const iceServers: RTCIceServer[] = [
      {
        urls: [turnUrl!],
        username: turnUser,
        credential: turnPass,
      },
    ];

    const contextA = await browser.newContext({
      permissions: ["camera", "microphone"],
    });
    const contextB = await browser.newContext({
      permissions: ["camera", "microphone"],
    });

    try {
      const pageA = await contextA.newPage();
      const pageB = await contextB.newPage();
      await Promise.all([pageA.goto("/"), pageB.goto("/")]);

      const offer = await pageA.evaluate(async (servers) => {
        if (!window.__stentorCall) throw new Error("__stentorCall missing");
        return window.__stentorCall.start(
          { audio: true, video: true },
          servers,
          "relay"
        );
      }, iceServers);

      const answer = await pageB.evaluate(
        async ({ offerSdp, servers }) => {
          if (!window.__stentorCall) throw new Error("__stentorCall missing");
          return window.__stentorCall.acceptOffer(
            offerSdp,
            { audio: true, video: true },
            servers,
            "relay"
          );
        },
        { offerSdp: offer.sdp!, servers: iceServers }
      );

      await pageA.evaluate(async (answerSdp) => {
        if (!window.__stentorCall) throw new Error("__stentorCall missing");
        await window.__stentorCall.applyAnswer(answerSdp);
      }, answer.sdp!);

      const { statsA, statsB } = await waitForConnectedAndRtp(
        pageA,
        pageB,
        30_000
      );
      expect(statsA.connectionState).toBe("connected");
      expect(statsB.connectionState).toBe("connected");
      expect(statsA.outboundBytesSent).toBeGreaterThan(0);
      expect(statsA.inboundBytesReceived).toBeGreaterThan(0);
      expect(statsB.outboundBytesSent).toBeGreaterThan(0);
      expect(statsB.inboundBytesReceived).toBeGreaterThan(0);
      expect(statsA.selectedLocalCandidateType).toBe("relay");
      expect(statsB.selectedLocalCandidateType).toBe("relay");

      await Promise.all([
        pageA.evaluate(() => window.__stentorCall?.hangup()),
        pageB.evaluate(() => window.__stentorCall?.hangup()),
      ]);
      expect(
        await pageA.evaluate(() => window.__stentorCall?.getConnectionState())
      ).toBe("closed");
      expect(
        await pageB.evaluate(() => window.__stentorCall?.getConnectionState())
      ).toBe("closed");
    } finally {
      await contextA.close();
      await contextB.close();
    }
  });
});
