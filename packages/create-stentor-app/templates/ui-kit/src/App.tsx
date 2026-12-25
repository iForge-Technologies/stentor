import { useMemo, useState } from "react";
import {
  AuthGate,
  BroadcastHub,
  CallsHub,
  ChatSidebar,
  EmptyState,
  MobileBottomNav,
  SettingsView,
  StentorProvider,
  WorkspaceRail,
  getNextThemeId,
  type AppSection,
  type AuthSubmitPayload,
  type StentorThemeId,
  type UiPrivacySettings,
  type UiProfile,
  type UiSession,
} from "@stentor/ui";
import { StentorClient } from "@stentor/web";
import { APP_CONFIG } from "./config";

const DEFAULT_PRIVACY: UiPrivacySettings = {
  lastSeen: "contacts",
  avatar: "everyone",
  readReceipts: true,
  whoCanAddToGroups: "contacts",
  whoCanCall: "contacts",
};

export function App() {
  const [theme, setTheme] = useState<StentorThemeId>(APP_CONFIG.defaultTheme);
  const [reduceGlass, setReduceGlass] = useState(false);
  const [section, setSection] = useState<AppSection>("chats");
  const [session, setSession] = useState<UiSession | null>(null);
  const [authLoading, setAuthLoading] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [profile, setProfile] = useState<UiProfile>({
    displayName: APP_CONFIG.brandName,
    about: "End-to-end encrypted messaging",
  });
  const [privacy, setPrivacy] = useState<UiPrivacySettings>(DEFAULT_PRIVACY);

  const client = useMemo(
    () => new StentorClient({ httpUrl: APP_CONFIG.serverUrl }),
    []
  );

  async function handleAuthenticated(payload: AuthSubmitPayload): Promise<void> {
    setAuthLoading(true);
    setAuthError(null);
    try {
      const target = payload.serverUrl.trim() || APP_CONFIG.serverUrl;
      const authClient = new StentorClient({ httpUrl: target });
      const res =
        payload.mode === "register"
          ? await authClient.register(
              payload.username,
              payload.password,
              "web-starter",
              payload.inviteCode
            )
          : await authClient.login(
              payload.username,
              payload.password,
              "web-starter"
            );

      client.setToken(res.device_token);
      setSession({
        accountId: res.account_id,
        username: res.username,
        deviceId: res.device_id,
        token: res.device_token,
        serverUrl: target,
      });
      setProfile((prev) => ({
        ...prev,
        displayName: payload.displayName?.trim() || res.username,
      }));
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setAuthLoading(false);
    }
  }

  function renderMain() {
    if (section === "calls") {
      return (
        <CallsHub
          history={[]}
          scheduled={[]}
          onStartAudio={() => undefined}
          onStartVideo={() => undefined}
          onCreateRoom={() => undefined}
          onJoinRoom={() => undefined}
        />
      );
    }

    if (section === "broadcast") {
      return (
        <BroadcastHub
          lists={[]}
          messagesByList={{}}
          stories={[]}
          onCreateList={() => undefined}
          onSendBroadcast={() => undefined}
        />
      );
    }

    if (section === "settings" && session) {
      return (
        <SettingsView
          username={session.username}
          profile={profile}
          onSaveProfile={setProfile}
          theme={theme}
          onThemeChange={setTheme}
          reduceGlass={reduceGlass}
          onReduceGlassChange={setReduceGlass}
          privacy={privacy}
          onPrivacyChange={setPrivacy}
          devices={[
            {
              deviceId: session.deviceId,
              label: "Web Starter",
              createdAtMs: Date.now(),
              lastActiveMs: Date.now(),
              current: true,
              verified: true,
              platform: "web",
            },
          ]}
          onRevokeDevice={() => undefined}
          vaultItems={[]}
          onOpenRecovery={() => undefined}
          onOpenSafety={() => undefined}
          onSignOut={() => setSession(null)}
        />
      );
    }

    return (
      <div className="sts-chat-layout">
        <ChatSidebar
          conversations={[]}
          activeId={null}
          onSelect={() => undefined}
          onCreate={() => undefined}
          onOpenPalette={() => undefined}
        />
        <main className="sts-empty-pane">
          <EmptyState
            title={`Welcome to ${APP_CONFIG.brandName}`}
            description="Connected to your self-hosted Stentor server. Wire your WebSocket/MLS session to start messaging."
          />
        </main>
      </div>
    );
  }

  return (
    <StentorProvider
      theme={theme}
      onThemeChange={setTheme}
      reduceGlass={reduceGlass}
      onReduceGlassChange={setReduceGlass}
    >
      {!session ? (
        <AuthGate
          defaultServerUrl={APP_CONFIG.serverUrl}
          brandName={APP_CONFIG.brandName}
          loading={authLoading}
          error={authError}
          allowServerOverride
          onAuthenticated={handleAuthenticated}
        />
      ) : (
        <div className="sts-app-shell">
          <WorkspaceRail
            section={section}
            onSectionChange={setSection}
            onOpenProfile={() => setSection("settings")}
            theme={theme}
            onToggleTheme={() => setTheme((curr) => getNextThemeId(curr))}
            username={session.username}
            brandName={APP_CONFIG.brandName}
            syncStatus="synced"
          />
          <div className="sts-main-stage">{renderMain()}</div>
          <MobileBottomNav section={section} onSectionChange={setSection} />
        </div>
      )}
    </StentorProvider>
  );
}
