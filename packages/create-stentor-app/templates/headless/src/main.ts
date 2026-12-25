import {
  StentorClient,
  acquireStoreLock,
  type StentorAuthResponse,
} from "@stentor/web";
import { APP_CONFIG } from "./config";

const client = new StentorClient({ httpUrl: APP_CONFIG.serverUrl });

function createEl<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
}

async function bootstrap(): Promise<void> {
  const root = document.getElementById("app");
  if (!root) {
    throw new Error("Missing #app container");
  }

  root.replaceChildren();
  const title = createEl("h1", "brand-title", APP_CONFIG.brandName);
  const subtitle = createEl(
    "p",
    "brand-sub",
    `Headless @stentor/web client · ${APP_CONFIG.serverUrl}`
  );
  const statusEl = createEl("pre", "status-box", "Checking server health…");
  root.append(title, subtitle, statusEl);

  const lock = await acquireStoreLock(`${APP_CONFIG.brandName.toLowerCase()}-store`);
  let healthText = "unreachable";
  try {
    const health = await client.health();
    healthText = health.status;
  } catch (err) {
    healthText = err instanceof Error ? err.message : "health check failed";
  }

  statusEl.textContent = JSON.stringify(
    {
      brand: APP_CONFIG.brandName,
      theme: APP_CONFIG.defaultTheme,
      httpUrl: client.httpUrl,
      wsUrl: client.wsUrl,
      storeLockLeader: lock.leader,
      serverHealth: healthText,
    },
    null,
    2
  );

  const form = createEl("form", "auth-form");
  const userInput = createEl("input");
  userInput.type = "text";
  userInput.name = "username";
  userInput.placeholder = "Username";
  userInput.required = true;

  const passInput = createEl("input");
  passInput.type = "password";
  passInput.name = "password";
  passInput.placeholder = "Password";
  passInput.required = true;

  const submitBtn = createEl("button", "primary-btn", "Sign in");
  submitBtn.type = "submit";

  const resultEl = createEl("pre", "status-box");
  resultEl.hidden = true;

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    submitBtn.disabled = true;
    resultEl.hidden = false;
    resultEl.textContent = "Authenticating…";
    try {
      const auth: StentorAuthResponse = await client.login(
        userInput.value.trim(),
        passInput.value,
        "headless-web"
      );
      resultEl.textContent = JSON.stringify(
        {
          account_id: auth.account_id,
          username: auth.username,
          device_id: auth.device_id,
          expires_at_ms: auth.expires_at_ms,
        },
        null,
        2
      );
    } catch (err) {
      resultEl.textContent = err instanceof Error ? err.message : "Login failed";
    } finally {
      submitBtn.disabled = false;
    }
  });

  form.append(userInput, passInput, submitBtn);
  root.append(form, resultEl);
}

void bootstrap();
