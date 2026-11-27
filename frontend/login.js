"use strict";

const form = document.getElementById("login-form");
const input = document.getElementById("token");
const button = document.getElementById("login-btn");
const status = document.getElementById("login-status");

const params = new URLSearchParams(location.search);
const candidate = params.get("next") || "/";
const target =
  candidate.startsWith("/") && !candidate.startsWith("//") ? candidate : "/";

async function authMode() {
  try {
    const response = await fetch("/api/auth/status", { cache: "no-store" });
    const data = await response.json();
    if (!data.auth_required) {
      status.textContent = "Authentication is disabled on this instance — opening dashboard…";
      location.replace("/");
      return;
    }
    if (data.ai_enabled) {
      status.textContent = "AI advisor online. Waiting for credentials…";
    }
  } catch {
    status.textContent = "Cannot reach the CanaryGuard API.";
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const token = input.value.trim();
  if (!token) return;

  button.disabled = true;
  status.textContent = "Verifying token…";
  try {
    const response = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
    });
    const data = await response.json().catch(() => ({}));

    if (response.ok) {
      status.textContent = "Authenticated. Opening console…";
      location.replace(target);
      return;
    }

    input.value = "";
    status.textContent =
      response.status === 429
        ? "Too many failed attempts. Wait a few minutes."
        : data.detail || "Invalid access token.";
    input.focus();
  } catch {
    status.textContent = "Login request failed. Check that the server is running.";
  } finally {
    button.disabled = false;
  }
});

authMode();
