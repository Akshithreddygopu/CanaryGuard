"use strict";

const list = document.getElementById("docs-list");
const count = document.getElementById("docs-count");

const methods = ["get", "post", "put", "patch", "delete"];

const escapeHtml = (value) =>
  String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

async function load() {
  let response;
  try {
    response = await fetch("/openapi.json", { cache: "no-store" });
  } catch {
    list.innerHTML = '<div class="empty">Cannot reach the API.</div>';
    return;
  }

  if (response.status === 401) {
    location.replace("/login?next=%2Fdocs");
    return;
  }

  let schema;
  try {
    schema = await response.json();
  } catch {
    list.innerHTML =
      '<div class="empty">Schema unavailable. Sign in and reload this page.</div>';
    return;
  }
  const rows = [];
  for (const [path, operations] of Object.entries(schema.paths || {})) {
    for (const method of methods) {
      const operation = operations[method];
      if (!operation) continue;
      rows.push({
        method,
        path,
        summary: operation.summary || "",
        tags: (operation.tags || []).join(", "),
      });
    }
  }

  count.textContent = String(rows.length);
  list.innerHTML = rows
    .map(
      (row) => `
      <div class="docs-row">
        <span class="method method-${row.method}">${row.method.toUpperCase()}</span>
        <code class="docs-path">${escapeHtml(row.path)}</code>
        <span class="docs-summary">${escapeHtml(row.summary || row.tags || "")}</span>
      </div>`
    )
    .join("");
}

load();
