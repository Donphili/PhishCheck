import test from "node:test";
import assert from "node:assert/strict";
import { createApp } from "../server.js";

function makeApp() {
  return createApp({
    config: { frontendOrigins: ["http://localhost:5173"] },
    checker: async () => ({ status: "no_match", sources: [] }),
  });
}

test("the health check is never rate limited (Render pings it all day)", async () => {
  const server = makeApp().listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;

  try {
    let blocked = 0;

    for (let i = 0; i < 130; i += 1) {
      const response = await fetch(`${base}/api/health`);
      if (response.status === 429) blocked += 1;
    }

    assert.equal(blocked, 0);
  } finally {
    server.close();
  }
});

test("other API routes are still rate limited", async () => {
  const server = makeApp().listen(0);
  const base = `http://127.0.0.1:${server.address().port}`;

  try {
    let lastStatus = 0;

    for (let i = 0; i < 105; i += 1) {
      const response = await fetch(`${base}/api/check-url`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      lastStatus = response.status;
    }

    assert.equal(lastStatus, 429);
  } finally {
    server.close();
  }
});
