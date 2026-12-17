import { test } from "vitest";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Client } from "./client.js";

test("bearer auth, json body, errors", async () => {
  const srv = createServer((req, res) => {
    let b = "";
    req.on("data", (c) => (b += c)).on("end", () => {
      if (req.url === "/fail") return res.writeHead(500).end();
      res.end(JSON.stringify(req.method === "POST" ? JSON.parse(b) : { path: req.url, auth: req.headers.authorization }));
    });
  }).listen(0);
  const c = new Client(`http://127.0.0.1:${(srv.address() as AddressInfo).port}/`, { token: "t" });
  assert.deepEqual(await c.get("/health"), { path: "/health", auth: "Bearer t" });
  assert.deepEqual(await c.post("x", { a: 1 }), { a: 1 });
  await assert.rejects(c.get("fail"), /HTTP 500/);
  srv.close();
});
