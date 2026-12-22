// Runs the MCP server against a mock nic_monitor REST API.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import http from "node:http";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const SERVER = fileURLToPath(new URL("../bin/nic-monitor-mcp.js", import.meta.url));

function stream(id, fields = {}) {
  return { id, ccErrors: 0, iatHighWaterMarkMs: 2, flags: "---T-", srtRetransmissions: 0, ...fields };
}

const streams = [
  stream("healthy-ts"),
  stream("healthy-encrypted-srt", { flags: "--E--" }),
  stream("no-flags", { flags: "" }),
  stream("iat", { flags: "I--T-", iatHighWaterMarkMs: 80 }),
  stream("duplicate", { flags: "-D-T-" }),
  stream("packet-size", { flags: "--PT-" }),
  stream("encrypted-iat", { flags: "I-E--" }),
  stream("unknown-payload", { flags: "?????" }),
  stream("undefined-flag", { flags: "---TX" }),
  stream("cc-errors", { ccErrors: 1 }),
  stream("retransmissions", { srtRetransmissions: 3 }),
  stream("iat-below-monitor-threshold", { iatHighWaterMarkMs: 30 })
];

const WITH_WARNING_FLAG = ["iat", "duplicate", "packet-size", "encrypted-iat", "unknown-payload", "undefined-flag"];

async function findStreams(t, args) {
  const api = http.createServer((req, res) => {
    res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ timestampUnix: 1, interface: "test", iatThresholdMs: 50, flagDefinitions: {}, streams }));
  });
  api.listen(0, "127.0.0.1");
  await once(api, "listening");
  t.after(() => api.close());

  const child = spawn(process.execPath, [SERVER], {
    env: { ...process.env, NIC_MONITOR_REST_URL: `http://127.0.0.1:${api.address().port}` },
    stdio: ["pipe", "pipe", "inherit"]
  });
  let output = "";
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", chunk => { output += chunk; });
  child.stdin.end(`${JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "find_streams_with_errors", arguments: args }
  })}\n`);
  await once(child, "close");

  const data = JSON.parse(output).result.structuredContent;
  assert.equal(data.count, data.streams.length);
  return data.streams.map(item => item.id);
}

test("defaults return only streams with a problem", async t => {
  assert.deepEqual(await findStreams(t, {}), [...WITH_WARNING_FLAG, "cc-errors", "retransmissions"]);
});

test("includeWarnings=false ignores the flags", async t => {
  assert.deepEqual(await findStreams(t, { includeWarnings: false }), ["cc-errors", "retransmissions"]);
});

test("iatThresholdMs also matches below the monitor's own threshold", async t => {
  assert.deepEqual(
    await findStreams(t, { iatThresholdMs: 30, includeWarnings: false, includeSrtRetransmissions: false }),
    ["iat", "cc-errors", "iat-below-monitor-threshold"]);
});
