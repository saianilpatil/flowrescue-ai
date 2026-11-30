import test from "node:test";
import assert from "node:assert/strict";
import { downloadPublicRepository, parseRepositoryUrl, MAX_GITHUB_ARCHIVE } from "./github.js";

const metadata = () => Response.json({ private: false, default_branch: "main" });
const archive = () => new Response(Buffer.from("PK\x03\x04test"));

test("accepts a public repository and follows only the GitHub archive host", async () => {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push([String(url), options.redirect]);
    if (calls.length === 1) return metadata();
    if (calls.length === 2) return new Response(null, {
      status: 302, headers: { location: "https://codeload.github.com/acme/demo/legacy.zip/main" },
    });
    return archive();
  };
  const result = await downloadPublicRepository("https://github.com/acme/demo", { fetchImpl });
  assert.equal(result.project, "acme/demo");
  assert.equal(result.buffer.subarray(0, 4).toString("hex"), "504b0304");
  assert.deepEqual(calls.map((call) => call[1]), ["manual", "manual", "manual"]);
  assert.match(calls[1][0], /^https:\/\/api\.github\.com\/repos\/acme\/demo\/zipball\/main$/);
});

test("rejects unsafe and invalid repository URLs before network access", async () => {
  for (const url of [
    "http://github.com/acme/demo", "https://github.com.evil.test/acme/demo",
    "https://user@github.com/acme/demo", "https://github.com/acme/demo?token=x",
    "https://github.com/acme/demo/tree/main", "https://github.com/acme/%64emo",
  ]) {
    assert.throws(() => parseRepositoryUrl(url));
  }
});

test("rejects private or unavailable repositories", async () => {
  await assert.rejects(
    downloadPublicRepository("https://github.com/acme/demo", { fetchImpl: async () => Response.json({ private: true, default_branch: "main" }) }),
    { status: 400 }
  );
  await assert.rejects(
    downloadPublicRepository("https://github.com/acme/demo", { fetchImpl: async () => new Response(null, { status: 404 }) }),
    { status: 404 }
  );
});

test("rejects a redirect to another host", async () => {
  let calls = 0;
  await assert.rejects(
    downloadPublicRepository("https://github.com/acme/demo", { fetchImpl: async () => {
      calls++;
      return calls === 1 ? metadata() : new Response(null, { status: 302, headers: { location: "https://example.com/archive.zip" } });
    } }),
    { status: 502 }
  );
  assert.equal(calls, 2);
});

test("rejects archive sizes from headers and streamed bytes", async () => {
  for (const response of [
    new Response("x", { headers: { "content-length": String(MAX_GITHUB_ARCHIVE + 1) } }),
    new Response(new ReadableStream({ start(controller) { controller.enqueue(new Uint8Array(MAX_GITHUB_ARCHIVE + 1)); controller.close(); } })),
  ]) {
    let calls = 0;
    await assert.rejects(
      downloadPublicRepository("https://github.com/acme/demo", { fetchImpl: async () => ++calls === 1 ? metadata() : response }),
      { status: 413 }
    );
  }
});

test("reports GitHub rate limits", async () => {
  await assert.rejects(
    downloadPublicRepository("https://github.com/acme/demo", { fetchImpl: async () => new Response(null, { status: 403 }) }),
    { status: 429 }
  );
});
