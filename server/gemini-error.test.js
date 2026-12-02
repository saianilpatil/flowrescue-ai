import test from "node:test";
import assert from "node:assert/strict";
import { classifyGeminiError } from "./gemini-error.js";

test("Gemini 400 diagnostics use fixed labels without returning sensitive messages", () => {
  assert.equal(classifyGeminiError({ status: 400, message: "API_KEY_INVALID: key=private-value" }), "api_key_invalid");
  assert.equal(classifyGeminiError({ status: 400, message: "API_KEY_HTTP_REFERRER_BLOCKED" }), "api_key_restricted");
  assert.equal(classifyGeminiError({ status: 400, message: "models/gemini-test is not found" }), "model_unavailable");
  assert.equal(classifyGeminiError({ status: 400, message: "INVALID_ARGUMENT: private source" }), "invalid_request");
  assert.equal(classifyGeminiError({ status: 400, message: JSON.stringify({ error: { status: "FAILED_PRECONDITION", message: "private source" } }) }), "failed_precondition");
  assert.equal(classifyGeminiError({ status: 400, message: JSON.stringify({ error: { status: "INVALID_ARGUMENT", message: "User location is not supported for the API use." } }) }), "location_unsupported");
  assert.equal(classifyGeminiError({ status: 400, message: JSON.stringify({ error: { status: "SECRET_VALUE", message: "private source" } }) }), "unclassified_bad_request");
  assert.equal(classifyGeminiError({ status: 400, message: "private source" }), "unclassified_bad_request");
  assert.equal(classifyGeminiError({ status: 503, message: "API_KEY_INVALID" }), "other");
});
