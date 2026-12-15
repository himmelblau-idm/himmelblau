// SPDX-License-Identifier: MPL-2.0
const assert = require("node:assert/strict");
const { test } = require("node:test");
const { readChallenge, isExpectedCallback } = require("./background.js");
const redirect = "https://login.microsoftonline.com/applebroker/msauth";
const challenge = readChallenge({
  ok: true,
  redirect_uri: redirect,
  authorize_url: "https://login.microsoftonline.com/example/authorize?state=test-state",
});
const request = {
  type: "main_frame", frameId: 0, tabId: 1,
  url: redirect + "?state=test-state&code=test-code",
};

test("accepts the active top-level authorization callback", () => {
  assert.ok(challenge);
  assert.equal(isExpectedCallback(request, challenge), true);
});

test("requires the active registered endpoint and single code/state", () => {
  for (const url of [
    redirect + "?state=old-state&code=test-code",
    redirect + "/elsewhere?state=test-state&code=test-code",
    redirect + "?state=test-state&state=duplicate&code=test-code",
    redirect + "?state=test-state&code=test-code&code=duplicate",
    redirect + "?state=test-state&code=test-code&error=denied",
    redirect + "?state=test-state&code=",
    redirect + "?state=test-state&code=test-code#fragment",
  ]) {
    assert.equal(isExpectedCallback({ ...request, url }, challenge), false);
  }
  assert.equal(isExpectedCallback({ ...request, frameId: 1 }, challenge), false);
  assert.equal(isExpectedCallback({ ...request, type: "sub_frame" }, challenge), false);
  assert.equal(isExpectedCallback(request, null), false);
});

test("an absent or malformed active challenge is rejected", () => {
  assert.equal(readChallenge({ ok: false }), null);
  assert.equal(readChallenge({ ok: true, redirect_uri: redirect, authorize_url: "not a URL" }), null);
  assert.equal(readChallenge({
    ok: true, redirect_uri: redirect,
    authorize_url: "https://login.microsoftonline.com/authorize?state=a&state=b",
  }), null);
});
