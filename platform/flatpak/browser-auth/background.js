// SPDX-License-Identifier: MPL-2.0
"use strict";

const NATIVE_HOST = "himmelblau_workspace_auth";
const REDIRECT = "https://login.microsoftonline.com/applebroker/msauth";

function readChallenge(reply) {
  if (!reply || reply.ok !== true || reply.redirect_uri !== REDIRECT) {
    return null;
  }
  try {
    const authorize = new URL(reply.authorize_url);
    const states = authorize.searchParams.getAll("state");
    if (authorize.protocol !== "https:" || authorize.username || authorize.password ||
        states.length !== 1 || !states[0]) {
      return null;
    }
    return { redirect: REDIRECT, state: states[0] };
  } catch (_) {
    return null;
  }
}

function isExpectedCallback(details, challenge) {
  if (!challenge || details.type !== "main_frame" || details.frameId !== 0 ||
      details.tabId < 0 || typeof details.url !== "string" || details.url.length > 16384) {
    return false;
  }
  try {
    const callback = new URL(details.url);
    if (callback.username || callback.password || callback.hash ||
        callback.origin + callback.pathname !== challenge.redirect) {
      return false;
    }
    const states = callback.searchParams.getAll("state");
    const codes = callback.searchParams.getAll("code");
    return states.length === 1 && states[0] === challenge.state &&
      codes.length === 1 && codes[0].length > 0 && !callback.searchParams.has("error");
  } catch (_) {
    return false;
  }
}

if (typeof module !== "undefined") {
  module.exports = { readChallenge, isExpectedCallback };
}

if (typeof browser !== "undefined") {
  // The extension is installed only in the temporary authentication profile.
  // PKCE verification and token exchange remain in the authentication daemon.
  const challenge = browser.runtime.sendNativeMessage(NATIVE_HOST, { operation: "challenge" })
    .then(readChallenge, () => null);
  let delivered = false;
  browser.webRequest.onBeforeRequest.addListener(
    async details => {
      const active = await challenge;
      if (!isExpectedCallback(details, active)) {
        return {};
      }
      if (!delivered) {
        delivered = true;
        try {
          await browser.runtime.sendNativeMessage(NATIVE_HOST, {
            operation: "callback",
            callback: details.url,
          });
        } catch (_) {
          // Never log callback URLs or authorization codes. The supervisor
          // handles cancellation/timeout and offers another sign-in attempt.
        }
      }
      return { cancel: true };
    },
    { urls: [REDIRECT + "*"], types: ["main_frame"] },
    ["blocking"]
  );
}
