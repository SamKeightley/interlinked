---
name: mv3-ephemeral-and-ipc-security
description: Use when building Manifest V3 WebExtensions, content scripts, background service workers, or sandboxed iframes. Skip when writing backend CLI services.
---

# Manifest V3 Ephemeral Workers and Cross-World IPC Security

Build crash-resilient WebExtensions and browser sandboxes immune to service-worker eviction loss, hostile page DOMs, and cross-world privilege escalation.

## Ground Rules

- **MV3 Workers Are Ephemeral:** Browser runtimes terminate idle Manifest V3 service workers at any moment. Ban mutable module-global state for session durability, register all event listeners synchronously at top level, use `chrome.alarms` instead of `setTimeout`, and persist state in `storage.session` or `storage.local`.
- **Hostile Page & Cross-World Boundary:** Content scripts share the DOM tree with untrusted page JS (`MAIN` vs. `ISOLATED` world). Never trust DOM attributes or `window.postMessage` without checking exact `event.origin`, `event.source`, `sender.id`, and a typed schema allowlist; never forward raw privileged tokens into `MAIN` world or page DOM.
- **Strict CSP & Permission Minimization:** Forbid `unsafe-eval`, remote code loading, and `innerHTML` on untrusted strings. Default to `activeTab` or optional runtime `permissions.request` over broad `<all_urls>` `host_permissions`.

## Verification Checklist

1. **Eviction Recovery Test:** Terminate the background service worker mid-flow and assert active state, alarms, and in-flight message handlers resume losslessly from `storage.session`.
2. **Spoofed-Origin RPC Fuzz Test:** Dispatch forged `window.postMessage` and untrusted-tab `runtime.sendMessage` payloads and verify privileged background capabilities reject every unauthorized caller.
