---
id: fixed-l2-python-and-cursor-ask
kind: fixed
created: 2026-12-27T14:00:00Z
title: "Allow L2 python scripts and stop Cursor hooks emitting ask on noninteractive hosts"
---

- **[fixed] Allow L2 python scripts and stop Cursor hooks emitting ask on noninteractive hosts**

  Python fallback L2 now allows ordinary `python <script>` commands, matching the native policy engine. Cursor hooks map `ask` to `deny` when the host cannot present an approval prompt, while hard-deny rules stay in force.
