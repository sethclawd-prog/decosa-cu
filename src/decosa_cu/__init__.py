# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Seth Pratt. Licensed under the Apache License, Version 2.0 (see LICENSE and NOTICE).
"""Decosa's computer-use engine (v2): the loop every computer-use product builds on.

  observe.py   mixed observer: numbered element table (controls, clickable divs, text, shapes, with positions) + screenshot
  agent.py     the loop: one model decision per step (action, target row or x,y, value, commit head), code guards,
               act, verify the effect, recover; returns a trace. openai_chat() adapts any OpenAI-compatible endpoint
  policy.py    rails in code: sourced values, credentials ({{secret:NAME}}), injection flag
  commit.py    does this click commit? word list in 32 languages + the commit-detector client + the DOM fact
  netguard.py  stop before the commit below the model (request interception, DOM submit block, egress allow-list,
               per-object write scope, single-use expiring approvals)
  flow.py      compile successful runs into a parameterised flow; replay it with zero model calls, repair on break
  widgets.py   menus that save on close, sliders, date pickers, submenus
  ground.py    optional GUI-grounding client ("where is <target>?") for pixel-only work

Benchmarks and how they were measured: README.md. Security model: SECURITY.md.
Security review: tests/test_security.py.
"""
