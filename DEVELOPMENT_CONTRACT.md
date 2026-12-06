<!--
SPDX-FileCopyrightText: 2026 Chris Sutton
SPDX-License-Identifier: CC-BY-SA-4.0
-->
# Development approach

Prefer small user-visible increments, straightforward modules and proportionate tests. Every feature must work through the ordinary GUI, with real authorized network data, before it is described as accepted. Automated tests, sanitizers and hosted CI complement this verification rather than replace it. Do not add fictional operational devices or metrics to the normal application. Keep missing capabilities visible as unavailable, not simulated.

Use actual measurements before claiming Pi 3B+ performance or cross-platform packaging support. Keep private network information out of commits and public CI. Do not introduce privileged services, new dependencies or additional services without a concrete product need. Raw capture is opt-in and retention is explicit. Existing historical implementation is available in repository history; only import its components after checking suitability and portability.
