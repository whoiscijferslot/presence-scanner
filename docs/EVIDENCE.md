# Evidence conventions

Every factual claim in a finding is tagged with exactly one status. The tag reflects what was *actually exercised*, not what is plausible.

| Status | Meaning | Typical basis |
|---|---|---|
| **CONFIRMED** | Reproduced with sufficient evidence against the stated real target. | Repeated runs on owned hardware/firmware, with captured artifacts. |
| **INCONCLUSIVE** | Behavior is consistent with the hypothesis but not sufficiently proven on a real target. | Mock/simulator results; single ambiguous observation; partial signal. |
| **NOT TESTED** | The step was never exercised. | No attempt made. |
| **BLOCKED** | Could not be exercised because hardware, a configured target, tooling, or authorization was unavailable. | No device to run against. |
| **THEORETICAL** | Scenario inference describing what *would* follow if prior steps held. | Impact narratives, chaining hypotheses. |

## Rules

1. **A self-authored mock proves internal consistency, not device behavior.** Results from a simulator you wrote are `INCONCLUSIVE` at best for the real target — never `CONFIRMED`.
2. **Status code ≠ success.** An HTTP 200, a non-error exit, or a “7/7 runs” count describes the test environment, not the target’s security state. Inspect actual behavior.
3. **No upgrades without new evidence.** `INCONCLUSIVE` / `NOT TESTED` / `BLOCKED` become `CONFIRMED` only when a new on-target observation justifies it.
4. **The executive summary may not exceed the limitations.** If a limitation says a step was not exercised on hardware, the summary must not describe that step as achieved.
5. **Out-of-band claims require real, attributable evidence** (a controlled callback you own, with a unique correlation ID) — never a placeholder domain or an assumed result.
