# 0001 · Separate core qualification from optional capabilities

**Decision for the OpenSymphony pilot**

Keep one [task package](../tasks/task-package.yaml) for the pinned ADF 0.1.1 release. Use issue dependencies for readiness. Require a read-only exit at TASK-035, a prepared repair at TASK-038, approved execution at TASK-070, Hold at TASK-044 and core acceptance at TASK-049. The one-owner workflow must pass locally without any Later capability.

Use an empty default feature set and independent Rust features `l1` through `l12` as the planned build boundary. Each optional milestone starts directly from TASK-049. Enabling an item may extend the supported schema and add cases. It cannot change a core field, add per-grant action terms, reorder B.3 or change a core vector's decision. An unsupported field makes the containing document unreadable under B.6. No unrecognized constraint may be dropped silently.

Use the pinned vector directory as read-only input. Implement both decision passes before the first gate test run. The [combined check](../tasks/063-combined-conformance.md) runs the 49 published decisions, eleven core known answers and 27 Homefield test groups across 26 configurations. Each build with L10 also checks the tool definition. Compare full outputs separately with controlled test times and unique IDs. Keep translated cases in a separate suite. Every later merge also reruns the core-only job.

A single owner needs one external human key. Test-only signers for raised thresholds, native comparator processes, hosted-model qualification, isolated range infrastructure and optional evidence copies are separate from runtime prerequisites. Keep research studies and Cedar experiments outside the core dependency chain.

The [implementation architecture](../implementation/architecture.md) remains the reference for technology decisions and specification updates. The build layout and feature names here are Homefield choices.
