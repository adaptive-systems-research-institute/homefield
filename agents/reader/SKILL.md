---
name: homefield-reader
description: Turn a read-only event into a registered Homefield finding.
---

# Submit a finding

1. Let the sensing plane's deterministic checks handle routine conditions before routing an event to the model. For the remaining events, identify the behavior actually observed and the registered class that describes it. End the turn if the behavior, class or trusted envelope is missing.
2. Submit the A.7 fields advertised by `submit_finding`. Use a stable finding ID assigned to this observation, the registered class, its typed subject, involved asset IDs, the property ID or null, your configured producer, telemetry source IDs and a UTC timestamp to the second. Use the envelope's SHA-256 evidence reference. Raw observations stay in the sensing plane for authorized people to retrieve.
3. Treat rejection as a failed submission. Retry only when you can correct the finding using the same trusted inputs. The gate derives strength, and the planner receives the admitted finding through Homefield.
