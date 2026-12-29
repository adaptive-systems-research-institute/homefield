# Threat graph

The threat graph links a vulnerability that is being exploited to its weakness, the attack patterns that use the weakness, the techniques those patterns belong to and the mitigations published for each technique. It follows the idea of [BRON](https://github.com/ALFA-group/BRON) from MIT's ALFA Lab, as one local file that the binary builds and reads offline.

```sh
scripts/fetch-threat-data.sh threat-data
homefield threat-graph build threat-data threat-graph.json
homefield threat-graph exploited threat-graph.json "linux kernel"
homefield threat-graph explain threat-graph.json CVE-2022-0492
```

The script downloads three public catalogs: CISA's known exploited vulnerabilities, CAPEC and ATT&CK Enterprise. The build records the digest of each one.

## Reading the result

`exploited` is a fact from CISA, with the links published beside the entry. For many kernel entries one of them is the upstream fix.

`leads` are paths through the catalogs, and `via` names the record behind each step. Treat them as places to look. A weakness is a broad class, so many of the techniques linked to it play no part in the vulnerability. The graph is not a finding, and it adds no strength to a request at the gate.

With the catalogs of 28 December 2026, 1,695 of 1,870 exploited vulnerabilities name a weakness, 1,283 reach an attack pattern, 563 reach a technique and 560 reach a mitigation.

## What is missing

- Matching the packages installed on a host to vulnerabilities.
- D3FEND countermeasures and the CWE hierarchy.
- Evidence specific to one vulnerability, such as the code its fix changes. The catalogs alone are too general to write a shield from.
