# ADF 0.1 core schemas

`documents.schema.json` describes the decoded Appendix A documents. Use its root to validate any core kind or select a definition in `$defs`. The evidence definitions include the common fields and the exact fields of each A.9 event.

Run `homefield validate path/to/document.yaml` or pass `-` to read standard input. The Rust entry points are `homefield::formats::parse_document` and `parse_document_as`. They preserve decoded values and return a kind and a JSON Pointer with each format error, when the input identifies a kind or the caller supplies one.

Homefield checks YAML syntax and its restricted data model before applying the schema. Its `adf-*` format checks cover B.5 names, UTC times and durations, SHA-256 values, and OpenSSH key and signature structure. Validation also checks field relationships such as event and approval agreement, duplicate and reserved asset facts, and catalog argument values against the selected action type. For external JSON Schema consumers, custom formats are annotations unless the validator registers them.

Validation is local to the supplied documents. Signature verification, version continuity, issuing unique decision IDs, and gate policy ordering require context from their respective callers.

Builds with `l6` extend the definitions in memory using [the L6 field overlay](../later/l6/fields.json).
The overlay adds optional properties to the named core definitions, including
the lock definition shared by defaults and restrictions. The core schema can
still be used on its own to validate documents for a core-only build.
