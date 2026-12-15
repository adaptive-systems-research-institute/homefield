# Sign an ADF document with OpenSSH

Run OpenSSH on the signer's machine. Homefield uses the public key in the current list of signers. Keep human private keys on the signer's machine or hardware token.

1. Prepare the YAML document. For installation, put the installer's public key and person ID in the first list of signers and set `replaces: null`. For a successor, set `replaces` to the current document hash.
2. Generate and inspect the exact UTF-8 bytes to sign. The command writes canonical JSON to standard output without a final newline. Its input may be a file or `-` for standard input.

   ```sh
   homefield canonicalize candidate.yaml > candidate.canonical
   cat candidate.canonical
   ```

3. Sign the canonical file in namespace `adf`. OpenSSH writes the armored signature to `candidate.canonical.sig`.

   ```sh
   ssh-keygen -Y sign -f ~/.ssh/adf_owner -n adf candidate.canonical
   ```

4. Copy the complete armor, including both delimiter lines, into the YAML. For a rules document, each entry in `signatures` has a person ID in `signer` and the armor in `signature`. For an approval, put the armor in the root `signature` and use the signing person's ID in `approver`. Use a YAML literal block (`|`) to preserve the armor's line breaks. The evidence ledger uses its own key.
5. Check the completed document. The `validate` command checks Appendix A format. The authority checks use the current signer list and defaults when the document is submitted.

   ```sh
   homefield validate candidate.yaml
   ```

Everyone signing the same document signs the same canonical file. The canonical form omits root `state`, `signatures`, and `signature`, and retains those fields inside nested objects. Use the canonical file directly as the OpenSSH message. A SHA-256 digest identifies those bytes for version links and evidence references. Homefield refuses a canonicalization if RFC 8785 number formatting would change an integer in the document.

The installer signs the first signer list. One rules signature suffices until defaults take effect. The signers and threshold in force before the change authorize replacements. A grant counts signatures from distinct people authorized for rules and named in its signed `signers` list. Give a grant a new ID if you change that list after its first valid signed submission.
