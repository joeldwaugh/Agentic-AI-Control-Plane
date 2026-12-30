# THREAD contracts

`contracts/schemas/` is the canonical home for shared THREAD contracts. Proofthread runtime copies live in [joeldwaugh/thread-proof](https://github.com/joeldwaugh/thread-proof) and must stay byte-identical to these files.

`contracts/registry.json` maps every current and legacy schema identifier to one owner. Readers accept both old and new values during the compatibility period. New output uses the canonical identifier. Signed records are never rewritten.

## Consumer switch status

Phase 3 of the THREAD Architecture restructure recorded Chartthread and Guardloom as pending. Both consumers have now switched:

| Consumer | Repository | Merge commit | Status |
|---|---|---|---|
| Chartthread | `joeldwaugh/Cyber-Knowledge-Graph` | `63af0b0116326a92652502c704a4b46a25d089e7` | switched |
| Guardloom | `joeldwaugh/Guardloom` | `e61bb6ae61b456ce6bbe0e9e413962d43c343536` | switched |

Legacy identifiers stay listed as accepted aliases. Guardloom also holds a byte-identical pinned copy of `contracts/schemas/gateway-audit-event.schema.json` from Control Plane `a7828740d8b32e95ccb8f9b6e5b9b854d7746fd9` (SHA-256 `38a9c09ef567da2862148b112b562b08ec36b62612d5c32a71f26a9acc08cf6e`). The outpace lab schemas were not moved and are not listed here.

The eight Control Plane schema `$id` values under `https://joelwaugh.pages.dev/schemas/control-plane/` stay unchanged.

Licence: this README is CC BY-NC 4.0. The registry, lock file, and schemas are Apache-2.0. See the repository [LICENSE](../LICENSE).
