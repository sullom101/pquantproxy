---
title: "Questionnaire mapping"
weight: 30
---

Customers and auditors increasingly send post-quantum questionnaires:
"Which quantum-vulnerable cryptography do you use? What is your migration
plan? How do you manage keys?" Section 7 of the
[evidence report](/docs/evidence/report/) maps each theme of those
questionnaires to the report sections that answer it, so you can attach
the report and point to the right table.

## Sources

The mapping refers to two documents, by title and date:

- ["Post-quantum questions to ask your vendors"](https://www.cyber.gov.au/business-government/secure-design/quantum/post-quantum-questions-to-ask-your-vendors), ASD's ACSC with CISA and
  NSA, November 2026.
- The Commercial National Security Algorithm Suite 2.0 (CNSA 2.0), NSA.

The vendor questions document could not be read when the mapping was
written (the site timed out on 2026-12-05). So the mapping uses themes,
not the document's own headings, and it has no question numbers. When you
answer a questionnaire, match its questions to these themes yourself.
The mapping lives in `internal/report/mapping.yaml`; it will be re-mapped
to the document's headings once it can be read.

## Themes and where the report answers them

| Theme | Report sections | Evidence the report gives |
| --- | --- | --- |
| Inventory of quantum-vulnerable cryptography | 5, 4 | Signing algorithms, key IDs, key-set roots and TLS key exchange groups in use, and which IdPs, routes and clients still depend on classical signatures only |
| Migration plan and timeline | 2, 3, 4 | Share of logins verified with a post-quantum signature per IdP and protocol, its daily trend, when each rule moved to enforce, and what is left to move |
| Algorithms and parameter sets in use | 5 | ML-DSA and SLH-DSA parameter sets by key ID and count, the signer algorithm per edge, and TLS groups (ML-KEM hybrids versus classical). With profile `cnsa2`, only ML-DSA-87 and ML-KEM-1024 groups are allowed |
| Key management and storage | 5, 6 | Signer backend per edge (local files, AWS KMS or Vault), key-set rotation history (sequence numbers and issue dates) and the next expiry |
| Crypto agility | 5, 6, 3 | Several algorithms and keys accepted side by side, staged rotation through signed key sets, and per-rule switching between monitor and enforce without changing the IdP or the apps |
| Evidence of enforcement | 2, 3 | Denied requests by reason, monitor passes, and the enforcement history from policy change events in the decision log |
| Third-party and IdP dependencies | 2, 4, 5 | Each IdP and client by name, whether its logins are countersigned by a pquantproxy edge or signed natively with ML-DSA, and which still send classical-only tokens |
| CNSA 2.0 alignment | 5, 8 | Whether the CNSA 2.0 profile is on, and whether every algorithm seen in the period is in the CNSA 2.0 suite (ML-DSA-87, ML-KEM-1024) |

## CNSA 2.0 findings

Under the mapping table, the report lists CNSA 2.0 findings:

| Config | What the report says |
| --- | --- |
| `profile: default` | "The cnsa2 profile is off. CNSA 2.0 requires ML-DSA-87 signatures and ML-KEM-1024 key exchange; turn it on with profile: cnsa2." |
| `profile: cnsa2`, something else seen | One line per algorithm other than ML-DSA-87, and per TLS group without ML-KEM-1024, with its count |
| `profile: cnsa2`, all clean | "The cnsa2 profile is on, and every algorithm and TLS group seen in the period is in the CNSA 2.0 suite." |

To align with CNSA 2.0, set the profile on edges and guards. It switches
the signer to ML-DSA-87 and `tls.policy` to `cnsa2` (ML-KEM-1024 only):

```yaml
version: 2
profile: cnsa2
```

New setups can start that way: `pquantproxy init edge -cnsa2 ...` and
`pquantproxy init egress -cnsa2 ...`. Then generate a fresh report and check
the findings list. TLS groups are only counted where pquantproxy terminates
TLS, so for authz-only guards attach your gateway's TLS statistics too.

## How to answer a questionnaire with the report

1. Generate the report for the period the questionnaire asks about,
   usually 30 or 90 days:

   ```sh
   pquantproxy report -logs '/var/log/pquantproxy/decisions.jsonl*' -config pquantproxy.yaml \
     -status http://edge-0:9090 -since 90d -out pq-evidence.html
   ```

2. For each question, find its theme in the table above and cite the
   sections. For example, a question on "where do you still use RSA or
   ECDSA signatures for authentication?" is the inventory theme: cite
   section 5 (algorithms) and section 4 (remaining classical paths).
3. Use section 8 for the limits. It says plainly what pquantproxy does not
   cover, so your answer does not claim more than the evidence shows.
4. Keep the HTML file with the questionnaire. It is self-contained, so
   it still opens years later.

## What the report cannot answer

Questionnaires also ask about things outside pquantproxy. Answer these from
other sources:

- Cryptography in systems with no guard in front, and data at rest.
- The IdP's own signing keys. pquantproxy adds a post-quantum countersignature
  next to the IdP's classical signature; it does not change the IdP.
  `pquantproxy scan` shows what the IdP itself uses; see [Scan](/docs/scan/).
- Your organization's timeline and governance.

`pquantproxy scan -cbom FILE` writes a CycloneDX 1.6 cryptography bill of
materials for the IdP and the apps, which many questionnaires ask for
alongside the inventory.
