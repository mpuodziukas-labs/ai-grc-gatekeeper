# Controls

This is a control template, not an operating control. Each row names a NIST control this repo supports and the command that shows it. "Supports" means the repo is evidence toward the control. It does not mean that any system has put the control in place or that the control works there.

<!-- controls:begin sha=451e8eab -->
| framework | control | control title | what this repo does | proving command |
|---|---|---|---|---|
| NIST SP 800-53 Rev 5 | SA-11(7) | Verify Scope of Testing and Evaluation | Removes the separation-of-duties check in a scratch copy and requires a test to fail. | `make mutants` |
| NIST SP 800-53 Rev 5 | AU-9 | Protection of Audit Information | Tests the hash-chained audit ledger, which detects changed, reordered or removed entries. | `make test` |
| NIST AI RMF 1.0 | GOVERN 3.2 | Workforce diversity, equity, inclusion and accessibility | Tests a policy gate that holds spend, deploy and external-send actions for human approval. | `make test` |
| NIST AI RMF 1.0 | MEASURE 2.3 | AI systems evaluated for trustworthy characteristics | Scores a fixed held-out action set as committed, with no tuning, and prints the misses. | `make heldout` |
<!-- controls:end -->

The OSCAL file [controls/assessment-results.json](controls/assessment-results.json) also holds the 4 SP 800-53 and AI RMF rows. The receipts-to-oscal tool wrote it in OSCAL 1.1.x from one run of each command. It leaves out the CSF 2.0, SSDF and AI 600-1 rows, because the tool reads only SP 800-53 and AI RMF ids. A script writes this page. To change it, edit the row source and rebuild.
