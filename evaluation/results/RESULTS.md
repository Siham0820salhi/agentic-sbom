# Evaluation Results — Selected Resolution

## 1. Scope and interpretation

This document presents the results of an evaluation campaign using the dependency information available in the evaluated projects.

It compares two views of vulnerability findings:

- **Configuration A — Presence-based:** counts every advisory affecting an installed package version.
- **Configuration B — Usage-aware:** retains the findings and distinguishes packages with evidence of potential usage from packages for which no usage path was demonstrated.

The purpose is to assess how package-level static usage analysis changes the prioritisation of vulnerability findings.

**Important:** these results describe this evaluation dataset and its recorded execution. They must not be interpreted as a benchmark of every current AgenticSBOM feature or as a replacement for the separate locked-resolution evaluation in `evaluation/results_locked/RESULTS.md`.

## 2. Alerts before and after reachability analysis

| Project | Components | A: alerts by presence | B: still to review | Deprioritised | Reduction |
|---|---:|---:|---:|---:|---:|
| bigapp | 20 | 352 | 87 | 265 | 75 % |
| cleanproj | 1 | 4 | 4 | 0 | 0 % |
| dataproc | 5 | 176 | 22 | 154 | 88 % |
| webapp | 6 | 77 | 10 | 67 | 87 % |
| **Total** | **32** | **609** | **123** | **486** | **80 %** |

The reduction represents findings assigned a lower priority because no package usage path was demonstrated in the analysed scope.

It does not represent vulnerabilities removed from the inventory or proven to be harmless.

## 3. Package-level reachability results

| Project | Reachable | Potentially used | Not demonstrated | Unknown | Execution status | Time |
|---|---:|---:|---:|---:|---|---:|
| bigapp | 0 | 87 | 265 | 0 | COMPLETED_PARTIAL | 118.9 s |
| cleanproj | 0 | 4 | 0 | 0 | COMPLETED_PARTIAL | 1.6 s |
| dataproc | 0 | 22 | 154 | 0 | COMPLETED_PARTIAL | 61.5 s |
| webapp | 0 | 10 | 67 | 0 | COMPLETED_PARTIAL | 28.0 s |

The analysis represented here operates at package level.

- `POTENTIALLY_USED` indicates evidence suggesting that a package may be used.
- `NOT_DEMONSTRATED` means that the analysis did not demonstrate a usage path in the available scope.
- `UNKNOWN` indicates that the available evidence is insufficient to reach a conclusion.
- `REACHABLE` is not established by this package-level evaluation.

A package classified as `NOT_DEMONSTRATED` must not be considered safe or unaffected. Dynamic imports, reflection, plugins and other runtime behaviours may not be captured by static analysis.

## 4. Direct and transitive dependency information

The evaluated projects did not provide a dependency graph usable by this evaluation.

Consequently, the component inventory contains direct dependencies, while the transitive dependency information is unavailable.

| Project | Dependency graph | Direct components | Transitive components | Max depth | Direct alerts | Transitive alerts | Direct still to review | Transitive still to review |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| bigapp | No | 20 | 0 | N/A | 352 | 0 | 87 | 0 |
| cleanproj | No | 1 | 0 | N/A | 4 | 0 | 4 | 0 |
| dataproc | No | 5 | 0 | N/A | 176 | 0 | 22 | 0 |
| webapp | No | 6 | 0 | N/A | 77 | 0 | 10 | 0 |
| **Total** | | **32** | **0 recorded** | | **609** | **0 recorded** | **123** | **0 recorded** |

**Interpretation:** the zero transitive counts are a consequence of missing dependency graph information. They do not demonstrate that the projects have no transitive dependencies.

The central objective of AgenticSBOM is to assess the risk associated with transitive dependencies. A dependency graph or lockfile containing sufficient resolution information is needed to evaluate that objective properly.

## 5. Advisory records and distinct vulnerabilities

An advisory record is not necessarily a distinct vulnerability. Different advisory namespaces can refer to the same underlying vulnerability.

| Project | Advisory records | Distinct vulnerabilities | Duplicate records |
|---|---:|---:|---:|
| bigapp | 352 | 194 | 158 |
| cleanproj | 4 | 2 | 2 |
| dataproc | 176 | 96 | 80 |
| webapp | 77 | 41 | 36 |
| **Total** | **609** | **333** | **276** |

Approximately 45 % of the advisory records correspond to vulnerabilities already represented by another record.

Both quantities are retained because they describe different things:

- Advisory records measure the number of records returned and processed.
- Distinct vulnerabilities measure the number of unique vulnerabilities after deduplication.

The two counts should not be added together or interpreted as independent vulnerability confirmations.

## 6. Risk priority distribution

The following table presents the recorded priority distribution after applying the project's prioritisation rules.

| Project | CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN |
|---|---:|---:|---:|---:|---:|
| bigapp | 6 | 19 | 42 | 147 | 138 |
| cleanproj | 0 | 0 | 4 | 0 | 0 |
| dataproc | 0 | 4 | 25 | 75 | 72 |
| webapp | 1 | 3 | 1 | 45 | 27 |
| **Total** | **7** | **26** | **72** | **267** | **237** |

`UNKNOWN` is a separate category. It must not be interpreted as LOW or as evidence of reduced risk.

A priority is an aid to investigation and remediation. It does not independently prove exploitability.

## 7. Data sources and coverage

The recorded evaluation used OSV as its vulnerability source.

The following integrations were not queried in this campaign:

- NVD;
- direct GHSA querying;
- Grype;
- EPSS;
- KEV.

Therefore, the results do not represent a multi-source comparison or a complete assessment of all available vulnerability intelligence.

The recorded runs have the status `COMPLETED_PARTIAL`. Their partial status must be taken into account when interpreting the results.

An absent result from an unqueried source cannot be interpreted as confirmation that no vulnerability exists.

## 8. How to interpret the results

### Deprioritised does not mean dismissed

A `NOT_DEMONSTRATED` finding remains part of the analysis. Its priority is reduced because the package-level analysis did not demonstrate a usage path in the analysed scope.

It must not be removed from the vulnerability inventory solely because of this status.

### Unknown findings remain work to do

An `UNKNOWN` result represents unresolved uncertainty. It must not be counted as a successful reduction in risk.

### Package-level analysis is not function-level proof

The evaluation does not demonstrate that a vulnerable function is called by the application.

A zero count for `REACHABLE` is therefore not evidence that the projects contain no exploitable vulnerabilities.

### Missing dependency graphs limit the evaluation

Without sufficient dependency-resolution information, the evaluation cannot establish the actual transitive dependency inventory.

The absence of transitive components in the table is a limitation of the available input data, not a result proving that transitive dependencies do not exist.

### Partial source coverage limits conclusions

Only OSV was queried in this campaign. Other vulnerability sources and enrichment integrations were not included.

The results must therefore be interpreted as findings obtained from the configured and available sources, not as an exhaustive vulnerability assessment.

## 9. Conclusion

This evaluation illustrates the difference between presence-based vulnerability counting and package-level usage-aware prioritisation.

Across the four projects:

- 609 advisory records were collected.
- 123 findings remained in the higher-priority review group.
- 486 findings were deprioritised because no usage path was demonstrated.
- The recorded reduction was approximately 80 %.

These figures demonstrate a change in prioritisation, not the elimination of vulnerabilities.

The evaluation also highlights two important limitations: the absence of usable dependency graphs and the restricted vulnerability-source coverage.

Future evaluations should include projects with complete lockfiles or dependency graphs, additional vulnerability sources, and separate measurements of inventory completeness, package-level usage evidence and risk prioritisation.

## 10. Reproducibility and relationship with other evaluations

This document represents the selected-resolution evaluation results recorded for this dataset.

The separate evaluation in `evaluation/results_locked/RESULTS.md` must be read independently. Its results concern a different dependency-resolution context and must not be merged with the figures in this document without an explicit methodology for comparison.

For reproducibility, future evaluation updates should record:

- the project revision used;
- the evaluation corpus and its input files;
- the dependency-resolution mode;
- the Python version and relevant tool versions;
- the scan configuration and enabled vulnerability sources;
- the execution status and duration;
- the generated result files.

The numerical results in this document should only be replaced after the corresponding evaluation has been rerun and its outputs verified.