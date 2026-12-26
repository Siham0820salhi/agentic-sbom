# Locked Dependency Resolution — Evaluation Results

## 1. Scope and methodology

This document reports the evaluation campaign using locked dependency resolution. Unlike an evaluation based only on a `requirements.txt` file, the projects in this campaign provide dependency graphs, allowing direct and transitive dependencies to be distinguished.

Two configurations are compared:

- **Configuration A — Presence-based detection:** counts every advisory affecting an installed package version.
- **Configuration B — Package-level reachability analysis:** keeps the same advisories but distinguishes packages for which a usage path was demonstrated from those for which no usage path was demonstrated.

The objective is to prioritize security findings more effectively without deleting or hiding advisories.

## 2. Alerts before and after reachability analysis

| Project | Components | A: Alerts by presence | B: Still to look at | Deprioritised | Reduction |
|---|---:|---:|---:|---:|---:|
| bigapp | 40 | 368 | 97 | 271 | 74% |
| cleanproj | 5 | 20 | 20 | 0 | 0% |
| dataproc | 10 | 204 | 50 | 154 | 75% |
| webapp | 18 | 87 | 18 | 69 | 79% |
| **Total** | **73** | **679** | **185** | **494** | **73%** |

The analysis reduces the number of findings requiring immediate attention from 679 to 185, a reduction of approximately 73%.

This reduction represents prioritization, not the removal of vulnerabilities.

## 3. Reachability detail

| Project | Reachable | Potentially used | Not demonstrated | Unknown | Status | Time |
|---|---:|---:|---:|---:|---|---:|
| bigapp | 0 | 97 | 271 | 0 | COMPLETED_PARTIAL | 88.6 s |
| cleanproj | 0 | 20 | 0 | 0 | COMPLETED_PARTIAL | 5.0 s |
| dataproc | 0 | 50 | 154 | 0 | COMPLETED_PARTIAL | 51.8 s |
| webapp | 0 | 18 | 69 | 0 | COMPLETED_PARTIAL | 19.2 s |

Reachability is evaluated at package level.

- **POTENTIALLY_USED:** a usage path was identified at package level.
- **NOT_DEMONSTRATED:** no usage path was demonstrated in the analysed scope.
- **UNKNOWN:** the available evidence was insufficient to determine the status.
- **REACHABLE:** not established by this evaluation.

A package-level usage path does not prove that a vulnerable function is executed. Consequently, these results do not establish function-level exploitability.

## 4. Direct versus transitive dependencies

The dependency graphs make it possible to distinguish vulnerabilities affecting direct dependencies from those affecting transitive dependencies.

| Project | Graph | Direct components | Transitive components | Max depth | Direct alerts | Transitive alerts | Direct still to look at | Transitive still to look at |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| bigapp | yes | 19 | 21 | 4 | 326 | 42 | 87 | 10 |
| cleanproj | yes | 1 | 4 | 2 | 4 | 16 | 4 | 16 |
| dataproc | yes | 5 | 5 | 2 | 176 | 28 | 22 | 28 |
| webapp | yes | 5 | 13 | 3 | 51 | 36 | 10 | 8 |
| **Total** | | **30** | **43** | **4** | **557** | **122** | **123** | **62** |

### Interpretation

**Direct dependencies**

- 557 alerts by presence.
- 123 still to look at.
- 434 deprioritised.
- Approximately 78% reduction.

**Transitive dependencies**

- 122 alerts by presence.
- 62 still to look at.
- 60 deprioritised.
- Approximately 49% reduction.

The results show why transitive dependencies matter: they account for 122 advisory records, including 62 findings that remain to be examined after package-level prioritization.

## 5. Advisory records versus distinct vulnerabilities

| Project | Advisory records | Distinct vulnerabilities | Duplicates |
|---|---:|---:|---:|
| bigapp | 368 | 202 | 166 |
| cleanproj | 20 | 10 | 10 |
| dataproc | 204 | 110 | 94 |
| webapp | 87 | 46 | 41 |
| **Total** | **679** | **368** | **311** |

Approximately 46% of advisory records describe vulnerabilities already reported under another namespace.

Both figures are retained because they answer different questions:

- **Advisory records:** how many security advisory entries were collected.
- **Distinct vulnerabilities:** how many distinct vulnerabilities those records represent.

The duplicate records are not silently removed from the published results.

## 6. Risk priority after the rules

| Project | CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN |
|---|---:|---:|---:|---:|---:|
| bigapp | 6 | 21 | 42 | 150 | 149 |
| cleanproj | 0 | 2 | 10 | 0 | 8 |
| dataproc | 0 | 9 | 41 | 75 | 79 |
| webapp | 1 | 3 | 4 | 49 | 30 |
| **Total** | **7** | **35** | **97** | **274** | **266** |

These priorities describe the distribution of the 679 advisory records after applying the project's prioritization rules.

`UNKNOWN` is not a low-risk category. It represents information that still requires investigation.

## 7. Sources and coverage limitations

This evaluation uses OSV as its advisory source.

The following sources or enrichment signals were not queried in this campaign:

- NVD as an additional vulnerability source.
- Direct GHSA enrichment.
- Grype.
- EPSS.
- KEV.

Therefore, the results should not be interpreted as a complete inventory of all known vulnerabilities or as a comprehensive exploitability assessment.

The recorded runs have a `COMPLETED_PARTIAL` status. That status should be interpreted using each scan's recorded coverage and partial reasons; it should not be attributed automatically to the use of OSV alone.

## 8. How to interpret the results

- **Deprioritised does not mean dismissed.** A `NOT_DEMONSTRATED` advisory remains in the report. It receives lower priority because no usage path was demonstrated in the analysed scope.
- **Static analysis has limitations.** Dynamic imports, plugins and other runtime behaviours may not be detected.
- **Unknown remains work to do.** Missing evidence must not be interpreted as proof of safety.
- **Package-level reachability is not function-level reachability.** The analysis does not prove that a vulnerable function is called.
- **Transitive dependencies are explicitly represented.** The available dependency graphs allow their components and associated alerts to be analysed separately from direct dependencies.

## 9. Conclusion

This evaluation demonstrates the value of combining locked dependency resolution, dependency graph analysis and package-level reachability prioritization.

Across the four projects, the presence-based approach reports 679 advisory records. Package-level prioritization reduces the findings requiring immediate attention to 185, a reduction of approximately 73%.

The dependency graph also reveals 122 advisory records associated with transitive dependencies, of which 62 remain to be examined.

These results support the project's main objective: assessing the risk of transitive dependencies and improving the prioritization of dependency vulnerabilities without hiding unresolved findings.