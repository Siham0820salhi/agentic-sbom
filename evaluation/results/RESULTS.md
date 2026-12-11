# Evaluation results

Configuration A counts every advisory affecting an installed version, which is what a presence-based scanner reports. Configuration B keeps the same advisories and separates those whose package is actually used in the analysed code from those where no usage path was demonstrated.

## Alerts before and after reachability

| Project | Components | A: alerts by presence | B: still to look at | Deprioritised | Reduction |
|---|---|---|---|---|---|
| bigapp | 20 | 352 | 87 | 265 | 75 % |
| cleanproj | 1 | 4 | 4 | 0 | 0 % |
| dataproc | 5 | 176 | 22 | 154 | 88 % |
| webapp | 6 | 77 | 10 | 67 | 87 % |
| **total** | | **609** | **123** | **486** | **80 %** |

## Reachability detail

| Project | Reachable | Potentially used | Not demonstrated | Unknown | Status | Time |
|---|---|---|---|---|---|---|
| bigapp | 0 | 87 | 265 | 0 | COMPLETED_PARTIAL | 118.9 s |
| cleanproj | 0 | 4 | 0 | 0 | COMPLETED_PARTIAL | 1.6 s |
| dataproc | 0 | 22 | 154 | 0 | COMPLETED_PARTIAL | 61.5 s |
| webapp | 0 | 10 | 67 | 0 | COMPLETED_PARTIAL | 28.0 s |

## Direct against transitive dependencies

This is the question the project asks. A project described by a `requirements.txt` carries no dependency graph: its transitive count is an absence of data, not a result, and the Graph column says so.

| Project | Graph | Direct comp. | Transitive comp. | Max depth | Direct alerts | Transitive alerts | Direct still to look at | Transitive still to look at |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| bigapp | **no** | 20 | 0 | - | 352 | 0 | 87 | 0 |
| cleanproj | **no** | 1 | 0 | - | 4 | 0 | 4 | 0 |
| dataproc | **no** | 5 | 0 | - | 176 | 0 | 22 | 0 |
| webapp | **no** | 6 | 0 | - | 77 | 0 | 10 | 0 |
| **total** | | | | | **609** | **0** | **123** | **0** |

- **Direct**: 609 alerts, 123 still to look at, deprioritised 80 %.
- **Transitive**: 0 alerts, 0 still to look at, deprioritised n/a.

## Advisory records against distinct vulnerabilities

| Project | Advisory records | Distinct vulnerabilities | Duplicates |
|---|---:|---:|---:|
| bigapp | 352 | 194 | 158 |
| cleanproj | 4 | 2 | 2 |
| dataproc | 176 | 96 | 80 |
| webapp | 77 | 41 | 36 |
| **total** | **609** | **333** | **276** |

- 45 % of the advisory records describe a vulnerability already reported under another namespace. The figure is published, not corrected away: both counts answer different questions.

## Risk priority after the rules

| Project | CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN |
|---|---|---|---|---|---|
| bigapp | 6 | 19 | 42 | 147 | 138 |
| cleanproj | 0 | 0 | 4 | 0 | 0 |
| dataproc | 0 | 4 | 25 | 75 | 72 |
| webapp | 1 | 3 | 1 | 45 | 27 |

## How to read this

- **Deprioritised is not dismissed.** A `NOT_DEMONSTRATED` advisory is still reported; it is ranked lower because no usage path was demonstrated in the analysed scope. Static analysis misses dynamic imports and plugins.
- **Unknown counts as work to do**, never as a win.
- One source only (OSV). NVD, GHSA, Grype, EPSS and KEV are not queried, so every run is `COMPLETED_PARTIAL` by the project's own rule.
- Reachability is at **package level**: no advisory is claimed `REACHABLE`, which would require showing the vulnerable function is called.
