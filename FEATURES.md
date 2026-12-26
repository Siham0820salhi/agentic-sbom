# AgenticSBOM — Features and Validation Status

## 1. Project Overview

AgenticSBOM is a multi-agent application designed to assess the security risk associated with software dependencies, including transitive dependencies.

Traditional vulnerability scanners identify known vulnerabilities affecting installed packages. However, the presence of a vulnerable package does not necessarily mean that the corresponding functionality is used by the analysed application.

AgenticSBOM combines Software Bill of Materials (SBOM) generation, vulnerability intelligence, package-level reachability analysis, risk prioritisation, and remediation recommendations.

Its objective is to provide more contextualised vulnerability assessments while preserving transparency about analysis limitations and uncertainty.

The application provides:

- A command-line interface (CLI).
- A Streamlit dashboard.
- A LangGraph-based orchestration architecture.
- SBOM generation and dependency inventory.
- Vulnerability identification and enrichment.
- Optional Syft and Grype integrations.
- Static package-level reachability analysis.
- Risk prioritisation and remediation recommendations.
- HTML, PDF, JSON, and CycloneDX outputs.

---

## 2. Technology Stack

The main technologies used by the project include:

| Area | Technologies |
|---|---|
| Language | Python 3.11+ |
| Data validation | Pydantic |
| Dependency versions and markers | packaging |
| Agent orchestration | LangGraph |
| Dashboard | Streamlit |
| Vulnerability database | OSV |
| Additional vulnerability source | NVD (optional) |
| SBOM generation | Internal SBOM builder, optional Syft integration |
| External vulnerability scanning | Optional Grype integration |
| SBOM format | CycloneDX |
| Reporting | ReportLab, HTML generation |
| Testing | pytest |
| Local persistence in integration tests | SQLite |
| Containerisation and tooling | Docker, Syft, Grype |

### Reference validation environment

The following environment was used for the latest documented full test run:

- Windows
- Python 3.11.9
- Pydantic 2.14.4
- packaging 26.4
- pytest 9.2.0
- LangGraph 1.3.2
- Streamlit 1.52.1
- ReportLab 4.4.4
- Syft 1.57.2
- Grype 0.122.1

These versions describe the validation environment, not mandatory minimum versions for every installation.

---

## 3. Multi-Agent Architecture

AgenticSBOM uses a LangGraph-based orchestration graph.

The architecture separates the analysis process into specialised stages:

| Agent | Responsibility |
|---|---|
| A1 — Inventory | Analyse project dependency information and build the SBOM. |
| A2 — Vulnerability Intelligence | Query vulnerability sources and consolidate vulnerability information. |
| A3 — Reachability | Analyse whether packages appear to be used in the analysed source code. |
| A4 — Remediation | Prioritise findings and generate remediation recommendations. |
| A5 — Reporting | Generate structured reports and export analysis results. |

The graph contains dedicated orchestration nodes for source querying, consolidation, review, reporting, and finalisation.

### Orchestration capabilities

- Explicit graph-based workflow.
- Parallel execution of independent tasks.
- Fan-out and fan-in processing using LangGraph.
- Separate processing of vulnerability sources and findings.
- Error handling and partial execution.
- Configurable concurrency.
- Bounded narration attempts.
- Structured state management.
- Configurable scan identifiers and execution settings.

The graph validates the expected node set before compilation.

### Checkpointing and human review

The graph builder accepts an optional checkpointer.

SQLite checkpointing, interruption, and resume behaviour are covered by integration tests using a temporary SQLite database.

The integration tests verify that an execution can pause for human review and continue after a review response.

**Production limitation:** the current CLI graph invocation does not pass a SQLite checkpointer. Therefore, SQLite-based checkpoint persistence and resume must not be presented as an enabled production CLI capability.

---

## 4. SBOM Generation and Dependency Inventory

The SBOM builder is implemented in:

`src/agenticsbom/services/sbom_builder.py`

The application analyses available dependency information and produces a structured inventory of packages.

### Supported dependency information

Depending on the available project files and resolution information, the inventory can include:

- Package names.
- Package versions.
- Package URLs (PURLs).
- Direct dependencies.
- Transitive dependencies.
- Dependency relationships.
- Dependency depth.
- Dependency markers and conditional relationships.
- SBOM quality information.
- Inventory limitations.

### SBOM quality

The SBOM builder reports the quality of the generated inventory.

| Status | Meaning |
|---|---|
| COMPLETE | Dependency information is sufficiently resolved and dependency types are known. |
| PARTIAL | Some information is missing, ambiguous, or incomplete. |
| INSUFFICIENT_DATA | The available information is insufficient to construct a meaningful inventory. |

The quality status is intended to communicate the limitations of the available dependency information.

### Resolution modes

Two resolution modes are supported:

**Selected mode**

- Uses the selected dependency resolution.
- Produces the corresponding package inventory.
- Builds dependency relationships when sufficient information is available.

**All-variants mode**

- Preserves multiple environment-specific package variants.
- Retains conditional dependency relationships and markers.
- Avoids arbitrarily selecting a package variant when the environment is ambiguous.
- Records unresolved or ambiguous relationships as limitations.
- Forces the SBOM quality to PARTIAL.
- Does not present conditional relationships as unconditional dependency edges.

The all-variants mode is not compatible with an explicitly selected Python version.

### CycloneDX

The project supports CycloneDX SBOM output.

The generated SBOM can be exported as a CycloneDX JSON artifact.

---

## 5. Vulnerability Intelligence

The vulnerability intelligence stage identifies known vulnerabilities affecting the inventoried dependencies.

### OSV

OSV is the main vulnerability intelligence source.

The application uses package information to query vulnerability records and consolidate the results.

The resulting information can include:

- Vulnerability identifiers.
- Affected package information.
- Affected version ranges.
- Fixed-version information when available.
- Severity and CVSS information when available.
- Source provenance.
- Retrieval information.
- Vulnerability descriptions and references when available.

### NVD

NVD is an optional additional vulnerability source.

It can enrich the analysis with additional vulnerability information.

The number of NVD enrichment requests can be limited through the CLI configuration.

### Vulnerability consolidation

The application consolidates vulnerability information and maintains source provenance.

It distinguishes advisory records from distinct vulnerability identifiers.

This distinction is important because the same underlying vulnerability can be reported under different identifiers or namespaces.

### Coverage and partial results

A successful scan does not necessarily mean that every vulnerability source was queried.

The report records source coverage and analysis limitations.

Missing sources or incomplete enrichment must not be interpreted as evidence that no vulnerabilities exist.

---

## 6. Syft Integration

Syft is an optional external SBOM generation tool.

It provides an additional inventory source that can be used alongside the internal SBOM generation process.

The integration allows the project to compare or complement its own dependency inventory with an externally generated SBOM.

Syft can be enabled through the CLI.

The application must distinguish between:

- An internal SBOM.
- An externally generated Syft SBOM.
- The availability and status of the Syft execution.
- Limitations or failures during external inventory generation.

Syft is not required for every scan.

---

## 7. Grype Integration

Grype is an optional external vulnerability scanner.

It analyses an SBOM and produces an independent vulnerability scan result.

The application can use Grype to compare external scanner findings with its own vulnerability intelligence results.

The dashboard includes a dedicated Grype comparison view.

### Comparison information

The comparison can present:

- Findings reported by AgenticSBOM.
- Findings reported by Grype.
- Findings present in both results.
- Findings reported only by AgenticSBOM.
- Findings reported only by Grype.
- Severity information when available.

The Grype results remain distinct from OSV findings.

A Grype result must not automatically be treated as an OSV result, and differences between scanners must be preserved.

Grype is optional and must be explicitly enabled.

---

## 8. Package-Level Reachability Analysis

Reachability analysis is implemented in:

`src/agenticsbom/services/reachability.py`

The objective is to provide additional context about whether an inventoried package appears to be used by the analysed application.

The analysis uses static source-code information and dependency relationships when available.

### Reachability statuses

| Status | Meaning |
|---|---|
| POTENTIALLY_USED | The package appears to be imported or connected to an imported dependency through an available dependency path. |
| NOT_DEMONSTRATED | No usage path was demonstrated within the analysed scope. |
| UNKNOWN | The available information is insufficient to determine usage. |
| REACHABLE | Not currently produced by the implementation. |

### Important limitations

The current implementation performs package-level analysis.

It does not prove that a vulnerable function is executed.

In particular:

- An imported package is not necessarily executing vulnerable functionality.
- A package with no detected import is not necessarily safe.
- Dynamic imports may not be detected.
- Plugin-based loading may not be detected.
- Reflection and runtime behaviour may not be fully represented.
- Incomplete dependency information can limit the analysis.

The status `NOT_DEMONSTRATED` must never be interpreted as proof of absence of risk.

The status `REACHABLE` is deliberately not produced because proving that the vulnerable function itself is called requires more detailed analysis.

---

## 9. Risk Prioritisation

The remediation service is implemented in:

`src/agenticsbom/services/remediation.py`

AgenticSBOM prioritises vulnerability findings using available vulnerability severity and reachability information.

The objective is to help users identify which findings require the most attention.

### Risk priorities

| Priority | Meaning |
|---|---|
| CRITICAL | Findings requiring the highest level of attention. |
| HIGH | Findings with significant risk. |
| MEDIUM | Findings requiring investigation and appropriate remediation planning. |
| LOW | Findings with lower priority according to the implemented rules. |
| UNKNOWN | Findings for which available information is insufficient. |

### Risk interpretation

Risk prioritisation considers the available CVSS information and reachability status.

An unknown reachability result remains an item requiring investigation.

A finding classified as `NOT_DEMONSTRATED` is still reported. It may be assigned a lower priority because no usage path was demonstrated in the analysed scope.

Deprioritisation is not dismissal.

---

## 10. Remediation Recommendations

The remediation service proposes actions intended to help users address vulnerable dependencies.

Recommendations can include:

- Suggested dependency updates.
- Suggested version changes.
- Relevant package information.
- Prioritised remediation actions.
- Explanations supporting the recommendation.

### Safety constraints

Remediation commands are recommendations, not automatically executed actions.

The application does not automatically modify the analysed project.

Proposed commands pass through a strict allow-list validation process.

Project-specific compatibility constraints are not automatically proven.

Every dependency update requires human validation.

---

## 11. LLM Modes

The project supports deterministic execution and an optional LLM-assisted mode.

### Deterministic mode

The deterministic mode is designed to operate without calling an LLM.

It provides reproducible rule-based processing for the relevant analysis stages.

This mode is useful when:

- No LLM budget is available.
- External model access is unavailable.
- Reproducibility is important.
- A predictable execution path is required.

### Cloud LLM mode

An optional cloud LLM mode is available for supported language-model-assisted tasks.

The application includes handling for unusable model responses and fallback behaviour.

The availability of this mode depends on the required configuration and external service access.

The core dependency and vulnerability analysis does not require an LLM.

---

## 12. Reporting and Export

AgenticSBOM generates structured analysis results and exportable artifacts.

### Available formats

| Artifact | Purpose |
|---|---|
| JSON scan report | Structured representation of the analysis. |
| HTML report | Human-readable analysis report. |
| PDF report | Portable report generated using ReportLab. |
| CycloneDX JSON | SBOM export. |
| Grype results JSON | External Grype scan results when available. |

### Report information

Depending on the available data, reports can contain:

- Scan metadata.
- Dependency inventory.
- SBOM quality.
- Vulnerability findings.
- Vulnerability source coverage.
- Reachability results.
- Risk priorities.
- Remediation recommendations.
- External scanner information.
- Analysis limitations.
- Execution status.

### Report validation

The project includes report validation services to verify the structure and consistency of generated reports.

Reports must preserve uncertainty and coverage limitations rather than presenting incomplete results as complete.

---

## 13. Command-Line Interface

The application provides a CLI for executing scans and generating reports.

The scan command supports the following options:

| Option | Purpose |
|---|---|
| `--path` | Project directory to analyse. |
| `--output` | Output directory. |
| `--scan-id` | Scan identifier. |
| `--python-version` | Python version used for dependency resolution. |
| `--resolution-mode` | Dependency resolution mode: `selected` or `all_variants`. |
| `--allow-any-path` | Allows paths outside the configured default scan restrictions. |
| `--nvd` | Enables optional NVD enrichment. |
| `--nvd-max` | Limits the number of NVD enrichment requests. |
| `--grype` | Enables optional Grype scanning. |
| `--syft` | Enables optional Syft inventory generation. |

The CLI exposes help information to document the available commands and options.

Example:

```powershell
agenticsbom scan --help
```

Example scan:

```powershell
agenticsbom scan --path .\my-project --output .\output
```

Example scan with optional integrations:

```powershell
agenticsbom scan `
    --path .\my-project `
    --output .\output `
    --nvd `
    --grype `
    --syft
```

The optional integrations must be available and correctly configured for their execution to succeed.

---

## 14. Streamlit Dashboard

The dashboard is implemented in:

`src/agenticsbom/dashboard/main.py`

It provides a graphical interface for launching scans, browsing results, examining findings, and downloading reports.

The dashboard contains eight navigation views.

### 1. Launch a new analysis

Allows the user to configure and launch a new project scan.

### 2. Overview

Displays a summary of the analysis and its main indicators.

### 3. Dependency inventory

Displays SBOM quality, package information, and dependency inventory details.

### 4. Vulnerabilities

Displays vulnerability findings and their associated information.

### 5. Grype comparison

Displays Grype scan results and comparison information.

### 6. Reachability

Displays package-level reachability analysis and its limitations.

### 7. Remediation

Displays prioritised findings and proposed remediation actions.

### 8. Audit and traceability

Displays analysis coverage, queried sources, and execution traceability information.

### Dashboard capabilities

- Launching new scans.
- Selecting existing analyses.
- Browsing structured reports.
- Examining dependency inventory.
- Reviewing vulnerability findings.
- Comparing Grype results.
- Examining reachability statuses.
- Reviewing remediation recommendations.
- Viewing analysis coverage.
- Downloading available artifacts.
- Generating a PDF report when the scan JSON is available but the PDF is missing.

---

## 15. Worker Process and Scan Execution

The dashboard uses a worker service implemented in:

`src/agenticsbom/worker/service.py`

The worker launches the CLI as a separate subprocess.

### Worker capabilities

- Builds CLI commands using argument lists.
- Executes scans in a separate process.
- Captures standard output and standard error.
- Applies a configurable execution timeout.
- Handles execution failures.
- Validates scan identifiers.
- Lists available scans.
- Regenerates reports from existing scan JSON files.

The worker uses a default execution timeout of 900 seconds.

### Generated artifacts

The worker supports access to artifacts such as:

- `scan.json`
- `rapport.html`
- `rapport.pdf`
- `sbom.cdx.json`
- `grype-results.json`

Artifacts are available when the corresponding analysis or report generation step succeeds.

---

## 16. Security and Execution Constraints

AgenticSBOM includes security-oriented execution controls.

### Project scanning

- The analysed project is treated as input data.
- The application does not intentionally execute the scanned project's application code as part of dependency analysis.
- Scan paths are subject to configured restrictions.
- The `--allow-any-path` option explicitly changes the default path restriction behaviour.

### Remediation

- Proposed remediation commands are not automatically executed.
- Commands are validated using an allow-list.
- Dependency updates require human approval.

### Worker execution

- CLI arguments are passed as an argument list rather than a shell command string.
- Scan identifiers are validated.
- Execution timeouts are applied.
- Process failures are handled and reported.

### Data and secrets

Secrets should not be propagated into analysis state or generated reports.

The application should preserve source provenance and execution coverage information.

---

## 17. Evaluation History

The repository contains two historical evaluation campaigns.

These campaigns document earlier evaluation configurations and must not be interpreted as benchmark results for the latest implementation after subsequent Syft, Grype, and pipeline improvements.

### 17.1 Original corpus

Results are documented in:

`evaluation/results/RESULTS.md`

Historical results:

| Project | Components | Advisory records | Still to look at | Deprioritised |
|---|---:|---:|---:|---:|
| bigapp | 20 | 352 | 87 | 265 |
| cleanproj | 1 | 4 | 4 | 0 |
| dataproc | 5 | 176 | 22 | 154 |
| webapp | 6 | 77 | 10 | 67 |
| **Total** | **32** | **609** | **123** | **486** |

The historical report indicates an 80% reduction in findings remaining to look at after package-level reachability analysis.

However, the original corpus did not provide a dependency graph for the evaluated projects.

Consequently, the historical results contain no identified transitive dependency components.

### 17.2 Locked corpus

Results are documented in:

`evaluation/results_locked/RESULTS.md`

Historical results:

| Project | Components | Advisory records | Still to look at | Deprioritised |
|---|---:|---:|---:|---:|
| bigapp | 40 | 368 | 97 | 271 |
| cleanproj | 5 | 20 | 20 | 0 |
| dataproc | 10 | 204 | 50 | 154 |
| webapp | 18 | 87 | 18 | 69 |
| **Total** | **73** | **679** | **185** | **494** |

The locked corpus includes dependency graph information and transitive dependencies.

The historical report documents:

- 557 direct advisory records.
- 122 transitive advisory records.
- 123 direct findings still to look at.
- 62 transitive findings still to look at.
- 73% of advisory records deprioritised after reachability analysis.

### 17.3 Interpretation of historical results

The two campaigns use different dependency inventory configurations and must be interpreted separately.

Their results must not be combined into one benchmark.

The historical reports use OSV as their vulnerability source.

They do not represent a complete evaluation of the latest optional NVD, Syft, and Grype integrations.

In particular:

- Historical results do not measure the latest Syft integration.
- Historical results do not measure the latest Grype integration.
- Historical results do not establish the current end-to-end performance of the latest implementation.
- `NOT_DEMONSTRATED` findings remain reported.
- `UNKNOWN` findings remain items requiring investigation.
- A reduction in findings requiring immediate attention does not mean that vulnerabilities have been eliminated.

### 17.4 Current evaluation status

A new evaluation campaign is required to measure the latest implementation.

It should document:

- The exact project corpus.
- Dependency resolution mode.
- Python version.
- Vulnerability sources enabled.
- Syft availability and execution status.
- Grype availability and execution status.
- Analysis coverage.
- Execution duration.
- Findings before and after reachability.
- Direct and transitive dependency results.
- Differences between AgenticSBOM and external scanners.

Until that campaign is completed, the historical metrics must remain clearly labelled as historical.

---

## 18. Automated Testing

The project includes unit tests, integration tests, and CLI-related tests.

The tests cover different aspects of the implementation, including:

- SBOM generation.
- Dependency resolution.
- Version matching.
- Vulnerability processing.
- Source consolidation.
- Reachability analysis.
- Risk prioritisation.
- Remediation validation.
- Report generation and validation.
- LangGraph orchestration.
- Parallel processing.
- Error handling.
- Partial execution.
- Human review and graph resume behaviour in the integration test harness.
- CLI argument validation.
- Worker behaviour.
- Dashboard-related functionality.

### Latest documented full test run

The latest test result supplied for this documentation is:

```text
1497 passed, 1 skipped, 3 deselected
```

Execution time:

```text
100.70 seconds
```

This is the latest reported full test-suite result, not a claim that every optional external integration was exercised against live services in that run.

Tests using fake clients or temporary resources validate application behaviour without necessarily testing external service availability.

---

## 19. Known Limitations

The following limitations must be considered when interpreting results.

### Dependency inventory

- Inventory quality depends on available dependency information.
- Unresolved versions can reduce SBOM quality.
- Ambiguous dependency variants cannot always be resolved automatically.
- Projects without dependency graph information cannot provide reliable direct/transitive classification.

### Vulnerability intelligence

- Results depend on the enabled vulnerability sources.
- Missing sources reduce coverage.
- Vulnerability records can contain duplicates under different namespaces.
- Missing vulnerability information does not prove that a package is secure.

### Reachability

- Analysis is static and package-level.
- Dynamic imports and plugin mechanisms can be missed.
- No proof of vulnerable-function execution is currently provided.
- `NOT_DEMONSTRATED` does not mean safe.
- `REACHABLE` is not currently produced.

### External integrations

- Syft and Grype are optional.
- Their execution depends on tool availability and configuration.
- External scanner results remain distinct from the internal vulnerability analysis.
- Integration availability does not guarantee complete vulnerability coverage.

### Remediation

- Recommendations are not automatically applied.
- Project-specific compatibility constraints require human validation.
- Suggested version updates are not proof that an update is safe for the application.

### Orchestration

- SQLite checkpoint and resume behaviour is covered by integration tests.
- The current production CLI invocation does not enable SQLite checkpoint persistence.
- Human review and resume capabilities validated in the integration harness must not be confused with an enabled production persistence workflow.

---

## 20. Project Maturity and Maintenance

AgenticSBOM provides an integrated workflow for dependency inventory, vulnerability analysis, package-level reachability, prioritisation, and reporting.

Its main strengths are:

- Modular multi-agent architecture.
- Explicit orchestration.
- Structured data contracts.
- Internal SBOM generation.
- Support for multiple dependency resolution variants.
- OSV vulnerability intelligence.
- Optional NVD enrichment.
- Optional Syft and Grype integrations.
- Package-level reachability analysis.
- Risk prioritisation.
- Human-validated remediation recommendations.
- CLI and Streamlit interfaces.
- Multiple report formats.
- Automated unit and integration tests.

The project remains subject to the limitations described in this document.

### Documentation maintenance rules

When updating this file:

1. Update environment versions only after checking the actual project environment.
2. Update test counts only after a new full test run.
3. Distinguish implemented features from optional integrations.
4. Distinguish integration-test capabilities from production-enabled capabilities.
5. Keep historical evaluation results separate from new evaluations.
6. Do not describe package-level reachability as proof of vulnerable-function execution.
7. Do not interpret `NOT_DEMONSTRATED` as proof of safety.
8. Document incomplete coverage and external tool failures explicitly.
9. Update the architecture description when the graph or agent responsibilities change.
10. Keep all reported metrics traceable to their corresponding evaluation files.
