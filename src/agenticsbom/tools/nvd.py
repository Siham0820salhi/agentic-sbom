"""Connecteur NVD (National Vulnerability Database), API 2.0.

NVD complète OSV, elle ne le remplace pas. Elle apporte deux choses qu'OSV ne donne
pas toujours : une **notation CVSS officielle du NIST**, et les **correspondances CPE**
qui disent quels produits et quelles versions sont concernés.

L'enrichissement NVD est d?sactiv? par d?faut (`--nvd` pour l'activer).
Deux param?tres ind?pendants encadrent son utilisation :

- **D?bit des requ?tes** : le connecteur espace les appels selon la configuration,
  avec ou sans cl? d'API.
- **Plafond du scan** : `--nvd-max` limite le nombre de CVE s?lectionn?es
  (10 par d?faut). Ce plafond s'applique une seule fois au scan.
- **Jamais bloquant** : un enrichissement qui ?choue laisse la vuln?rabilit? telle
  qu'OSV l'a donn?e, et la couverture partielle est signal?e.

NVD est interrogée **par identifiant CVE**. Un avis qui n'a pas d'alias CVE — un GHSA ou
un PYSEC isolé — ne peut pas être enrichi, et c'est dit plutôt que masqué.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Optional, Sequence

from agenticsbom.schemas import AdvisorySource, CPEMatch, CPEStatus, CVSSScore
from agenticsbom.tools.http import HttpClient, HttpResult

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

#: Espacement entre deux requ?tes NVD, selon la pr?sence d'une cl? API.
DELAY_WITHOUT_KEY = 6.5
DELAY_WITH_KEY = 0.7

#: Plafond par défaut : au-delà, l'attente rendrait une démonstration impossible.
DEFAULT_MAX_CVES = 10

_METRIC_KEYS = (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"),
                ("cvssMetricV40", "4.0"), ("cvssMetricV2", "2.0"))


@dataclass
class NvdEnrichment:
    """Ce que NVD a ajouté pour un CVE, et ce qu'elle n'a pas pu ajouter."""
    cve_id: str
    cvss: list[CVSSScore] = field(default_factory=list)
    cpe_matches: list[CPEMatch] = field(default_factory=list)
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None


class NvdClient:
    """Lit NVD à travers la porte HTTP unique. La clé, si elle existe, est injectée."""

    source = AdvisorySource.NVD

    def __init__(self, http: HttpClient, *, api_key: Optional[str] = None,
                 base_url: str = NVD_BASE, sleep=time.sleep):
        self.http = http
        self.api_key = api_key
        self.base_url = base_url
        self.sleep = sleep
        self.calls = 0

    @property
    def delay(self) -> float:
        return DELAY_WITH_KEY if self.api_key else DELAY_WITHOUT_KEY

    def _headers(self) -> dict[str, str]:
        return {"apiKey": self.api_key} if self.api_key else {}

    def fetch(self, cve_id: str) -> HttpResult:
        self.calls += 1
        return self.http.get_json(self.base_url, params={"cveId": cve_id},
                                  headers=self._headers())

    # ------------------------------------------------------------------ parse
    def parse(self, payload: Mapping[str, Any], cve_id: str) -> NvdEnrichment:
        """Extrait les notations CVSS et les correspondances CPE d'une réponse NVD."""
        entries = payload.get("vulnerabilities") or []
        if not entries:
            return NvdEnrichment(cve_id=cve_id, error="NVD ne connaît pas cet identifiant")
        cve = entries[0].get("cve") or {}
        now = datetime.now(timezone.utc)

        scores: list[CVSSScore] = []
        metrics = cve.get("metrics") or {}
        for key, version in _METRIC_KEYS:
            for metric in metrics.get(key) or []:
                data = metric.get("cvssData") or {}
                vector = data.get("vectorString")
                score = data.get("baseScore")
                if not isinstance(vector, str) or not isinstance(score, (int, float)):
                    continue
                declared = str(data.get("version") or version)
                if declared != "2.0" and not vector.startswith(f"CVSS:{declared}/"):
                    continue  # incohérence vecteur / version : on n'invente rien
                scores.append(CVSSScore(
                    score=float(score), version=declared, vector=vector,
                    source=f"NVD/{metric.get('source', 'nvd@nist.gov')}"[:80],
                    retrieved_at=now))

        matches: list[CPEMatch] = []
        for configuration in cve.get("configurations") or []:
            for node in configuration.get("nodes") or []:
                for candidate in node.get("cpeMatch") or []:
                    criteria = candidate.get("criteria")
                    if not isinstance(criteria, str):
                        continue
                    evidence = []
                    for bound in ("versionStartIncluding", "versionStartExcluding",
                                  "versionEndIncluding", "versionEndExcluding"):
                        if candidate.get(bound):
                            evidence.append(f"{bound}={candidate[bound]}")
                    matches.append(CPEMatch(
                        cpe=criteria,
                        status=(CPEStatus.NEEDS_VERIFICATION if candidate.get("vulnerable")
                                else CPEStatus.REJECTED),
                        evidence=evidence[:4]))
        return NvdEnrichment(cve_id=cve_id, cvss=scores, cpe_matches=matches[:20])

    # --------------------------------------------------------------- enrichir
    def enrich(self, cve_ids: Sequence[str], *,
               max_cves: int = DEFAULT_MAX_CVES) -> tuple[list[NvdEnrichment], list[str]]:
        """Enrichit au plus `max_cves` identifiants. Renvoie aussi les notes de couverture."""
        notes: list[str] = []
        selected = list(cve_ids)[:max_cves]
        if len(cve_ids) > max_cves:
            notes.append(
                f"NVD : {len(selected)} CVE s?lectionn?es sur {len(cve_ids)} "
                f"candidates (plafond configur? : {max_cves}).")
        if not self.api_key:
            notes.append("NVD interrogée sans clé d'API : débit réduit.")

        results: list[NvdEnrichment] = []
        for index, cve_id in enumerate(selected):
            if index:
                self.sleep(self.delay)
            answer = self.fetch(cve_id)
            if not answer.ok or not isinstance(answer.data, dict):
                results.append(NvdEnrichment(
                    cve_id=cve_id,
                    error=answer.error or f"NVD n'a pas répondu ({answer.outcome})"))
                continue
            results.append(self.parse(answer.data, cve_id))
        failed = [r.cve_id for r in results if not r.ok]
        if failed:
            notes.append(f"NVD : {len(failed)} avis non enrichis "
                         f"({', '.join(failed[:5])}{'…' if len(failed) > 5 else ''}).")
        return results, notes


def merge_scores(existing: Sequence[CVSSScore],
                 added: Sequence[CVSSScore]) -> list[CVSSScore]:
    """Ajoute les notations NVD sans écraser celles d'OSV.

    Un score déjà présent pour le même vecteur n'est pas dupliqué. Les deux sources
    coexistent : le rapport montre d'où vient chaque note.
    """
    merged = list(existing)
    seen = {(score.vector, score.source) for score in existing}
    for score in added:
        if (score.vector, score.source) not in seen:
            seen.add((score.vector, score.source))
            merged.append(score)
    return merged


__all__ = ["NVD_BASE", "DEFAULT_MAX_CVES", "DELAY_WITH_KEY", "DELAY_WITHOUT_KEY",
           "NvdEnrichment", "NvdClient", "merge_scores"]
