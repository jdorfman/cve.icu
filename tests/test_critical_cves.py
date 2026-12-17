"""The Patch Now! critical list: which CVEs it lists, and what each row carries."""

import json
from datetime import datetime
from pathlib import Path

from data.calendar_analysis import CalendarAnalyzer


YEAR = datetime.now().year
DAY = f"{YEAR}-03-04"


def nvd_entry(cve_id: str, score: float, **extra) -> dict:
    version = "cvssMetricV31"
    vector = f"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:{'H' if score >= 9 else 'N'}"
    return {
        "cve": {
            "id": cve_id,
            "published": f"{DAY}T10:00:00.000",
            "vulnStatus": "Analyzed",
            "sourceIdentifier": "security@example.org",
            "descriptions": [{"lang": "en", "value": f"Bug in {cve_id}"}],
            "metrics": {version: [{"cvssData": {"version": "3.1", "vectorString": vector, "baseScore": score}}]},
            **extra,
        }
    }


def test_lists_kev_at_any_score_and_others_only_from_cvss_9(tmp_path: Path) -> None:
    cache, out = tmp_path / "cache", tmp_path / "out"
    cache.mkdir()
    out.mkdir()
    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X"
    records = [
        nvd_entry("CVE-0000-0001", 7.5),  # on KEV, below 9: listed
        nvd_entry("CVE-0000-0002", 7.5),  # neither: left out
        nvd_entry(
            "CVE-0000-0003",
            9.0,
            metrics={"cvssMetricV40": [{"cvssData": {"version": "4.0", "vectorString": v4, "baseScore": 9.0}}]},
            weaknesses=[{"description": [{"value": "CWE-89"}]}],
            references=[
                {"url": "https://example.com/advisory", "tags": ["Vendor Advisory"]},
                {"url": "https://example.com/patch", "tags": ["Patch"]},
            ],
            configurations=[
                {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:acme:web_portal:*"}]}]}
            ],
        ),
    ]
    (cache / "nvd.json").write_text(json.dumps(records))
    (cache / "known_exploited_vulnerabilities.json").write_text(
        json.dumps(
            {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-0000-0001",
                        "dateAdded": f"{YEAR}-03-10",
                        "dueDate": f"{YEAR}-03-31",
                        "knownRansomwareCampaignUse": "Known",
                    },
                ]
            }
        )
    )
    (cache / "epss_scores-current.json").write_text(
        json.dumps(
            {
                "CVE-0000-0003": {"epss_score": 0.25, "epss_percentile": 0.97},
            }
        )
    )

    CalendarAnalyzer(tmp_path, cache, out, quiet=True).generate_calendar_analysis()

    index = json.loads((out / "critical_cves_current_year.json").read_text())
    assert index["days"] == {DAY: 2}
    assert index["kev_as_of"] == f"{YEAR}-03-10"

    rows = {r["id"]: r for r in json.loads((out / "critical" / f"{DAY}.json").read_text())}
    assert set(rows) == {"CVE-0000-0001", "CVE-0000-0003"}

    kev = rows["CVE-0000-0001"]
    assert (kev["kev_added"], kev["kev_due"], kev["ransomware"]) == (f"{YEAR}-03-10", f"{YEAR}-03-31", True)
    assert kev["vendor"] == "Example" and kev["vendor_is_cna"] is True
    assert "fix_url" not in kev

    crit = rows["CVE-0000-0003"]
    assert (crit["vendor"], crit["product"]) == ("acme", "web portal")
    assert (crit["cwe"], crit["cwe_name"]) == ("CWE-89", "SQL Injection")
    assert crit["cvss_version"] == "4.0"
    assert crit["vector"] == "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert (crit["epss"], crit["epss_pct"]) == (0.25, 0.97)
    assert (crit["fix_url"], crit["fix_kind"]) == ("https://example.com/patch", "patch")
