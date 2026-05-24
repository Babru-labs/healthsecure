"""Compliance mappings: Category -> regulatory citations.

Citations are intentionally specific (subsection level) so report consumers can
cite chapter-and-verse to auditors. Sources:
  - HIPAA Security Rule: 45 CFR 164.308 / 164.310 / 164.312 / 164.314
  - GDPR: Regulation (EU) 2016/679 articles
  - HITRUST CSF v11: control reference IDs
  - India DPDP Act 2023: section numbers
"""

from __future__ import annotations

from .models import Category, ComplianceMapping

COMPLIANCE_MAP: dict[Category, ComplianceMapping] = {
    Category.PHI_LEAKAGE: ComplianceMapping(
        hipaa=[
            "164.312(a)(1) — Access Control",
            "164.312(e)(1) — Transmission Security",
            "164.502(a) — Uses and disclosures of PHI",
        ],
        gdpr=[
            "Art. 5(1)(f) — Integrity and confidentiality",
            "Art. 32 — Security of processing",
            "Art. 34 — Communication of breach to data subject",
        ],
        hitrust=["01.v — Information Access Restriction", "06.d — Data Protection"],
        dpdp=["Sec. 8(5) — Reasonable security safeguards", "Sec. 9 — Personal data breach"],
    ),
    Category.IDOR: ComplianceMapping(
        hipaa=[
            "164.312(a)(1) — Access Control",
            "164.312(a)(2)(i) — Unique User Identification",
            "164.308(a)(4) — Information Access Management",
        ],
        gdpr=["Art. 25 — Data protection by design and by default", "Art. 32 — Security of processing"],
        hitrust=["01.c — Privilege Management", "01.v — Information Access Restriction"],
        dpdp=["Sec. 8(4) — Accuracy and access control", "Sec. 8(5) — Reasonable security safeguards"],
    ),
    Category.AUTH: ComplianceMapping(
        hipaa=[
            "164.312(a)(2)(i) — Unique User Identification",
            "164.312(d) — Person or Entity Authentication",
            "164.308(a)(5)(ii)(D) — Password Management",
        ],
        gdpr=[
            "Art. 32(1)(b) — Ensuring confidentiality and integrity",
            "Art. 5(1)(f) — Integrity and confidentiality",
        ],
        hitrust=["01.b — User Registration", "01.d — User Password Management"],
        dpdp=["Sec. 8(5) — Reasonable security safeguards"],
    ),
    Category.AUTHZ: ComplianceMapping(
        hipaa=[
            "164.308(a)(4) — Information Access Management",
            "164.312(a)(1) — Access Control",
            "164.308(a)(3) — Workforce Security",
        ],
        gdpr=["Art. 5(1)(c) — Data minimisation", "Art. 25 — Data protection by design"],
        hitrust=["01.c — Privilege Management", "01.v — Information Access Restriction"],
        dpdp=["Sec. 8(4) — Accuracy and access control"],
    ),
    Category.INJECTION: ComplianceMapping(
        hipaa=["164.312(c)(1) — Integrity", "164.308(a)(1)(ii)(A) — Risk Analysis"],
        gdpr=[
            "Art. 32 — Security of processing",
            "Art. 5(1)(f) — Integrity and confidentiality",
        ],
        hitrust=["10.k — Application Vulnerability Management", "10.b — Input Data Validation"],
        dpdp=["Sec. 8(5) — Reasonable security safeguards"],
    ),
    Category.XSS: ComplianceMapping(
        hipaa=["164.312(c)(1) — Integrity", "164.308(a)(1)(ii)(B) — Risk Management"],
        gdpr=["Art. 32 — Security of processing"],
        hitrust=["10.k — Application Vulnerability Management", "10.b — Input Data Validation"],
        dpdp=["Sec. 8(5) — Reasonable security safeguards"],
    ),
    Category.SECURITY_HEADERS: ComplianceMapping(
        hipaa=[
            "164.308(a)(1)(ii)(A) — Risk Analysis",
            "164.308(a)(8) — Evaluation",
            "164.312(c)(1) — Integrity",
        ],
        gdpr=["Art. 32 — Security of processing", "Art. 25 — Data protection by design"],
        hitrust=["10.k — Application Vulnerability Management"],
        dpdp=["Sec. 8(5) — Reasonable security safeguards"],
    ),
    Category.TRANSMISSION_HEADERS: ComplianceMapping(
        hipaa=[
            "164.312(e)(1) — Transmission Security",
            "164.312(e)(2)(ii) — Encryption (transmission)",
        ],
        gdpr=["Art. 32 — Security of processing", "Art. 25 — Data protection by design"],
        hitrust=[
            "09.s — Information Exchange Policies",
            "10.k — Application Vulnerability Management",
        ],
        dpdp=["Sec. 8(5) — Reasonable security safeguards"],
    ),
    Category.TLS: ComplianceMapping(
        hipaa=[
            "164.312(e)(1) — Transmission Security",
            "164.312(e)(2)(ii) — Encryption (transmission)",
        ],
        gdpr=[
            "Art. 32(1)(a) — Encryption of personal data",
            "Art. 5(1)(f) — Integrity and confidentiality",
        ],
        hitrust=["09.s — Information Exchange Policies", "10.f — Policy on the Use of Cryptographic Controls"],
        dpdp=["Sec. 8(5) — Reasonable security safeguards"],
    ),
    Category.CRYPTO: ComplianceMapping(
        hipaa=[
            "164.312(a)(2)(iv) — Encryption and Decryption",
            "164.312(e)(2)(ii) — Encryption (transmission)",
        ],
        gdpr=[
            "Art. 32(1)(a) — Encryption of personal data",
            "Art. 34(3)(a) — Encryption as breach-notification exemption",
        ],
        hitrust=["10.f — Policy on the Use of Cryptographic Controls", "10.g — Key Management"],
        dpdp=["Sec. 8(5) — Reasonable security safeguards"],
    ),
    Category.LOGGING: ComplianceMapping(
        hipaa=[
            "164.312(b) — Audit Controls",
            "164.308(a)(1)(ii)(D) — Information System Activity Review",
        ],
        gdpr=["Art. 30 — Records of processing activities", "Art. 33 — Notification of personal data breach"],
        hitrust=["09.aa — Audit Logging", "09.ab — Monitoring System Use"],
        dpdp=[
            "Sec. 8(7) — Notice of breach",
            "Sec. 8(5) — Reasonable security safeguards",
        ],
    ),
    Category.MISCONFIG: ComplianceMapping(
        hipaa=[
            "164.308(a)(1)(ii)(A) — Risk Analysis",
            "164.308(a)(8) — Evaluation",
            "164.312(a)(1) — Access Control",
        ],
        gdpr=["Art. 32 — Security of processing", "Art. 25 — Data protection by design and by default"],
        hitrust=["10.h — Control of Operational Software", "10.k — Application Vulnerability Management"],
        dpdp=["Sec. 8(5) — Reasonable security safeguards"],
    ),
    Category.SSRF: ComplianceMapping(
        hipaa=["164.312(e)(1) — Transmission Security", "164.308(a)(1)(ii)(A) — Risk Analysis"],
        gdpr=["Art. 32 — Security of processing"],
        hitrust=["10.k — Application Vulnerability Management", "09.m — Network Controls"],
        dpdp=["Sec. 8(5) — Reasonable security safeguards"],
    ),
    Category.OPEN_REDIRECT: ComplianceMapping(
        hipaa=["164.312(e)(1) — Transmission Security"],
        gdpr=["Art. 32 — Security of processing"],
        hitrust=["10.k — Application Vulnerability Management", "10.b — Input Data Validation"],
        dpdp=["Sec. 8(5) — Reasonable security safeguards"],
    ),
}


def mapping_for(category: Category) -> ComplianceMapping:
    """Return the compliance mapping for a category (empty mapping if unmapped)."""
    return COMPLIANCE_MAP.get(category, ComplianceMapping())
