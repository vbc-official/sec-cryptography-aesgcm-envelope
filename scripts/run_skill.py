#!/usr/bin/env python3
"""Python runner and input validator for sec-cryptography-aesgcm-envelope."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "158",
  "slug": "sec-cryptography-aesgcm-envelope",
  "title": "Envelope Encryption with AES-256-GCM and KMS Key Wrapping",
  "description": "Designs and implements authenticated envelope encryption using AES-256-GCM, unique nonces, Associated Authenticated Data (AAD), and Cloud KMS key wrapping for sensitive data at rest.",
  "category": "Cybersecurity & AppSec",
  "language": "en",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Sensitive Fields & Volume",
      "detail": "Data fields to encrypt, average payload size, and read/write throughput."
    },
    {
      "field": "KMS Provider",
      "detail": "AWS KMS, GCP Cloud KMS, Azure Key Vault, or HashiCorp Vault Transit."
    },
    {
      "field": "Query & Indexing Needs",
      "detail": "Whether exact-match lookup is needed (requiring a separate HMAC-SHA256 blind index)."
    },
    {
      "field": "Rotation Policy",
      "detail": "Key rotation schedule and backward-compatibility requirements for older key versions."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Design the Envelope Key Hierarchy",
      "actions": [
        "Configure a Key Encryption Key (KEK) in Cloud KMS with strict IAM permissions and automatic annual rotation.",
        "Generate a unique 256-bit Data Encryption Key (DEK) per record or batch via KMS GenerateDataKey."
      ]
    },
    {
      "stepTitle": "Implement AES-256-GCM Encryption",
      "actions": [
        "Generate a fresh 12-byte (96-bit) random nonce from a CSPRNG for every encryption call.",
        "Pass deterministic context metadata (e.g., tenantId:recordId:column) as AAD and store version, wrappedDek, nonce, authTag, and ciphertext."
      ]
    },
    {
      "stepTitle": "Implement Decryption and Tamper Verification",
      "actions": [
        "Unwrap the DEK via KMS (with short-lived in-memory caching if high-throughput), supply the exact expected AAD, and verify the 128-bit GCM auth tag.",
        "Zeroize plaintext DEK buffers in memory after use where supported and never log keys or nonces."
      ]
    },
    {
      "stepTitle": "Support Blind Indexing and Key Rotation",
      "actions": [
        "If exact-match search on encrypted fields is required, compute a keyed HMAC-SHA256 blind index using a separate secret key.",
        "Version every ciphertext envelope (e.g., v1) so KEK/DEK rotation can decrypt old versions and re-encrypt lazily or via batch job."
      ]
    },
    {
      "stepTitle": "Verify Cryptographic Properties",
      "actions": [
        "Write tests verifying that modifying 1 bit of ciphertext, nonce, authTag, or AAD causes decryption to fail.",
        "Confirm two encryptions of identical plaintext produce completely different ciphertexts."
      ]
    }
  ],
  "rules": [
    "AES-256-GCM Parameters: Key = 32 bytes (256 bits), Nonce = 12 bytes (96 bits), Auth Tag = 16 bytes (128 bits).",
    "Nonce Reuse Limit: Never exceed 2^32 random 96-bit nonces under a single 256-bit key; rotate DEKs well before this bound.",
    "Envelope Format: { v: 1, keyId, wrappedDek, nonce, tag, ciphertext } serialized deterministically."
  ],
  "pitfalls": [
    "Hardcoding a static IV/nonce or deriving the nonce from a timestamp or predictable counter.",
    "Omitting AAD, allowing an attacker with DB write access to copy an encrypted value from User A row to User B row.",
    "Using SHA-256(value) without a secret key as a searchable index, enabling rainbow-table reversal."
  ],
  "checklist": [
    "Envelope encryption module using AES-256-GCM + KMS key wrapping with AAD binding.",
    "Versioned ciphertext storage schema supporting zero-downtime key rotation.",
    "Separate HMAC-SHA256 blind-index helper (if exact-match queries are needed).",
    "Unit tests for round-trip encryption, AAD mismatch rejection, and tag-tamper detection."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
