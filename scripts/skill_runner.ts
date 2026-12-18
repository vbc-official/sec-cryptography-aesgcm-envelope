import fs from "node:fs";
import path from "node:path";

export interface SkillInputSpec {
  field: string;
  detail: string;
}

export interface WorkflowStepSpec {
  stepTitle: string;
  actions: string[];
}

export interface SkillSpecification {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: string;
  language: string;
  inputsRequired: SkillInputSpec[];
  workflowSteps: WorkflowStepSpec[];
  rules: string[];
  pitfalls: string[];
  checklist: string[];
}

export interface ValidationSummary {
  slug: string;
  ready: boolean;
  readinessPercent: number;
  presentFields: string[];
  missingFields: string[];
}

export const SKILL_SPEC: SkillSpecification = {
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
};

export function createInputTemplate(): Record<string, string> {
  const template: Record<string, string> = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    template[item.field] = "";
  }
  return template;
}

export function validateSkillInput(payload: Record<string, unknown>): ValidationSummary {
  const presentFields: string[] = [];
  const missingFields: string[] = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const raw = payload[item.field];
    const hasValue = raw !== undefined && raw !== null && String(raw).trim().length > 0;
    if (hasValue) presentFields.push(item.field);
    else missingFields.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const readinessPercent = total > 0 ? Math.round((presentFields.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missingFields.length === 0, readinessPercent, presentFields, missingFields };
}

function runCli(): void {
  const args = process.argv.slice(2);
  if (args.includes("--checklist")) {
    console.log(SKILL_SPEC.checklist.map((item, idx) => `${idx + 1}. [ ] ${item}`).join("\n"));
    return;
  }
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const outPath = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(outPath, JSON.stringify(createInputTemplate(), null, 2) + "\n", "utf8");
    console.log("Wrote template:", outPath);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")) as Record<string, unknown>;
    const result = validateSkillInput(parsed);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    inputs: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (process.argv[1] && process.argv[1].endsWith("skill_runner.ts")) {
  runCli();
}
