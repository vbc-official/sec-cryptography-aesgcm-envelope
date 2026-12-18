# Envelope Encryption with AES-256-GCM and KMS Key Wrapping (Mã hóa phong bì với AES-256-GCM và bọc khóa KMS)

> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-cryptography-aesgcm-envelope` | **License:** MIT

- **EN:** Designs and implements authenticated envelope encryption using AES-256-GCM, unique nonces, Associated Authenticated Data (AAD), and Cloud KMS key wrapping for sensitive data at rest.
- **VI:** **Mã hóa phong bì với AES-256-GCM và bọc khóa KMS** - Thiết kế và triển khai mã hóa phong bì có xác thực bằng AES-256-GCM, nonce duy nhất, Associated Authenticated Data (AAD) và bọc khóa Cloud KMS cho dữ liệu nhạy cảm.

---

## 1. Overview & Core Capabilities / Tổng quan & Chức năng

This bilingual SEO skill equips AI agents and practitioners with a complete, repeatable execution workflow for **Envelope Encryption with AES-256-GCM and KMS Key Wrapping** (**Mã hóa phong bì với AES-256-GCM và bọc khóa KMS**):
1. **Input Schema Enforcement / Kiểm tra đầu vào:** Validates 4 required input fields before execution begins.
2. **Structured 5-Step Workflow / Quy trình 5 bước chuẩn:** Guides execution from discovery and standards checks through final deliverable generation.
3. **Guardrails & Quality Gate / Kiểm soát chất lượng:** Enforces domain rules, highlights common failure modes, and provides a 4-item verification checklist.

## 2. When to Use & Sample Prompts / Khi nào sử dụng & Câu lệnh mẫu

- Encrypting sensitive database columns (OAuth tokens, API keys, SSNs, health records) beyond standard disk encryption.
- Implementing tenant-isolated customer-managed keys (CMK) or rotating encryption keys without re-encrypting every record immediately.
- Replacing legacy AES-CBC, ECB, or custom encryption code with modern AEAD cryptography.

**Sample Prompts (EN / VI):**
- *"Use `sec-cryptography-aesgcm-envelope` to execute Envelope Encryption with AES-256-GCM and KMS Key Wrapping for my current project."*
- *"Áp dụng skill `sec-cryptography-aesgcm-envelope` (Mã hóa phong bì với AES-256-GCM và bọc khóa KMS) cho dự án hiện tại và xuất checklist nghiệm thu."*
- *"Generate the required input template and verification checklist for Envelope Encryption with AES-256-GCM and KMS Key Wrapping."*

## 3. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn

- Always use Authenticated Encryption with Associated Data (AEAD) such as AES-256-GCM or XChaCha20-Poly1305; never use ECB or unauthenticated CBC.
- Never reuse a nonce/IV with the same key under AES-GCM; generate a fresh 96-bit CSPRNG nonce per encryption or use a unique DEK per record.
- Bind ciphertext to its context using AAD (e.g., tenant_id, table_name, record_id) to prevent ciphertext swapping attacks.

## 4. Required Inputs / Dữ liệu đầu vào

| Input Field | Requirement & Format |
| :--- | :--- |
| **Sensitive Fields & Volume** | Data fields to encrypt, average payload size, and read/write throughput. |
| **KMS Provider** | AWS KMS, GCP Cloud KMS, Azure Key Vault, or HashiCorp Vault Transit. |
| **Query & Indexing Needs** | Whether exact-match lookup is needed (requiring a separate HMAC-SHA256 blind index). |
| **Rotation Policy** | Key rotation schedule and backward-compatibility requirements for older key versions. |

**Sample JSON Payload (`input.json`):**
```json
{
  "Sensitive Fields & Volume": "<Data fields to encrypt, average payload size, an>",
  "KMS Provider": "<AWS KMS, GCP Cloud KMS, Azure Key Vault, or Hash>",
  "Query & Indexing Needs": "<Whether exact-match lookup is needed (requiring >",
  "Rotation Policy": "<Key rotation schedule and backward-compatibility>"
}
```

## 5. Step-by-Step Workflow / Quy trình thực hiện từng bước

### Step 1: Design the Envelope Key Hierarchy
  - Configure a Key Encryption Key (KEK) in Cloud KMS with strict IAM permissions and automatic annual rotation.
  - Generate a unique 256-bit Data Encryption Key (DEK) per record or batch via KMS GenerateDataKey.

### Step 2: Implement AES-256-GCM Encryption
  - Generate a fresh 12-byte (96-bit) random nonce from a CSPRNG for every encryption call.
  - Pass deterministic context metadata (e.g., tenantId:recordId:column) as AAD and store version, wrappedDek, nonce, authTag, and ciphertext.

### Step 3: Implement Decryption and Tamper Verification
  - Unwrap the DEK via KMS (with short-lived in-memory caching if high-throughput), supply the exact expected AAD, and verify the 128-bit GCM auth tag.
  - Zeroize plaintext DEK buffers in memory after use where supported and never log keys or nonces.

### Step 4: Support Blind Indexing and Key Rotation
  - If exact-match search on encrypted fields is required, compute a keyed HMAC-SHA256 blind index using a separate secret key.
  - Version every ciphertext envelope (e.g., v1) so KEK/DEK rotation can decrypt old versions and re-encrypt lazily or via batch job.

### Step 5: Verify Cryptographic Properties
  - Write tests verifying that modifying 1 bit of ciphertext, nonce, authTag, or AAD causes decryption to fail.
  - Confirm two encryptions of identical plaintext produce completely different ciphertexts.

## 6. Rules, Formulas & Guardrails / Quy tắc & Định mức kiểm soát

- AES-256-GCM Parameters: Key = 32 bytes (256 bits), Nonce = 12 bytes (96 bits), Auth Tag = 16 bytes (128 bits).
- Nonce Reuse Limit: Never exceed 2^32 random 96-bit nonces under a single 256-bit key; rotate DEKs well before this bound.
- Envelope Format: { v: 1, keyId, wrappedDek, nonce, tag, ciphertext } serialized deterministically.

## 7. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu

### Common Pitfalls to Avoid
- [!] Hardcoding a static IV/nonce or deriving the nonce from a timestamp or predictable counter.
- [!] Omitting AAD, allowing an attacker with DB write access to copy an encrypted value from User A row to User B row.
- [!] Using SHA-256(value) without a secret key as a searchable index, enabling rainbow-table reversal.

### Verification Checklist
- [ ] Envelope encryption module using AES-256-GCM + KMS key wrapping with AAD binding.
- [ ] Versioned ciphertext storage schema supporting zero-downtime key rotation.
- [ ] Separate HMAC-SHA256 blind-index helper (if exact-match queries are needed).
- [ ] Unit tests for round-trip encryption, AAD mismatch rejection, and tag-tamper detection.

## 8. Installation & Repository Layout / Hướng dẫn Cài đặt & Cấu trúc Kho

### Quick Install / Cài đặt nhanh
```bash
git clone https://github.com/vbc-official/sec-cryptography-aesgcm-envelope.git
```

- **Antigravity Plugin:** Copy this repository into `%USERPROFILE%\.gemini\config\plugins\sec-cryptography-aesgcm-envelope` (Windows) or `~/.gemini/config/plugins/sec-cryptography-aesgcm-envelope` (macOS/Linux).
- **Standalone Skill (Antigravity / Claude Code / Codex / Cursor / Gemini CLI):** Copy `skills/sec-cryptography-aesgcm-envelope/` into `.agents/skills/sec-cryptography-aesgcm-envelope` or `.claude/skills/sec-cryptography-aesgcm-envelope`.

### Repository Layout / Cấu trúc tệp
```text
sec-cryptography-aesgcm-envelope/
├── SKILL.md                              # Bilingual EN/VI agent instruction specification
├── skills/sec-cryptography-aesgcm-envelope/SKILL.md         # Plugin-compatible skill path
├── plugin.json                           # Antigravity plugin manifest
├── README.md                             # Bilingual EN/VI user & SEO guide
└── assets/icon.svg
```

## License / Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).
