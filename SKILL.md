---
name: sec-cryptography-aesgcm-envelope
description: >-
  Use when: Encrypting sensitive database columns (OAuth tokens, API keys, SSNs, health records) beyond standard disk encryption. Designs and implements authenticated envelope encryption using AES-256-GCM, unique nonces, Associated Authenticated Data (AAD), and Cloud KMS key wrapping for sensitive data at rest. Produces: Envelope encryption module using AES-256-GCM + KMS key wrapping with AAD binding. | Kích hoạt khi cần: Mã hóa phong bì với AES-256-GCM và bọc khóa KMS - Thiết kế và triển khai mã hóa phong bì có xác thực bằng AES-256-GCM, nonce duy nhất, Associated Authenticated Data (AAD) và bọc khóa Cloud KMS cho dữ liệu nhạy cảm..
---

# Envelope Encryption with AES-256-GCM and KMS Key Wrapping (Mã hóa phong bì với AES-256-GCM và bọc khóa KMS)

> **Language Rule / Quy tắc ngôn ngữ:** Respond in the user's language (English or Vietnamese) or bilingually when requested.
> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-cryptography-aesgcm-envelope`
> **VI Summary:** Thiết kế và triển khai mã hóa phong bì có xác thực bằng AES-256-GCM, nonce duy nhất, Associated Authenticated Data (AAD) và bọc khóa Cloud KMS cho dữ liệu nhạy cảm.

## 1. When to Use / Khi nào kích hoạt
- Encrypting sensitive database columns (OAuth tokens, API keys, SSNs, health records) beyond standard disk encryption.
- Implementing tenant-isolated customer-managed keys (CMK) or rotating encryption keys without re-encrypting every record immediately.
- Replacing legacy AES-CBC, ECB, or custom encryption code with modern AEAD cryptography.

## 2. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn
- Always use Authenticated Encryption with Associated Data (AEAD) such as AES-256-GCM or XChaCha20-Poly1305; never use ECB or unauthenticated CBC.
- Never reuse a nonce/IV with the same key under AES-GCM; generate a fresh 96-bit CSPRNG nonce per encryption or use a unique DEK per record.
- Bind ciphertext to its context using AAD (e.g., tenant_id, table_name, record_id) to prevent ciphertext swapping attacks.

## 3. Required Inputs / Dữ liệu đầu vào
| Input Field | Requirement & Format |
| :--- | :--- |
| **Sensitive Fields & Volume** | Data fields to encrypt, average payload size, and read/write throughput. |
| **KMS Provider** | AWS KMS, GCP Cloud KMS, Azure Key Vault, or HashiCorp Vault Transit. |
| **Query & Indexing Needs** | Whether exact-match lookup is needed (requiring a separate HMAC-SHA256 blind index). |
| **Rotation Policy** | Key rotation schedule and backward-compatibility requirements for older key versions. |

## 4. Step-by-Step Workflow / Quy trình thực hiện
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

## 5. Rules, Formulas & Guardrails / Quy tắc kiểm soát
- AES-256-GCM Parameters: Key = 32 bytes (256 bits), Nonce = 12 bytes (96 bits), Auth Tag = 16 bytes (128 bits).
- Nonce Reuse Limit: Never exceed 2^32 random 96-bit nonces under a single 256-bit key; rotate DEKs well before this bound.
- Envelope Format: { v: 1, keyId, wrappedDek, nonce, tag, ciphertext } serialized deterministically.

## 6. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu
### Common Pitfalls to Avoid
- [!] Hardcoding a static IV/nonce or deriving the nonce from a timestamp or predictable counter.
- [!] Omitting AAD, allowing an attacker with DB write access to copy an encrypted value from User A row to User B row.
- [!] Using SHA-256(value) without a secret key as a searchable index, enabling rainbow-table reversal.

### Verification Checklist
- [ ] Envelope encryption module using AES-256-GCM + KMS key wrapping with AAD binding.
- [ ] Versioned ciphertext storage schema supporting zero-downtime key rotation.
- [ ] Separate HMAC-SHA256 blind-index helper (if exact-match queries are needed).
- [ ] Unit tests for round-trip encryption, AAD mismatch rejection, and tag-tamper detection.
