#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="158"
SKILL_SLUG="sec-cryptography-aesgcm-envelope"
REPO_URL="https://github.com/vbc-official/sec-cryptography-aesgcm-envelope.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "Sensitive Fields & Volume" "Data fields to encrypt, average payload size, and read/write throughput."
  printf '  - %s: %s\n' "KMS Provider" "AWS KMS, GCP Cloud KMS, Azure Key Vault, or HashiCorp Vault Transit."
  printf '  - %s: %s\n' "Query & Indexing Needs" "Whether exact-match lookup is needed (requiring a separate HMAC-SHA256 blind index)."
  printf '  - %s: %s\n' "Rotation Policy" "Key rotation schedule and backward-compatibility requirements for older key versions."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Envelope encryption module using AES-256-GCM + KMS key wrapping with AAD binding."
  printf '%s\n' "2. [ ] Versioned ciphertext storage schema supporting zero-downtime key rotation."
  printf '%s\n' "3. [ ] Separate HMAC-SHA256 blind-index helper (if exact-match queries are needed)."
  printf '%s\n' "4. [ ] Unit tests for round-trip encryption, AAD mismatch rejection, and tag-tamper detection."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
