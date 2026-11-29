#!/usr/bin/env bash
set -euo pipefail

echo "=== Sovereign AI Guard: End-to-End Zero-Trust Gate Smoke Test ==="

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[1/3] Layer 1/2: Generating & verifying synthetic SPDM 1.2 hardware quote..."
spdm-attest mock-generate --out-dir "$TMP_DIR/spdm" --platform "NVIDIA-H100-SXM5-CC"
NONCE=$(cat "$TMP_DIR/spdm/nonce.hex")
spdm-attest verify \
  --quote "$TMP_DIR/spdm/quote.bin" \
  --cert-chain "$TMP_DIR/spdm/cert_chain.pem" \
  --root-ca "$TMP_DIR/spdm/root_ca.pem" \
  --nonce "$NONCE" \
  --golden "$TMP_DIR/spdm/golden.json"

echo "[2/3] Layer 4: Signing & parallel-verifying synthetic .safetensors shards..."
mkdir -p "$TMP_DIR/models/llama-3-70b" "$TMP_DIR/keys"
stverify keygen "$TMP_DIR/keys/signing.priv" "$TMP_DIR/keys/signing.pub"

python3 -c '
import os, struct
header = b"{\"weight\":{\"dtype\":\"F16\",\"shape\":[4,4],\"data_offsets\":[0,32]}}"
for i in range(1, 5):
    p = os.path.join("'"$TMP_DIR"'", "models", "llama-3-70b", f"model-0000{i}-of-00004.safetensors")
    with open(p, "wb") as f:
        f.write(struct.pack("<Q", len(header)))
        f.write(header)
        f.write(b"\xA5" * 1024)
'

stverify sign-dir "$TMP_DIR/models/llama-3-70b" "$TMP_DIR/keys/signing.priv"
stverify verify-dir "$TMP_DIR/models/llama-3-70b" "$TMP_DIR/keys/signing.pub"

echo "[3/3] Helm Chart Lint & Template Check..."
if command -v helm >/dev/null 2>&1; then
  helm lint charts/sovereign-ai-guard
  helm template sovereign-ai-guard charts/sovereign-ai-guard > /dev/null
  echo "[OK] Helm chart lint & template passed."
else
  echo "[~] helm not installed locally; skipping helm lint."
fi

echo "=== Smoke Test PASSED ==="
