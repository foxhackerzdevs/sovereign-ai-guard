# 🛡️ sovereign-ai-guard

[![CI](https://github.com/foxhackerzdevs/sovereign-ai-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/foxhackerzdevs/sovereign-ai-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Unified Kubernetes Helm deployment stack for the Fox Hackerz Four-Layer Sovereign AI Zero-Trust Architecture.**

`sovereign-ai-guard` composes three independent, auditable security primitives into a single production-ready Kubernetes deployment:

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                     FOX HACKERZ ZERO-TRUST SOVEREIGN AI K8S STACK                      │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 1. InitContainer #1 (Layer 1/2) │ spdm-attest  │ Verifies GPU SPDM quote & DICE chain  │
│ 2. InitContainer #2 (Layer 4)   │ stverify     │ Parallel Ed25519 .safetensors check   │
│ 3. Host DaemonSet   (Layer 3)   │ enclave-xdp  │ eBPF/XDP RoCEv2 & CIDR egress guard   │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

Only when **both** hardware attestation (`spdm-attest`) and model weight verification (`stverify`) exit `0` can the inference container (`vLLM` / `TensorRT-LLM`) start and allocate GPU VRAM—while `enclave-xdp` enforces wire-speed east-west RoCEv2 and egress policies across every GPU worker node.

An optional **Mutating Admission Webhook** (`sovereign-webhook`) automatically injects the `spdm-attest-gate` and `stverify-gate` `initContainers` into any Pod requesting `nvidia.com/gpu` or `amd.com/gpu` (with `security.foxhackerz.dev/bypass: "true"` opt-out).

---

## 🧩 Component Repositories

| Layer | Component | Registry / Artifact | Repository |
| :--- | :--- | :--- | :--- |
| **Layer 1 & 2** | `spdm-attest` (`v0.2.0`) | [`crates.io`](https://crates.io/crates/spdm-attest) · [`docs.rs`](https://docs.rs/spdm-attest) · [`GHCR`](https://github.com/foxhackerzdevs/spdm-attest/pkgs/container/spdm-attest) | [`foxhackerzdevs/spdm-attest`](https://github.com/foxhackerzdevs/spdm-attest) |
| **Layer 3** | `enclave-xdp` (`v0.1.3`) | [`pkg.go.dev`](https://pkg.go.dev/github.com/foxhackerzdevs/enclave-xdp) · [`GHCR`](https://github.com/foxhackerzdevs/enclave-xdp/pkgs/container/enclave-xdp) | [`foxhackerzdevs/enclave-xdp`](https://github.com/foxhackerzdevs/enclave-xdp) |
| **Layer 4** | `stverify` (`v0.2.6`) | [`crates.io`](https://crates.io/crates/stverify) · [`docs.rs`](https://docs.rs/stverify) · [`GHCR`](https://github.com/foxhackerzdevs/stverify/pkgs/container/stverify) | [`foxhackerzdevs/stverify`](https://github.com/foxhackerzdevs/stverify) |

---

## 🚀 Quick Start (Helm v3)

### 1. Install Directly from GHCR OCI Registry
```bash
helm upgrade --install sovereign-ai-guard \
  oci://ghcr.io/foxhackerzdevs/sovereign-ai-guard \
  --version 0.2.0 \
  --namespace sovereign-ai --create-namespace \
  --set enclaveXdp.iface=enp1s0f0 \
  --set enclaveXdp.allowCidrs="127.0.0.1/32,10.0.0.0/8" \
  --set stverify.modelDir="/models/llama-3-70b" \
  --set stverify.signingPubKeyHex="<YOUR_ED25519_PUBKEY_HEX>"
```

### 2. Or Lint & Install from Local Clone
```bash
helm lint --strict charts/sovereign-ai-guard
helm template sovereign-ai-guard charts/sovereign-ai-guard
```

### 3. Monitor Layer 3 Prometheus Alerts
`enclave-xdp` exposes real-time RoCEv2 opcode drops and egress block counters on `:9090/metrics`:
```bash
kubectl -n sovereign-ai port-forward ds/sovereign-ai-guard-enclave-xdp 9090:9090
curl -s http://localhost:9090/metrics
```

---

## 🧪 Local End-to-End Smoke Test

Requires `spdm-attest` (`cargo install spdm-attest`) and `stverify` (`cargo install stverify`):
```bash
bash scripts/smoke-test.sh
```

---

## 📖 Architecture Deep Dive

Read the full four-layer threat model and deployment guide:  
[**Zero-Trust Silicon to VRAM: Securing Multi-Tenant Sovereign AI Factories**](https://abhrankan.duckdns.org/writing/zero-trust-silicon-to-vram/)

---

## 📄 License

MIT License — see [LICENSE](./LICENSE) for details. Built by [Fox Hackerz](https://github.com/foxhackerzdevs).
