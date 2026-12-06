package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func testConfig() WebhookConfig {
	return WebhookConfig{
		SpdmImage:        "ghcr.io/foxhackerzdevs/spdm-attest:v0.1.2",
		StverifyImage:    "ghcr.io/foxhackerzdevs/stverify:0.2.6",
		SpdmRimConfigMap: "sovereign-ai-guard-spdm-rim",
		PubkeyConfigMap:  "sovereign-ai-guard-stverify-pubkey",
		DefaultModelDir:  "/models/llama-3-70b",
		ModelVolumeName:  "model-weights",
	}
}

func TestMutateGPUPodInjectsBothGates(t *testing.T) {
	pod := Pod{
		Metadata: ObjectMeta{Name: "vllm-gpu-pod"},
		Spec: PodSpec{
			Containers: []Container{
				{
					Name:  "vllm",
					Image: "vllm/vllm-openai:latest",
					Resources: ResourceRequirements{
						Limits: map[string]json.RawMessage{
							"nvidia.com/gpu": json.RawMessage(`4`),
						},
					},
				},
			},
			Volumes: []Volume{{Name: "model-weights"}},
		},
	}

	patchBytes, err := buildPodPatch(&pod, testConfig())
	if err != nil {
		t.Fatalf("buildPodPatch failed: %v", err)
	}
	if len(patchBytes) == 0 {
		t.Fatal("expected JSON patch for GPU pod, got nil")
	}

	var ops []jsonPatchOp
	if err := json.Unmarshal(patchBytes, &ops); err != nil {
		t.Fatalf("unmarshal patch: %v", err)
	}

	if len(ops) != 3 {
		t.Fatalf("expected 3 patch ops (initContainers + 2 volumes), got %d", len(ops))
	}
	if ops[0].Path != "/spec/initContainers" {
		t.Errorf("first op path = %q, want /spec/initContainers", ops[0].Path)
	}
}

func TestNonGPUPodNotMutated(t *testing.T) {
	pod := Pod{
		Metadata: ObjectMeta{Name: "cpu-worker"},
		Spec: PodSpec{
			Containers: []Container{{Name: "nginx", Image: "nginx:alpine"}},
		},
	}

	patchBytes, err := buildPodPatch(&pod, testConfig())
	if err != nil {
		t.Fatalf("buildPodPatch failed: %v", err)
	}
	if patchBytes != nil {
		t.Fatalf("expected nil patch for CPU pod, got %s", string(patchBytes))
	}
}

func TestBypassAnnotationSkipsMutation(t *testing.T) {
	pod := Pod{
		Metadata: ObjectMeta{
			Name:        "debug-gpu-pod",
			Annotations: map[string]string{"security.foxhackerz.dev/bypass": "true"},
		},
		Spec: PodSpec{
			Containers: []Container{
				{
					Name:  "debug",
					Image: "nvidia/cuda:12.4.0-base",
					Resources: ResourceRequirements{
						Limits: map[string]json.RawMessage{"nvidia.com/gpu": json.RawMessage(`1`)},
					},
				},
			},
		},
	}

	patchBytes, err := buildPodPatch(&pod, testConfig())
	if err != nil {
		t.Fatalf("buildPodPatch failed: %v", err)
	}
	if patchBytes != nil {
		t.Fatalf("expected nil patch when bypass=true, got %s", string(patchBytes))
	}
}

func TestIdempotentWhenAlreadyInjected(t *testing.T) {
	pod := Pod{
		Metadata: ObjectMeta{Name: "already-gated"},
		Spec: PodSpec{
			InitContainers: []Container{
				{Name: "spdm-attest-gate", Image: "spdm"},
				{Name: "stverify-gate", Image: "stverify"},
			},
			Containers: []Container{
				{
					Name: "vllm",
					Resources: ResourceRequirements{
						Limits: map[string]json.RawMessage{"nvidia.com/gpu": json.RawMessage(`2`)},
					},
				},
			},
		},
	}

	patchBytes, err := buildPodPatch(&pod, testConfig())
	if err != nil {
		t.Fatalf("buildPodPatch failed: %v", err)
	}
	if patchBytes != nil {
		t.Fatalf("expected nil patch when gates already exist, got %s", string(patchBytes))
	}
}

func TestAdmissionHTTPHandler(t *testing.T) {
	podJSON, _ := json.Marshal(Pod{
		Metadata: ObjectMeta{Name: "test-pod"},
		Spec: PodSpec{
			Containers: []Container{
				{
					Name: "vllm",
					Resources: ResourceRequirements{
						Limits: map[string]json.RawMessage{"nvidia.com/gpu": json.RawMessage(`1`)},
					},
				},
			},
		},
	})

	review := AdmissionReview{
		APIVersion: "admission.k8s.io/v1",
		Kind:       "AdmissionReview",
		Request: &AdmissionRequest{
			UID:       "req-1234",
			Namespace: "sovereign-ai",
			Object:    podJSON,
		},
	}
	body, _ := json.Marshal(review)

	req := httptest.NewRequest(http.MethodPost, "/mutate", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	handleMutate(testConfig())(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP status = %d, want 200", rec.Code)
	}

	var respReview AdmissionReview
	if err := json.Unmarshal(rec.Body.Bytes(), &respReview); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if respReview.Response == nil || !respReview.Response.Allowed {
		t.Fatalf("expected Allowed=true")
	}
	if respReview.Response.Patch == nil {
		t.Fatal("expected base64 Patch in response")
	}
	decoded, err := base64.StdEncoding.DecodeString(*respReview.Response.Patch)
	if err != nil || len(decoded) == 0 {
		t.Fatalf("invalid base64 patch: %v", err)
	}
}
