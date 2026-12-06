package main

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
)

// Minimal Kubernetes AdmissionReview & Pod structs (zero external k8s dependency bloat).

type AdmissionReview struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Request    *AdmissionRequest `json:"request,omitempty"`
	Response   *AdmissionResp    `json:"response,omitempty"`
}

type AdmissionRequest struct {
	UID       string          `json:"uid"`
	Namespace string          `json:"namespace"`
	Object    json.RawMessage `json:"object"`
}

type AdmissionResp struct {
	UID       string  `json:"uid"`
	Allowed   bool    `json:"allowed"`
	PatchType *string `json:"patchType,omitempty"`
	Patch     *string `json:"patch,omitempty"`
	Status    *Status `json:"status,omitempty"`
}

type Status struct {
	Message string `json:"message"`
}

type Pod struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     PodSpec    `json:"spec"`
}

type ObjectMeta struct {
	Name        string            `json:"name,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type PodSpec struct {
	InitContainers []Container `json:"initContainers,omitempty"`
	Containers     []Container `json:"containers"`
	Volumes        []Volume    `json:"volumes,omitempty"`
}

type Container struct {
	Name            string               `json:"name"`
	Image           string               `json:"image"`
	ImagePullPolicy string               `json:"imagePullPolicy,omitempty"`
	Args            []string             `json:"args,omitempty"`
	Resources       ResourceRequirements `json:"resources,omitempty"`
	SecurityContext *SecurityContext     `json:"securityContext,omitempty"`
	VolumeMounts    []VolumeMount        `json:"volumeMounts,omitempty"`
}

type ResourceRequirements struct {
	Limits   map[string]json.RawMessage `json:"limits,omitempty"`
	Requests map[string]json.RawMessage `json:"requests,omitempty"`
}

type SecurityContext struct {
	AllowPrivilegeEscalation *bool         `json:"allowPrivilegeEscalation,omitempty"`
	ReadOnlyRootFilesystem   *bool         `json:"readOnlyRootFilesystem,omitempty"`
	RunAsNonRoot             *bool         `json:"runAsNonRoot,omitempty"`
	RunAsUser                *int64        `json:"runAsUser,omitempty"`
	Capabilities             *Capabilities `json:"capabilities,omitempty"`
}

type Capabilities struct {
	Drop []string `json:"drop,omitempty"`
}

type VolumeMount struct {
	Name      string `json:"name"`
	MountPath string `json:"mountPath"`
	ReadOnly  bool   `json:"readOnly,omitempty"`
}

type Volume struct {
	Name      string           `json:"name"`
	ConfigMap *ConfigMapSource `json:"configMap,omitempty"`
}

type ConfigMapSource struct {
	Name string `json:"name"`
}

type jsonPatchOp struct {
	Op    string      `json:"op"`
	Path  string      `json:"path"`
	Value interface{} `json:"value"`
}

type WebhookConfig struct {
	SpdmImage          string
	StverifyImage      string
	SpdmRimConfigMap   string
	PubkeyConfigMap    string
	DefaultModelDir    string
	ModelVolumeName    string
}

func boolPtr(b bool) *bool   { return &b }
func int64Ptr(i int64) *int64 { return &i }

func restrictedSecurityContext() *SecurityContext {
	return &SecurityContext{
		AllowPrivilegeEscalation: boolPtr(false),
		ReadOnlyRootFilesystem:   boolPtr(true),
		RunAsNonRoot:             boolPtr(true),
		RunAsUser:                int64Ptr(65532),
		Capabilities:             &Capabilities{Drop: []string{"ALL"}},
	}
}

func requestsGPU(pod *Pod) bool {
	if pod.Metadata.Annotations["security.foxhackerz.dev/enforce"] == "true" {
		return true
	}
	for _, c := range pod.Spec.Containers {
		for resName := range c.Resources.Limits {
			if strings.HasPrefix(resName, "nvidia.com/gpu") || strings.HasPrefix(resName, "amd.com/gpu") {
				return true
			}
		}
		for resName := range c.Resources.Requests {
			if strings.HasPrefix(resName, "nvidia.com/gpu") || strings.HasPrefix(resName, "amd.com/gpu") {
				return true
			}
		}
	}
	return false
}

func hasInitContainer(pod *Pod, name string) bool {
	for _, ic := range pod.Spec.InitContainers {
		if ic.Name == name {
			return true
		}
	}
	return false
}

func hasVolume(pod *Pod, name string) bool {
	for _, v := range pod.Spec.Volumes {
		if v.Name == name {
			return true
		}
	}
	return false
}

// buildPodPatch inspects a Pod and returns an RFC 6902 JSON Patch byte slice (or nil if no mutation needed).
func buildPodPatch(pod *Pod, cfg WebhookConfig) ([]byte, error) {
	if pod.Metadata.Annotations["security.foxhackerz.dev/bypass"] == "true" {
		return nil, nil
	}
	if !requestsGPU(pod) {
		return nil, nil
	}

	var ops []jsonPatchOp
	needInitArray := len(pod.Spec.InitContainers) == 0
	var initToAdd []Container

	if !hasInitContainer(pod, "spdm-attest-gate") {
		initToAdd = append(initToAdd, Container{
			Name:            "spdm-attest-gate",
			Image:           cfg.SpdmImage,
			ImagePullPolicy: "IfNotPresent",
			Args: []string{
				"verify",
				"--quote", "/etc/spdm/quote.bin",
				"--cert-chain", "/etc/spdm/cert_chain.pem",
				"--root-ca", "/etc/spdm/root_ca.pem",
				"--golden", "/etc/spdm/golden.json",
			},
			SecurityContext: restrictedSecurityContext(),
			VolumeMounts: []VolumeMount{
				{Name: "spdm-rim", MountPath: "/etc/spdm", ReadOnly: true},
			},
		})
	}

	if !hasInitContainer(pod, "stverify-gate") {
		modelDir := cfg.DefaultModelDir
		if override, ok := pod.Metadata.Annotations["security.foxhackerz.dev/model-dir"]; ok && override != "" {
			modelDir = override
		}
		initToAdd = append(initToAdd, Container{
			Name:            "stverify-gate",
			Image:           cfg.StverifyImage,
			ImagePullPolicy: "IfNotPresent",
			Args: []string{
				"verify-dir",
				modelDir,
				"/etc/stverify/signing.pub",
			},
			SecurityContext: restrictedSecurityContext(),
			VolumeMounts: []VolumeMount{
				{Name: cfg.ModelVolumeName, MountPath: modelDir, ReadOnly: true},
				{Name: "stverify-pubkey", MountPath: "/etc/stverify", ReadOnly: true},
			},
		})
	}

	if len(initToAdd) == 0 {
		return nil, nil
	}

	if needInitArray {
		ops = append(ops, jsonPatchOp{Op: "add", Path: "/spec/initContainers", Value: initToAdd})
	} else {
		for _, ic := range initToAdd {
			ops = append(ops, jsonPatchOp{Op: "add", Path: "/spec/initContainers/-", Value: ic})
		}
	}

	needVolArray := len(pod.Spec.Volumes) == 0
	var volsToAdd []Volume
	if !hasVolume(pod, "spdm-rim") {
		volsToAdd = append(volsToAdd, Volume{
			Name:      "spdm-rim",
			ConfigMap: &ConfigMapSource{Name: cfg.SpdmRimConfigMap},
		})
	}
	if !hasVolume(pod, "stverify-pubkey") {
		volsToAdd = append(volsToAdd, Volume{
			Name:      "stverify-pubkey",
			ConfigMap: &ConfigMapSource{Name: cfg.PubkeyConfigMap},
		})
	}

	if len(volsToAdd) > 0 {
		if needVolArray {
			ops = append(ops, jsonPatchOp{Op: "add", Path: "/spec/volumes", Value: volsToAdd})
		} else {
			for _, v := range volsToAdd {
				ops = append(ops, jsonPatchOp{Op: "add", Path: "/spec/volumes/-", Value: v})
			}
		}
	}

	return json.Marshal(ops)
}

func handleMutate(cfg WebhookConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			http.Error(w, "failed to read body", http.StatusBadRequest)
			return
		}

		var review AdmissionReview
		if err := json.Unmarshal(body, &review); err != nil || review.Request == nil {
			http.Error(w, "invalid AdmissionReview", http.StatusBadRequest)
			return
		}

		resp := &AdmissionResp{
			UID:     review.Request.UID,
			Allowed: true,
		}

		var pod Pod
		if err := json.Unmarshal(review.Request.Object, &pod); err != nil {
			resp.Allowed = false
			resp.Status = &Status{Message: "invalid Pod payload: " + err.Error()}
		} else {
			patchBytes, err := buildPodPatch(&pod, cfg)
			if err != nil {
				resp.Allowed = false
				resp.Status = &Status{Message: "failed to build patch: " + err.Error()}
			} else if len(patchBytes) > 0 {
				pt := "JSONPatch"
				encoded := base64.StdEncoding.EncodeToString(patchBytes)
				resp.PatchType = &pt
				resp.Patch = &encoded
				log.Printf("[+] Mutated GPU Pod %s/%s: injected spdm-attest + stverify gates", review.Request.Namespace, pod.Metadata.Name)
			}
		}

		out := AdmissionReview{
			APIVersion: review.APIVersion,
			Kind:       review.Kind,
			Response:   resp,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	addr := flag.String("addr", ":8443", "TLS listen address")
	certFile := flag.String("tls-cert", "/etc/webhook/certs/tls.crt", "TLS certificate path")
	keyFile := flag.String("tls-key", "/etc/webhook/certs/tls.key", "TLS private key path")
	flag.Parse()

	cfg := WebhookConfig{
		SpdmImage:        envOr("SPDM_ATTEST_IMAGE", "ghcr.io/foxhackerzdevs/spdm-attest:v0.1.2"),
		StverifyImage:    envOr("STVERIFY_IMAGE", "ghcr.io/foxhackerzdevs/stverify:0.2.6"),
		SpdmRimConfigMap: envOr("SPDM_RIM_CONFIGMAP", "sovereign-ai-guard-spdm-rim"),
		PubkeyConfigMap:  envOr("STVERIFY_PUBKEY_CONFIGMAP", "sovereign-ai-guard-stverify-pubkey"),
		DefaultModelDir:  envOr("DEFAULT_MODEL_DIR", "/models/llama-3-70b"),
		ModelVolumeName:  envOr("MODEL_VOLUME_NAME", "model-weights"),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/mutate", handleMutate(cfg))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	srv := &http.Server{
		Addr:    *addr,
		Handler: mux,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	log.Printf("[*] sovereign-ai-guard webhook listening on %s", *addr)
	log.Fatal(srv.ListenAndServeTLS(*certFile, *keyFile))
}
