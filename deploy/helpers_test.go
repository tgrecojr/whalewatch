// Package deploy_test checks the deployment artifacts: the Kubernetes base, the
// AWS policies and definitions, and the Dockerfile.
package deploy_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

const baseDir = "k8s/base"

// object is a Kubernetes object read from a manifest.
type object map[string]any

// get follows a path of map keys and slice indexes, and returns nil where it ends.
func get(v any, path ...any) any {
	for _, step := range path {
		switch s := step.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				if o, isObject := v.(object); isObject {
					m, ok = o, true
				}
			}
			if !ok {
				return nil
			}
			v = m[s]
		case int:
			list, ok := v.([]any)
			if !ok || s >= len(list) {
				return nil
			}
			v = list[s]
		}
	}
	return v
}

func str(v any, path ...any) string {
	s, _ := get(v, path...).(string) //nolint:errcheck // absent is empty
	return s
}

func num(v any, path ...any) float64 {
	n, _ := get(v, path...).(float64) //nolint:errcheck // absent is zero
	return n
}

func list(v any, path ...any) []any {
	l, _ := get(v, path...).([]any) //nolint:errcheck // absent is empty
	return l
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

var separator = regexp.MustCompile(`(?m)^---\s*$`)

// manifests reads every file the base's kustomization lists.
func manifests(t *testing.T) []object {
	t.Helper()
	var kustomization struct {
		Resources []string `json:"resources"`
	}
	if err := yaml.Unmarshal(read(t, filepath.Join(baseDir, "kustomization.yaml")), &kustomization); err != nil {
		t.Fatal(err)
	}
	if len(kustomization.Resources) == 0 {
		t.Fatal("the kustomization lists no resource")
	}
	var out []object
	for _, file := range kustomization.Resources {
		for _, doc := range separator.Split(string(read(t, filepath.Join(baseDir, file))), -1) {
			if strings.TrimSpace(doc) == "" {
				continue
			}
			var o object
			if err := yaml.Unmarshal([]byte(doc), &o); err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			if len(o) > 0 {
				out = append(out, o)
			}
		}
	}
	return out
}

func find(t *testing.T, all []object, kind, name string) object {
	t.Helper()
	for _, o := range all {
		if str(o, "kind") == kind && str(o, "metadata", "name") == name {
			return o
		}
	}
	t.Fatalf("the base has no %s named %s", kind, name)
	return nil
}

func ofKind(all []object, kind string) []object {
	var out []object
	for _, o := range all {
		if str(o, "kind") == kind {
			out = append(out, o)
		}
	}
	return out
}

// podSpec is the pod specification of a workload.
func podSpec(o object) any {
	switch str(o, "kind") {
	case "CronJob":
		return get(o, "spec", "jobTemplate", "spec", "template", "spec")
	default:
		return get(o, "spec", "template", "spec")
	}
}

// workloads are the five programs' workloads, by program.
func workloads(t *testing.T, all []object) map[string]object {
	t.Helper()
	return map[string]object{
		"api":       find(t, all, "Deployment", "whalewatch-api"),
		"worker":    find(t, all, "Deployment", "whalewatch-worker"),
		"dbsync":    find(t, all, "DaemonSet", "whalewatch-dbsync"),
		"dbupdater": find(t, all, "CronJob", "whalewatch-dbupdater"),
		"migrate":   find(t, all, "Job", "whalewatch-migrate"),
	}
}

// containers are a pod's containers and init containers.
func containers(pod any) []any {
	return append(list(pod, "containers"), list(pod, "initContainers")...)
}

func container(t *testing.T, pod any, name string) any {
	t.Helper()
	for _, c := range list(pod, "containers") {
		if str(c, "name") == name {
			return c
		}
	}
	t.Fatalf("no container named %s", name)
	return nil
}

// volume finds a pod's volume by name.
func volume(pod any, name string) any {
	for _, v := range list(pod, "volumes") {
		if str(v, "name") == name {
			return v
		}
	}
	return nil
}

// mount finds a container's mount of a volume.
func mount(c any, volumeName string) any {
	for _, m := range list(c, "volumeMounts") {
		if str(m, "name") == volumeName {
			return m
		}
	}
	return nil
}

func mountAt(c any, path string) any {
	for _, m := range list(c, "volumeMounts") {
		if str(m, "mountPath") == path {
			return m
		}
	}
	return nil
}

func marshal(t *testing.T, v any) string {
	t.Helper()
	data, err := yaml.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// secretsOf are the names of the Secrets a pod takes, from its environment and
// its volumes.
func secretsOf(pod any) []string {
	var names []string
	for _, c := range containers(pod) {
		for _, e := range list(c, "env") {
			if n := str(e, "valueFrom", "secretKeyRef", "name"); n != "" {
				names = append(names, n)
			}
		}
		for _, from := range list(c, "envFrom") {
			if n := str(from, "secretRef", "name"); n != "" {
				names = append(names, n)
			}
		}
	}
	for _, v := range list(pod, "volumes") {
		if n := str(v, "secret", "secretName"); n != "" {
			names = append(names, n)
		}
		for _, source := range list(v, "projected", "sources") {
			if n := str(source, "secret", "name"); n != "" {
				names = append(names, n)
			}
		}
	}
	return names
}
