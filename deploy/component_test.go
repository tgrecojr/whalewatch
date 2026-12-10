package deploy_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

const (
	componentDir = "k8s/components/trivy-mirror-login"
	overlayDir   = "k8s/examples/trivy-mirror"
	loginSecret  = "whalewatch-trivy-login"
	loginMount   = "/etc/whalewatch/trivy-login"
)

// render joins what a kustomization lists, as `kubectl kustomize` does, and returns
// its objects.
func render(t *testing.T, dir string) []object {
	t.Helper()
	if _, err := exec.LookPath("kubectl"); err != nil {
		t.Fatalf("kubectl is needed to render the manifests: %v", err)
	}
	out, err := exec.Command("kubectl", "kustomize", "--load-restrictor=LoadRestrictionsNone", dir).CombinedOutput()
	if err != nil {
		t.Fatalf("kubectl kustomize %s: %v\n%s", dir, err, out)
	}
	var objects []object
	for _, doc := range separator.Split(string(out), -1) {
		if strings.TrimSpace(doc) == "" {
			continue
		}
		var o object
		if err := yaml.Unmarshal([]byte(doc), &o); err != nil {
			t.Fatal(err)
		}
		if len(o) > 0 {
			objects = append(objects, o)
		}
	}
	return objects
}

// withComponent renders the base with the login component and nothing else.
func withComponent(t *testing.T) []object {
	t.Helper()
	return withComponentAt(t, componentDir)
}

// withComponentAt renders the base with one component and nothing else.
func withComponentAt(t *testing.T, componentDir string) []object {
	t.Helper()
	base, err := filepath.Abs(baseDir)
	if err != nil {
		t.Fatal(err)
	}
	component, err := filepath.Abs(componentDir)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir()) // a temporary directory may sit behind a link
	if err != nil {
		t.Fatal(err)
	}
	// Roots are named by a path from the kustomization, which cannot be absolute.
	for _, p := range []*string{&base, &component} {
		rel, err := filepath.Rel(dir, *p)
		if err != nil {
			t.Fatal(err)
		}
		*p = rel
	}
	body := "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - " + base + "\ncomponents:\n  - " + component + "\n"
	if err := os.WriteFile(filepath.Join(dir, "kustomization.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return render(t, dir)
}

func updater(t *testing.T, all []object) (cron object, c any) {
	t.Helper()
	cron = find(t, all, "CronJob", "whalewatch-dbupdater")
	return cron, container(t, podSpec(cron), "dbupdater")
}

// The component changes the updater's CronJob and no other object, and the base
// alone has no login.
//
// @spec DEPLOY-K8S-011, DEPLOY-TEST-005
func TestTheTrivyMirrorLoginComponentChangesTheUpdaterAlone(t *testing.T) {
	base := render(t, baseDir)
	_, plain := updater(t, base)
	if strings.Contains(marshal(t, base), loginSecret) || strings.Contains(marshal(t, base), "TRIVY_REGISTRY") {
		t.Error("the base mounts the login or sets its variables")
	}
	if hasEnv(plain, "WHALEWATCH_TRIVY_REGISTRY_USERNAME_FILE", loginMount+"/username") {
		t.Error("the base sets the login's file")
	}

	joined := withComponent(t)
	if len(joined) != len(base) {
		t.Fatalf("the component changed the number of objects from %d to %d", len(base), len(joined))
	}
	for _, o := range base {
		kind, name := str(o, "kind"), str(o, "metadata", "name")
		got := find(t, joined, kind, name)
		changed := marshal(t, got) != marshal(t, o)
		if want := kind == "CronJob" && name == "whalewatch-dbupdater"; changed != want {
			t.Errorf("%s %s changed: %v, want %v", kind, name, changed, want)
		}
	}

	cron, c := updater(t, joined)
	if !hasEnv(c, "WHALEWATCH_TRIVY_REGISTRY_USERNAME_FILE", loginMount+"/username") ||
		!hasEnv(c, "WHALEWATCH_TRIVY_REGISTRY_PASSWORD_FILE", loginMount+"/password") {
		t.Errorf("the updater does not set the login's files: %v", list(c, "env"))
	}
	m := mountAt(c, loginMount)
	if m == nil || get(m, "readOnly") != true {
		t.Fatalf("the login is not mounted read-only at %s: %v", loginMount, m)
	}
	v := volume(podSpec(cron), str(m, "name"))
	if str(v, "secret", "secretName") != loginSecret {
		t.Errorf("the volume is %v, want the Secret %s", v, loginSecret)
	}
	if get(v, "secret", "optional") == true {
		t.Error("the Secret is optional: a missing login would be ignored, and the updater refuses to start without it")
	}
	if mountAt(c, "/etc/whalewatch/signing") == nil || mountAt(c, "/tmp") == nil {
		t.Error("the component removed a mount the base has")
	}
}

// @spec DEPLOY-K8S-012, DEPLOY-TEST-005
func TestTheComponentHoldsNoSecretAndComesWithAnExample(t *testing.T) {
	var k struct {
		Kind      string   `json:"kind"`
		Resources []string `json:"resources"`
	}
	data := read(t, filepath.Join(componentDir, "kustomization.yaml"))
	if err := yaml.Unmarshal(data, &k); err != nil {
		t.Fatal(err)
	}
	if k.Kind != "Component" {
		t.Errorf("kind %q, want Component", k.Kind)
	}
	if len(k.Resources) != 0 || strings.Contains(string(data), "secret.example.yaml") {
		t.Errorf("the component lists %v: the example is not part of it", k.Resources)
	}
	var secret object
	if err := yaml.Unmarshal(read(t, filepath.Join(componentDir, "secret.example.yaml")), &secret); err != nil {
		t.Fatal(err)
	}
	if str(secret, "kind") != "Secret" || str(secret, "metadata", "name") != loginSecret {
		t.Errorf("the example is a %s named %s", str(secret, "kind"), str(secret, "metadata", "name"))
	}
	for _, key := range []string{"username", "password"} {
		if str(secret, "stringData", key) != "REPLACE_ME" {
			t.Errorf("the example's %s is %q, want REPLACE_ME", key, str(secret, "stringData", key))
		}
	}
	for _, o := range withComponent(t) {
		if str(o, "kind") == "Secret" {
			t.Errorf("the base with the component holds the Secret %s", str(o, "metadata", "name"))
		}
	}
}

// The example overlay, which CI validates, lists the component and names both
// repositories, each left to the operator.
//
// @spec DEPLOY-TEST-005, DEPLOY-K8S-011
func TestTheExampleOverlayUsesTheComponentAndNamesTheRepositories(t *testing.T) {
	all := render(t, overlayDir)
	_, c := updater(t, all)
	if mountAt(c, loginMount) == nil {
		t.Error("the example overlay does not mount the login")
	}
	config := find(t, all, "ConfigMap", "whalewatch-config")
	for _, k := range []string{"WHALEWATCH_TRIVY_DB_REPOSITORY", "WHALEWATCH_TRIVY_JAVA_DB_REPOSITORY"} {
		if str(config, "data", k) != "REPLACE_ME" {
			t.Errorf("the example sets %s to %q, want REPLACE_ME", k, str(config, "data", k))
		}
	}
}
