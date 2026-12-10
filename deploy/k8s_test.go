package deploy_test

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
)

// quantity is a Kubernetes quantity in its base unit: bytes, or cores.
func quantity(t *testing.T, q string) float64 {
	t.Helper()
	units := []struct {
		suffix string
		scale  float64
	}{{"Ki", 1 << 10}, {"Mi", 1 << 20}, {"Gi", 1 << 30}, {"Ti", 1 << 40}, {"m", 0.001}}
	for _, u := range units {
		if strings.HasSuffix(q, u.suffix) {
			n, err := strconv.ParseFloat(strings.TrimSuffix(q, u.suffix), 64)
			if err != nil {
				t.Fatalf("quantity %q: %v", q, err)
			}
			return n * u.scale
		}
	}
	n, err := strconv.ParseFloat(q, 64)
	if err != nil {
		t.Fatalf("quantity %q: %v", q, err)
	}
	return n
}

var programUser = map[string]float64{"api": 10002, "worker": 10002, "dbsync": 10001, "dbupdater": 10001, "migrate": 10002}

// Each container is locked down, and no image floats.
// @spec DEPLOY-SEC-001, DEPLOY-SEC-002, DEPLOY-IMG-002, DEPLOY-TEST-001
func TestEveryContainerIsLockedDown(t *testing.T) {
	all := manifests(t)
	for program, w := range workloads(t, all) {
		pod := podSpec(w)
		if get(pod, "automountServiceAccountToken") != false {
			t.Errorf("%s: the pod mounts the Kubernetes API token", program)
		}
		if n := len(list(pod, "initContainers")); n != 0 {
			t.Errorf("%s: %d init containers; none may set anything up", program, n)
		}
		for _, c := range containers(pod) {
			name := str(c, "name")
			sc := get(c, "securityContext")
			if get(sc, "runAsNonRoot") != true {
				t.Errorf("%s/%s: runAsNonRoot is not true", program, name)
			}
			if got := num(sc, "runAsUser"); got != programUser[program] {
				t.Errorf("%s/%s: runAsUser %v, want %v", program, name, got, programUser[program])
			}
			if get(sc, "readOnlyRootFilesystem") != true {
				t.Errorf("%s/%s: the root filesystem is writable", program, name)
			}
			if get(sc, "allowPrivilegeEscalation") != false {
				t.Errorf("%s/%s: privilege escalation is allowed", program, name)
			}
			if drop := list(sc, "capabilities", "drop"); len(drop) != 1 || drop[0] != "ALL" {
				t.Errorf("%s/%s: capabilities dropped %v, want ALL", program, name, drop)
			}
			if str(sc, "seccompProfile", "type") != "RuntimeDefault" {
				t.Errorf("%s/%s: no default seccomp profile", program, name)
			}
			image := str(c, "image")
			pinned := strings.Contains(image, "@sha256:") || regexp.MustCompile(`:[^/:]+$`).MatchString(image)
			if strings.HasSuffix(image, ":latest") || !pinned {
				t.Errorf("%s/%s: image %q has no pinned tag or digest", program, name, image)
			}
		}
	}
}

// Each workload has a ServiceAccount of its own, carrying its role.
// @spec DEPLOY-K8S-006, DEPLOY-TEST-001
func TestEachWorkloadHasAServiceAccountOfItsOwn(t *testing.T) {
	all := manifests(t)
	seen := map[string]string{}
	for program, w := range workloads(t, all) {
		name := str(podSpec(w), "serviceAccountName")
		if name != "whalewatch-"+program {
			t.Errorf("%s runs as %q, want whalewatch-%s", program, name, program)
		}
		if other, dup := seen[name]; dup {
			t.Errorf("%s and %s share the service account %s", program, other, name)
		}
		seen[name] = program
		account := find(t, all, "ServiceAccount", name)
		if program == "migrate" {
			// It uses no AWS service, so it is given no role.
			if get(account, "metadata", "annotations") != nil {
				t.Errorf("%s: the service account carries an annotation", name)
			}
			continue
		}
		if str(account, "metadata", "annotations", "eks.amazonaws.com/role-arn") != "REPLACE_ME" {
			t.Errorf("%s: the service account carries no role annotation, or one that is not a placeholder", name)
		}
	}
}

// @spec DEPLOY-K8S-001, DEPLOY-TEST-001
func TestTheAPIIsSpreadAnswersOnItsPortAndSurvivesADrain(t *testing.T) {
	all := manifests(t)
	api := find(t, all, "Deployment", "whalewatch-api")
	if num(api, "spec", "replicas") < 2 {
		t.Errorf("the API has %v replicas, want at least 2", num(api, "spec", "replicas"))
	}
	pod := podSpec(api)
	if len(list(pod, "topologySpreadConstraints")) == 0 && get(pod, "affinity", "podAntiAffinity") == nil {
		t.Error("the replicas are not spread across nodes")
	}
	c := container(t, pod, "api")
	if str(c, "readinessProbe", "httpGet", "path") != "/readyz" || str(c, "livenessProbe", "httpGet", "path") != "/healthz" {
		t.Error("the API's probes are not /readyz and /healthz")
	}
	if num(c, "readinessProbe", "httpGet", "port") != 8080 || num(c, "livenessProbe", "httpGet", "port") != 8080 {
		t.Error("the API's probes are not on 8080")
	}
	service := find(t, all, "Service", "whalewatch-api")
	if str(service, "spec", "type") != "" && str(service, "spec", "type") != "ClusterIP" {
		t.Errorf("the API's service is %s", str(service, "spec", "type"))
	}
	if num(service, "spec", "ports", 0, "port") != 8080 {
		t.Error("the API's service is not on 8080")
	}
	budget := find(t, all, "PodDisruptionBudget", "whalewatch-api")
	if num(budget, "spec", "minAvailable") < 1 {
		t.Error("the API's PodDisruptionBudget keeps no replica")
	}
}

// @spec DEPLOY-K8S-002, DEPLOY-K8S-003, DEPLOY-K8S-007, DEPLOY-K8S-008, DEPLOY-TEST-001, JOB-ATT-008
func TestTheWorkerHasOneContainerProbesAGracePeriodAndItsVolumes(t *testing.T) {
	all := manifests(t)
	w := find(t, all, "Deployment", "whalewatch-worker")
	pod := podSpec(w)
	if n := len(list(pod, "containers")); n != 1 {
		t.Fatalf("a worker pod has %d containers, want 1", n)
	}
	c := container(t, pod, "worker")
	if str(c, "readinessProbe", "httpGet", "path") != "/readyz" || str(c, "livenessProbe", "httpGet", "path") != "/healthz" {
		t.Error("the worker's probes are not /readyz and /healthz")
	}
	if num(c, "readinessProbe", "httpGet", "port") != 8081 || num(c, "livenessProbe", "httpGet", "port") != 8081 {
		t.Error("the worker's probes are not on 8081")
	}
	if str(pod, "nodeSelector", "whalewatch/scan") != "true" {
		t.Error("workers are not limited to scanning nodes")
	}
	// The grace period outlasts the attempt a stopping worker finishes.
	d := jobs.DefaultSettings()
	need := (d.AttemptLimit + d.DeliveryWindow + d.Margin) / time.Second
	if got := time.Duration(num(pod, "terminationGracePeriodSeconds")); got != 720 || got < need {
		t.Errorf("the grace period is %ds, want 720 and at least %ds", got, need)
	}
	// Scratch, the snapshots, and /tmp.
	if str(volume(pod, "scratch"), "emptyDir") == "" && get(volume(pod, "scratch"), "emptyDir") == nil {
		t.Error("the worker's scratch is not an emptyDir")
	}
	if str(mount(c, "scratch"), "mountPath") != "/scratch" {
		t.Error("the scratch volume is not at /scratch")
	}
	if !hasEnv(c, "WHALEWATCH_SCRATCH_DIR", "/scratch") {
		t.Error("WHALEWATCH_SCRATCH_DIR is not /scratch")
	}
	snapshots := volume(pod, "snapshots")
	if str(snapshots, "hostPath", "path") != "/var/lib/whalewatch/snapshots" || str(snapshots, "hostPath", "type") != "Directory" {
		t.Errorf("the snapshots volume is %v, want a hostPath of type Directory", get(snapshots, "hostPath"))
	}
	if get(mount(c, "snapshots"), "readOnly") != true {
		t.Error("the worker mounts the snapshots writable")
	}
	if get(volume(pod, "tmp"), "emptyDir") == nil || mountAt(c, "/tmp") == nil {
		t.Error("the worker has no /tmp")
	}
}

func hasEnv(c any, name, value string) bool {
	for _, e := range list(c, "env") {
		if str(e, "name") == name && str(e, "value") == value {
			return true
		}
	}
	return false
}

// @spec DEPLOY-K8S-004, DEPLOY-K8S-007, DEPLOY-K8S-008, DEPLOY-TEST-001
func TestTheNodeSyncIsADaemonSetThatAloneWritesTheSnapshotsAndChecksItself(t *testing.T) {
	all := manifests(t)
	ds := find(t, all, "DaemonSet", "whalewatch-dbsync")
	pod := podSpec(ds)
	c := container(t, pod, "dbsync")
	if str(pod, "nodeSelector", "whalewatch/scan") != "true" {
		t.Error("the sync does not run only on scanning nodes")
	}
	live := list(c, "livenessProbe", "exec", "command")
	if len(live) != 2 || live[0] != "/dbsync" || live[1] != "--check" {
		t.Errorf("the liveness probe runs %v, want /dbsync --check", live)
	}
	if str(ds, "spec", "updateStrategy", "type") != "RollingUpdate" ||
		num(ds, "spec", "updateStrategy", "rollingUpdate", "maxUnavailable") != 1 ||
		num(ds, "spec", "updateStrategy", "rollingUpdate", "maxSurge") != 0 {
		t.Errorf("the update strategy is %v, want one node at a time with no surge", get(ds, "spec", "updateStrategy"))
	}
	snapshots := volume(pod, "snapshots")
	if str(snapshots, "hostPath", "path") != "/var/lib/whalewatch/snapshots" || str(snapshots, "hostPath", "type") != "Directory" {
		t.Errorf("the snapshots volume is %v, want a hostPath of type Directory", get(snapshots, "hostPath"))
	}
	if get(mount(c, "snapshots"), "readOnly") == true {
		t.Error("the sync mounts the snapshots read-only")
	}
	if get(volume(pod, "tmp"), "emptyDir") == nil || mountAt(c, "/tmp") == nil {
		t.Error("the sync has no /tmp")
	}
	// No other workload mounts the snapshots writable.
	for program, w := range workloads(t, all) {
		for _, c := range containers(podSpec(w)) {
			if m := mount(c, "snapshots"); m != nil && program != "dbsync" && get(m, "readOnly") != true {
				t.Errorf("%s mounts the snapshots writable", program)
			}
		}
	}
}

// @spec DEPLOY-K8S-005, DEPLOY-K8S-008, DEPLOY-K8S-010, DEPLOY-TEST-001
func TestTheUpdaterIsACronJobThatDoesNotOverlapAndHasRoomToWork(t *testing.T) {
	all := manifests(t)
	cron := find(t, all, "CronJob", "whalewatch-dbupdater")
	if str(cron, "spec", "schedule") != "17 * * * *" {
		t.Errorf("schedule %q, want every hour", str(cron, "spec", "schedule"))
	}
	if str(cron, "spec", "concurrencyPolicy") != "Forbid" {
		t.Error("runs may overlap")
	}
	if num(cron, "spec", "successfulJobsHistoryLimit") != 3 || num(cron, "spec", "failedJobsHistoryLimit") != 3 {
		t.Error("the last 3 runs of each outcome are not kept")
	}
	job := get(cron, "spec", "jobTemplate", "spec")
	if num(job, "activeDeadlineSeconds") != 5400 {
		t.Errorf("the deadline is %vs, want 5400", num(job, "activeDeadlineSeconds"))
	}
	if num(job, "backoffLimit") != 1 {
		t.Errorf("backoffLimit %v, want 1", num(job, "backoffLimit"))
	}
	if num(job, "ttlSecondsAfterFinished") != 86400 {
		t.Errorf("ttlSecondsAfterFinished %v, want a day", num(job, "ttlSecondsAfterFinished"))
	}
	pod := podSpec(cron)
	if str(pod, "restartPolicy") != "Never" {
		t.Errorf("restartPolicy %q, want Never", str(pod, "restartPolicy"))
	}
	c := container(t, pod, "dbupdater")
	if mountAt(c, "/tmp") == nil {
		t.Fatal("the updater has no scratch at /tmp")
	}
	scratch := str(volume(pod, str(mountAt(c, "/tmp"), "name")), "emptyDir", "sizeLimit")
	if scratch == "" || quantity(t, scratch) < 24*(1<<30) {
		t.Errorf("the updater's scratch limit is %q, want at least 24Gi", scratch)
	}
	if mem := str(c, "resources", "limits", "memory"); mem == "" || quantity(t, mem) < 128*(1<<20) {
		t.Errorf("the updater's memory limit is %q, want at least 128Mi", mem)
	}
	// The keys that verify the snapshot a run builds on are where the setting says.
	keys := str(find(t, all, "ConfigMap", "whalewatch-config"), "data", "WHALEWATCH_SNAPSHOT_PUBLIC_KEYS_FILE")
	m := mount(c, "public-keys")
	if m == nil || get(m, "readOnly") != true || !strings.HasPrefix(keys, str(m, "mountPath")+"/") ||
		str(volume(pod, "public-keys"), "configMap", "name") != "whalewatch-public-keys" {
		t.Errorf("the updater does not mount the public keys read-only where %s is", keys)
	}
}

// @spec DEPLOY-K8S-010, DEPLOY-TEST-001
func TestEachWorkloadHasTheRequestsAndLimitsTheDesignGives(t *testing.T) {
	want := map[string][3]string{ // cpu request, memory request, memory limit
		"api":       {"250m", "256Mi", "512Mi"},
		"worker":    {"1", "2Gi", "4Gi"},
		"dbsync":    {"100m", "256Mi", "512Mi"},
		"dbupdater": {"250m", "512Mi", "1Gi"},
		"migrate":   {"50m", "64Mi", "128Mi"},
	}
	for program, w := range workloads(t, manifests(t)) {
		c := container(t, podSpec(w), program)
		got := [3]string{str(c, "resources", "requests", "cpu"), str(c, "resources", "requests", "memory"), str(c, "resources", "limits", "memory")}
		if got != want[program] {
			t.Errorf("%s: requests and limits %v, want %v", program, got, want[program])
		}
	}
}

// Settings, secrets, and placeholders.
// @spec DEPLOY-K8S-009, DEPLOY-TEST-001
func TestSettingsComeFromTheConfigMapAndSecretsAreOnlyNamed(t *testing.T) {
	all := manifests(t)
	if got := ofKind(all, "Secret"); len(got) != 0 {
		t.Errorf("the base holds %d Secrets; the operator makes them", len(got))
	}
	allowed := regexp.MustCompile(`^(REPLACE_ME|[0-9]+[a-zA-Z]*|/[a-zA-Z0-9/_.-]*|:[0-9]+|true|false)$`)
	config := find(t, all, "ConfigMap", "whalewatch-config")
	for k, v := range get(config, "data").(map[string]any) {
		s, _ := v.(string) //nolint:errcheck // checked below
		if !allowed.MatchString(s) {
			t.Errorf("the config %s is %q: a value of the operator's must be REPLACE_ME", k, s)
		}
	}
	for program, w := range workloads(t, all) {
		c := container(t, podSpec(w), program)
		found := false
		for _, from := range list(c, "envFrom") {
			if str(from, "configMapRef", "name") == "whalewatch-config" {
				found = true
			}
		}
		// The migration reads the job store's URL and nothing else.
		if found == (program == "migrate") {
			t.Errorf("%s takes its settings from whalewatch-config: %v", program, found)
		}
		for _, e := range list(c, "env") {
			if v := str(e, "value"); v != "" && !allowed.MatchString(v) {
				t.Errorf("%s: env %s is %q, a value that belongs in the config or a Secret", program, str(e, "name"), v)
			}
		}
	}
	secrets := map[string][]string{ // by Secret, the programs that use it
		"whalewatch-database":         {"api", "worker"},
		"whalewatch-database-migrate": {"migrate"},
		"whalewatch-registries":       {"api", "worker"},
		"whalewatch-signing-key":      {"dbupdater"},
	}
	for program, w := range workloads(t, all) {
		used := secretsOf(podSpec(w))
		for secret, programs := range secrets {
			if uses, want := slices.Contains(used, secret), slices.Contains(programs, program); uses != want {
				t.Errorf("%s uses %s: %v, want %v", program, secret, uses, want)
			}
		}
		for _, secret := range used {
			if _, known := secrets[secret]; !known {
				t.Errorf("%s uses the Secret %s, which the design does not name", program, secret)
			}
		}
	}
}

// @spec DEPLOY-SEC-003, DEPLOY-SEC-004, DEPLOY-TEST-001
func TestTheNamespaceAndAdmissionPolicyAllowOnlyTheSnapshotsHostPath(t *testing.T) {
	all := manifests(t)
	ns := find(t, all, "Namespace", "whalewatch")
	labels := map[string]string{
		"pod-security.kubernetes.io/enforce": "privileged",
		"pod-security.kubernetes.io/audit":   "restricted",
		"pod-security.kubernetes.io/warn":    "restricted",
	}
	for k, v := range labels {
		if got := str(ns, "metadata", "labels", k); got != v {
			t.Errorf("namespace label %s is %q, want %q", k, got, v)
		}
	}
	policy := ofKind(all, "ValidatingAdmissionPolicy")
	bindings := ofKind(all, "ValidatingAdmissionPolicyBinding")
	if len(policy) != 1 || len(bindings) != 1 {
		t.Fatalf("%d admission policies and %d bindings, want 1 and 1", len(policy), len(bindings))
	}
	// @spec DEPLOY-SEC-006
	if str(policy[0], "spec", "failurePolicy") != "Fail" {
		t.Error("the admission policy does not fail closed")
	}
	rules := list(policy[0], "spec", "matchConstraints", "resourceRules")
	if len(rules) != 1 || !slices.Equal(list(rules[0], "resources"), []any{"pods", "pods/ephemeralcontainers"}) ||
		!slices.Equal(list(rules[0], "operations"), []any{"CREATE", "UPDATE"}) {
		t.Errorf("the admission policy's rules are %v, want the creation and update of pods and their ephemeral containers", rules)
	}
	text := marshal(t, policy[0])
	for _, must := range []string{"/var/lib/whalewatch/snapshots", "Directory", "hostPath", "readOnly", "whalewatch-dbsync"} {
		if !strings.Contains(text, must) {
			t.Errorf("the admission policy does not mention %q", must)
		}
	}
	if str(bindings[0], "spec", "policyName") != str(policy[0], "metadata", "name") {
		t.Error("the binding names another policy")
	}
	if str(bindings[0], "spec", "matchResources", "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name") != "whalewatch" {
		t.Error("the binding is not for the namespace")
	}
	if got := list(bindings[0], "spec", "validationActions"); len(got) != 1 || got[0] != "Deny" {
		t.Errorf("the binding's actions are %v, want Deny", got)
	}
}

// @spec DEPLOY-NET-001, DEPLOY-TEST-001
func TestTheNetworkIsDeniedByDefaultAndOpenedOnlyToWhatEachWorkloadDoes(t *testing.T) {
	all := manifests(t)
	policies := ofKind(all, "NetworkPolicy")
	var denyAll bool
	for _, p := range policies {
		sel := get(p, "spec", "podSelector")
		if m, ok := sel.(map[string]any); ok && len(m) == 0 {
			types := list(p, "spec", "policyTypes")
			if len(types) == 2 && len(list(p, "spec", "ingress")) == 0 && len(list(p, "spec", "egress")) == 0 {
				denyAll = true
			}
		}
	}
	if !denyAll {
		t.Error("no policy denies all ingress and egress to the namespace")
	}
	text := marshal(t, policies)
	for _, must := range []string{"169.254.0.0/16", "8080", "5432", "443", "53"} {
		if !strings.Contains(text, must) {
			t.Errorf("the network policies do not mention %s", must)
		}
	}
	// Anywhere on 443 and 5432 is anywhere but link-local.
	for _, p := range policies {
		for _, rule := range list(p, "spec", "egress") {
			for _, to := range list(rule, "to") {
				if cidr := str(to, "ipBlock", "cidr"); cidr == "0.0.0.0/0" {
					except := list(to, "ipBlock", "except")
					if !slices.Contains(except, any("169.254.0.0/16")) {
						t.Errorf("policy %s opens egress to anywhere, including link-local", str(p, "metadata", "name"))
					}
					for _, port := range list(rule, "ports") {
						if n := num(port, "port"); n != 443 && n != 5432 {
							t.Errorf("policy %s opens port %v to anywhere", str(p, "metadata", "name"), n)
						}
					}
				}
			}
		}
	}
	// Only the API takes connections in.
	for _, p := range policies {
		if len(list(p, "spec", "ingress")) > 0 && !strings.Contains(marshal(t, get(p, "spec", "podSelector")), "api") {
			t.Errorf("policy %s lets connections in to something other than the API", str(p, "metadata", "name"))
		}
	}
}
