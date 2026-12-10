package deploy_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/api"
	"github.com/tgrecojr/whalewatch/internal/registry"
	"sigs.k8s.io/yaml"
)

// A stopping API replica is given its drain delay and its shutdown limit.
//
// @spec DEPLOY-K8S-013, DEPLOY-TEST-001
func TestTheAPIsGracePeriodOutlastsItsStop(t *testing.T) {
	settings, err := api.SettingsFromEnv(func(name string) string {
		return map[string]string{
			"WHALEWATCH_DATABASE_URL": "postgres://db.test/x", "WHALEWATCH_GATEWAY_KEYS_URL": "https://gateway.test/keys",
			"WHALEWATCH_GATEWAY_ISSUER": "i", "WHALEWATCH_GATEWAY_AUDIENCE": "a",
			"WHALEWATCH_REGISTRY_CONFIG": "/r.json", "WHALEWATCH_SBOM_STORE": "s3://b/p",
		}[name]
	})
	if err != nil {
		t.Fatal(err)
	}
	stop := (settings.DrainDelay + settings.ShutdownLimit).Seconds()
	grace := num(podSpec(find(t, manifests(t), "Deployment", "whalewatch-api")), "terminationGracePeriodSeconds")
	if grace < stop {
		t.Errorf("the API's grace period is %vs, and its stop takes up to %vs at the defaults", grace, stop)
	}
	if stop <= 0 {
		t.Fatal("the defaults give no time to stop, so the comparison checked nothing")
	}
}

// @spec DEPLOY-K8S-014, DEPLOY-TEST-001
func TestADrainTakesOneWorkerAtATime(t *testing.T) {
	all := manifests(t)
	budget := find(t, all, "PodDisruptionBudget", "whalewatch-worker")
	if num(budget, "spec", "maxUnavailable") != 1 || get(budget, "spec", "minAvailable") != nil {
		t.Errorf("the workers' budget is %v, want at most 1 unavailable", get(budget, "spec"))
	}
	worker := find(t, all, "Deployment", "whalewatch-worker")
	if str(budget, "spec", "selector", "matchLabels", "app.kubernetes.io/name") != str(worker, "spec", "template", "metadata", "labels", "app.kubernetes.io/name") {
		t.Error("the workers' budget does not select the workers")
	}
}

// Each container asks for the ephemeral storage its emptyDir volumes may hold.
//
// @spec DEPLOY-K8S-015, DEPLOY-TEST-001
func TestEachContainerRequestsItsEphemeralStorage(t *testing.T) {
	for program, w := range workloads(t, manifests(t)) {
		pod := podSpec(w)
		var limits float64
		for _, v := range list(pod, "volumes") {
			if get(v, "emptyDir") == nil {
				continue
			}
			size := str(v, "emptyDir", "sizeLimit")
			if size == "" {
				t.Errorf("%s: the emptyDir %s has no size limit", program, str(v, "name"))
				continue
			}
			limits += quantity(t, size)
		}
		request := str(container(t, pod, program), "resources", "requests", "ephemeral-storage")
		if request == "" || quantity(t, request) != limits {
			t.Errorf("%s requests %q of ephemeral storage, and its emptyDir volumes may hold %v bytes", program, request, limits)
		}
	}
}

// @spec DEPLOY-K8S-016, DEPLOY-TEST-001
func TestTheMigrationIsAJobWithItsOwnAccountAndSecret(t *testing.T) {
	all := manifests(t)
	job := find(t, all, "Job", "whalewatch-migrate")
	if num(job, "spec", "backoffLimit") != 3 || num(job, "spec", "activeDeadlineSeconds") != 600 || num(job, "spec", "ttlSecondsAfterFinished") != 3600 {
		t.Errorf("the migration Job's limits are %v", get(job, "spec"))
	}
	pod := podSpec(job)
	if str(pod, "restartPolicy") != "Never" {
		t.Errorf("restartPolicy %q, want Never", str(pod, "restartPolicy"))
	}
	c := container(t, pod, "migrate")
	if !strings.HasPrefix(str(c, "image"), "whalewatch/migrate:") {
		t.Errorf("the migration runs the image %q", str(c, "image"))
	}
	var url any
	for _, e := range list(c, "env") {
		if str(e, "name") == "WHALEWATCH_DATABASE_URL" {
			url = get(e, "valueFrom", "secretKeyRef")
		}
	}
	if str(url, "name") != "whalewatch-database-migrate" || str(url, "key") != "url" {
		t.Errorf("the migration's job store URL comes from %v", url)
	}
	if get(volume(pod, "tmp"), "emptyDir") == nil || mountAt(c, "/tmp") == nil {
		t.Error("the migration has no /tmp")
	}
	// It reaches PostgreSQL, and neither S3 nor a registry.
	for _, p := range ofKind(all, "NetworkPolicy") {
		selects := strings.Contains(marshal(t, get(p, "spec", "podSelector")), "whalewatch-migrate")
		switch str(p, "metadata", "name") {
		case "allow-postgres-egress":
			if !selects {
				t.Error("the migration cannot reach PostgreSQL")
			}
		case "allow-https-egress":
			if selects {
				t.Error("the migration is allowed 443, which it does not use")
			}
		}
	}
}

// @spec DEPLOY-K8S-017, DEPLOY-TEST-001
func TestEachProgramsConnectionPoolIsStated(t *testing.T) {
	all := manifests(t)
	for program, want := range map[string]string{"api": "16", "worker": "4"} {
		c := container(t, podSpec(workloads(t, all)[program]), program)
		got := ""
		for _, e := range list(c, "env") {
			if str(e, "name") == "WHALEWATCH_DATABASE_POOL" {
				got = str(e, "value")
			}
		}
		if got != want {
			t.Errorf("%s: WHALEWATCH_DATABASE_POOL is %q, want %s", program, got, want)
		}
	}
	if _, shared := get(find(t, all, "ConfigMap", "whalewatch-config"), "data").(map[string]any)["WHALEWATCH_DATABASE_POOL"]; shared {
		t.Error("the pool is in the shared config, where one value would be given to both programs")
	}
}

// The registry configuration and the public keys are ConfigMaps, and every
// example of a registry configuration the repository ships is one the programs
// accept.
//
// @spec DEPLOY-K8S-018, DEPLOY-TEST-001
func TestTheRegistryConfigurationIsAConfigMapAndItsExamplesAreAccepted(t *testing.T) {
	all := manifests(t)
	for _, program := range []string{"api", "worker"} {
		pod := podSpec(workloads(t, all)[program])
		if str(volume(pod, "registry-config"), "configMap", "name") != "whalewatch-registry-config" {
			t.Errorf("%s does not take the registry configuration from the ConfigMap", program)
		}
	}
	for _, program := range []string{"dbsync", "dbupdater"} {
		pod := podSpec(workloads(t, all)[program])
		if str(volume(pod, "public-keys"), "configMap", "name") != "whalewatch-public-keys" {
			t.Errorf("%s does not take the public keys from the ConfigMap", program)
		}
	}

	root := ".."
	var examples []string
	object := regexp.MustCompile(`(?s)\{\s*"registries":.*?\n\s*\}\n|\{"registries":[^\n]*\}`)
	for _, file := range []string{
		"deploy/k8s/examples/secrets.example.yaml", "deploy/README.md", "README.md",
		"docs/intent/registry/registry-design.md", "docs/intent/deployment/deployment-design.md",
	} {
		examples = append(examples, object.FindAllString(string(read(t, filepath.Join(root, file))), -1)...)
	}
	if len(examples) < 2 {
		t.Fatalf("found %d example registry configurations, want the operator's example and the design's", len(examples))
	}
	// A credential file an example names must exist to be read.
	credentials := t.TempDir()
	file := regexp.MustCompile(`"(username_file|password_file)":\s*"([^"]+)"`)
	for i, example := range examples {
		example = strings.ReplaceAll(example, "REPLACE_ME", "registry.example.com")
		example = file.ReplaceAllStringFunc(example, func(m string) string {
			parts := file.FindStringSubmatch(m)
			path := filepath.Join(credentials, filepath.Base(parts[2]))
			if err := os.WriteFile(path, []byte("example\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return `"` + parts[1] + `": "` + path + `"`
		})
		path := filepath.Join(t.TempDir(), "registries.json")
		if err := os.WriteFile(path, []byte(example), 0o600); err != nil {
			t.Fatal(err)
		}
		config, err := registry.LoadConfig(path)
		if err != nil {
			t.Errorf("example %d is refused by the registry configuration reader: %v\n%s", i+1, err, example)
			continue
		}
		if len(config.Hosts()) == 0 {
			t.Errorf("example %d names no registry", i+1)
		}
	}
}

// Rendered, the cluster-scoped objects carry no namespace, and everything else
// is in the base's.
//
// @spec DEPLOY-SEC-007, DEPLOY-TEST-001
func TestClusterScopedObjectsAreGivenNoNamespace(t *testing.T) {
	clusterScoped := []string{"Namespace", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"}
	seen := 0
	for _, o := range render(t, baseDir) {
		ns, has := get(o, "metadata").(map[string]any)["namespace"]
		if slices.Contains(clusterScoped, str(o, "kind")) {
			seen++
			if has {
				t.Errorf("the %s %s is given the namespace %v", str(o, "kind"), str(o, "metadata", "name"), ns)
			}
		} else if ns != "whalewatch" {
			t.Errorf("the %s %s is in the namespace %v", str(o, "kind"), str(o, "metadata", "name"), ns)
		}
	}
	if seen != 3 {
		t.Errorf("found %d cluster-scoped objects, want the namespace, the policy, and its binding", seen)
	}
}

// The worker starts itself again to confine a tool with Landlock, which asks for
// the no-new-privileges flag and for system calls the default profile allows.
//
// @spec DEPLOY-SEC-008, DEPLOY-TEST-001
func TestTheWorkersPodLetsItConfineItsTools(t *testing.T) {
	pod := podSpec(find(t, manifests(t), "Deployment", "whalewatch-worker"))
	c := container(t, pod, "worker")
	if get(c, "securityContext", "allowPrivilegeEscalation") != false {
		t.Error("the worker may gain privileges, so an unprivileged process cannot restrict itself")
	}
	for name, profile := range map[string]any{"pod": get(pod, "securityContext", "seccompProfile"), "container": get(c, "securityContext", "seccompProfile")} {
		if str(profile, "type") != "RuntimeDefault" || get(profile, "localhostProfile") != nil {
			t.Errorf("the worker's %s seccomp profile is %v, want the runtime's default", name, profile)
		}
	}
	if get(c, "command") != nil || get(c, "args") != nil {
		t.Error("the worker's command is replaced, and it starts its launcher by its own path")
	}
}

// changed returns the kinds and names of the objects of with that the base does
// not hold as they are, and fails for an object of the base that with lacks.
func changed(t *testing.T, base, with []object) []string {
	t.Helper()
	key := func(o object) string { return str(o, "kind") + "/" + str(o, "metadata", "name") }
	before := map[string]string{}
	for _, o := range base {
		before[key(o)] = marshal(t, o)
	}
	var names []string
	after := map[string]bool{}
	for _, o := range with {
		after[key(o)] = true
		if before[key(o)] != marshal(t, o) {
			names = append(names, key(o))
		}
	}
	for k := range before {
		if !after[k] {
			t.Errorf("the component removes %s", k)
		}
	}
	slices.Sort(names)
	return names
}

// @spec DEPLOY-K8S-019, DEPLOY-K8S-020, DEPLOY-TEST-006
func TestTheAutoscalingComponentScalesTheWorkersOnTheQueue(t *testing.T) {
	const dir = "k8s/components/worker-autoscaling"
	base, with := render(t, baseDir), withComponentAt(t, dir)
	want := []string{"Deployment/whalewatch-worker", "ScaledObject/whalewatch-worker", "TriggerAuthentication/whalewatch-queue-depth"}
	if got := changed(t, base, with); !slices.Equal(got, want) {
		t.Fatalf("the component changes %v, want %v", got, want)
	}
	worker := find(t, with, "Deployment", "whalewatch-worker")
	if _, has := get(worker, "spec").(map[string]any)["replicas"]; has {
		t.Error("the worker Deployment still sets a replica count, which would fight the scaler")
	}
	if find(t, base, "Deployment", "whalewatch-worker")["spec"].(map[string]any)["replicas"] == nil {
		t.Error("the base sets no worker replica count")
	}

	// The field names are those of KEDA's ScaledObject and its PostgreSQL scaler.
	scaled := find(t, with, "ScaledObject", "whalewatch-worker")
	if str(scaled, "apiVersion") != "keda.sh/v1alpha1" || str(scaled, "metadata", "namespace") != "whalewatch" {
		t.Errorf("the ScaledObject is %s in %s", str(scaled, "apiVersion"), str(scaled, "metadata", "namespace"))
	}
	target := get(scaled, "spec", "scaleTargetRef")
	if str(target, "kind") != "Deployment" || str(target, "name") != "whalewatch-worker" {
		t.Errorf("the scaler's target is %v", target)
	}
	if num(scaled, "spec", "minReplicaCount") != 1 || num(scaled, "spec", "maxReplicaCount") != 10 {
		t.Errorf("replicas from %v to %v, want 1 to 10", get(scaled, "spec", "minReplicaCount"), get(scaled, "spec", "maxReplicaCount"))
	}
	triggers := list(scaled, "spec", "triggers")
	if len(triggers) != 1 || str(triggers[0], "type") != "postgresql" {
		t.Fatalf("triggers %v, want one of type postgresql", triggers)
	}
	metadata, _ := get(triggers[0], "metadata").(map[string]any) //nolint:errcheck // checked below
	if len(metadata) != 2 || metadata["query"] != "SELECT unended FROM queue_depth" || metadata["targetQueryValue"] != "1" {
		t.Errorf("the trigger's metadata is %v, want the query of queue_depth and a target of 1 as a string", metadata)
	}
	if mt := str(triggers[0], "metricType"); mt != "" && mt != "AverageValue" {
		t.Errorf("the metric type is %s, so the target is not for each replica", mt)
	}
	auth := find(t, with, "TriggerAuthentication", str(triggers[0], "authenticationRef", "name"))
	refs := list(auth, "spec", "secretTargetRef")
	if len(refs) != 1 || str(refs[0], "parameter") != "connection" || str(refs[0], "name") != "whalewatch-database-autoscaler" || str(refs[0], "key") != "url" {
		t.Errorf("the scaler's login is %v, want the connection from whalewatch-database-autoscaler", refs)
	}

	// The view the query reads is the job store's, with that column.
	schema := ""
	files, err := filepath.Glob(filepath.Join("..", "internal", "jobs", "schema", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("the job store's schema was not found: %v", err)
	}
	for _, f := range files {
		schema += string(read(t, f))
	}
	if !regexp.MustCompile(`(?is)CREATE\s+(OR\s+REPLACE\s+)?VIEW\s+queue_depth\b.*\bunended\b`).MatchString(schema) {
		t.Error("the job store's schema has no queue_depth view with an unended column")
	}

	// It holds no secret, and ships an example of the one it reads.
	for _, o := range with {
		if str(o, "kind") == "Secret" {
			t.Errorf("the component holds the Secret %s", str(o, "metadata", "name"))
		}
	}
	var example object
	if err := yaml.Unmarshal(read(t, filepath.Join(dir, "secret.example.yaml")), &example); err != nil {
		t.Fatal(err)
	}
	if str(example, "kind") != "Secret" || str(example, "metadata", "name") != "whalewatch-database-autoscaler" || str(example, "stringData", "url") != "REPLACE_ME" {
		t.Errorf("the example Secret is %v", example)
	}
}

// @spec DEPLOY-NET-002, DEPLOY-TEST-006
func TestTheNodeLocalDNSComponentAllowsOneAddressOnPort53(t *testing.T) {
	base, with := render(t, baseDir), withComponentAt(t, "k8s/components/nodelocal-dns")
	if got := changed(t, base, with); !slices.Equal(got, []string{"NetworkPolicy/allow-nodelocal-dns"}) {
		t.Fatalf("the component changes %v, want one new NetworkPolicy", got)
	}
	p := find(t, with, "NetworkPolicy", "allow-nodelocal-dns")
	if sel, ok := get(p, "spec", "podSelector").(map[string]any); !ok || len(sel) != 0 {
		t.Errorf("the policy selects %v, want every pod", get(p, "spec", "podSelector"))
	}
	rules := list(p, "spec", "egress")
	if len(rules) != 1 || len(list(p, "spec", "ingress")) != 0 || len(list(rules[0], "to")) != 1 ||
		str(rules[0], "to", 0, "ipBlock", "cidr") != "169.254.20.10/32" {
		t.Fatalf("the policy's rules are %v, want egress to 169.254.20.10 alone", get(p, "spec"))
	}
	ports := map[string]float64{}
	for _, port := range list(rules[0], "ports") {
		ports[str(port, "protocol")] = num(port, "port")
	}
	if len(ports) != 2 || ports["UDP"] != 53 || ports["TCP"] != 53 {
		t.Errorf("the policy's ports are %v, want 53 over UDP and TCP", ports)
	}
}

// @spec DEPLOY-NET-003, DEPLOY-TEST-006
func TestTheExternalGatewayComponentAllowsTheAPIsPortFromARangeTheOperatorSets(t *testing.T) {
	base, with := render(t, baseDir), withComponentAt(t, "k8s/components/external-gateway")
	if got := changed(t, base, with); !slices.Equal(got, []string{"NetworkPolicy/allow-api-ingress-from-gateway"}) {
		t.Fatalf("the component changes %v, want one new NetworkPolicy", got)
	}
	p := find(t, with, "NetworkPolicy", "allow-api-ingress-from-gateway")
	if str(p, "spec", "podSelector", "matchLabels", "app.kubernetes.io/name") != "whalewatch-api" {
		t.Errorf("the policy selects %v, want the API", get(p, "spec", "podSelector"))
	}
	rules := list(p, "spec", "ingress")
	if len(rules) != 1 || len(list(p, "spec", "egress")) != 0 || len(list(rules[0], "from")) != 1 ||
		str(rules[0], "from", 0, "ipBlock", "cidr") != "REPLACE_ME" {
		t.Fatalf("the policy's rules are %v, want ingress from a range that is the operator's to set", get(p, "spec"))
	}
	ports := list(rules[0], "ports")
	if len(ports) != 1 || num(ports[0], "port") != 8080 || str(ports[0], "protocol") != "TCP" {
		t.Errorf("the policy's ports are %v, want TCP 8080", ports)
	}
	// The example overlay sets the range, so it is a deployment's shape.
	example := find(t, render(t, "k8s/examples/external-gateway"), "NetworkPolicy", "allow-api-ingress-from-gateway")
	if cidr := str(example, "spec", "ingress", 0, "from", 0, "ipBlock", "cidr"); cidr == "REPLACE_ME" || !strings.Contains(cidr, "/") {
		t.Errorf("the example overlay leaves the range as %q", cidr)
	}
}
