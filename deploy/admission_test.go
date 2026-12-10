package deploy_test

import (
	"testing"

	"cel.dev/cel-go/cel"
)

// evaluate runs a validation of the admission policy against a pod.
func evaluate(t *testing.T, expression string, pod map[string]any) bool {
	t.Helper()
	env, err := cel.NewEnv(cel.Variable("object", cel.DynType))
	if err != nil {
		t.Fatal(err)
	}
	ast, issues := env.Compile(expression)
	if issues != nil && issues.Err() != nil {
		t.Fatalf("the expression does not compile: %v", issues.Err())
	}
	program, err := env.Program(ast)
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := program.Eval(map[string]any{"object": pod})
	if err != nil {
		t.Fatalf("the expression fails on %v: %v", pod, err)
	}
	allowed, ok := out.Value().(bool)
	if !ok {
		t.Fatalf("the expression gave %v, not a boolean", out)
	}
	return allowed
}

// pod makes a pod that mounts a hostPath volume in a container.
func pod(account string, hostPath map[string]any, readOnly *bool, init bool) map[string]any {
	mnt := map[string]any{"name": "snapshots", "mountPath": "/var/lib/whalewatch/snapshots"}
	if readOnly != nil {
		mnt["readOnly"] = *readOnly
	}
	container := map[string]any{"name": "c", "volumeMounts": []any{mnt}}
	spec := map[string]any{
		"serviceAccountName": account,
		"containers":         []any{map[string]any{"name": "other"}},
		"volumes":            []any{map[string]any{"name": "snapshots", "hostPath": hostPath}},
	}
	if init {
		spec["initContainers"] = []any{container}
	} else {
		spec["containers"] = []any{container}
	}
	return map[string]any{"spec": spec}
}

// The policy's expressions allow the snapshots directory, mounted read-only, and
// the node sync's writable mount, and refuse every other host mount.
// @spec DEPLOY-SEC-004, DEPLOY-TEST-001
func TestTheAdmissionPolicyAllowsOnlyTheSnapshotsHostPath(t *testing.T) {
	var expressions []string
	for _, p := range ofKind(manifests(t), "ValidatingAdmissionPolicy") {
		for _, v := range list(p, "spec", "validations") {
			expressions = append(expressions, str(v, "expression"))
		}
	}
	if len(expressions) != 5 {
		t.Fatalf("%d validations, want 5", len(expressions))
	}
	yes, no := true, false
	snapshots := map[string]any{"path": "/var/lib/whalewatch/snapshots", "type": "Directory"}
	for name, c := range map[string]struct {
		pod     map[string]any
		allowed bool
	}{
		"a worker mounting the snapshots read-only": {pod("whalewatch-worker", snapshots, &yes, false), true},
		"the sync mounting the snapshots writable":  {pod("whalewatch-dbsync", snapshots, nil, false), true},
		"a pod with no volumes":                     {map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "c"}}}}, true},
		"a worker mounting the snapshots writable":  {pod("whalewatch-worker", snapshots, nil, false), false},
		"a worker mounting it with readOnly false":  {pod("whalewatch-worker", snapshots, &no, false), false},
		"an init container mounting it writable":    {pod("whalewatch-api", snapshots, &no, true), false},
		"an ephemeral container mounting it writable": {ephemeral(pod("whalewatch-worker", snapshots, &yes, false),
			map[string]any{"name": "debug", "volumeMounts": []any{map[string]any{"name": "snapshots", "mountPath": "/s"}}}), false},
		"an ephemeral container mounting it read-only": {ephemeral(pod("whalewatch-worker", snapshots, &yes, false),
			map[string]any{"name": "debug", "volumeMounts": []any{map[string]any{"name": "snapshots", "mountPath": "/s", "readOnly": true}}}), true},
		"another path":                              {pod("whalewatch-dbsync", map[string]any{"path": "/", "type": "Directory"}, nil, false), false},
		"a subdirectory of the snapshots":           {pod("whalewatch-dbsync", map[string]any{"path": "/var/lib/whalewatch/snapshots/x", "type": "Directory"}, nil, false), false},
		"the snapshots as DirectoryOrCreate":        {pod("whalewatch-dbsync", map[string]any{"path": "/var/lib/whalewatch/snapshots", "type": "DirectoryOrCreate"}, nil, false), false},
		"the snapshots with no type":                {pod("whalewatch-dbsync", map[string]any{"path": "/var/lib/whalewatch/snapshots"}, nil, false), false},
		"the container runtime's socket, read-only": {pod("whalewatch-worker", map[string]any{"path": "/var/run/docker.sock", "type": "Socket"}, &yes, false), false},
	} {
		got := true
		for _, e := range expressions {
			got = got && evaluate(t, e, c.pod)
		}
		if got != c.allowed {
			t.Errorf("%s: allowed %v, want %v", name, got, c.allowed)
		}
	}
}

// ephemeral adds an ephemeral container to a pod.
func ephemeral(pod map[string]any, container map[string]any) map[string]any {
	spec := pod["spec"].(map[string]any) //nolint:errcheck // a test's own pod
	spec["ephemeralContainers"] = []any{container}
	return pod
}

// expressions are the admission policy's validations.
func expressions(t *testing.T) []string {
	t.Helper()
	var all []string
	for _, p := range ofKind(manifests(t), "ValidatingAdmissionPolicy") {
		for _, v := range list(p, "spec", "validations") {
			all = append(all, str(v, "expression"))
		}
	}
	return all
}

func admitted(t *testing.T, pod map[string]any) bool {
	t.Helper()
	for _, e := range expressions(t) {
		if !evaluate(t, e, pod) {
			return false
		}
	}
	return true
}

// A pod that takes one of the privileged level's freedoms is refused, wherever
// in the pod it is taken.
//
// @spec DEPLOY-SEC-005, DEPLOY-TEST-007
func TestTheAdmissionPolicyRefusesPrivilegeHostNamespacesAndAddedCapabilities(t *testing.T) {
	plain := func() map[string]any {
		return map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "c"}}}}
	}
	if !admitted(t, plain()) {
		t.Fatal("a plain pod is refused")
	}
	for _, field := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		p := plain()
		p["spec"].(map[string]any)[field] = true //nolint:errcheck // a test's own pod
		if admitted(t, p) {
			t.Errorf("a pod with %s is admitted", field)
		}
		p["spec"].(map[string]any)[field] = false //nolint:errcheck // a test's own pod
		if !admitted(t, p) {
			t.Errorf("a pod with %s set false is refused", field)
		}
	}
	contexts := map[string]struct {
		context map[string]any
		allowed bool
	}{
		"privileged":                {map[string]any{"privileged": true}, false},
		"privileged set false":      {map[string]any{"privileged": false}, true},
		"a capability added":        {map[string]any{"capabilities": map[string]any{"add": []any{"NET_ADMIN"}, "drop": []any{"ALL"}}}, false},
		"every capability added":    {map[string]any{"capabilities": map[string]any{"add": []any{"ALL"}}}, false},
		"an empty list of added":    {map[string]any{"capabilities": map[string]any{"add": []any{}, "drop": []any{"ALL"}}}, true},
		"capabilities only dropped": {map[string]any{"capabilities": map[string]any{"drop": []any{"ALL"}}}, true},
		"no security context":       {nil, true},
	}
	for name, c := range contexts {
		for _, where := range []string{"containers", "initContainers", "ephemeralContainers"} {
			p := plain()
			container := map[string]any{"name": "x"}
			if c.context != nil {
				container["securityContext"] = c.context
			}
			spec := p["spec"].(map[string]any) //nolint:errcheck // a test's own pod
			if where != "containers" {
				spec["containers"] = []any{map[string]any{"name": "c"}}
			}
			spec[where] = []any{container}
			if got := admitted(t, p); got != c.allowed {
				t.Errorf("%s in %s: admitted %v, want %v", name, where, got, c.allowed)
			}
		}
	}
}

// The base's own pods are admitted, so the policy does not lock whalewatch out.
//
// @spec DEPLOY-TEST-007
func TestTheAdmissionPolicyAdmitsEveryPodOfTheBase(t *testing.T) {
	for program, w := range workloads(t, manifests(t)) {
		spec, ok := podSpec(w).(map[string]any)
		if !ok {
			t.Fatalf("%s has no pod", program)
		}
		if !admitted(t, map[string]any{"spec": spec}) {
			t.Errorf("the base's %s pod is refused by the base's own policy", program)
		}
	}
}
