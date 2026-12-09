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
	if len(expressions) != 2 {
		t.Fatalf("%d validations, want 2", len(expressions))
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
