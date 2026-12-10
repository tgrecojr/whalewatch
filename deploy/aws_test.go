package deploy_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tgrecojr/whalewatch/internal/jobs"
)

const (
	sbomKeys     = "arn:aws:s3:::${sbom_bucket}/*"
	snapshotKeys = "arn:aws:s3:::${snapshot_bucket}/*"
	snapshotBkt  = "arn:aws:s3:::${snapshot_bucket}"
)

// grants is what each program's role may do: effect, action, and resource.
var grants = map[string][]string{
	"api":    {"Allow s3:GetObject " + sbomKeys},
	"worker": {"Allow s3:PutObject " + sbomKeys},
	"dbupdater": {
		"Allow s3:GetObject " + snapshotKeys, "Allow s3:PutObject " + snapshotKeys,
		"Allow s3:DeleteObject " + snapshotKeys, "Allow s3:ListBucket " + snapshotBkt,
	},
	"dbsync": {"Allow s3:GetObject " + snapshotKeys, "Allow s3:ListBucket " + snapshotBkt},
}

type statement struct {
	Effect    string         `json:"Effect"`
	Action    any            `json:"Action"`
	Resource  any            `json:"Resource"`
	Condition map[string]any `json:"Condition"`
}

// strings reads a policy field that is one string or a list of them.
func strs(t *testing.T, v any) []string {
	t.Helper()
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				t.Fatalf("policy value %v is not a string", e)
			}
			out = append(out, s)
		}
		return out
	}
	t.Fatalf("policy value %v is neither a string nor a list", v)
	return nil
}

// Each role may do exactly what its program needs, on its store, and nothing else.
// @spec DEPLOY-AWS-001, DEPLOY-AWS-002, DEPLOY-TEST-002
func TestEachPolicyGrantsExactlyWhatItsProgramNeeds(t *testing.T) {
	files, err := filepath.Glob("aws/policies/*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != len(grants) {
		t.Fatalf("%d policies, want %d", len(files), len(grants))
	}
	for program, want := range grants {
		var policy struct {
			Version   string      `json:"Version"`
			Statement []statement `json:"Statement"`
		}
		if err := json.Unmarshal(read(t, filepath.Join("aws/policies", program+".json")), &policy); err != nil {
			t.Fatalf("%s: %v", program, err)
		}
		var got []string
		for _, s := range policy.Statement {
			if len(s.Condition) != 0 {
				t.Errorf("%s: a statement has a condition; ListBucket must have none on the prefix", program)
			}
			for _, action := range strs(t, s.Action) {
				for _, resource := range strs(t, s.Resource) {
					got = append(got, s.Effect+" "+action+" "+resource)
				}
			}
		}
		slices.Sort(got)
		want := slices.Sorted(slices.Values(want))
		if !slices.Equal(got, want) {
			t.Errorf("%s may do %v, want exactly %v", program, got, want)
		}
	}
}

func tofu(t *testing.T) string {
	t.Helper()
	files, err := filepath.Glob("aws/*.tf")
	if err != nil || len(files) == 0 {
		t.Fatalf("no definitions: %v", err)
	}
	var all strings.Builder
	for _, f := range files {
		all.Write(read(t, f))
		all.WriteString("\n")
	}
	return all.String()
}

// Each role is assumable only by its own ServiceAccount, and holds its own policy.
// @spec DEPLOY-AWS-003, DEPLOY-TEST-002
func TestEachRoleIsAssumableOnlyByItsServiceAccount(t *testing.T) {
	text := tofu(t)
	for program := range grants {
		role := regexp.MustCompile(`resource "aws_iam_role" "` + program + `" \{[\s\S]*?\n\}`).FindString(text)
		if role == "" {
			t.Errorf("no role for %s", program)
			continue
		}
		if !strings.Contains(role, "AssumeRoleWithWebIdentity") {
			t.Errorf("%s: its role is not assumed through the OIDC provider", program)
		}
		if !strings.Contains(role, `"system:serviceaccount:${var.namespace}:whalewatch-`+program+`"`) {
			t.Errorf("%s: its role does not name its ServiceAccount", program)
		}
		if strings.Contains(role, "StringLike") {
			t.Errorf("%s: its role trusts a pattern of ServiceAccounts", program)
		}
		if !strings.Contains(text, `templatefile("${path.module}/policies/`+program+`.json"`) {
			t.Errorf("%s: its policy is not the one in policies/", program)
		}
	}
}

// @spec DEPLOY-AWS-004, DEPLOY-TEST-002
func TestTheBucketsAreClosedAndEncryptedAndTheSnapshotStoreIsNotVersioned(t *testing.T) {
	text := tofu(t)
	for _, bucket := range []string{"sboms", "snapshots"} {
		for _, kind := range []string{"aws_s3_bucket_public_access_block", "aws_s3_bucket_server_side_encryption_configuration"} {
			if !regexp.MustCompile(`resource "` + kind + `" "` + bucket + `" \{[\s\S]*?bucket\s*=\s*aws_s3_bucket\.` + bucket + `\.id`).MatchString(text) {
				t.Errorf("the %s bucket has no %s", bucket, kind)
			}
		}
	}
	if !strings.Contains(text, "block_public_acls       = true") || !strings.Contains(text, "restrict_public_buckets = true") {
		t.Error("public access is not fully blocked")
	}
	if strings.Contains(text, "aws_s3_bucket_versioning") {
		t.Error("a bucket is versioned; the snapshot store must not be, and the SBOM store has no need")
	}
}

// The SBOM objects outlive the results by a day, and the retention is the lifecycle's.
// @spec DEPLOY-AWS-005, DEPLOY-AWS-007, DEPLOY-TEST-002, JOB-KEEP-005
func TestSBOMsExpireADayAfterTheRetention(t *testing.T) {
	text := tofu(t)
	m := regexp.MustCompile(`variable "retention_days" \{[\s\S]*?default\s*=\s*(\d+)`).FindStringSubmatch(text)
	if m == nil {
		t.Fatal("no retention_days variable with a default")
	}
	days, err := strconv.Atoi(m[1])
	if err != nil {
		t.Fatal(err)
	}
	if want := int(jobs.DefaultSettings().Retention / (24 * time.Hour)); days != want {
		t.Errorf("retention_days defaults to %d, want the job lifecycle's %d", days, want)
	}
	rule := regexp.MustCompile(`resource "aws_s3_bucket_lifecycle_configuration" "sboms" \{[\s\S]*?\n\}`).FindString(text)
	if rule == "" {
		t.Fatal("the SBOM bucket has no lifecycle rule")
	}
	if !regexp.MustCompile(`expiration \{[^}]*days\s*=\s*var\.retention_days \+ 1`).MatchString(rule) {
		t.Error("the rule does not expire objects at retention_days + 1")
	}
	// Both buckets abort an upload left unfinished for a day.
	abort := regexp.MustCompile(`abort_incomplete_multipart_upload \{\s*days_after_initiation\s*=\s*1\s*\}`)
	if !abort.MatchString(rule) {
		t.Error("the SBOM bucket does not abort an upload left unfinished for a day")
	}
	// The updater removes snapshots itself; only a killed updater's unfinished upload is aborted.
	snapshots := regexp.MustCompile(`resource "aws_s3_bucket_lifecycle_configuration" "snapshots" \{[\s\S]*?\n\}`).FindString(text)
	if snapshots == "" || strings.Contains(snapshots, "expiration") || !abort.MatchString(snapshots) {
		t.Error("the snapshot bucket's rule is not one that only aborts unfinished uploads")
	}
}

// @spec DEPLOY-AWS-006, DEPLOY-TEST-002
func TestTheVPCHasAGatewayEndpointForS3(t *testing.T) {
	text := tofu(t)
	endpoint := regexp.MustCompile(`resource "aws_vpc_endpoint" "s3" \{[\s\S]*?\n\}`).FindString(text)
	if endpoint == "" {
		t.Fatal("no S3 endpoint")
	}
	if !strings.Contains(endpoint, `vpc_endpoint_type = "Gateway"`) || !strings.Contains(endpoint, ".s3") {
		t.Errorf("the endpoint is not a gateway endpoint for S3:\n%s", endpoint)
	}
}

// Nothing in the definitions holds a credential or a state backend.
// @spec DEPLOY-AWS-001, DEPLOY-TEST-002
func TestTheDefinitionsHoldNoCredentialOrBackend(t *testing.T) {
	text := tofu(t)
	for _, bad := range []string{"access_key", "secret_key", "backend \"", "AKIA"} {
		if strings.Contains(text, bad) {
			t.Errorf("the definitions contain %q", bad)
		}
	}
	if _, err := os.Stat("aws/terraform.tfstate"); err == nil {
		t.Error("a state file is in the repository")
	}
}

// With repositories listed, the API's and the worker's roles may ask ECR for a
// token and read those repositories, and nothing else of ECR; with none listed,
// no role has any ECR right.
//
// @spec DEPLOY-AWS-008, DEPLOY-AWS-002, DEPLOY-TEST-002
func TestECRIsGivenOnlyForTheListedRepositoriesAndOnlyToTheAPIAndTheWorker(t *testing.T) {
	template := string(read(t, "aws/policies/ecr-pull.json.tftpl"))
	if strings.Count(template, "${") != 1 || !strings.Contains(template, `"Resource": ${repositories}`) {
		t.Fatalf("the ECR policy takes something other than the repositories:\n%s", template)
	}
	repositories := []string{"arn:aws:ecr:us-east-1:123456789012:repository/team/app", "arn:aws:ecr:us-east-1:123456789012:repository/base/*"}
	filled, err := json.Marshal(repositories)
	if err != nil {
		t.Fatal(err)
	}
	var policy struct {
		Statement []statement `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(strings.ReplaceAll(template, "${repositories}", string(filled))), &policy); err != nil {
		t.Fatalf("the ECR policy is not JSON once filled in: %v", err)
	}
	var got []string
	for _, s := range policy.Statement {
		if len(s.Condition) != 0 {
			t.Error("a statement of the ECR policy has a condition")
		}
		for _, action := range strs(t, s.Action) {
			for _, resource := range strs(t, s.Resource) {
				got = append(got, s.Effect+" "+action+" "+resource)
			}
		}
	}
	want := []string{"Allow ecr:GetAuthorizationToken *"}
	for _, r := range repositories {
		want = append(want, "Allow ecr:BatchGetImage "+r, "Allow ecr:GetDownloadUrlForLayer "+r)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("the ECR policy may do %v, want exactly %v", got, want)
	}

	text := tofu(t)
	resource := regexp.MustCompile(`resource "aws_iam_role_policy" "ecr_pull" \{[\s\S]*?\n\}`).FindString(text)
	if resource == "" {
		t.Fatal("no ECR policy in the definitions")
	}
	if !regexp.MustCompile(`for_each = length\(var\.ecr_repository_arns\) > 0 \? \{\s*api\s*=\s*aws_iam_role\.api\.id\s*worker\s*=\s*aws_iam_role\.worker\.id\s*\} : \{\}`).MatchString(resource) {
		t.Errorf("the ECR policy is not given to the API and the worker alone, and only when a repository is listed:\n%s", resource)
	}
	if !strings.Contains(resource, "repositories = jsonencode(var.ecr_repository_arns)") {
		t.Error("the ECR policy's repositories are not the variable's")
	}
	if m := regexp.MustCompile(`variable "ecr_repository_arns" \{[\s\S]*?default\s*=\s*(\S+)`).FindStringSubmatch(text); m == nil || m[1] != "[]" {
		t.Errorf("ecr_repository_arns does not default to no repository: %v", m)
	}
	// ECR appears nowhere else: not in a program's own policy, and not in another role.
	rest := strings.Replace(text, resource, "", 1)
	rest = regexp.MustCompile(`variable "ecr_repository_arns" \{[\s\S]*?\n\}`).ReplaceAllString(rest, "")
	rest = regexp.MustCompile(`(?m)^\s*#.*$`).ReplaceAllString(rest, "")
	if strings.Contains(strings.ToLower(rest), "ecr") {
		t.Error("the definitions mention ECR outside the one policy and its variable")
	}
	files, err := filepath.Glob("aws/policies/*.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.Contains(string(read(t, f)), "ecr:") {
			t.Errorf("%s gives an ECR right whether or not a repository is listed", f)
		}
	}
}

// @spec DEPLOY-AWS-009, DEPLOY-TEST-002
func TestEachBucketRefusesARequestWithoutTLS(t *testing.T) {
	text := tofu(t)
	for _, bucket := range []string{"sboms", "snapshots"} {
		policy := regexp.MustCompile(`resource "aws_s3_bucket_policy" "` + bucket + `" \{[\s\S]*?\n\}`).FindString(text)
		if policy == "" {
			t.Errorf("the %s bucket has no policy", bucket)
			continue
		}
		for _, must := range []string{
			`bucket = aws_s3_bucket.` + bucket + `.id`, `Effect    = "Deny"`, `Principal = "*"`, `Action    = "s3:*"`,
			`[aws_s3_bucket.` + bucket + `.arn, "${aws_s3_bucket.` + bucket + `.arn}/*"]`,
			`Condition = { Bool = { "aws:SecureTransport" = "false" } }`,
		} {
			if !strings.Contains(policy, must) {
				t.Errorf("the %s bucket's policy lacks %s:\n%s", bucket, must, policy)
			}
		}
		if strings.Contains(policy, `"Allow"`) {
			t.Errorf("the %s bucket's policy allows something; the roles' policies do that", bucket)
		}
	}
}

// @spec DEPLOY-AWS-010, DEPLOY-TEST-002
func TestEveryNameBeginsWithThePrefix(t *testing.T) {
	text := tofu(t)
	if m := regexp.MustCompile(`variable "name_prefix" \{[\s\S]*?default\s*=\s*"([^"]*)"`).FindStringSubmatch(text); m == nil || m[1] != "whalewatch" {
		t.Fatalf("name_prefix does not default to whalewatch: %v", m)
	}
	names := regexp.MustCompile(`(?m)^\s*name\s*=\s*(.+)$`).FindAllStringSubmatch(text, -1)
	if len(names) < 9 {
		t.Fatalf("found %d names, want each role's and each policy's", len(names))
	}
	for _, m := range names {
		if !strings.HasPrefix(m[1], `"${var.name_prefix}-`) {
			t.Errorf("the name %s does not begin with the prefix", m[1])
		}
	}
	// The ServiceAccount a role trusts is the base's, which the prefix does not rename.
	if strings.Contains(text, "serviceaccount:${var.namespace}:${var.name_prefix}") {
		t.Error("a role trusts a ServiceAccount named by the prefix, which the base does not have")
	}
}
