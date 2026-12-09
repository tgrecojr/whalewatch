package registry

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
)

// ECRAuth returns the password of an ECR authorization token for a region, and
// when it expires.
type ECRAuth func(ctx context.Context, region string) (token string, expires time.Time, err error)

// DefaultECRAuth gets the token with the AWS default credential chain, which in
// Kubernetes is the pod's IAM role.
func DefaultECRAuth(ctx context.Context, region string) (string, time.Time, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	if err != nil {
		return "", time.Time{}, errors.New("AWS credentials cannot be loaded")
	}
	out, err := ecr.NewFromConfig(cfg).GetAuthorizationToken(ctx, &ecr.GetAuthorizationTokenInput{})
	if err != nil || len(out.AuthorizationData) == 0 {
		return "", time.Time{}, errors.New("ECR gave no authorization token")
	}
	data := out.AuthorizationData[0]
	raw, err := base64.StdEncoding.DecodeString(aws.ToString(data.AuthorizationToken))
	if err != nil {
		return "", time.Time{}, errors.New("ECR gave an authorization token that cannot be read")
	}
	_, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return "", time.Time{}, errors.New("ECR gave an authorization token that cannot be read")
	}
	return pass, aws.ToTime(data.ExpiresAt), nil
}
