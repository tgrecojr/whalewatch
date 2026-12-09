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
	"github.com/aws/smithy-go"
)

// ECRAuth returns the password of an ECR authorization token for a region, and
// when it expires. An error that is ErrECRDenied says AWS refused; any other
// says the token could not be had.
type ECRAuth func(ctx context.Context, region string) (token string, expires time.Time, err error)

// ErrECRDenied is what an ECRAuth returns, alone or wrapped, when AWS refused to
// give a token, as it does to a role without the permission.
var ErrECRDenied = errors.New("AWS refused to give an ECR authorization token")

// deniedCodes are the AWS error codes that say the caller, not the service, is
// why there is no token.
var deniedCodes = map[string]bool{
	"AccessDeniedException":       true,
	"AccessDenied":                true,
	"UnrecognizedClientException": true,
	"InvalidSignatureException":   true,
	"InvalidClientTokenId":        true,
	"ExpiredTokenException":       true,
	"ExpiredToken":                true,
}

// DefaultECRAuth gets the token with the AWS default credential chain, which in
// Kubernetes is the pod's IAM role. Of an AWS error it keeps only the class.
//
// @spec REG-OBS-006
func DefaultECRAuth(ctx context.Context, region string) (string, time.Time, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	if err != nil {
		return "", time.Time{}, errors.New("AWS credentials cannot be loaded")
	}
	out, err := ecr.NewFromConfig(cfg).GetAuthorizationToken(ctx, &ecr.GetAuthorizationTokenInput{})
	if err != nil {
		return "", time.Time{}, ecrFailure(err)
	}
	if len(out.AuthorizationData) == 0 {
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

// ecrFailure is the class of an AWS error, without its text.
func ecrFailure(err error) error {
	var answered smithy.APIError
	if errors.As(err, &answered) && deniedCodes[answered.ErrorCode()] {
		return ErrECRDenied
	}
	return errors.New("ECR gave no authorization token")
}
