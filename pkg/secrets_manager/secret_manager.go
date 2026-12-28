package secrets_manager

import (
	"context"
	"fmt"

	"github.com/werf/common-go/pkg/secret"
)

var Manager *SecretsManager = NewSecretsManager()

type SecretsManager struct {
	secretKey string
}

func NewSecretsManager() *SecretsManager {
	return &SecretsManager{}
}

// NewSecretsManagerWithSecretKey returns a SecretsManager whose GetYamlEncoder uses secretKey
// as is, without reading the environment or key files. An empty secretKey keeps the lookup of
// GetRequiredSecretKey.
func NewSecretsManagerWithSecretKey(secretKey string) *SecretsManager {
	return &SecretsManager{secretKey: secretKey}
}

func (manager *SecretsManager) GetYamlEncoder(ctx context.Context, workingDir string, noDecryptSecrets bool) (*secret.YamlEncoder, error) {
	if noDecryptSecrets {
		return secret.NewYamlEncoder(nil), nil
	}

	if key, err := manager.getSecretKey(workingDir); err != nil {
		return nil, fmt.Errorf("unable to load secret key: %w", err)
	} else if enc, err := secret.NewAesEncoder(key); err != nil {
		return nil, fmt.Errorf("check encryption key: %w", err)
	} else {
		return secret.NewYamlEncoder(enc), nil
	}
}

func (manager *SecretsManager) getSecretKey(workingDir string) ([]byte, error) {
	if manager.secretKey != "" {
		return []byte(manager.secretKey), nil
	}

	return GetRequiredSecretKey(workingDir)
}

func (manager *SecretsManager) GetYamlEncoderForOldKey(ctx context.Context) (*secret.YamlEncoder, error) {
	if key, err := GetRequiredOldSecretKey(); err != nil {
		return nil, fmt.Errorf("unable to load old secret key: %w", err)
	} else if enc, err := secret.NewAesEncoder(key); err != nil {
		return nil, fmt.Errorf("check old encryption key: %w", err)
	} else {
		return secret.NewYamlEncoder(enc), nil
	}
}
