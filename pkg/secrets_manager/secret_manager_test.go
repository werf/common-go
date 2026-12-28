package secrets_manager_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/werf/common-go/pkg/secret"
	"github.com/werf/common-go/pkg/secrets_manager"
)

func newSecretKey() string {
	key, err := secrets_manager.GenerateSecretKey()
	Expect(err).NotTo(HaveOccurred())

	return string(key)
}

func writeSecretKeyFile(path, key string) {
	Expect(os.MkdirAll(filepath.Dir(path), 0o700)).To(Succeed())
	Expect(os.WriteFile(path, []byte(key+"\n"), 0o600)).To(Succeed())
}

func setUserHomeDir(dir string) {
	GinkgoT().Setenv("HOME", dir)
	GinkgoT().Setenv("USERPROFILE", dir)
}

func expectEncoderKey(encoder *secret.YamlEncoder, key string) {
	encrypted, err := encoder.Encrypt([]byte("value"))
	Expect(err).NotTo(HaveOccurred())

	keyEncoder, err := secret.NewAesEncoder([]byte(key))
	Expect(err).NotTo(HaveOccurred())
	Expect(keyEncoder.Decrypt(encrypted)).To(Equal([]byte("value")))
}

var _ = Describe("SecretsManager.GetYamlEncoder", func() {
	var workingDir, werfHomeDir string

	BeforeEach(func() {
		workingDir = GinkgoT().TempDir()
		werfHomeDir = GinkgoT().TempDir()

		GinkgoT().Setenv("WERF_SECRET_KEY", "")
		secrets_manager.SetWerfHomeDir(werfHomeDir)
		DeferCleanup(secrets_manager.SetWerfHomeDir, "")
	})

	It("uses the explicit key without reading the environment or key files", func(ctx SpecContext) {
		key, envKey := newSecretKey(), newSecretKey()
		GinkgoT().Setenv("WERF_SECRET_KEY", envKey)
		// A directory in place of the key file makes any attempt to read it fail.
		Expect(os.Mkdir(filepath.Join(workingDir, ".werf_secret_key"), 0o700)).To(Succeed())

		encoder, err := secrets_manager.NewSecretsManagerWithSecretKey(key).GetYamlEncoder(ctx, workingDir, false)
		Expect(err).NotTo(HaveOccurred())

		expectEncoderKey(encoder, key)
		Expect(os.Getenv("WERF_SECRET_KEY")).To(Equal(envKey))
	})

	It("does not trim the explicit key", func(ctx SpecContext) {
		_, err := secrets_manager.NewSecretsManagerWithSecretKey(newSecretKey()+"\n").GetYamlEncoder(ctx, workingDir, false)
		Expect(err).To(MatchError(HavePrefix("check encryption key: ")))
	})

	DescribeTable("looks the key up when there is no explicit key",
		func(ctx SpecContext, provideKey func(key string)) {
			key := newSecretKey()
			provideKey(key)

			for _, manager := range []*secrets_manager.SecretsManager{
				secrets_manager.NewSecretsManagerWithSecretKey(""),
				secrets_manager.NewSecretsManager(),
				secrets_manager.Manager,
			} {
				encoder, err := manager.GetYamlEncoder(ctx, workingDir, false)
				Expect(err).NotTo(HaveOccurred())

				expectEncoderKey(encoder, key)
			}
		},
		Entry("in $WERF_SECRET_KEY", func(key string) {
			GinkgoT().Setenv("WERF_SECRET_KEY", key)
		}),
		Entry("in the working dir", func(key string) {
			writeSecretKeyFile(filepath.Join(workingDir, ".werf_secret_key"), key)
		}),
		Entry("in the werf home dir", func(key string) {
			writeSecretKeyFile(filepath.Join(werfHomeDir, "global_secret_key"), key)
		}),
	)

	It("reports every place searched when there is no key", func(ctx SpecContext) {
		_, err := secrets_manager.NewSecretsManagerWithSecretKey("").GetYamlEncoder(ctx, workingDir, false)
		Expect(err).To(MatchError(fmt.Sprintf(
			`unable to load secret key: required encryption key not found in: "$WERF_SECRET_KEY", %q, %q`,
			filepath.Join(workingDir, ".werf_secret_key"),
			filepath.Join(werfHomeDir, "global_secret_key"),
		)))

		var keyRequiredErr *secrets_manager.EncryptionKeyRequiredError
		Expect(errors.As(err, &keyRequiredErr)).To(BeTrue())
	})

	It("ignores the explicit key when decryption is disabled", func(ctx SpecContext) {
		encoder, err := secrets_manager.NewSecretsManagerWithSecretKey("not a key").GetYamlEncoder(ctx, workingDir, true)
		Expect(err).NotTo(HaveOccurred())
		Expect(encoder.Decrypt([]byte("value"))).To(Equal([]byte("value")))
	})

	It("serves concurrent callers with different keys", func(ctx SpecContext) {
		homeDir := GinkgoT().TempDir()
		setUserHomeDir(homeDir)
		secrets_manager.SetWerfHomeDir("")

		globalKey := newSecretKey()
		writeSecretKeyFile(filepath.Join(homeDir, ".werf", "global_secret_key"), globalKey)

		var wg sync.WaitGroup
		for _, explicitKey := range []string{"", newSecretKey(), "", newSecretKey()} {
			wg.Go(func() {
				defer GinkgoRecover()

				Expect(secrets_manager.WerfHomeDir()).To(Equal(filepath.Join(homeDir, ".werf")))

				encoder, err := secrets_manager.NewSecretsManagerWithSecretKey(explicitKey).GetYamlEncoder(ctx, "", false)
				Expect(err).NotTo(HaveOccurred())

				expectedKey := explicitKey
				if expectedKey == "" {
					expectedKey = globalKey
				}
				expectEncoderKey(encoder, expectedKey)
			})
		}
		wg.Wait()
	})
})
