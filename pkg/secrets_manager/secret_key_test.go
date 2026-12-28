package secrets_manager_test

import (
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/werf/common-go/pkg/secrets_manager"
)

var _ = Describe("WerfHomeDir", func() {
	var homeDir string

	BeforeEach(func() {
		homeDir = GinkgoT().TempDir()
		setUserHomeDir(homeDir)

		secrets_manager.SetWerfHomeDir("")
		DeferCleanup(secrets_manager.SetWerfHomeDir, "")
	})

	It("does not remember the default dir", func() {
		Expect(secrets_manager.WerfHomeDir()).To(Equal(filepath.Join(homeDir, ".werf")))

		otherHomeDir := GinkgoT().TempDir()
		setUserHomeDir(otherHomeDir)

		Expect(secrets_manager.WerfHomeDir()).To(Equal(filepath.Join(otherHomeDir, ".werf")))
	})

	It("returns the dir set with SetWerfHomeDir until it is reset", func() {
		dir := GinkgoT().TempDir()

		secrets_manager.SetWerfHomeDir(dir)
		Expect(secrets_manager.WerfHomeDir()).To(Equal(dir))

		secrets_manager.SetWerfHomeDir("")
		Expect(secrets_manager.WerfHomeDir()).To(Equal(filepath.Join(homeDir, ".werf")))
	})
})
