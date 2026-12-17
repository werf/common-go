package locker_with_retry

import (
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func TestLockerWithRetry(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "locker_with_retry suite")
}
