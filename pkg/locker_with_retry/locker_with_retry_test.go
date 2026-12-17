package locker_with_retry

import (
	"errors"
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/werf/lockgate"
)

// releaseFailingLocker fails the first failCalls releases with releaseErr.
type releaseFailingLocker struct {
	releaseErr   error
	failCalls    int
	releaseCalls int
}

func (l *releaseFailingLocker) Acquire(string, lockgate.AcquireOptions) (bool, lockgate.LockHandle, error) {
	return true, lockgate.LockHandle{}, nil
}

func (l *releaseFailingLocker) Release(lockgate.LockHandle) error {
	l.releaseCalls++
	if l.releaseCalls <= l.failCalls {
		return l.releaseErr
	}

	return nil
}

func newTestLockerWithRetry(ctx SpecContext, locker lockgate.Locker, opts LockerWithRetryOptions) *LockerWithRetry {
	opts.CustomLogErrFunc = func(string) {}
	opts.CustomLogWarnFunc = func(string) {}

	return NewLockerWithRetry(ctx, locker, opts)
}

var _ = Describe("LockerWithRetry.Release", func() {
	BeforeEach(func() {
		DeferCleanup(func(s func(time.Duration)) { sleep = s }, sleep)
		sleep = func(time.Duration) {}
	})

	DescribeTable("does not retry releasing a lost lease",
		func(ctx SpecContext, releaseErr error) {
			locker := &releaseFailingLocker{releaseErr: releaseErr, failCalls: 100}
			lockerWithRetry := newTestLockerWithRetry(ctx, locker, LockerWithRetryOptions{MaxAcquireAttempts: 10, MaxReleaseAttempts: 10})

			Expect(lockerWithRetry.Release(lockgate.LockHandle{})).To(MatchError(releaseErr))
			Expect(locker.releaseCalls).To(Equal(1))
		},
		Entry("when another process took the lock", errors.New("lock already leased")),
		Entry("when the lock record is gone", errors.New("no existing lock lease found")),
		Entry("when the error is wrapped", fmt.Errorf("release lock: %w", errors.New("lock already leased"))),
	)

	It("retries other errors until the release succeeds", func(ctx SpecContext) {
		locker := &releaseFailingLocker{releaseErr: errors.New("connection refused"), failCalls: 1}
		lockerWithRetry := newTestLockerWithRetry(ctx, locker, LockerWithRetryOptions{MaxAcquireAttempts: 1, MaxReleaseAttempts: 3})

		Expect(lockerWithRetry.Release(lockgate.LockHandle{})).To(Succeed())
		Expect(locker.releaseCalls).To(Equal(2))
	})

	DescribeTable("makes at most MaxReleaseAttempts attempts",
		func(ctx SpecContext, maxReleaseAttempts, expectedCalls int) {
			locker := &releaseFailingLocker{releaseErr: errors.New("connection refused"), failCalls: 100}
			lockerWithRetry := newTestLockerWithRetry(ctx, locker, LockerWithRetryOptions{MaxAcquireAttempts: 10, MaxReleaseAttempts: maxReleaseAttempts})

			Expect(lockerWithRetry.Release(lockgate.LockHandle{})).To(MatchError("connection refused"))
			Expect(locker.releaseCalls).To(Equal(expectedCalls))
		},
		Entry("when the limit is set", 3, 3),
		Entry("when the limit is not set", 0, 1),
	)
})
