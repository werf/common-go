package locker_with_retry

import (
	"errors"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/werf/lockgate"
)

type releaseFailingLocker struct {
	releaseErr   error
	releaseCalls int
}

func (l *releaseFailingLocker) Acquire(string, lockgate.AcquireOptions) (bool, lockgate.LockHandle, error) {
	return true, lockgate.LockHandle{}, nil
}

func (l *releaseFailingLocker) Release(lockgate.LockHandle) error {
	l.releaseCalls++
	return l.releaseErr
}

func newTestLockerWithRetry(ctx SpecContext, locker lockgate.Locker, opts LockerWithRetryOptions) *LockerWithRetry {
	opts.CustomLogErrFunc = func(string) {}
	opts.CustomLogWarnFunc = func(string) {}

	return NewLockerWithRetry(ctx, locker, opts)
}

var _ = Describe("LockerWithRetry.Release", func() {
	DescribeTable("does not retry releasing a lost lease",
		func(ctx SpecContext, errMsg string) {
			locker := &releaseFailingLocker{releaseErr: errors.New(errMsg)}
			lockerWithRetry := newTestLockerWithRetry(ctx, locker, LockerWithRetryOptions{MaxAcquireAttempts: 10, MaxReleaseAttempts: 10})

			Expect(lockerWithRetry.Release(lockgate.LockHandle{})).To(MatchError(errMsg))
			Expect(locker.releaseCalls).To(Equal(1))
		},
		Entry("when another process took the lock", "lock already leased"),
		Entry("when the lock record is gone", "no existing lock lease found"),
	)

	It("makes at most MaxReleaseAttempts attempts", func(ctx SpecContext) {
		locker := &releaseFailingLocker{releaseErr: errors.New("connection refused")}
		lockerWithRetry := newTestLockerWithRetry(ctx, locker, LockerWithRetryOptions{MaxAcquireAttempts: 3, MaxReleaseAttempts: 1})

		Expect(lockerWithRetry.Release(lockgate.LockHandle{})).To(MatchError("connection refused"))
		Expect(locker.releaseCalls).To(Equal(1))
	})
})
