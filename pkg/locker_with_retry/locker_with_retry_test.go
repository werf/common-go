package locker_with_retry

import (
	"context"
	"errors"
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/werf/lockgate"
)

// fakeLocker fails the first acquireFailCalls acquires and releaseFailCalls releases, and remembers
// the context of the last acquire and release.
type fakeLocker struct {
	acquireErr       error
	acquireFailCalls int
	acquireCalls     int
	acquireCtx       context.Context
	onAcquire        func()
	acquiredWithErr  bool

	releaseErr       error
	releaseFailCalls int
	releaseCalls     int
	releaseCtx       context.Context
}

func (l *fakeLocker) Acquire(ctx context.Context, _ string, _ lockgate.AcquireOptions) (bool, lockgate.LockHandle, error) {
	l.acquireCalls++
	l.acquireCtx = ctx
	if l.onAcquire != nil {
		l.onAcquire()
	}
	if l.acquireCalls <= l.acquireFailCalls {
		return l.acquiredWithErr, lockgate.LockHandle{LockName: "lock"}, l.acquireErr
	}

	return true, lockgate.LockHandle{}, nil
}

func (l *fakeLocker) Release(ctx context.Context, _ lockgate.LockHandle) error {
	l.releaseCalls++
	l.releaseCtx = ctx
	if l.releaseCalls <= l.releaseFailCalls {
		return l.releaseErr
	}

	return nil
}

func newTestLockerWithRetry(locker lockgate.Locker, opts LockerWithRetryOptions) *LockerWithRetry {
	opts.CustomLogErrFunc = func(string) {}
	opts.CustomLogWarnFunc = func(string) {}

	return NewLockerWithRetry(locker, opts)
}

// realSleep is the sleep of the package itself, which the suite replaces with a no-op.
var realSleep = sleep

var _ = Describe("LockerWithRetry", func() {
	BeforeEach(func() {
		DeferCleanup(func(s func(context.Context, time.Duration) error) { sleep = s }, sleep)
		sleep = func(context.Context, time.Duration) error { return nil }
	})

	Describe("Acquire", func() {
		It("passes the context to the locker", func(ctx SpecContext) {
			locker := &fakeLocker{}
			lockerWithRetry := newTestLockerWithRetry(locker, LockerWithRetryOptions{MaxAcquireAttempts: 3})

			acquired, _, err := lockerWithRetry.Acquire(ctx, "lock", lockgate.AcquireOptions{})

			Expect(err).NotTo(HaveOccurred())
			Expect(acquired).To(BeTrue())
			Expect(locker.acquireCtx).To(BeIdenticalTo(ctx))
		})

		It("stops retrying when the context is done while sleeping between attempts, naming the attempt's error", func(ctx SpecContext) {
			cancellableCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			locker := &fakeLocker{acquireErr: errors.New("connection refused"), acquireFailCalls: 100}
			lockerWithRetry := newTestLockerWithRetry(locker, LockerWithRetryOptions{MaxAcquireAttempts: 3})
			sleep = func(ctx context.Context, _ time.Duration) error {
				cancel()
				return ctx.Err()
			}

			_, _, err := lockerWithRetry.Acquire(cancellableCtx, "lock", lockgate.AcquireOptions{})

			Expect(err).To(MatchError(context.Canceled))
			Expect(err).To(MatchError(locker.acquireErr))
			Expect(locker.acquireCalls).To(Equal(1))
		})

		It("retries until the acquire succeeds", func(ctx SpecContext) {
			locker := &fakeLocker{acquireErr: errors.New("connection refused"), acquireFailCalls: 2}
			lockerWithRetry := newTestLockerWithRetry(locker, LockerWithRetryOptions{MaxAcquireAttempts: 3})

			acquired, _, err := lockerWithRetry.Acquire(ctx, "lock", lockgate.AcquireOptions{})

			Expect(err).NotTo(HaveOccurred())
			Expect(acquired).To(BeTrue())
			Expect(locker.acquireCalls).To(Equal(3))
		})

		DescribeTable("makes at most MaxAcquireAttempts attempts",
			func(ctx SpecContext, maxAcquireAttempts, expectedCalls int) {
				locker := &fakeLocker{acquireErr: errors.New("connection refused"), acquireFailCalls: 100}
				lockerWithRetry := newTestLockerWithRetry(locker, LockerWithRetryOptions{MaxAcquireAttempts: maxAcquireAttempts})

				_, _, err := lockerWithRetry.Acquire(ctx, "lock", lockgate.AcquireOptions{})

				Expect(err).To(MatchError("connection refused"))
				Expect(locker.acquireCalls).To(Equal(expectedCalls))
			},
			Entry("when the limit is set", 3, 3),
			Entry("when the limit is not set", 0, 1),
		)

		It("does not retry once a handle is returned, so that the caller can release it", func(ctx SpecContext) {
			locker := &fakeLocker{acquireErr: errors.New("callback failed after taking the lock"), acquireFailCalls: 100, acquiredWithErr: true}
			lockerWithRetry := newTestLockerWithRetry(locker, LockerWithRetryOptions{MaxAcquireAttempts: 3})

			acquired, _, err := lockerWithRetry.Acquire(ctx, "lock", lockgate.AcquireOptions{})

			Expect(err).To(MatchError(locker.acquireErr))
			Expect(acquired).To(BeTrue())
			Expect(locker.acquireCalls).To(Equal(1))
		})

		It("does not announce a retry when the context is done before it, naming the attempt's error", func(ctx SpecContext) {
			cancellableCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			locker := &fakeLocker{acquireErr: errors.New("connection refused"), acquireFailCalls: 100}
			var warnings []string
			lockerWithRetry := NewLockerWithRetry(locker, LockerWithRetryOptions{
				MaxAcquireAttempts: 3,
				CustomLogWarnFunc:  func(msg string) { warnings = append(warnings, msg) },
				CustomLogErrFunc:   func(string) {},
			})
			locker.onAcquire = cancel

			_, _, err := lockerWithRetry.Acquire(cancellableCtx, "lock", lockgate.AcquireOptions{})

			Expect(err).To(MatchError(context.Canceled))
			Expect(err).To(MatchError(locker.acquireErr))
			Expect(warnings).To(BeEmpty())
		})

		It("does not call the locker when the context is done", func(ctx SpecContext) {
			cancellableCtx, cancel := context.WithCancel(ctx)
			cancel()
			locker := &fakeLocker{acquireErr: errors.New("connection refused"), acquireFailCalls: 100}
			lockerWithRetry := newTestLockerWithRetry(locker, LockerWithRetryOptions{MaxAcquireAttempts: 3})

			_, _, err := lockerWithRetry.Acquire(cancellableCtx, "lock", lockgate.AcquireOptions{})

			Expect(err).To(MatchError(context.Canceled))
			Expect(locker.acquireCalls).To(BeZero())
		})
	})

	Describe("Release", func() {
		It("passes the context to the locker", func(ctx SpecContext) {
			locker := &fakeLocker{}
			lockerWithRetry := newTestLockerWithRetry(locker, LockerWithRetryOptions{})

			Expect(lockerWithRetry.Release(ctx, lockgate.LockHandle{})).To(Succeed())
			Expect(locker.releaseCtx).To(BeIdenticalTo(ctx))
		})

		DescribeTable("does not retry: a repeated release takes the share of another holder",
			func(ctx SpecContext, releaseErr error) {
				locker := &fakeLocker{releaseErr: releaseErr, releaseFailCalls: 100}
				lockerWithRetry := newTestLockerWithRetry(locker, LockerWithRetryOptions{MaxAcquireAttempts: 10})

				Expect(lockerWithRetry.Release(ctx, lockgate.LockHandle{})).To(MatchError(releaseErr))
				Expect(locker.releaseCalls).To(Equal(1))
			},
			Entry("when another process took the lock", errors.New("lock already leased")),
			Entry("when the lock record is gone", errors.New("no existing lock lease found")),
			Entry("when the error is wrapped", fmt.Errorf("release lock: %w", errors.New("lock already leased"))),
			Entry("on a store error", errors.New("connection refused")),
		)

		It("reaches the locker even when the context is done", func(ctx SpecContext) {
			cancellableCtx, cancel := context.WithCancel(ctx)
			cancel()
			locker := &fakeLocker{releaseErr: errors.New("connection refused"), releaseFailCalls: 100}
			lockerWithRetry := newTestLockerWithRetry(locker, LockerWithRetryOptions{})

			Expect(lockerWithRetry.Release(cancellableCtx, lockgate.LockHandle{})).To(MatchError("connection refused"))
			Expect(locker.releaseCtx).To(BeIdenticalTo(cancellableCtx))
			Expect(locker.releaseCalls).To(Equal(1))
		})
	})

	Describe("sleep", func() {
		It("returns as soon as the context is done", func() {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			Expect(realSleep(ctx, time.Hour)).To(MatchError(context.Canceled))
		})
	})
})
