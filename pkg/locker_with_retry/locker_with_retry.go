package locker_with_retry

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"time"

	"github.com/werf/lockgate"
	"github.com/werf/logboek"
)

type LockerWithRetry struct {
	Locker  lockgate.Locker
	Options LockerWithRetryOptions
}

type LockerWithRetryOptions struct {
	MaxAcquireAttempts int
	MaxReleaseAttempts int
	CustomLogWarnFunc  func(msg string)
	CustomLogErrFunc   func(msg string)
}

func NewLockerWithRetry(locker lockgate.Locker, opts LockerWithRetryOptions) *LockerWithRetry {
	return &LockerWithRetry{Locker: locker, Options: opts}
}

func (locker *LockerWithRetry) Acquire(ctx context.Context, lockName string, opts lockgate.AcquireOptions) (acquired bool, handle lockgate.LockHandle, err error) {
	// An acquire the caller no longer waits for must not leave a lock behind.
	if err := ctx.Err(); err != nil {
		return false, lockgate.LockHandle{}, fmt.Errorf("acquire lock %s: %w", lockName, err)
	}

	err = executeWithRetry(ctx, locker.Options.MaxAcquireAttempts, func() (retry bool, err error) {
		var attemptErr error
		acquired, handle, attemptErr = locker.Locker.Acquire(ctx, lockName, opts)
		if attemptErr != nil {
			locker.Options.logErr(ctx, fmt.Sprintf("ERROR: unable to acquire lock %s: %s\n", lockName, attemptErr))
		}

		return true, attemptErr
	}, locker.Options)

	return
}

func (locker *LockerWithRetry) Release(ctx context.Context, lock lockgate.LockHandle) error {
	return executeWithRetry(ctx, locker.Options.MaxReleaseAttempts, func() (retry bool, err error) {
		err = locker.Locker.Release(ctx, lock)
		if err != nil {
			locker.Options.logErr(ctx, fmt.Sprintf("ERROR: unable to release lock %s %s: %s\n", lock.UUID, lock.LockName, err))
		}

		// A lost lease cannot be released by any attempt.
		return !isLostLeaseErr(err), err
	}, locker.Options)
}

// isLostLeaseErr matches the errors of the lockgate distributed locker for a lease that another
// process took or released, also when the locker wraps them (nelm does). Lockgate matches them by
// text too, as they cross its HTTP API as text; importing its distributed_locker package would pull
// the Kubernetes client into this module.
func isLostLeaseErr(err error) bool {
	for ; err != nil; err = errors.Unwrap(err) {
		if msg := err.Error(); msg == "lock already leased" || msg == "no existing lock lease found" {
			return true
		}
	}

	return false
}

// sleep is replaced in tests.
var sleep = sleepWithContext

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// executeWithRetry runs attempt until it succeeds, until it asks not to be retried, until it has
// been made maxAttempts times, or until ctx is done. The context is checked before a retry only: a
// release must reach the locker even under a done context, as lockgate stops the lease renewals
// there. It returns the error of the last attempt, or an error naming it and wrapping ctx.Err()
// once ctx is done.
func executeWithRetry(ctx context.Context, maxAttempts int, attempt func() (retry bool, err error), opts LockerWithRetryOptions) error {
	for n := 1; ; n++ {
		retry, attemptErr := attempt()
		if attemptErr == nil || !retry || n >= maxAttempts {
			return attemptErr
		}

		if ctxErr := ctx.Err(); ctxErr != nil {
			return stoppedRetryingErr(n, attemptErr, ctxErr)
		}

		seconds := rand.Intn(10) // from 0 to 10 seconds
		opts.logWarn(ctx, fmt.Sprintf("Retrying in %d seconds (%d/%d) ...\n", seconds, n, maxAttempts))
		if err := sleep(ctx, time.Duration(seconds)*time.Second); err != nil {
			return stoppedRetryingErr(n, attemptErr, err)
		}
	}
}

func stoppedRetryingErr(attempts int, attemptErr, ctxErr error) error {
	return fmt.Errorf("stopped retrying after %d attempts, last error: %s: %w", attempts, attemptErr, ctxErr)
}

func (opts LockerWithRetryOptions) logWarn(ctx context.Context, msg string) {
	if opts.CustomLogWarnFunc != nil {
		opts.CustomLogWarnFunc(msg)
	} else {
		logboek.Context(ctx).Warn().LogF(msg)
	}
}

func (opts LockerWithRetryOptions) logErr(ctx context.Context, msg string) {
	if opts.CustomLogErrFunc != nil {
		opts.CustomLogErrFunc(msg)
	} else {
		logboek.Context(ctx).Error().LogF(msg)
	}
}
