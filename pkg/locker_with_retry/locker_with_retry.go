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
	err = executeWithRetry(ctx, locker.Options.MaxAcquireAttempts, func() (error, bool) {
		var attemptErr error
		acquired, handle, attemptErr = locker.Locker.Acquire(ctx, lockName, opts)
		if attemptErr != nil {
			locker.Options.logErr(ctx, fmt.Sprintf("ERROR: unable to acquire lock %s: %s\n", lockName, attemptErr))
		}

		return attemptErr, true
	}, locker.Options)

	return
}

func (locker *LockerWithRetry) Release(ctx context.Context, lock lockgate.LockHandle) error {
	return executeWithRetry(ctx, locker.Options.MaxReleaseAttempts, func() (error, bool) {
		err := locker.Locker.Release(ctx, lock)
		if err != nil {
			locker.Options.logErr(ctx, fmt.Sprintf("ERROR: unable to release lock %s %s: %s\n", lock.UUID, lock.LockName, err))
		}

		// A lost lease cannot be released by any attempt.
		return err, !isLostLeaseErr(err)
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
// been made maxAttempts times, or until ctx is done. It returns the error of the last attempt, or
// an error wrapping ctx.Err() when ctx is done before the next attempt.
func executeWithRetry(ctx context.Context, maxAttempts int, attempt func() (err error, retry bool), opts LockerWithRetryOptions) error {
	for n := 1; ; n++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("stopped retrying: %w", err)
		}

		err, retry := attempt()
		if err == nil || !retry || n >= maxAttempts {
			return err
		}

		seconds := rand.Intn(10) // from 0 to 10 seconds
		opts.logWarn(ctx, fmt.Sprintf("Retrying in %d seconds (%d/%d) ...\n", seconds, n, maxAttempts))
		if err := sleep(ctx, time.Duration(seconds)*time.Second); err != nil {
			return fmt.Errorf("stopped retrying: %w", err)
		}
	}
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
