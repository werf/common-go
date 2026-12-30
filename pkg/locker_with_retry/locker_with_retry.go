package locker_with_retry

import (
	"context"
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

// LockerWithRetryOptions configures the retries. Without CustomLogWarnFunc and CustomLogErrFunc the
// messages go to the logger of the context of the call: a context without a logger in it makes
// logboek panic, so pass one, or the custom functions.
type LockerWithRetryOptions struct {
	MaxAcquireAttempts int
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

	var heldErr error
	err = executeWithRetry(ctx, locker.Options.MaxAcquireAttempts, func() error {
		acquired, handle, err = locker.Locker.Acquire(ctx, lockName, opts)
		if err != nil {
			locker.Options.logErr(ctx, fmt.Sprintf("ERROR: unable to acquire lock %s: %s\n", lockName, err))
		}
		// A handle returned with an error is held: it is not retried, and the error is returned with it.
		if acquired {
			heldErr = err
			return nil
		}

		return err
	}, locker.Options)
	if err == nil {
		err = heldErr
	}

	return
}

// Release is not retried: after any error but the error of ctx, lockgate has already given the
// lock up, and a repeated call takes the share of another holder of a shared lock. Once the error
// of ctx is returned, call Release again with a live context.
func (locker *LockerWithRetry) Release(ctx context.Context, lock lockgate.LockHandle) error {
	if err := locker.Locker.Release(ctx, lock); err != nil {
		locker.Options.logErr(ctx, fmt.Sprintf("ERROR: unable to release lock %s %s: %s\n", lock.UUID, lock.LockName, err))
		return err
	}

	return nil
}

// sleep is replaced in tests.
var sleep = func(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// executeWithRetry runs attempt until it succeeds, until it has been made maxAttempts times, or
// until ctx is done. The context is checked before a retry only. Once ctx is done, the returned
// error wraps the error of the last attempt and ctx.Err().
func executeWithRetry(ctx context.Context, maxAttempts int, attempt func() error, opts LockerWithRetryOptions) error {
	for n := 1; ; n++ {
		err := attempt()
		if err == nil || n >= maxAttempts {
			return err
		}

		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("stopped retrying after %d attempts, last error: %w: %w", n, err, ctxErr)
		}

		seconds := rand.Intn(10) // from 0 to 10 seconds
		opts.logWarn(ctx, fmt.Sprintf("Retrying in %d seconds (%d/%d) ...\n", seconds, n, maxAttempts))
		if sleepErr := sleep(ctx, time.Duration(seconds)*time.Second); sleepErr != nil {
			return fmt.Errorf("stopped retrying after %d attempts, last error: %w: %w", n, err, sleepErr)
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
