package rpcclient

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-network-policy-agent/pkg/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type recorder struct {
	mu    sync.Mutex
	calls int
	waits []time.Duration
}

func (r *recorder) opts(errs []error, wait func(context.Context, time.Duration) error) retryOptions {
	o := defaultRetryOptions()
	o.fetch = func(context.Context, logger.Logger, string, time.Duration) (string, bool, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.calls++
		if r.calls <= len(errs) {
			return "", false, errs[r.calls-1]
		}
		return "standard", true, nil
	}
	if wait == nil {
		wait = func(_ context.Context, d time.Duration) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.waits = append(r.waits, d)
			return nil
		}
	}
	o.wait = wait
	return o
}

func TestGetNetworkPolicyConfigsWithRetry(t *testing.T) {
	t.Parallel()
	notReady := status.Error(codes.Unavailable, "ipamd not serving")
	full := []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 10 * time.Second}

	tests := []struct {
		name      string
		errs      []error
		wantCalls int
		wantWaits []time.Duration
		wantErr   bool
	}{
		{"succeeds first try", nil, 1, nil, false},
		{"succeeds after 3 not-ready errors", []error{notReady, notReady, notReady}, 4, full[:3], false},
		{"succeeds on the last retry", []error{notReady, notReady, notReady, notReady, notReady}, 6, full, false},
		{"gives up after 5 retries", []error{notReady, notReady, notReady, notReady, notReady, notReady}, 6, full, true},
		{"deadline exceeded is retried", []error{status.Error(codes.DeadlineExceeded, "late"), context.DeadlineExceeded}, 3, full[:2], false},
		{"invalid mode fails fast", []error{errors.New("Invalid Network Policy Mode")}, 1, nil, true},
		{"unimplemented fails fast", []error{status.Error(codes.Unimplemented, "old ipamd")}, 1, nil, true},
		{"invalid argument fails fast", []error{status.Error(codes.InvalidArgument, "bad")}, 1, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := &recorder{}
			mode, multiNIC, err := getNetworkPolicyConfigsWithRetry(context.Background(), testLog, "unix://ipamd.test", r.opts(tt.errs, nil))
			assert.Equal(t, tt.wantCalls, r.calls)
			assert.Equal(t, tt.wantWaits, r.waits)
			if tt.wantErr {
				require.Error(t, err)
				if len(tt.errs) > 0 {
					assert.ErrorIs(t, err, tt.errs[len(tt.errs)-1])
				}
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "standard", mode)
			assert.True(t, multiNIC)
		})
	}
}

func TestGetNetworkPolicyConfigsWithRetryStopsOnShutdown(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	o := defaultRetryOptions()
	o.fetch = func(context.Context, logger.Logger, string, time.Duration) (string, bool, error) {
		calls++
		cancel()
		return "", false, status.Error(codes.Unavailable, "ipamd not serving")
	}
	o.wait = func(context.Context, time.Duration) error { t.Error("must not wait after shutdown"); return nil }
	_, _, err := getNetworkPolicyConfigsWithRetry(ctx, testLog, "unix://ipamd.test", o)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 1, calls)
}

func TestGetNetworkPolicyConfigsWithRetryStopsDuringBackoff(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	o := defaultRetryOptions()
	o.initialBackoff = time.Hour
	o.fetch = func(context.Context, logger.Logger, string, time.Duration) (string, bool, error) {
		calls++
		time.AfterFunc(20*time.Millisecond, cancel)
		return "", false, status.Error(codes.Unavailable, "ipamd not serving")
	}
	start := time.Now()
	_, _, err := getNetworkPolicyConfigsWithRetry(ctx, testLog, "unix://ipamd.test", o)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 1, calls)
	assert.Less(t, time.Since(start), 5*time.Second)
}

var testLog = logger.New("info", "stdout", 1, 1)
