package rpcclient

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-network-policy-agent/pkg/logger"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestGetNetworkPolicyConfigsWithRetry(t *testing.T) {
	origFetch, origBackoff := fetchIpamdConfigs, ipamdRetryBackoff
	defer func() { fetchIpamdConfigs, ipamdRetryBackoff = origFetch, origBackoff }()
	ipamdRetryBackoff = time.Second
	log := logger.New("info", "stdout", 1, 1)

	notReady := status.Error(codes.Unavailable, "ipamd not serving")
	origWait := waitBeforeRetry
	defer func() { waitBeforeRetry = origWait }()
	var waits []time.Duration
	waitBeforeRetry = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}

	tests := []struct {
		name      string
		errs      []error
		wantCalls int
		wantWaits []time.Duration
		wantErr   bool
	}{
		{"succeeds first try", nil, 1, nil, false},
		{"succeeds after 3 not-ready errors", []error{notReady, notReady, notReady}, 4, []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second}, false},
		{"succeeds on the last retry", []error{notReady, notReady, notReady, notReady, notReady}, 6, []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 10 * time.Second}, false},
		{"gives up after 5 retries", []error{notReady, notReady, notReady, notReady, notReady, notReady}, 6, []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 10 * time.Second}, true},
		{"deadline exceeded is retried", []error{status.Error(codes.DeadlineExceeded, "late"), context.DeadlineExceeded}, 3, []time.Duration{1 * time.Second, 2 * time.Second}, false},
		{"invalid mode fails fast", []error{errors.New("Invalid Network Policy Mode")}, 1, nil, true},
		{"unimplemented fails fast", []error{status.Error(codes.Unimplemented, "old ipamd")}, 1, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			waits = nil
			fetchIpamdConfigs = func(context.Context, logger.Logger, string) (string, bool, error) {
				calls++
				if calls <= len(tt.errs) {
					return "", false, tt.errs[calls-1]
				}
				return "standard", true, nil
			}
			mode, multiNIC, err := GetNetworkPolicyConfigsWithRetry(context.Background(), log, "unix://ipamd.test")
			assert.Equal(t, tt.wantCalls, calls)
			assert.Equal(t, tt.wantWaits, waits)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, "standard", mode)
			assert.True(t, multiNIC)
		})
	}
}

func TestGetNetworkPolicyConfigsWithRetryStopsOnShutdown(t *testing.T) {
	origFetch, origBackoff := fetchIpamdConfigs, ipamdRetryBackoff
	defer func() { fetchIpamdConfigs, ipamdRetryBackoff = origFetch, origBackoff }()
	ipamdRetryBackoff = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	fetchIpamdConfigs = func(context.Context, logger.Logger, string) (string, bool, error) {
		calls++
		cancel()
		return "", false, status.Error(codes.Unavailable, "ipamd not serving")
	}
	_, _, err := GetNetworkPolicyConfigsWithRetry(ctx, logger.New("info", "stdout", 1, 1), "unix://ipamd.test")
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 1, calls)
}

func TestGetNetworkPolicyConfigsWithRetryStopsDuringBackoff(t *testing.T) {
	origFetch, origBackoff := fetchIpamdConfigs, ipamdRetryBackoff
	defer func() { fetchIpamdConfigs, ipamdRetryBackoff = origFetch, origBackoff }()
	ipamdRetryBackoff = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	fetchIpamdConfigs = func(context.Context, logger.Logger, string) (string, bool, error) {
		calls++
		time.AfterFunc(50*time.Millisecond, cancel)
		return "", false, status.Error(codes.Unavailable, "ipamd not serving")
	}
	start := time.Now()
	_, _, err := GetNetworkPolicyConfigsWithRetry(ctx, logger.New("info", "stdout", 1, 1), "unix://ipamd.test")
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 1, calls)
	assert.Less(t, time.Since(start), 5*time.Second)
}
