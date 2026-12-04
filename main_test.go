package main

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
	ipamdRetryBackoff = time.Millisecond
	log := logger.New("info", "stdout", 1, 1)

	notReady := status.Error(codes.Unavailable, "ipamd not serving")
	tests := []struct {
		name      string
		errs      []error
		wantCalls int
		wantErr   bool
	}{
		{"succeeds first try", nil, 1, false},
		{"succeeds after 3 not-ready errors", []error{notReady, notReady, notReady}, 4, false},
		{"succeeds on the last retry", []error{notReady, notReady, notReady, notReady, notReady}, 6, false},
		{"gives up after 5 retries", []error{notReady, notReady, notReady, notReady, notReady, notReady}, 6, true},
		{"deadline exceeded is retried", []error{status.Error(codes.DeadlineExceeded, "late"), context.DeadlineExceeded}, 3, false},
		{"invalid mode fails fast", []error{errors.New("Invalid Network Policy Mode")}, 1, true},
		{"unimplemented fails fast", []error{status.Error(codes.Unimplemented, "old ipamd")}, 1, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			fetchIpamdConfigs = func(context.Context, logger.Logger) (string, bool, error) {
				calls++
				if calls <= len(tt.errs) {
					return "", false, tt.errs[calls-1]
				}
				return "standard", true, nil
			}
			mode, multiNIC, err := getNetworkPolicyConfigsWithRetry(context.Background(), log)
			assert.Equal(t, tt.wantCalls, calls)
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
	fetchIpamdConfigs = func(context.Context, logger.Logger) (string, bool, error) {
		calls++
		cancel()
		return "", false, status.Error(codes.Unavailable, "ipamd not serving")
	}
	_, _, err := getNetworkPolicyConfigsWithRetry(ctx, logger.New("info", "stdout", 1, 1))
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 1, calls)
}
