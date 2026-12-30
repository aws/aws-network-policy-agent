package rpcclient

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	cnirpc "github.com/aws/amazon-vpc-cni-k8s/rpc"
	"github.com/aws/aws-network-policy-agent/pkg/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

type fakeIpamd struct {
	cnirpc.UnimplementedConfigServerBackendServer
	mode  string
	calls atomic.Int32
}

func (f *fakeIpamd) GetNetworkPolicyConfigs(context.Context, *emptypb.Empty) (*cnirpc.NetworkPolicyAgentConfigReply, error) {
	f.calls.Add(1)
	return &cnirpc.NetworkPolicyAgentConfigReply{NetworkPolicyMode: f.mode, MultiNICEnabled: true}, nil
}

type unimplementedIpamd struct {
	cnirpc.UnimplementedConfigServerBackendServer
	calls atomic.Int32
}

func serveAt(t *testing.T, sock string, srv cnirpc.ConfigServerBackendServer) {
	lis, err := net.Listen("unix", sock)
	require.NoError(t, err)
	s := grpc.NewServer()
	cnirpc.RegisterConfigServerBackendServer(s, srv)
	go s.Serve(lis)
	t.Cleanup(s.Stop)
}

func useSocket(t *testing.T) string {
	dir, err := os.MkdirTemp("/tmp", "ipd")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "ipamd.sock")
}

func fastOpts() retryOptions {
	o := defaultRetryOptions()
	o.initialBackoff = 20 * time.Millisecond
	o.maxBackoff = 100 * time.Millisecond
	o.attemptTimeout = 300 * time.Millisecond
	return o
}

func TestRealGrpcIpamdStartsLate(t *testing.T) {
	t.Parallel()
	sock := useSocket(t)
	f := &fakeIpamd{mode: "standard"}
	time.AfterFunc(500*time.Millisecond, func() { serveAt(t, sock, f) })
	mode, multi, err := getNetworkPolicyConfigsWithRetry(context.Background(), testLog, "unix://"+sock, fastOpts())
	require.NoError(t, err)
	assert.Equal(t, "standard", mode)
	assert.True(t, multi)
	assert.Equal(t, int32(1), f.calls.Load())
}

func TestRealGrpcInvalidModeFailsFast(t *testing.T) {
	t.Parallel()
	sock := useSocket(t)
	f := &fakeIpamd{mode: "bogus"}
	serveAt(t, sock, f)
	_, _, err := getNetworkPolicyConfigsWithRetry(context.Background(), testLog, "unix://"+sock, fastOpts())
	require.Error(t, err)
	assert.Equal(t, int32(1), f.calls.Load())
}

func TestRealGrpcUnimplementedFailsFast(t *testing.T) {
	t.Parallel()
	sock := useSocket(t)
	srv := &unimplementedIpamd{}
	serveAt(t, sock, srv)
	o := fastOpts()
	fetches := 0
	inner := o.fetch
	o.fetch = func(ctx context.Context, log logger.Logger, a string, d time.Duration) (string, bool, error) {
		fetches++
		return inner(ctx, log, a, d)
	}
	_, _, err := getNetworkPolicyConfigsWithRetry(context.Background(), testLog, "unix://"+sock, o)
	require.Error(t, err)
	assert.Equal(t, 1, fetches)
}

func TestRealGrpcFirstAttemptTimesOutThenSucceeds(t *testing.T) {
	t.Parallel()
	sock := useSocket(t)
	f := &fakeIpamd{mode: "strict"}
	o := fastOpts()
	var attemptErrs []error
	inner := o.fetch
	o.fetch = func(ctx context.Context, log logger.Logger, a string, d time.Duration) (string, bool, error) {
		m, n, err := inner(ctx, log, a, d)
		attemptErrs = append(attemptErrs, err)
		return m, n, err
	}
	time.AfterFunc(2*o.attemptTimeout, func() { serveAt(t, sock, f) })
	mode, _, err := getNetworkPolicyConfigsWithRetry(context.Background(), testLog, "unix://"+sock, o)
	require.NoError(t, err)
	assert.Equal(t, "strict", mode)
	require.GreaterOrEqual(t, len(attemptErrs), 2)
	assert.True(t, isIpamdNotReady(attemptErrs[0]))
	assert.Equal(t, codes.DeadlineExceeded, status.Code(attemptErrs[0]), "first attempt must time out, not fail fast")
}
