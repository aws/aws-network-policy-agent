package main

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
	orig := LOCAL_IPAMD_ADDRESS
	t.Cleanup(func() { LOCAL_IPAMD_ADDRESS = orig })
	dir, err := os.MkdirTemp("/tmp", "ipd")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "ipamd.sock")
	LOCAL_IPAMD_ADDRESS = "unix://" + sock
	return sock
}

func TestRealGrpcIpamdStartsLate(t *testing.T) {
	sock := useSocket(t)
	f := &fakeIpamd{mode: "standard"}
	time.AfterFunc(3*time.Second, func() { serveAt(t, sock, f) })
	start := time.Now()
	mode, multi, err := getNetworkPolicyConfigsWithRetry(context.Background(), logger.New("info", "stdout", 1, 1))
	require.NoError(t, err)
	assert.Equal(t, "standard", mode)
	assert.True(t, multi)
	assert.Less(t, time.Since(start), 10*time.Second)
	assert.Equal(t, int32(1), f.calls.Load())
}

func TestRealGrpcInvalidModeFailsFast(t *testing.T) {
	sock := useSocket(t)
	f := &fakeIpamd{mode: "bogus"}
	serveAt(t, sock, f)
	start := time.Now()
	_, _, err := getNetworkPolicyConfigsWithRetry(context.Background(), logger.New("info", "stdout", 1, 1))
	require.Error(t, err)
	assert.Equal(t, int32(1), f.calls.Load())
	assert.Less(t, time.Since(start), 3*time.Second)
}

func TestRealGrpcUnimplementedFailsFast(t *testing.T) {
	sock := useSocket(t)
	serveAt(t, sock, &unimplementedIpamd{})
	start := time.Now()
	_, _, err := getNetworkPolicyConfigsWithRetry(context.Background(), logger.New("info", "stdout", 1, 1))
	require.Error(t, err)
	assert.Less(t, time.Since(start), 3*time.Second)
}

func TestRealGrpcFirstAttemptTimesOutThenSucceeds(t *testing.T) {
	if testing.Short() {
		t.Skip("takes about 35 seconds")
	}
	sock := useSocket(t)
	f := &fakeIpamd{mode: "strict"}
	time.AfterFunc(33*time.Second, func() { serveAt(t, sock, f) })
	start := time.Now()
	mode, _, err := getNetworkPolicyConfigsWithRetry(context.Background(), logger.New("info", "stdout", 1, 1))
	require.NoError(t, err)
	assert.Equal(t, "strict", mode)
	assert.Greater(t, time.Since(start), 30*time.Second)
	assert.Less(t, time.Since(start), 40*time.Second)
}
