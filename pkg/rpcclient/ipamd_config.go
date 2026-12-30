// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License"). You may
// not use this file except in compliance with the License. A copy of the
// License is located at
//
//     http://aws.amazon.com/apache2.0/
//
// or in the "license" file accompanying this file. This file is distributed
// on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
// express or implied. See the License for the specific language governing
// permissions and limitations under the License.

package rpcclient

import (
	"context"
	"errors"
	"fmt"
	"time"

	cnirpc "github.com/aws/amazon-vpc-cni-k8s/rpc"
	"github.com/aws/aws-network-policy-agent/pkg/logger"
	"github.com/aws/aws-network-policy-agent/pkg/utils"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

const (
	ipamdConfigMaxRetries   = 5
	ipamdRetryInitialWait   = time.Second
	ipamdRetryMaxBackoff    = 10 * time.Second
	ipamdConfigAttemptLimit = 30 * time.Second
)

type fetchFunc func(ctx context.Context, log logger.Logger, address string, timeout time.Duration) (string, bool, error)

type retryOptions struct {
	fetch          fetchFunc
	wait           func(ctx context.Context, d time.Duration) error
	maxRetries     int
	initialBackoff time.Duration
	maxBackoff     time.Duration
	attemptTimeout time.Duration
}

func defaultRetryOptions() retryOptions {
	return retryOptions{
		fetch:          getNetworkPolicyConfigsFromIpamd,
		wait:           sleepWithContext,
		maxRetries:     ipamdConfigMaxRetries,
		initialBackoff: ipamdRetryInitialWait,
		maxBackoff:     ipamdRetryMaxBackoff,
		attemptTimeout: ipamdConfigAttemptLimit,
	}
}

func GetNetworkPolicyConfigsWithRetry(ctx context.Context, log logger.Logger, address string) (string, bool, error) {
	return getNetworkPolicyConfigsWithRetry(ctx, log, address, defaultRetryOptions())
}

func getNetworkPolicyConfigsWithRetry(ctx context.Context, log logger.Logger, address string, opts retryOptions) (string, bool, error) {
	backoff := opts.initialBackoff
	for attempt := 0; ; attempt++ {
		npMode, isMultiNICEnabled, err := opts.fetch(ctx, log, address, opts.attemptTimeout)
		if err == nil {
			return npMode, isMultiNICEnabled, nil
		}
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		if !isIpamdNotReady(err) || attempt == opts.maxRetries {
			return "", false, fmt.Errorf("get network policy configs from ipamd at %s: %w", address, err)
		}
		log.Warnf("ipamd is not ready (attempt %d of %d): %v. Retrying in %s", attempt+1, opts.maxRetries+1, err, backoff)
		if err := opts.wait(ctx, backoff); err != nil {
			return "", false, err
		}
		backoff = min(backoff*2, opts.maxBackoff)
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func isIpamdNotReady(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	code := status.Code(err)
	return code == codes.Unavailable || code == codes.DeadlineExceeded
}

func getNetworkPolicyConfigsFromIpamd(ctx context.Context, log logger.Logger, address string, timeout time.Duration) (string, bool, error) {
	log.Infof("Trying to establish GRPC connection to ipamd at %s", address)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	grpcConn, err := New().Dial(ctx, address, GetDefaultServiceRetryConfig(), GetInsecureConnectionType(), GetFastReconnectParams())
	if err != nil {
		log.Errorf("Failed to connect to ipamd at %s: %v", address, err)
		return "", false, err
	}
	defer grpcConn.Close()

	ipamd := cnirpc.NewConfigServerBackendClient(grpcConn)
	resp, err := ipamd.GetNetworkPolicyConfigs(ctx, &emptypb.Empty{})
	if err != nil {
		log.Errorf("Failed to get network policy configs %v", err)
		return "", false, err
	}
	log.Infof("Connected to ipamd at %s. NetworkPolicyMode: %s MultiNICEnabled: %v", address, resp.NetworkPolicyMode, resp.MultiNICEnabled)
	if !utils.IsValidNetworkPolicyEnforcingMode(resp.NetworkPolicyMode) {
		err = errors.New("Invalid Network Policy Mode")
		log.Errorf("Invalid Network Policy Mode from ipamd %s error: %v", resp.NetworkPolicyMode, err)
		return "", false, err
	}
	return resp.NetworkPolicyMode, resp.MultiNICEnabled, nil
}
