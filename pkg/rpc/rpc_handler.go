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

package rpc

import (
	"context"
	"net"
	"os"

	"github.com/aws/aws-network-policy-agent/controllers"
	"github.com/aws/aws-network-policy-agent/pkg/ebpf"
	fwrp "github.com/aws/aws-network-policy-agent/pkg/fwruleprocessor"
	"github.com/aws/aws-network-policy-agent/pkg/logger"
	"github.com/aws/aws-network-policy-agent/pkg/utils"

	"github.com/aws/amazon-vpc-cni-k8s/rpc"
	"github.com/pkg/errors"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"
	"k8s.io/apimachinery/pkg/types"
)

func log() logger.Logger {
	return logger.Get()
}

// seedPodState leaves a pod whose rules could not be derived with the given per-direction
// states rather than with no pod_state entry at all, which the dataplane treats as a drop.
// After a failed ADD the CNI plugin returns an error and kubelet sends a DEL, which removes
// the programs unless another pod shares the identifier, so the retry usually programs from
// scratch. The seed covers the window before that DEL, and the shared-identifier case where
// a second pod lands in it, sees the programs already loaded and skips programming: without
// an entry both would drop every packet until the reconciler converges. Callers pass the
// best states they know: POLICIES_APPLIED when the namespaced derive failed, since the cache
// says policies select the pod and an empty map under POLICIES_APPLIED fails closed, or the
// already-derived namespace states when only the cluster-policy step failed, so a failure
// there cannot widen enforcement of rules that are already in the maps. Returns cause,
// joined with any seed error.
func seedPodState(bpfClient ebpf.BpfClient, podIdentifier string, ingressState, egressState int, cause error) error {
	if err := ebpf.WritePodState(bpfClient, podIdentifier, ebpf.POD_STATE_MAP_KEY, ingressState, egressState); err != nil {
		return errors.Wrapf(cause, "seeding pod_state also failed: %v", err)
	}
	if err := bpfClient.UpdatePodStateEbpfMaps(podIdentifier, ebpf.CLUSTER_POLICY_POD_STATE_MAP_KEY, ebpf.DEFAULT_ALLOW, true, true); err != nil {
		return errors.Wrapf(cause, "seeding default cluster-policy pod_state also failed: %v", err)
	}
	return cause
}

const (
	grpcHealthServiceName = "grpc.health.v1.np-agent"
)

// server controls RPC service responses.
type server struct {
	policyReconciler        *controllers.PolicyEndpointsReconciler
	clusterPolicyReconciler *controllers.ClusterPolicyEndpointsReconciler
	rpc.UnimplementedNPBackendServer
}

// NewNPBackendServer returns the service the CNI plugin calls on pod add and delete.
func NewNPBackendServer(policyReconciler *controllers.PolicyEndpointsReconciler,
	clusterPolicyReconciler *controllers.ClusterPolicyEndpointsReconciler) rpc.NPBackendServer {
	return &server{policyReconciler: policyReconciler, clusterPolicyReconciler: clusterPolicyReconciler}
}

// EnforceNpToPod processes CNI Enforce NP network request
func (s *server) EnforceNpToPod(ctx context.Context, in *rpc.EnforceNpRequest) (*rpc.EnforceNpReply, error) {
	// If NPA is disabled, controllers are nil. The gRPC server still runs to serve CNI requests,
	// so return success without enforcing any policy.
	var err error
	peReconcilerReady := s.policyReconciler != nil && s.policyReconciler.GeteBPFClient() != nil
	cpeReconcilerReady := s.clusterPolicyReconciler != nil && s.clusterPolicyReconciler.GeteBPFClient() != nil

	if !peReconcilerReady && !cpeReconcilerReady {
		log().Debug("Network policy is disabled, returning success")
		response := rpc.EnforceNpReply{
			Success: true,
		}
		return &response, nil
	}

	if peReconcilerReady != cpeReconcilerReady {
		err = errors.New("One of the policy reconcilers is not ready")
		log().Errorf("One of the policy reconcilers is not ready, policyReconcilerReady: %t, clusterPolicyReconcilerReady: %t", peReconcilerReady, cpeReconcilerReady)
		response := rpc.EnforceNpReply{
			Success: false,
		}
		return &response, err
	}

	log().Infof("Received Enforce Network Policy Request for Pod: %s Namespace: %s Mode: %s", in.K8S_POD_NAME, in.K8S_POD_NAMESPACE, in.NETWORK_POLICY_MODE)

	if !utils.IsValidNetworkPolicyEnforcingMode(in.NETWORK_POLICY_MODE) {
		err = errors.New("Invalid Network Policy Mode")
		log().Errorf("Network Policy Mode validation failed: %s, error: %v", in.NETWORK_POLICY_MODE, err)
		return nil, err
	}

	podIdentifier := utils.GetPodIdentifier(in.K8S_POD_NAME, in.K8S_POD_NAMESPACE)
	// podConfirmedLive=true: a CNI ADD is proof the pod exists.
	isFirstPodInPodIdentifier, err := s.policyReconciler.GeteBPFClient().AttacheBPFProbes(types.NamespacedName{Name: in.K8S_POD_NAME, Namespace: in.K8S_POD_NAMESPACE},
		podIdentifier, int(in.InterfaceCount), true)
	if err != nil {
		log().Errorf("Attaching eBPF probe failed for pod: %s namespace: %s, error: %v", in.K8S_POD_NAME, in.K8S_POD_NAMESPACE, err)
		return nil, err
	}
	// A pass that ran while this ADD derived its rules is overwritten by them, so queue a pass
	// that runs after the ADD, on every return path.
	if isFirstPodInPodIdentifier {
		defer s.policyReconciler.QueueProgramming(podIdentifier)
		defer s.clusterPolicyReconciler.QueueProgramming(podIdentifier)
	}
	var ingressPodState, egressPodState int

	defaultPodState := ebpf.DEFAULT_ALLOW
	if utils.IsStrictMode(in.NETWORK_POLICY_MODE) {
		defaultPodState = ebpf.DEFAULT_DENY
	}
	ingressPodState = defaultPodState
	egressPodState = defaultPodState

	// We attempt to program eBPF firewall map entries for this pod, if the local agent is aware of the policies
	// configured against it. For example, if this is a new replica of an existing pod/deployment then the local
	// node agent will have the policy information available to it. If not, we will leave the pod in default allow
	// or default deny state based on NP mode until the Network Policy controller reconciles existing policies
	// against this pod.

	// Check if there are active policies against the new pod and if there are other pods on the local node that share
	// the eBPF firewall maps with the newly launched pod, if already present we can skip the map update and return
	policiesAvailableInLocalCache := s.policyReconciler.ArePoliciesAvailableInLocalCache(podIdentifier)
	clusterPolicyAvailableInLocalCache := s.clusterPolicyReconciler.ArePoliciesAvailableInLocalCache(podIdentifier)

	if (policiesAvailableInLocalCache || clusterPolicyAvailableInLocalCache) && isFirstPodInPodIdentifier {
		// If we're here, then the local agent knows the list of active policies that apply to this pod and
		// this is the first pod of it's type to land on the local node/cluster
		log().Info("Active policies present against this pod and this is a new Pod to the local node, configuring firewall rules....")

		bpfClient := s.policyReconciler.GeteBPFClient()

		if policiesAvailableInLocalCache {
			var ingressRules, egressRules []fwrp.EbpfFirewallRules
			ingressRules, egressRules, ingressPodState, egressPodState, err =
				s.policyReconciler.DeriveFireWallRulesPerPodIdentifier(podIdentifier, in.K8S_POD_NAMESPACE)
			if err != nil {
				log().Errorf("Deriving firewall rules failed for podIdentifier: %s, error: %v", podIdentifier, err)
				// The cache says policies select this pod, so fail closed: POLICIES_APPLIED over
				// the empty maps denies every flow until the reconciler writes the real rules.
				// The mode default would allow everything in standard mode.
				return nil, seedPodState(bpfClient, podIdentifier, ebpf.POLICIES_APPLIED, ebpf.POLICIES_APPLIED, err)
			}
			err = bpfClient.UpdateEbpfMaps(podIdentifier, ingressRules, egressRules)
			if err != nil {
				log().Errorf("Network Policy map update(s) failed for podIdentifier: %s, error: %v", podIdentifier, err)
				return nil, err
			}
		}

		clusterIngressPodState := ebpf.DEFAULT_ALLOW
		clusterEgressPodState := ebpf.DEFAULT_ALLOW
		if clusterPolicyAvailableInLocalCache {
			clusterIngressRules, clusterEgressRules, err :=
				s.clusterPolicyReconciler.DeriveClusterPolicyFireWallRulesPerPodIdentifier(ctx, podIdentifier)
			if err != nil {
				log().Errorf("Deriving cluster policy firewall rules failed for podIdentifier: %s, error: %v", podIdentifier, err)
				// The namespace rules (if any) are already in the maps, so keep the states derived
				// for them instead of the mode default.
				return nil, seedPodState(bpfClient, podIdentifier, ingressPodState, egressPodState, err)
			}
			err = s.clusterPolicyReconciler.GeteBPFClient().UpdateClusterPolicyEbpfMaps(podIdentifier, clusterIngressRules, clusterEgressRules)
			if err != nil {
				log().Errorf("Cluster Policy map update(s) failed for podIdentifier: %s, error: %v", podIdentifier, err)
				return nil, err
			}
			if len(clusterIngressRules) > 0 {
				clusterIngressPodState = ebpf.POLICIES_APPLIED
			}
			if len(clusterEgressRules) > 0 {
				clusterEgressPodState = ebpf.POLICIES_APPLIED
			}
		}

		if err = ebpf.WritePodState(bpfClient, podIdentifier, ebpf.POD_STATE_MAP_KEY, ingressPodState, egressPodState); err != nil {
			log().Errorf("Pod state map update failed for podIdentifier: %s, error: %v", podIdentifier, err)
			return nil, err
		}
		if err = ebpf.WritePodState(bpfClient, podIdentifier, ebpf.CLUSTER_POLICY_POD_STATE_MAP_KEY, clusterIngressPodState, clusterEgressPodState); err != nil {
			log().Errorf("Cluster policy pod state map update failed for podIdentifier: %s, error: %v", podIdentifier, err)
			return nil, err
		}

	} else {
		// If no active policies present against this pod identifier, set pod_state to default_allow or default_deny
		if !(policiesAvailableInLocalCache || clusterPolicyAvailableInLocalCache) {

			log().Debugf("No active policies present for podIdentifier: %s", podIdentifier)
			log().Infof("Updating pod_state map to default allow/default deny for podIdentifier: %s for network policy state, value: %d", podIdentifier, defaultPodState)
			err = s.policyReconciler.GeteBPFClient().UpdatePodStateEbpfMaps(podIdentifier, ebpf.POD_STATE_MAP_KEY, defaultPodState, true, true)
			if err != nil {
				log().Errorf("Pod state map update failed for podIdentifier: %s, while updating network policy state, error: %v", podIdentifier, err)
				return nil, err
			}

			log().Infof("Updating pod_state map to default allow for podIdentifier: %s, for cluster network policy state, value: %d", podIdentifier, ebpf.DEFAULT_ALLOW)
			// No concept of default deny for cluster policies. Either we have a rule that allows or denies traffic
			err = s.clusterPolicyReconciler.GeteBPFClient().UpdatePodStateEbpfMaps(podIdentifier, ebpf.CLUSTER_POLICY_POD_STATE_MAP_KEY, ebpf.DEFAULT_ALLOW, true, true)
			if err != nil {
				log().Errorf("Pod state map update failed for podIdentifier: %s while updating cluster network policy state, error: %v", podIdentifier, err)
				return nil, err
			}

		} else {
			log().Info("Pod shares the eBPF firewall maps with other local pods. No Map update required..")
		}
	}

	resp := rpc.EnforceNpReply{
		Success: err == nil,
	}
	return &resp, nil
}

// DeletePodNp processes CNI Delete Pod NP network request
func (s *server) DeletePodNp(ctx context.Context, in *rpc.DeleteNpRequest) (*rpc.DeleteNpReply, error) {
	// We don't need CPE reconciler check here, since we only need one client during the deletion flow to delete the relevant BPF probes and map entries from bpfclient
	if s.policyReconciler == nil || s.policyReconciler.GeteBPFClient() == nil {
		log().Debug("Network policy is disabled, returning success")
		success := rpc.DeleteNpReply{
			Success: true,
		}
		return &success, nil
	}

	log().Infof("Received Delete Network Policy Request for Pod: %s Namespace: %s", in.K8S_POD_NAME, in.K8S_POD_NAMESPACE)
	podIdentifier := utils.GetPodIdentifier(in.K8S_POD_NAME, in.K8S_POD_NAMESPACE)
	pod := types.NamespacedName{Name: in.K8S_POD_NAME, Namespace: in.K8S_POD_NAMESPACE}

	err := s.policyReconciler.GeteBPFClient().DeleteBPFProbes(pod, podIdentifier)
	if err != nil {
		log().Errorf("Failed to delete BPF probes for pod: %s namespace: %s, error: %v", in.K8S_POD_NAME, in.K8S_POD_NAMESPACE, err)
		return &rpc.DeleteNpReply{Success: false}, err
	}

	resp := rpc.DeleteNpReply{
		Success: true,
	}
	return &resp, nil
}

// RunRPCHandler handles request from gRPC
func RunRPCHandler(policyReconciler *controllers.PolicyEndpointsReconciler, clusterPolicyReconciler *controllers.ClusterPolicyEndpointsReconciler, npaSocketPath string) (<-chan error, error) {
	log().Infof("Serving RPC Handler on Unix socket: %s", npaSocketPath)

	if _, err := os.Stat(npaSocketPath); err == nil {
		log().Infof("Removing stale socket file: %s", npaSocketPath)
		err = os.Remove(npaSocketPath)
		if err != nil {
			log().Warnf("got error in removing socket file %v", err)
		}
	}

	listener, err := net.Listen("unix", npaSocketPath)
	if err != nil {
		log().Errorf("Failed to listen on unix socket: %v", err)
		return nil, errors.Wrap(err, "network policy agent: failed to listen on unix socket")
	}
	grpcServer := grpc.NewServer()
	rpc.RegisterNPBackendServer(grpcServer, NewNPBackendServer(policyReconciler, clusterPolicyReconciler))
	healthServer := health.NewServer()
	// No need to ever change this to HealthCheckResponse_NOT_SERVING since it's a local service only
	healthServer.SetServingStatus(grpcHealthServiceName, healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(grpcServer, healthServer)

	// Register reflection service on gRPC server.
	reflection.Register(grpcServer)
	errCh := make(chan error, 1)
	go func() {
		if err := grpcServer.Serve(listener); err != nil {
			errCh <- errors.Wrap(err, "network policy agent: grpc serve failed")
		}
		close(errCh)
	}()
	log().Info("Done with RPC Handler initialization")
	return errCh, nil
}
