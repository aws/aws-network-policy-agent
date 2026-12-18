#!/bin/bash

# The script runs Network Policy Cyclonus tests on a existing cluster
# Parameters:
# CLUSTER_NAME: name of the cluster
# KUBECONFIG: Set the variable to the cluster kubeconfig file path
# REGION: defaults to us-west-2
# IP_FAMILY: defaults to IPv4
# ENABLE_STRICT_MODE: Optional, defaults to true. Runs the strict-mode suite (mutates aws-node to strict enforcement, so it runs last)
# RUN_EBPF_TESTS: Optional, defaults to true. Runs the eBPF conntrack security suite (auto-skips on IPv6)
# RUN_CLUSTER_NETWORK_POLICY_TESTS: Optional, defaults to true. Runs the ClusterNetworkPolicy suite (requires the CNP CRD + CNP-capable controller on the cluster)
# RUN_RESTART_TESTS: Optional, defaults to true. Runs the agent restart suite (needs AL2023 or newer nodes since it runs aws-eks-na-cli on the host)
# RUN_AGENT_FLAGS_TESTS: Optional, defaults to true. Runs the agentflags suite (changes the agent's args on aws-node and restores them, so it runs after the suites above and before strict)
# RUN_UPGRADE_TESTS: Optional, defaults to true. Runs the agent upgrade suite, which moves the agent from the vpc-cni addon's image to the image on aws-node and back (about seven rollouts, 45m timeout) and restores the image when it finishes, so it runs after the suites above and before strict
# UPGRADE_FROM_IMAGE: Optional. The agent image to upgrade from. Defaults to the one eks-test-cluster.sh install recorded from the addon; the suite fails if there is neither
# ADDON_VERSION: Optional, defaults to the latest version
# ENDPOINT: Optional
# DEPLOY_NETWORK_POLICY_CONTROLLER_ON_DATAPLANE: false
#   Replaces the control-plane network policy controller with one running on the dataplane,
#   which is the only way to configure it. Needed to exercise policies split across several
#   PolicyEndpoint / ClusterPolicyEndpoint objects.
# NP_CONTROLLER_ENDPOINT_CHUNK_SIZE: Optional, defaults to 2 when the above is true.
#   The controller packs at most this many pods, ingress rules or egress rules into one
#   endpoint object. Its own default is 200, so at test scale nothing ever slices.
# NP_CONTROLLER_IMAGE / NP_CONTROLLER_TAG: Optional, controller image for the above.
#   Default is the controller chart's pinned image.
# AWS_EKS_NODEAGENT: Optional
# AWS_CNI_IMAGE: Optional
# AWS_CNI_IMAGE_INIT: Optional

set -euoE pipefail
DIR=$(cd "$(dirname "$0")"; pwd)
GINKGO_TEST_BUILD_DIR="$DIR/../test/build"

source "${DIR}/lib/common.sh"
source "${DIR}/lib/cleanup.sh"
source "${DIR}/lib/network-policy.sh"
source "${DIR}/lib/tests.sh"

: "${ENDPOINT_FLAG:=""}"
: "${ENDPOINT:=""}"
: "${ADDON_VERSION:=""}"
: "${IP_FAMILY:="IPv4"}"
: "${REGION:="us-west-2"}"
: "${SKIP_ADDON_INSTALLATION:="false"}"
: "${SKIP_MAKE_TEST_BINARIES:="false"}"
: "${ENABLE_STRICT_MODE:="true"}"
: "${RUN_EBPF_TESTS:="true"}"
: "${RUN_CLUSTER_NETWORK_POLICY_TESTS:="true"}"
: "${RUN_RESTART_TESTS:="true"}"
: "${RUN_AGENT_FLAGS_TESTS:="true"}"
: "${RUN_UPGRADE_TESTS:="true"}"
: "${K8S_VERSION:=""}"
: "${TEST_IMAGE_REGISTRY:="registry.k8s.io"}"
: "${DEPLOY_NETWORK_POLICY_CONTROLLER_ON_DATAPLANE:="false"}"
: "${NP_CONTROLLER_ENDPOINT_CHUNK_SIZE:=""}"
: "${NP_CONTROLLER_IMAGE:=""}"
: "${NP_CONTROLLER_TAG:=""}"

if [[ $DEPLOY_NETWORK_POLICY_CONTROLLER_ON_DATAPLANE == "true" && -z $NP_CONTROLLER_ENDPOINT_CHUNK_SIZE ]]; then
    NP_CONTROLLER_ENDPOINT_CHUNK_SIZE=2
fi
: "${KUBE_CONFIG_PATH:=$KUBECONFIG}"

TEST_FAILED="false"

if [[ ! -z $ENDPOINT ]]; then
    ENDPOINT_FLAG="--endpoint-url $ENDPOINT"
fi

if [[ -z $K8S_VERSION ]]; then
    K8S_VERSION=$(aws eks describe-cluster $ENDPOINT_FLAG --name $CLUSTER_NAME --region $REGION | jq -r '.cluster.version')
fi

echo "Running Cyclonus e2e tests with the following variables
CLUSTER_NAME: $CLUSTER_NAME
REGION: $REGION
IP_FAMILY: $IP_FAMILY

Optional args
ENDPOINT: $ENDPOINT
ADDON_VERSION: $ADDON_VERSION
K8S_VERSION: $K8S_VERSION
"

echo "Nodes AMI version for cluster: $CLUSTER_NAME"
kubectl_retry get nodes -owide

PROVIDER_ID=$(kubectl_retry get nodes -ojson | jq -r '.items[0].spec.providerID')
AMI_ID=$(aws ec2 describe-instances --instance-ids ${PROVIDER_ID##*/} --region $REGION | jq -r '.Reservations[].Instances[].ImageId')
echo "Nodes AMI ID: $AMI_ID"

if [[ $SKIP_ADDON_INSTALLATION == "false" ]]; then
    load_addon_details

    if [[ ! -z $ADDON_VERSION ]]; then
        # Install the specified addon version
        install_network_policy_mao $ADDON_VERSION
    elif [[ ! -z $LATEST_ADDON_VERSION ]]; then
        # Install the latest addon version for the k8s version, if available
        install_network_policy_mao $LATEST_ADDON_VERSION
    else
        # Fall back to installing the latest version using helm
        install_network_policy_helm
    fi
else
    echo "Skipping addons installation. Make sure you have enabled network policy support in your cluster before executing the test"
fi

if [[ $DEPLOY_NETWORK_POLICY_CONTROLLER_ON_DATAPLANE == "true" ]]; then
    echo "Replacing the control-plane controller with a dataplane one, endpoint chunk size $NP_CONTROLLER_ENDPOINT_CHUNK_SIZE"
    make deploy-network-policy-controller-on-dataplane NP_CONTROLLER_IMAGE="$NP_CONTROLLER_IMAGE" NP_CONTROLLER_TAG="$NP_CONTROLLER_TAG" NP_CONTROLLER_ENDPOINT_CHUNK_SIZE="$NP_CONTROLLER_ENDPOINT_CHUNK_SIZE"
    verify_endpoint_chunk_size "$NP_CONTROLLER_ENDPOINT_CHUNK_SIZE"
fi

run_cyclonus_tests

check_path_cleanup

if [[ $SKIP_MAKE_TEST_BINARIES == "false" ]]; then
    echo "Making ginkgo test binaries"
    (cd $DIR/../ && make build-test-binaries)
else
    echo "Skipping making ginkgo test binaries"
fi

run_ginkgo_suite policy.test 15m

if [[ $RUN_EBPF_TESTS == "true" ]]; then
    # Specs that need one IP family skip on the other.
    run_suite_restoring_agent_args ebpf.test 15m
fi

if [[ $RUN_CLUSTER_NETWORK_POLICY_TESTS == "true" ]]; then
    run_ginkgo_suite clusternetworkpolicy.test 30m
fi

if [[ $RUN_RESTART_TESTS == "true" ]]; then
    run_ginkgo_suite restart.test 15m
fi

if [[ $RUN_AGENT_FLAGS_TESTS == "true" ]]; then
    run_suite_restoring_agent_args agentflags.test 15m
fi

if [[ $RUN_UPGRADE_TESTS == "true" ]]; then
    run_upgrade_suite 45m
fi

if [[ $ENABLE_STRICT_MODE == "true" ]]; then

    enable_strict_mode

    run_ginkgo_suite strict.test 15m

fi

if [[ $TEST_FAILED == "true" ]]; then
    echo "Test run failed"
    exit 1
fi