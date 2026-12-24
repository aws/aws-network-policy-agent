package controllers_test

import (
	"context"
	"testing"

	cnirpc "github.com/aws/amazon-vpc-cni-k8s/rpc"
	policyk8sawsv1 "github.com/aws/aws-network-policy-agent/api/v1alpha1"
	"github.com/aws/aws-network-policy-agent/controllers"
	"github.com/aws/aws-network-policy-agent/pkg/ebpf"
	fwrp "github.com/aws/aws-network-policy-agent/pkg/fwruleprocessor"
	nprpc "github.com/aws/aws-network-policy-agent/pkg/rpc"
	"github.com/aws/aws-network-policy-agent/pkg/utils"
	"github.com/stretchr/testify/require"
	networking "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const raceNodeIP = "10.0.0.1"

func raceCIDRs(rules []fwrp.EbpfFirewallRules) []string {
	var out []string
	for _, r := range rules {
		out = append(out, string(r.IPCidr))
	}
	return out
}

// raceSetup returns linked reconcilers over objs, and a CNI ADD for web-local1, the first pod on
// this node of an identifier the policies select through web-remote1 on another node.
func raceSetup(t *testing.T, bpf *ebpf.MockBpfClient, objs ...client.Object) (client.Client,
	*controllers.PolicyEndpointsReconciler, *controllers.ClusterPolicyEndpointsReconciler, func() error) {
	scheme := runtime.NewScheme()
	require.NoError(t, policyk8sawsv1.AddToScheme(scheme))
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
	pe := controllers.NewPolicyEndpointsReconciler(c, raceNodeIP, bpf)
	cpe := controllers.NewClusterPolicyEndpointsReconciler(c, raceNodeIP, bpf)
	t.Cleanup(pe.ShutDownProgramming)
	t.Cleanup(cpe.ShutDownProgramming)
	controllers.LinkProgrammers(pe, cpe)
	srv := nprpc.NewNPBackendServer(pe, cpe)
	cniAdd := func() error {
		_, err := srv.EnforceNpToPod(context.Background(), &cnirpc.EnforceNpRequest{
			K8S_POD_NAME: "web-local1", K8S_POD_NAMESPACE: "default",
			NETWORK_POLICY_MODE: string(utils.Standard), InterfaceCount: 1})
		return err
	}
	return c, pe, cpe, cniAdd
}

var remoteWeb = policyk8sawsv1.PodEndpoint{Name: "web-remote1", Namespace: "default", PodIP: "10.1.2.3", HostIP: "10.1.2.1"}

// A CNI ADD derives a new pod's rules, then writes them. A stage-2 pass that programs a newer
// revision in between is overwritten, so the ADD must leave the identifier queued.
func TestCNIAdd_StaleWriteIsReprogrammed(t *testing.T) {
	ctx := context.Background()
	web := utils.GetPodIdentifier(remoteWeb.Name, remoteWeb.Namespace)

	t.Run("network policy", func(t *testing.T) {
		np := &policyk8sawsv1.PolicyEndpoint{
			ObjectMeta: metav1.ObjectMeta{Name: "np-x-aaaaa", Namespace: "default"},
			Spec: policyk8sawsv1.PolicyEndpointSpec{
				PolicyRef:            policyk8sawsv1.PolicyReference{Name: "np-x", Namespace: "default"},
				PodIsolation:         []networking.PolicyType{networking.PolicyTypeIngress},
				PodSelectorEndpoints: []policyk8sawsv1.PodEndpoint{remoteWeb},
				Ingress:              []policyk8sawsv1.EndpointInfo{{CIDR: "10.9.0.1/32"}},
			},
		}
		bpf := &ebpf.MockBpfClient{AttachFirstPodInPodIdentifier: true}
		c, pe, cpe, cniAdd := raceSetup(t, bpf, np)
		req := controllers.EndpointRequest{Endpoint: types.NamespacedName{Name: np.Name, Namespace: np.Namespace}, Parent: "np-x"}
		_, err := pe.Reconcile(ctx, req)
		require.NoError(t, err)

		paused := false
		bpf.BeforeRuleMapWrite = func(podIdentifier string, clusterPolicy bool) {
			if podIdentifier != web || clusterPolicy || paused {
				return
			}
			paused = true
			// The ADD holds revision A. Revision B lands and stage 2 programs it.
			require.NoError(t, c.Get(ctx, req.Endpoint, np))
			np.Spec.Ingress = []policyk8sawsv1.EndpointInfo{{CIDR: "10.9.0.2/32"}}
			require.NoError(t, c.Update(ctx, np))
			_, err := pe.Reconcile(ctx, req)
			require.NoError(t, err)
			require.NoError(t, pe.DrainProgramming(ctx))
			require.Equal(t, []string{"10.9.0.2/32"}, raceCIDRs(bpf.IngressByIdentifier[web]))
		}
		require.NoError(t, cniAdd())
		require.Equal(t, []string{"10.9.0.1/32"}, raceCIDRs(bpf.IngressByIdentifier[web]), "precondition: the ADD wrote revision A last")

		require.NoError(t, pe.DrainProgramming(ctx))
		require.NoError(t, cpe.DrainProgramming(ctx))
		require.Equal(t, []string{"10.9.0.2/32"}, raceCIDRs(bpf.IngressByIdentifier[web]))
	})

	t.Run("cluster network policy", func(t *testing.T) {
		cnp := &policyk8sawsv1.ClusterPolicyEndpoint{
			ObjectMeta: metav1.ObjectMeta{Name: "cnp-x-aaaaa"},
			Spec: policyk8sawsv1.ClusterPolicyEndpointSpec{
				PolicyRef:            policyk8sawsv1.ClusterPolicyReference{Name: "cnp-x"},
				Tier:                 policyk8sawsv1.AdminTier,
				Priority:             10,
				PodSelectorEndpoints: []policyk8sawsv1.PodEndpoint{remoteWeb},
				Ingress: []policyk8sawsv1.ClusterEndpointInfo{{CIDR: "10.9.0.1/32",
					Action: policyk8sawsv1.ClusterNetworkPolicyRuleActionDeny}},
			},
		}
		bpf := &ebpf.MockBpfClient{AttachFirstPodInPodIdentifier: true}
		c, pe, cpe, cniAdd := raceSetup(t, bpf, cnp)
		req := controllers.EndpointRequest{Endpoint: types.NamespacedName{Name: cnp.Name}, Parent: "cnp-x"}
		_, err := cpe.Reconcile(ctx, req)
		require.NoError(t, err)

		paused := false
		bpf.BeforeRuleMapWrite = func(podIdentifier string, clusterPolicy bool) {
			if podIdentifier != web || !clusterPolicy || paused {
				return
			}
			paused = true
			require.NoError(t, c.Get(ctx, req.Endpoint, cnp))
			cnp.Spec.Ingress[0].CIDR = "10.9.0.2/32"
			require.NoError(t, c.Update(ctx, cnp))
			_, err := cpe.Reconcile(ctx, req)
			require.NoError(t, err)
			require.NoError(t, cpe.DrainProgramming(ctx))
			require.Equal(t, []string{"10.9.0.2/32"}, raceCIDRs(bpf.ClusterPolicyIngressByIdentifier[web]))
		}
		require.NoError(t, cniAdd())
		require.Equal(t, []string{"10.9.0.1/32"}, raceCIDRs(bpf.ClusterPolicyIngressByIdentifier[web]), "precondition: the ADD wrote revision A last")

		require.NoError(t, pe.DrainProgramming(ctx))
		require.NoError(t, cpe.DrainProgramming(ctx))
		require.Equal(t, []string{"10.9.0.2/32"}, raceCIDRs(bpf.ClusterPolicyIngressByIdentifier[web]))
	})
}
