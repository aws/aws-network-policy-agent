package clusternetworkpolicy

import (
	"fmt"
	"time"

	"github.com/aws/aws-network-policy-agent/test/framework/manifest"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	v1 "k8s.io/api/core/v1"
	network "k8s.io/api/networking/v1"
	metaV1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// A NetworkPolicy only speaks for the directions in its policyTypes. For the other direction
// the pod is non-isolated, so the Baseline tier must still apply (aws/aws-network-policy-agent#810).
// Before the fix an ingress-only NetworkPolicy wrote a 0.0.0.0/0 catch-all into the egress map,
// which the namespace tier matched and ALLOWed before Baseline was evaluated.
var _ = Describe("Baseline tier with a single-direction NetworkPolicy", Ordered, func() {
	Context("When a NetworkPolicy isolates only one direction", func() {
		var clientPod, serverPod *v1.Pod
		var policies []*unstructured.Unstructured
		var networkPolicies []*network.NetworkPolicy
		const clientNS = "baseline-partial-client"
		const serverNS = "baseline-partial-server"

		serverURL := func() string {
			if fw.Options.IpFamily == "IPv6" {
				return fmt.Sprintf("http://[%s]:8080", serverPod.Status.PodIP)
			}
			return fmt.Sprintf("http://%s:8080", serverPod.Status.PodIP)
		}

		httpDeployment := func(namespace, app string) *appsv1.Deployment {
			container := manifest.NewBusyBoxContainerBuilder().
				ImageRepository(fw.Options.TestImageRegistry).
				Command([]string{"/bin/sh", "-c"}).
				Args([]string{"while true; do { echo -e 'HTTP/1.1 200 OK\n\nServer Response'; } | nc -l -p 8080; done"}).
				Build()
			return manifest.NewDefaultDeploymentBuilder().
				Namespace(namespace).
				Name(app).
				Replicas(1).
				AddLabel("app", app).
				Container(container).
				Build()
		}

		wgetFromClient := func() (string, error) {
			return fw.PodManager.ExecInPod(clientNS, clientPod.Name, []string{"wget", "-qO-", "--timeout=5", serverURL()})
		}

		expectReachable := func() {
			result, err := wgetFromClient()
			Expect(err).ToNot(HaveOccurred())
			Expect(result).To(ContainSubstring("Server Response"))
		}

		expectUnreachable := func() {
			_, err := wgetFromClient()
			Expect(err).To(HaveOccurred())
		}

		BeforeAll(func() {
			By("Creating client and server namespaces", func() {
				for _, ns := range []string{clientNS, serverNS} {
					nsObj := &v1.Namespace{
						ObjectMeta: metaV1.ObjectMeta{
							Name:   ns,
							Labels: map[string]string{"test": "baseline-partial", "name": ns},
						},
					}
					DeferCleanup(fw.K8sClient.Delete, ctx, nsObj)
					Expect(fw.K8sClient.Create(ctx, nsObj)).To(Succeed())
				}
			})

			By("Creating client and server deployments", func() {
				clientDeployment := httpDeployment(clientNS, "client")
				DeferCleanup(fw.DeleteDeploymentAndWaitForPodGone, ctx, clientDeployment)
				clientPod = fw.CreateSingleReplicaAndGetPod(ctx, clientDeployment)

				serverDeployment := httpDeployment(serverNS, "server")
				DeferCleanup(fw.DeleteDeploymentAndWaitForPodGone, ctx, serverDeployment)
				serverPod = fw.CreateSingleReplicaAndGetPod(ctx, serverDeployment)
			})

			By("Confirming client can reach server with no policies", expectReachable)
		})

		BeforeEach(func() {
			policies = nil
			networkPolicies = nil
		})

		AfterEach(func() {
			for _, np := range networkPolicies {
				fw.NetworkPolicyManager.DeleteNetworkPolicy(ctx, np)
			}
			for _, policy := range policies {
				fw.ClusterNetworkPolicyManager.DeleteClusterNetworkPolicy(ctx, policy)
			}
			time.Sleep(5 * time.Second)
		})

		It("should enforce a Baseline egress deny on a pod selected by an ingress-only NetworkPolicy", func() {
			By("Creating a Baseline policy that denies all egress from the client namespace", func() {
				denyRule := manifest.NewClusterEgressRuleBuilder().
					Name("baseline-deny-egress").
					Action("Deny").
					BuildEgressRule([]map[string]interface{}{
						manifest.NewNetworksPeer([]string{matchAllCIDR}),
					})
				policy := manifest.NewClusterNetworkPolicyBuilder().
					Name("baseline-deny-egress").
					Priority(10).
					Tier("Baseline").
					SubjectNamespaces(map[string]string{"name": clientNS}).
					AddEgressRule(denyRule).
					Build()
				Expect(fw.ClusterNetworkPolicyManager.CreateClusterNetworkPolicy(ctx, policy)).To(Succeed())
				policies = append(policies, policy)
			})

			By("Creating an ingress-only NetworkPolicy on the client that says nothing about egress", func() {
				np := manifest.NewNetworkPolicyBuilder().
					Name("client-ingress-only").
					Namespace(clientNS).
					PodSelector("app", "client").
					SetPolicyTypes([]network.PolicyType{network.PolicyTypeIngress}).
					AddIngressRule(manifest.NewIngressRuleBuilder().
						AddPeer(map[string]string{"name": serverNS}, map[string]string{}, "").
						Build()).
					Build()
				Expect(fw.NetworkPolicyManager.CreateNetworkPolicy(ctx, np)).To(Succeed())
				networkPolicies = append(networkPolicies, np)
			})

			By("Waiting for policies to take effect", func() {
				time.Sleep(10 * time.Second)
			})

			By("Verifying the Baseline egress deny is enforced", expectUnreachable)

			By("Removing the NetworkPolicy and verifying egress is still denied by Baseline", func() {
				for _, np := range networkPolicies {
					Expect(fw.NetworkPolicyManager.DeleteNetworkPolicy(ctx, np)).To(Succeed())
				}
				networkPolicies = nil
				time.Sleep(10 * time.Second)
				expectUnreachable()
			})
		})

		It("should enforce a Baseline ingress deny on a pod selected by an egress-only NetworkPolicy", func() {
			By("Creating a Baseline policy that denies all ingress to the server namespace", func() {
				denyRule := manifest.NewClusterIngressRuleBuilder().
					Name("baseline-deny-ingress").
					Action("Deny").
					BuildIngressRule([]map[string]interface{}{
						manifest.NewNamespacesPeer(map[string]string{}),
					})
				policy := manifest.NewClusterNetworkPolicyBuilder().
					Name("baseline-deny-ingress").
					Priority(10).
					Tier("Baseline").
					SubjectNamespaces(map[string]string{"name": serverNS}).
					AddIngressRule(denyRule).
					Build()
				Expect(fw.ClusterNetworkPolicyManager.CreateClusterNetworkPolicy(ctx, policy)).To(Succeed())
				policies = append(policies, policy)
			})

			By("Creating an egress-only NetworkPolicy on the server that says nothing about ingress", func() {
				np := manifest.NewNetworkPolicyBuilder().
					Name("server-egress-only").
					Namespace(serverNS).
					PodSelector("app", "server").
					SetPolicyTypes([]network.PolicyType{network.PolicyTypeEgress}).
					AddEgressRule(manifest.NewEgressRuleBuilder().
						AddPeer(map[string]string{"name": clientNS}, map[string]string{}, "").
						Build()).
					Build()
				Expect(fw.NetworkPolicyManager.CreateNetworkPolicy(ctx, np)).To(Succeed())
				networkPolicies = append(networkPolicies, np)
			})

			By("Waiting for policies to take effect", func() {
				time.Sleep(10 * time.Second)
			})

			By("Verifying the Baseline ingress deny is enforced", expectUnreachable)

			By("Removing the NetworkPolicy and verifying ingress is still denied by Baseline", func() {
				for _, np := range networkPolicies {
					Expect(fw.NetworkPolicyManager.DeleteNetworkPolicy(ctx, np)).To(Succeed())
				}
				networkPolicies = nil
				time.Sleep(10 * time.Second)
				expectUnreachable()
			})
		})
	})
})
