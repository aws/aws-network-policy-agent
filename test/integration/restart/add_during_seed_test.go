package restart

import (
	"fmt"
	"strconv"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v1 "k8s.io/api/core/v1"
	network "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/aws/aws-network-policy-agent/pkg/utils"
	testutils "github.com/aws/aws-network-policy-agent/test/framework/utils"
)

/*
Pods Added While The Agent Restarts End With Every Policy (#765)

New replicas of the server are created on the node while the agent restarts, so some pod ADDs reach
the agent while it rebuilds its pod-to-policy index. The new pods share the server's pod identifier
(same name prefix), which is already in the PolicyEndpoints at the restart, so the ADD reads an
identifier the index seed fills. Whatever state a replica gets at ADD, once the agent has settled
the identifier must have every selecting policy: both allowed clients connect to the server and to
each replica, a client no policy allows is blocked, and the identifier's ingress map holds as many
entries as it did before the restart.

When in the restart window an ADD lands cannot be controlled from here, so this spec raises the
chance by creating several replicas during the restart. It prints, and does not assert, what an
early probe from the denied client saw on the server and on each replica, so a run on main and a
run on the fix can be compared. A pass does not show that an ADD landed inside the seed.
*/

const (
	seedAddReplicas = 6
	// "seed-server" and "seed-N" both map to the pod identifier "seed@<namespace>".
	seedAddServer = "seed-server"
)

var _ = Describe("Pods added during an agent restart", Ordered, func() {
	var (
		pods     []*v1.Pod
		policies []*network.NetworkPolicy
		check    *v1.Pod
	)

	It("ends with every policy for replicas whose ADD landed in the restart window", func() {
		serverID := utils.GetPodIdentifier(seedAddServer, namespace)

		By("Deploying a server, two allowed clients and one denied client on one node")
		server := &v1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: seedAddServer, Namespace: namespace, Labels: map[string]string{"app": seedAddServer}},
			Spec: v1.PodSpec{Containers: []v1.Container{{
				Name: "nginx", Image: "public.ecr.aws/nginx/nginx:latest",
				Ports: []v1.ContainerPort{{ContainerPort: 80}},
			}}},
		}
		server, err := fw.PodManager.CreateAndWaitTillPodIsRunning(ctx, server, podReadyTimeout)
		Expect(err).ToNot(HaveOccurred())
		pods = append(pods, server)
		nodeName := server.Spec.NodeName

		clients := make([]*v1.Pod, 3)
		for i := range clients {
			c := &v1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: fmt.Sprintf("seed-client-%d", i), Namespace: namespace,
					Labels: map[string]string{"seed-client": strconv.Itoa(i)},
				},
				Spec: v1.PodSpec{
					NodeName:   nodeName,
					Containers: []v1.Container{{Name: "prober", Image: "public.ecr.aws/docker/library/python:3.11-slim", Command: []string{"sleep", "3600"}}},
				},
			}
			clients[i], err = fw.PodManager.CreateAndWaitTillPodIsRunning(ctx, c, podReadyTimeout)
			Expect(err).ToNot(HaveOccurred())
			pods = append(pods, clients[i])
		}
		denied := clients[2]

		By("Allowing clients 0 and 1, each through its own policy; client 2 has none")
		for i := 0; i < 2; i++ {
			np := &network.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("seed-allow-%d", i), Namespace: namespace},
				Spec: network.NetworkPolicySpec{
					PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": seedAddServer}},
					PolicyTypes: []network.PolicyType{network.PolicyTypeIngress},
					Ingress: []network.NetworkPolicyIngressRule{{From: []network.NetworkPolicyPeer{{
						PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"seed-client": strconv.Itoa(i)}},
					}}}},
				},
			}
			Expect(fw.NetworkPolicyManager.CreateNetworkPolicy(ctx, np)).To(Succeed())
			policies = append(policies, np)
		}
		Eventually(func() string {
			return execConnect(namespace, clients[0].Name, server.Status.PodIP, 80)
		}, time.Minute, bpfSettleInterval).Should(Equal("CONNECTED"))
		Expect(execConnect(namespace, denied.Name, server.Status.PodIP, 80)).To(Equal("BLOCKED"))

		By("Starting an inspection pod and counting the identifier's ingress map entries")
		check = testutils.BuildBPFCheckPod(namespace, nodeName)
		check.Spec.Containers[0].Command = []string{"sleep", "1800"}
		check, err = fw.PodManager.CreateAndWaitTillPodIsRunning(ctx, check, podReadyTimeout)
		Expect(err).ToNot(HaveOccurred())
		preKeys := ingressKeyCount(check.Name, serverID)
		Expect(preKeys).To(BeNumerically(">=", 2))

		By("Restarting the agent and creating replicas of the server while it comes back")
		restartAgentOn(nodeName)
		replicas := make([]*v1.Pod, seedAddReplicas)
		var wg sync.WaitGroup
		var mu sync.Mutex
		for i := 0; i < seedAddReplicas; i++ {
			wg.Add(1)
			go func(i int) {
				defer GinkgoRecover()
				defer wg.Done()
				p := &v1.Pod{
					ObjectMeta: metav1.ObjectMeta{
						Name: fmt.Sprintf("seed-%d", i), Namespace: namespace,
						Labels: map[string]string{"app": seedAddServer},
					},
					Spec: v1.PodSpec{
						NodeName:   nodeName,
						Containers: []v1.Container{{Name: "nginx", Image: "public.ecr.aws/nginx/nginx:latest", Ports: []v1.ContainerPort{{ContainerPort: 80}}}},
					},
				}
				got, err := fw.PodManager.CreateAndWaitTillPodIsRunning(ctx, p, 5*time.Minute)
				Expect(err).ToNot(HaveOccurred())
				mu.Lock()
				replicas[i] = got
				pods = append(pods, got)
				mu.Unlock()
			}(i)
			time.Sleep(500 * time.Millisecond)
		}
		wg.Wait()

		By("Printing what an early probe from the denied client saw")
		GinkgoWriter.Printf("denied client -> server %s: %s\n", server.Status.PodIP, execConnect(namespace, denied.Name, server.Status.PodIP, 80))
		for _, p := range replicas {
			GinkgoWriter.Printf("denied client -> %s (%s): %s\n", p.Name, p.Status.PodIP, execConnect(namespace, denied.Name, p.Status.PodIP, 80))
		}

		waitForDaemonSetRollout()
		time.Sleep(idxSettleAfter)

		By("Asserting the server and every replica end with the full rule set")
		targets := append([]*v1.Pod{server}, replicas...)
		for _, p := range targets {
			Expect(execConnect(namespace, clients[0].Name, p.Status.PodIP, 80)).To(Equal("CONNECTED"), "client 0 -> %s", p.Name)
			Expect(execConnect(namespace, clients[1].Name, p.Status.PodIP, 80)).To(Equal("CONNECTED"), "client 1 -> %s", p.Name)
			Expect(execConnect(namespace, denied.Name, p.Status.PodIP, 80)).To(Equal("BLOCKED"), "denied client -> %s", p.Name)
		}
		Expect(ingressKeyCount(check.Name, serverID)).To(Equal(preKeys),
			"the identifier's ingress map must hold as many entries as before the restart")
	})

	AfterAll(func() {
		for _, np := range policies {
			fw.NetworkPolicyManager.DeleteNetworkPolicy(ctx, np)
		}
		for _, p := range pods {
			fw.PodManager.DeleteAndWaitTillPodIsDeleted(ctx, p)
		}
		if check != nil {
			fw.PodManager.DeleteAndWaitTillPodIsDeleted(ctx, check)
		}
	})
})
