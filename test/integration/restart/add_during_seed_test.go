package restart

import (
	"fmt"
	"strconv"
	"strings"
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

New pods are created on the node while the agent restarts, so some pod ADDs reach the agent while
it rebuilds its pod-to-policy index. Whatever state a pod gets at ADD, once the agent has settled
it must have every selecting policy: both allowed clients connect, a client no policy allows is
blocked, and the pod's ingress map holds as many entries as a pod that was there before the
restart. Every agent write for the new pods' identifier must have been built from both policies.

When in the restart window an ADD lands cannot be controlled from here, so this spec raises the
chance by creating several pods during the restart and prints, per pod, what an early probe from
the denied client saw. That early result is printed, not asserted, so that a run on main and a run
on the fix can be compared.
*/

const (
	seedAddIdentPrefix = "seed-new"
	seedAddPods        = 6
)

var _ = Describe("Pods added during an agent restart", Ordered, func() {
	var (
		pods     []*v1.Pod
		policies []*network.NetworkPolicy
		check    *v1.Pod
	)

	It("ends with every policy for pods whose ADD landed in the restart window", func() {
		newID := utils.GetPodIdentifier(seedAddIdentPrefix+"-0", namespace)

		By("Deploying a server, two allowed clients and one denied client on one node")
		server := &v1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "seed-server", Namespace: namespace, Labels: map[string]string{"app": "seed-server"}},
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
					PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "seed-server"}},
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

		By("Starting an inspection pod and counting the server's ingress map entries")
		check = testutils.BuildBPFCheckPod(namespace, nodeName)
		check.Spec.Containers[0].Command = []string{"sleep", "1800"}
		check, err = fw.PodManager.CreateAndWaitTillPodIsRunning(ctx, check, podReadyTimeout)
		Expect(err).ToNot(HaveOccurred())
		serverID := utils.GetPodIdentifier(server.Name, namespace)
		preKeys := ingressKeyCount(check.Name, serverID)
		Expect(preKeys).To(BeNumerically(">=", 2))

		By("Restarting the agent and creating new pods on the node while it comes back")
		since := idxNodeTime(check.Name)
		restartAgentOn(nodeName)
		created := make([]*v1.Pod, seedAddPods)
		var wg sync.WaitGroup
		var mu sync.Mutex
		for i := 0; i < seedAddPods; i++ {
			wg.Add(1)
			go func(i int) {
				defer GinkgoRecover()
				defer wg.Done()
				p := &v1.Pod{
					ObjectMeta: metav1.ObjectMeta{
						Name: fmt.Sprintf("%s-%d", seedAddIdentPrefix, i), Namespace: namespace,
						Labels: map[string]string{"app": "seed-server"},
					},
					Spec: v1.PodSpec{
						NodeName:   nodeName,
						Containers: []v1.Container{{Name: "nginx", Image: "public.ecr.aws/nginx/nginx:latest", Ports: []v1.ContainerPort{{ContainerPort: 80}}}},
					},
				}
				got, err := fw.PodManager.CreateAndWaitTillPodIsRunning(ctx, p, 5*time.Minute)
				Expect(err).ToNot(HaveOccurred())
				mu.Lock()
				created[i] = got
				pods = append(pods, got)
				mu.Unlock()
			}(i)
			time.Sleep(500 * time.Millisecond)
		}
		wg.Wait()
		waitForDaemonSetRollout()
		time.Sleep(idxSettleAfter)

		By("Printing what an early probe from the denied client saw on each new pod")
		for _, p := range created {
			GinkgoWriter.Printf("denied client -> %s (%s): %s\n", p.Name, p.Status.PodIP, execConnect(namespace, denied.Name, p.Status.PodIP, 80))
		}

		By("Asserting every new pod ends with the full rule set")
		for _, p := range created {
			Expect(execConnect(namespace, clients[0].Name, p.Status.PodIP, 80)).To(Equal("CONNECTED"), "client 0 -> %s", p.Name)
			Expect(execConnect(namespace, clients[1].Name, p.Status.PodIP, 80)).To(Equal("CONNECTED"), "client 1 -> %s", p.Name)
			Expect(execConnect(namespace, denied.Name, p.Status.PodIP, 80)).To(Equal("BLOCKED"), "denied client -> %s", p.Name)
		}
		Expect(ingressKeyCount(check.Name, newID)).To(Equal(preKeys), "the new pods' ingress map must hold as many entries as the server's did before the restart")

		By("Asserting no agent write for the new pods' identifier was built from fewer than both policies")
		lines := idxLogSince(check.Name, since, "Total number of PolicyEndpoint resources for podIdentifier "+newID+" are")
		var counts []int
		for _, l := range lines {
			if m := idxCountRe.FindStringSubmatch(l[strings.Index(l, "Total number"):]); m != nil {
				n, _ := strconv.Atoi(m[1])
				counts = append(counts, n)
			}
		}
		GinkgoWriter.Printf("index sizes at each write for %s after the restart, in log order: %v\n", newID, counts)
		for i, n := range counts {
			Expect(n).To(Equal(2), "write %d of %d for %s was built from %d PolicyEndpoint(s), want 2; all: %v", i+1, len(counts), newID, n, counts)
		}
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
