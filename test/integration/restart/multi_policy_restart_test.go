package restart

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v1 "k8s.io/api/core/v1"
	network "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	npautils "github.com/aws/aws-network-policy-agent/pkg/utils"
	"github.com/aws/aws-network-policy-agent/test/framework/utils"
)

/*
Allowed Traffic Holds While the Agent Rebuilds Its Policy Index

The agent keeps which PolicyEndpoints select a pod in memory only. After a
restart it reconciles the PolicyEndpoints one at a time. A pod selected by
several NetworkPolicies must keep all of their allowed traffic through that:
two clients, each allowed by a different policy, connect to the server in a
loop and no connection may fail, across several restarts.
*/

const (
	multiRestarts   = 3
	multiProbeStop  = "/tmp/multi-prober.stop"
	multiProbeOut   = "/tmp/multi-prober.out"
	multiProbeLabel = "multi-client"
)

// multiProber connects to ip:port once every 10 ms and gives each attempt 300 ms. It prints a
// line for each attempt that failed.
const multiProber = `
import os, socket, sys, time
ip, port = sys.argv[1], int(sys.argv[2])
attempts = failed = 0
while not os.path.exists(sys.argv[3]):
    attempts += 1
    try:
        socket.create_connection((ip, port), timeout=0.3).close()
    except OSError:
        failed += 1
        print('FAILED %.6f' % time.time(), flush=True)
    time.sleep(0.01)
print('DONE attempts=%d failed=%d' % (attempts, failed), flush=True)
`

var multiProbeDone = regexp.MustCompile(`DONE attempts=(\d+) failed=(\d+)`)

var _ = Describe("Allow policies through agent restarts", Ordered, func() {
	var (
		policies []*network.NetworkPolicy
		pods     []*v1.Pod
	)

	It("keeps every selecting policy's allowed traffic while the agent restarts", func() {
		By("Deploying the server and two clients on the same node")
		server := &v1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "multi-server", Namespace: namespace, Labels: map[string]string{"app": "multi-server"}},
			Spec: v1.PodSpec{Containers: []v1.Container{{
				Name: "nginx", Image: "public.ecr.aws/nginx/nginx:latest",
				Ports: []v1.ContainerPort{{ContainerPort: 80}},
			}}},
		}
		server, err := fw.PodManager.CreateAndWaitTillPodIsRunning(ctx, server, podReadyTimeout)
		Expect(err).ToNot(HaveOccurred())
		pods = append(pods, server)
		nodeName := server.Spec.NodeName
		serverIP := server.Status.PodIP

		clients := make([]*v1.Pod, 2)
		for i := range clients {
			c := &v1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: fmt.Sprintf("multi-client-%d", i), Namespace: namespace,
					Labels: map[string]string{multiProbeLabel: strconv.Itoa(i)},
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

		By("Allowing each client through its own policy")
		for i := range clients {
			np := &network.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("multi-allow-%d", i), Namespace: namespace},
				Spec: network.NetworkPolicySpec{
					PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "multi-server"}},
					PolicyTypes: []network.PolicyType{network.PolicyTypeIngress},
					Ingress: []network.NetworkPolicyIngressRule{{From: []network.NetworkPolicyPeer{{
						PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{multiProbeLabel: strconv.Itoa(i)}},
					}}}},
				},
			}
			Expect(fw.NetworkPolicyManager.CreateNetworkPolicy(ctx, np)).To(Succeed())
			policies = append(policies, np)
		}
		for _, c := range clients {
			Eventually(func() string {
				return execConnect(namespace, c.Name, serverIP, 80)
			}, time.Minute, bpfSettleInterval).Should(Equal("CONNECTED"))
		}

		By("Starting a prober in each client")
		for _, c := range clients {
			script := fmt.Sprintf("rm -f %[1]s %[2]s; cat > /tmp/multi-prober.py <<'EOF'\n%[3]s\nEOF\nnohup python3 /tmp/multi-prober.py %[4]s 80 %[1]s > %[2]s 2>&1 &\n",
				multiProbeStop, multiProbeOut, multiProber, serverIP)
			_, err := fw.PodManager.ExecInPod(namespace, c.Name, []string{"sh", "-c", script})
			Expect(err).ToNot(HaveOccurred())
		}

		serverID := serverPodIdentifier(server)
		before := ingressEntryCount(nodeName, serverID)
		Expect(before).To(BeNumerically(">=", len(clients)), "the server's ingress map should hold an entry per allowed client")

		for i := 1; i <= multiRestarts; i++ {
			By(fmt.Sprintf("Restarting the agent on the server's node (%d/%d)", i, multiRestarts))
			restartAgentOn(nodeName)
			waitForDaemonSetRollout()
			time.Sleep(bpfSettleInterval)
			Expect(ingressEntryCount(nodeName, serverID)).To(Equal(before),
				"after restart %d the server's ingress map lost or gained entries", i)
		}

		By("Stopping the probers")
		for _, c := range clients {
			_, err := fw.PodManager.ExecInPod(namespace, c.Name, []string{"touch", multiProbeStop})
			Expect(err).ToNot(HaveOccurred())
			var out string
			Eventually(func() bool {
				out, err = fw.PodManager.ExecInPod(namespace, c.Name, []string{"cat", multiProbeOut})
				return err == nil && multiProbeDone.MatchString(out)
			}, 30*time.Second, time.Second).Should(BeTrue(), "prober in %s did not finish: %s", c.Name, out)
			m := multiProbeDone.FindStringSubmatch(out)
			attempts, _ := strconv.Atoi(m[1])
			failed, _ := strconv.Atoi(m[2])
			GinkgoWriter.Printf("%s: %d attempts, %d failed\n", c.Name, attempts, failed)
			Expect(attempts).To(BeNumerically(">", 100), "the prober made too few attempts to cover the restarts")
			Expect(failed).To(BeZero(), "allowed connections failed during the restarts:\n%s", out)
		}
	})

	AfterAll(func() {
		for _, np := range policies {
			fw.NetworkPolicyManager.DeleteNetworkPolicy(ctx, np)
		}
		for _, p := range pods {
			fw.PodManager.DeleteAndWaitTillPodIsDeleted(ctx, p)
		}
	})
})

func serverPodIdentifier(pod *v1.Pod) string {
	return npautils.GetPodIdentifier(pod.Name, pod.Namespace)
}

// ingressEntryCount is the number of entries in the pod's pinned ingress map, read with the
// node CLI. It counts the "Key" lines of the dump, one per entry.
func ingressEntryCount(nodeName, podIdentifier string) int {
	checkPod := utils.BuildBPFCheckPod(namespace, nodeName)
	checkPod, err := fw.PodManager.CreateAndWaitTillPodIsRunning(ctx, checkPod, podReadyTimeout)
	Expect(err).ToNot(HaveOccurred())
	defer fw.PodManager.DeleteAndWaitTillPodIsDeleted(ctx, checkPod)

	cli := []string{"chroot", "/host", "/opt/cni/bin/aws-eks-na-cli", "ebpf"}
	out, err := fw.PodManager.ExecInPod(namespace, checkPod.Name, append(cli, "loaded-ebpfdata"))
	Expect(err).ToNot(HaveOccurred())
	state, err := utils.ParseLoadedEBPFData(out)
	Expect(err).ToNot(HaveOccurred())
	mapID, ok := state.MapIDs[podIdentifier+"/ingress_map"]
	Expect(ok).To(BeTrue(), "no ingress_map for %s in %v", podIdentifier, state.MapIDs)

	dump, err := fw.PodManager.ExecInPod(namespace, checkPod.Name, append(cli, "dump-maps", strconv.Itoa(mapID)))
	Expect(err).ToNot(HaveOccurred())
	count := 0
	for _, l := range strings.Split(dump, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "Key") {
			count++
		}
	}
	return count
}
