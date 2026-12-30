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

	"github.com/aws/aws-network-policy-agent/pkg/utils"
	testutils "github.com/aws/aws-network-policy-agent/test/framework/utils"
)

/*
Pod Policy Index Is Complete On The First Write After A Restart (#765)

The agent keeps, per pod, the list of PolicyEndpoints that select it, in memory only. After a
restart the list is rebuilt while PolicyEndpoints are reconciled one at a time, and each write to
the pod's eBPF maps is built from the list as it stands. A pod selected by two policies must have
both in the list at its first write, not one.

The agent logs the list size at every write:
"Total number of PolicyEndpoint resources for podIdentifier <id> are <n>". This spec asserts that
every such line after the restart says 2, and that the pod's ingress map holds the same number of
entries after the restart as before. A background sampler also records the map's entry count
during the restart; it is printed, not asserted.
*/

const (
	idxServer      = "idx-server"
	idxStop        = "/tmp/idx-sampler.stop"
	idxSamples     = "/tmp/idx-sampler.out"
	idxLogName     = "network-policy-agent"
	idxCLI         = "/opt/cni/bin/aws-eks-na-cli ebpf"
	idxSettleAfter = 30 * time.Second
)

var idxCountRe = regexp.MustCompile(`are (\d+)`)

var _ = Describe("Pod policy index after agent restart", Ordered, func() {
	var (
		pods     []*v1.Pod
		policies []*network.NetworkPolicy
		check    *v1.Pod
	)

	It("keeps every selecting policy in the pod's index and map across a restart", func() {
		serverID := utils.GetPodIdentifier(idxServer, namespace)

		By("Deploying the server and two clients on one node")
		server := &v1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: idxServer, Namespace: namespace, Labels: map[string]string{"app": idxServer}},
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
					Name: fmt.Sprintf("idx-client-%d", i), Namespace: namespace,
					Labels: map[string]string{"idx-client": strconv.Itoa(i)},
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
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("idx-allow-%d", i), Namespace: namespace},
				Spec: network.NetworkPolicySpec{
					PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": idxServer}},
					PolicyTypes: []network.PolicyType{network.PolicyTypeIngress},
					Ingress: []network.NetworkPolicyIngressRule{{From: []network.NetworkPolicyPeer{{
						PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"idx-client": strconv.Itoa(i)}},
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

		By("Starting an inspection pod on the node")
		check = testutils.BuildBPFCheckPod(namespace, nodeName)
		check.Spec.Containers[0].Command = []string{"sleep", "1200"}
		check, err = fw.PodManager.CreateAndWaitTillPodIsRunning(ctx, check, podReadyTimeout)
		Expect(err).ToNot(HaveOccurred())

		By("Counting the server's ingress map entries before the restart")
		preKeys := ingressKeyCount(check.Name, serverID)
		GinkgoWriter.Printf("pre-restart ingress map entries for %s: %d\n", serverID, preKeys)
		Expect(preKeys).To(BeNumerically(">=", 2), "at least one entry per allowed client")

		By("Sampling the map entry count in the background")
		startIngressSampler(check.Name, serverID)

		By("Restarting the agent on the server's node")
		since := idxNodeTime(check.Name)
		restartAgentOn(nodeName)
		waitForDaemonSetRollout()
		time.Sleep(idxSettleAfter)

		By("Reading the sampler")
		_, err = fw.PodManager.ExecInPod(namespace, check.Name, []string{"chroot", "/host", "touch", idxStop})
		Expect(err).ToNot(HaveOccurred())
		time.Sleep(2 * time.Second)
		samples, err := fw.PodManager.ExecInPod(namespace, check.Name, []string{"chroot", "/host", "cat", idxSamples})
		Expect(err).ToNot(HaveOccurred())
		GinkgoWriter.Printf("map entry samples during restart (unix-ts count):\n%s\n", samples)

		By("Asserting the pod's index held both PolicyEndpoints at every write after the restart")
		lines := idxLogSince(check.Name, since, "Total number of PolicyEndpoint resources for podIdentifier "+serverID+" are")
		Expect(lines).ToNot(BeEmpty(), "the agent logged no write for %s after the restart", serverID)
		var counts []int
		for _, l := range lines {
			if m := idxCountRe.FindStringSubmatch(l[strings.Index(l, "Total number"):]); m != nil {
				n, _ := strconv.Atoi(m[1])
				counts = append(counts, n)
			}
		}
		GinkgoWriter.Printf("index sizes at each write after the restart, in log order: %v\n", counts)
		Expect(counts).ToNot(BeEmpty())
		for i, n := range counts {
			Expect(n).To(Equal(2), "write %d of %d after the restart was built from %d PolicyEndpoint(s), want 2; all: %v", i+1, len(counts), n, counts)
		}

		By("Asserting the ingress map has the same entry count after the restart")
		Expect(ingressKeyCount(check.Name, serverID)).To(Equal(preKeys))

		By("Asserting both clients still connect")
		for _, c := range clients {
			Expect(execConnect(namespace, c.Name, serverIP, 80)).To(Equal("CONNECTED"))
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

// ingressKeyCount returns the number of entries (IPv4 or IPv6 dump format) in the pod's ingress map, read with the
// agent CLI on the node.
func ingressKeyCount(checkPod, podID string) int {
	out, err := fw.PodManager.ExecInPod(namespace, checkPod,
		[]string{"chroot", "/host", "/opt/cni/bin/aws-eks-na-cli", "ebpf", "loaded-ebpfdata"})
	Expect(err).ToNot(HaveOccurred())
	state, err := testutils.ParseLoadedEBPFData(out)
	Expect(err).ToNot(HaveOccurred())
	id := state.MapIDs[podID+"/ingress_map"]
	Expect(id).To(BeNumerically(">", 0), "no ingress_map for %s in:\n%s", podID, out)
	dump, err := fw.PodManager.ExecInPod(namespace, checkPod,
		[]string{"chroot", "/host", "/opt/cni/bin/aws-eks-na-cli", "ebpf", "dump-maps", strconv.Itoa(id)})
	Expect(err).ToNot(HaveOccurred())
	return countDumpKeys(dump)
}

// dumpKeyLine matches one entry line of the agent CLI's dump-maps output: "Key: <ip>/<len>" on
// IPv4 and "Key : IP/Prefixlen - <ip>/<len>" on IPv6.
var dumpKeyLine = regexp.MustCompile(`^Key ?:`)

// countDumpKeys returns the number of map entries in a dump-maps output.
func countDumpKeys(dump string) int {
	n := 0
	for _, l := range strings.Split(dump, "\n") {
		if dumpKeyLine.MatchString(strings.TrimSpace(l)) {
			n++
		}
	}
	return n
}

// startIngressSampler runs a loop on the node that records the ingress map's entry count about
// every 100 ms. It looks the map up again each time because the ID can change across a restart.
func startIngressSampler(checkPod, podID string) {
	script := fmt.Sprintf(`rm -f %[1]s %[2]s
nohup sh -c '
while [ ! -e %[1]s ]; do
  ID=$(%[3]s loaded-ebpfdata 2>/dev/null | awk -v p="%[4]s" '"'"'/^=+$/ {cur=0} index($0, "Pod Identifier : " p " ") {cur=1} cur && /Map Name:/ {n=$NF} cur && /Map ID:/ && n=="ingress_map" {print $NF; exit}'"'"')
  if [ -n "$ID" ]; then
    C=$(%[3]s dump-maps $ID 2>/dev/null | grep -cE "^Key ?:")
    echo "$(date +%%s.%%N) $C" >> %[2]s
  fi
  sleep 0.1
done' >/dev/null 2>&1 &
`, idxStop, idxSamples, idxCLI, podID)
	_, err := fw.PodManager.ExecInPod(namespace, checkPod, []string{"chroot", "/host", "sh", "-c", script})
	Expect(err).ToNot(HaveOccurred())
}

func idxNodeTime(checkPod string) string {
	out, err := fw.PodManager.ExecInPod(namespace, checkPod, []string{"date", "-u", "+%Y-%m-%dT%H:%M:%S.%3N"})
	Expect(err).ToNot(HaveOccurred())
	return strings.TrimSpace(out)
}

// idxLogSince returns the agent log lines at or after since (node UTC) that contain pattern.
// It reads the current log and rotated backups, as the node rotates logs by size.
func idxLogSince(checkPod, since, pattern string) []string {
	script := fmt.Sprintf(`cd /var/log/aws-routed-eni && { cat %[1]s.log 2>/dev/null; echo; find . \( -name '%[1]s-*.log' -o -name '%[1]s-*.log.gz' \) -newermt '%[2]s' -exec sh -c 'for f; do case $f in *.gz) [ -e "${f%%.gz}" ] && continue;; esac; zcat -f "$f"; echo; done' _ {} +; } |
grep -F -e '%[4]s' | LC_ALL=C sort -u | awk -v s='%[3]s' 'match($0, /"ts":"[^"]*"/) && substr($0, RSTART+6, RLENGTH-7) >= s'`,
		idxLogName, strings.Replace(since, "T", " ", 1)+" UTC", since, pattern)
	var out string
	Eventually(func() (string, error) {
		var err error
		out, err = fw.PodManager.ExecInPod(namespace, checkPod, []string{"chroot", "/host", "sh", "-c", script})
		return out, err
	}, 30*time.Second, time.Second).ShouldNot(ContainSubstring("STDERR:"), "failed to read agent logs")
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	return lines
}
