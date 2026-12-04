package upgrade

import (
	"fmt"
	"strings"
	"time"

	agentutils "github.com/aws/aws-network-policy-agent/pkg/utils"
	"github.com/aws/aws-network-policy-agent/test/framework/utils"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	v1 "k8s.io/api/core/v1"
	network "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

/*
Tests agent upgrade and rollback between a "from" image and the image under test.

Each -upgrade-from-image is one scenario: start on the from image, upgrade to
the image under test (or -upgrade-to-image), then roll back to the from image.

What the agent must keep or reload depends on whether its eBPF binaries
changed. At startup the agent byte-compares each .bpf.o it ships with the copy
the previous agent installed in /opt/cni/bin (checkAndUpdateBPFBinaries):
  - events binary changed: every program, the global maps and the shared maps
    are reloaded
  - shared binary (tc.shared.bpf.o) changed, or a shared map pin is missing:
    every program and the shared maps are reloaded, and the global maps from
    the events binary are kept
  - only the ingress or egress binary changed: only that direction's programs
    are reloaded, and the other direction's programs and per-pod maps, the
    global maps and the shared maps are kept
  - nothing changed: program, per-pod map, global map and shared map IDs are
    all kept

The test makes the same comparison on the host's installed binaries before and
after each transition, so the expectations follow the images actually being
tested instead of being assumed from a version pair. It reads the IDs from the
pins of the workload pod and of the node-wide maps; see expectations_test.go.

IDs only show what was reloaded, not that the policy is back in the maps, so
after every transition the test also sends traffic: the workload's policy allows
one peer pod in each direction and denies everything else.

The from-image scenarios only reach the cases their two images happen to differ
in. The "restart on the image under test" specs force each case instead: they
append a byte to the host copy of one binary, which makes the agent see it as
changed, and restart the agent on that node. The agent installs its own copy
again, so the node heals.
*/
const (
	agentDaemonSet     = "aws-node"
	agentNamespace     = "kube-system"
	agentContainer     = "aws-eks-nodeagent"
	hostBinaryDir      = "/host/opt/cni/bin"
	agentSocket        = "/var/run/aws-node/npa.sock"
	agentLogFile       = "/var/log/aws-routed-eni/network-policy-agent.log"
	rolloutTimeout     = 5 * time.Minute
	enforcementTimeout = time.Minute
	podReadyTimeout    = 2 * time.Minute
	bpfSettleInterval  = 10 * time.Second
)

var _ = Describe("Agent Upgrade/Rollback", func() {
	for i, from := range upgradeFromImages {
		describeUpgradeScenario(i, from)
	}
})

func describeUpgradeScenario(index int, fromImage string) {
	Describe("from "+fromImage, Ordered, func() {
		// Distinct first segment per scenario: the agent drops the last
		// "-" segment of a pod name to build its identifier, so names that
		// differ only at the end would share eBPF pins.
		suffix := fmt.Sprintf("upgrade%d", index)

		var w *workload

		BeforeAll(func() {
			By("Setting agent image to the from image: " + fromImage)
			setAgentImage(fromImage)
			waitForAgentRollout(fromImage)

			By("Deploying the workload, its peers and the network policy")
			var err error
			w, err = deployWorkload(suffix)
			if err != nil {
				skipIfAgentUnreachable(w.server, fromImage)
			}
			Expect(err).ToNot(HaveOccurred())

			expectEnforcement(w, "before any transition")
		})

		It("should keep or reload BPF state on upgrade as the binary change requires", func() {
			runTransition(w, "upgrade to "+toImage, moveToImage(toImage))
		})

		It("should keep or reload BPF state on rollback as the binary change requires", func() {
			runTransition(w, "rollback to "+fromImage, moveToImage(fromImage))
		})

		AfterAll(func() {
			w.cleanup()
		})
	})
}

// Each case forces one binary to look changed to the agent on the image under
// test. An empty binary is a restart with nothing changed.
var _ = Describe("Agent restart on the image under test", Ordered, func() {
	var w *workload

	BeforeAll(func() {
		By("Setting agent image to the image under test: " + toImage)
		setAgentImage(toImage)
		waitForAgentRollout(toImage)

		By("Deploying the workload, its peers and the network policy")
		var err error
		w, err = deployWorkload("forced")
		Expect(err).ToNot(HaveOccurred())
		expectEnforcement(w, "before any restart")
	})

	for _, c := range []struct{ name, group string }{
		{"nothing changed", ""},
		{"only the ingress binary changed", "ingress"},
		{"only the egress binary changed", "egress"},
		{"the shared binary changed", "shared"},
		{"the events binary changed", "events"},
	} {
		c := c
		It("should keep or reload BPF state when "+c.name, func() {
			runTransition(w, "restart with "+c.name, forceChange(w, c.group))
		})
	}

	AfterAll(func() {
		w.cleanup()
	})
})

// workload is a pod the policy selects, a peer it allows in both directions and
// a pod it denies, each running a server on port 80.
type workload struct {
	server, peer, other *v1.Pod
	policies            []*network.NetworkPolicy
	nodeName, podID     string
}

const serverPort = 80

// deployWorkload creates the pods and the policy. On an error from creating the
// server pod it still returns the workload, with w.server as built, so the
// caller can look at its events and clean it up.
func deployWorkload(suffix string) (*workload, error) {
	// Names have no "-" so each pod has its own identifier: the agent drops the
	// last "-" segment, and names that share a first segment would share pins.
	w := &workload{server: buildServerPod(suffix+"wl", map[string]string{"app": "upgrade-test-" + suffix})}
	running, err := fw.PodManager.CreateAndWaitTillPodIsRunning(ctx, w.server, podReadyTimeout)
	if err != nil {
		return w, err
	}
	w.server = running
	w.nodeName = running.Spec.NodeName
	w.podID = agentutils.GetPodIdentifier(running.Name, running.Namespace)

	w.peer = buildServerPod(suffix+"peer", map[string]string{"role": "peer-" + suffix})
	w.peer, err = fw.PodManager.CreateAndWaitTillPodIsRunning(ctx, w.peer, podReadyTimeout)
	Expect(err).ToNot(HaveOccurred())
	w.other = buildServerPod(suffix+"other", map[string]string{"role": "other-" + suffix})
	w.other, err = fw.PodManager.CreateAndWaitTillPodIsRunning(ctx, w.other, podReadyTimeout)
	Expect(err).ToNot(HaveOccurred())

	// The peer and the other pod get an allow-all policy of their own. The agent
	// removes the pins of a pod a policy selects when the pod is deleted, but
	// leaves those of a pod no policy selects. Such pins keep pointing at the
	// maps of the agent that loaded them, and once an events binary change
	// replaces those maps, one of them makes the agent's recovery of every pod
	// on the node fail, which reloads programs a restart should keep.
	w.policies = []*network.NetworkPolicy{
		buildTestNetworkPolicy(suffix),
		buildAllowAllPolicy("peer-"+suffix, "role", "peer-"+suffix),
		buildAllowAllPolicy("other-"+suffix, "role", "other-"+suffix),
	}
	for _, policy := range w.policies {
		Expect(fw.NetworkPolicyManager.CreateNetworkPolicy(ctx, policy)).To(Succeed())
	}

	By("Waiting for BPF probes to be attached")
	time.Sleep(bpfSettleInterval)
	return w, nil
}

func (w *workload) cleanup() {
	if w == nil {
		return
	}
	for _, policy := range w.policies {
		fw.NetworkPolicyManager.DeleteNetworkPolicy(ctx, policy)
	}
	for _, p := range []*v1.Pod{w.server, w.peer, w.other} {
		if p != nil {
			fw.PodManager.DeleteAndWaitTillPodIsDeleted(ctx, p)
		}
	}
}

// moveToImage is a transition that changes the agent's image.
func moveToImage(image string) func(nodeState) *binaryChanges {
	return func(nodeState) *binaryChanges {
		setAgentImage(image)
		waitForAgentRollout(image)
		return nil
	}
}

// forceChange is a transition that restarts the agent on the workload's node
// after making the host copy of one binary differ from the agent's own. group
// is "ingress", "egress", "shared" or "events", or empty to change nothing.
func forceChange(w *workload, group string) func(nodeState) *binaryChanges {
	return func(before nodeState) *binaryChanges {
		var changes binaryChanges
		if group != "" {
			file, err := pickBinary(before.Binaries, group)
			Expect(err).ToNot(HaveOccurred())
			By("Appending a byte to the host copy of " + file)
			modified := modifyHostBinary(w.nodeName, file)
			changes, err = diffBinaries(before.Binaries, modified)
			Expect(err).ToNot(HaveOccurred())
			Expect(changes.any()).To(BeTrue(), "appending a byte to %s should change it", file)
		}
		By("Restarting the agent on " + w.nodeName)
		agent := agentPodOnNode(w.nodeName)
		Expect(fw.K8sClient.Delete(ctx, &agent)).To(Succeed())
		waitForAgentRollout(toImage)
		return &changes
	}
}

// runTransition runs move, which changes the agent, and checks the BPF state on
// the workload's node against what the change in installed binaries requires,
// then that the policy still decides traffic.
//
// move returns the binary changes it knows it caused, or nil to compare the
// installed binaries before and after.
func runTransition(w *workload, label string, move func(before nodeState) *binaryChanges) {
	By("Capturing BPF state before: " + label)
	before := captureBPFState(w.nodeName)
	Expect(before.Binaries).ToNot(BeEmpty(), "should have eBPF binaries in %s before: %s", hostBinaryDir, label)
	logState("Before: "+label, before, w.podID)

	agentBefore := agentPodOnNode(w.nodeName)
	By(label)
	forced := move(before)
	agentAfter := agentPodOnNode(w.nodeName)
	Expect(agentAfter.UID).ToNot(Equal(agentBefore.UID),
		"agent pod on %s should be replaced by: %s, but %s is still running", w.nodeName, label, agentBefore.Name)
	time.Sleep(bpfSettleInterval)

	By("Capturing BPF state after: " + label)
	after := captureBPFState(w.nodeName)
	logState("After: "+label, after, w.podID)

	var changes binaryChanges
	if forced != nil {
		changes = *forced
		Expect(after.Binaries).To(Equal(before.Binaries), "the agent should install its own binaries again")
	} else {
		var err error
		changes, err = diffBinaries(before.Binaries, after.Binaries)
		Expect(err).ToNot(HaveOccurred())
	}
	r, mismatches := validateBPFState(before, after, w.podID, changes)
	By(fmt.Sprintf("Validated %s with binary changes: %s; expected reloads: %s", label, changes, r))
	Expect(mismatches).To(BeEmpty(), "BPF state after %s does not match binary changes %s (expected reloads: %s)",
		label, changes, r)

	expectEnforcement(w, "after "+label)
}

// expectEnforcement checks the policy with traffic. The allowed directions get
// time to come back after a restart; the denied ones must hold once they do.
func expectEnforcement(w *workload, when string) {
	By("Checking enforcement " + when)
	Eventually(func(g Gomega) {
		ok, err := connects(w.peer, w.server)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(ok).To(BeTrue(), "peer -> workload should be allowed by the ingress rule")
		ok, err = connects(w.server, w.peer)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(ok).To(BeTrue(), "workload -> peer should be allowed by the egress rule")
	}, enforcementTimeout, 5*time.Second).Should(Succeed())

	ok, err := connects(w.other, w.server)
	Expect(err).ToNot(HaveOccurred())
	Expect(ok).To(BeFalse(), "other -> workload should be denied")
	ok, err = connects(w.server, w.other)
	Expect(err).ToNot(HaveOccurred())
	Expect(ok).To(BeFalse(), "workload -> other should be denied")
}

// connects reports whether from can open a TCP connection to to's server.
func connects(from, to *v1.Pod) (bool, error) {
	script := fmt.Sprintf(`import socket
try:
 socket.create_connection(('%s',%d),timeout=3).close();print('CONNECTED')
except OSError:
 print('BLOCKED')`, to.Status.PodIP, serverPort)
	out, err := fw.PodManager.ExecInPod(from.Namespace, from.Name, []string{"python3", "-c", script})
	if err != nil {
		return false, err
	}
	return strings.Contains(out, "CONNECTED"), nil
}

// logState prints the workload pod's pins and the node-wide pins.
func logState(label string, s nodeState, podID string) {
	var b strings.Builder
	for _, dir := range []string{"ingress", "egress"} {
		p := s.Progs[progPin(podID, dir)]
		fmt.Fprintf(&b, "  program %s: id=%d maps=%v\n", progPin(podID, dir), p.ID, p.MapIDs)
	}
	for pin, id := range s.Maps {
		if strings.HasPrefix(pin, podID+"_") || strings.HasPrefix(pin, "global_") {
			fmt.Fprintf(&b, "  map %s: id=%d\n", pin, id)
		}
	}
	GinkgoWriter.Printf("%s:\n%s  binaries=%v\n", label, b.String(), s.Binaries)
}

// skipIfAgentUnreachable skips the scenario when the workload pod could not
// start because the from agent never came up to serve CNI ADD, which happens
// when that agent cannot start against the installed VPC CNI. The image under
// test has not run yet at that point, so this is a limit of the scenario, not
// a failure.
//
// The sandbox error reads the same whether the agent is unreachable or rejected
// the ADD, so it only identifies the case. Whether the agent serves its socket
// on the node decides: a running agent that rejected the ADD fails the test.
func skipIfAgentUnreachable(pod *v1.Pod, fromImage string) {
	current := &v1.Pod{}
	if err := fw.K8sClient.Get(ctx, client.ObjectKeyFromObject(pod), current); err != nil || current.Spec.NodeName == "" {
		GinkgoWriter.Printf("pod %s not scheduled (err: %v), not a CNI ADD failure\n", pod.Name, err)
		return
	}
	events := &v1.EventList{}
	err := fw.K8sClient.List(ctx, events, client.InNamespace(pod.Namespace),
		client.MatchingFields{"involvedObject.name": pod.Name})
	if err != nil {
		GinkgoWriter.Printf("listing events for %s: %v\n", pod.Name, err)
		return
	}
	var sandboxErr string
	for _, e := range events.Items {
		if e.Reason == "FailedCreatePodSandBox" && strings.Contains(strings.ToLower(e.Message), "network policy") {
			sandboxErr = e.Message
		}
	}
	if sandboxErr == "" {
		return
	}

	serving, logTail := agentStatusOnNode(current.Spec.NodeName)
	GinkgoWriter.Printf("agent on %s serving %s: %t; last agent log lines:\n%s\n",
		current.Spec.NodeName, agentSocket, serving, logTail)
	if serving {
		// The agent is up and refused the ADD: a real failure of the from image.
		return
	}
	skippedFromImages = append(skippedFromImages, fromImage)
	// AfterAll deletes the pod.
	Skip(fmt.Sprintf("from image %s never served %s on %s, likely incompatible with the installed VPC CNI; "+
		"pass a newer -upgrade-from-image. Sandbox error: %s\nLast agent log lines:\n%s",
		fromImage, agentSocket, current.Spec.NodeName, sandboxErr, logTail))
}

// agentStatusOnNode reports whether the agent on nodeName accepts connections
// on its socket, and returns the tail of its log file.
func agentStatusOnNode(nodeName string) (serving bool, logTail string) {
	withCheckPod(nodeName, func(podName string) {
		connect := fmt.Sprintf("import socket; s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(%q)", agentSocket)
		_, connectErr := fw.PodManager.ExecInPod(namespace, podName,
			[]string{"chroot", "/host", "python3", "-c", connect})
		serving = connectErr == nil
		var err error
		logTail, err = fw.PodManager.ExecInPod(namespace, podName,
			[]string{"chroot", "/host", "tail", "-n", "20", agentLogFile})
		if err != nil {
			logTail = fmt.Sprintf("<reading %s: %v>", agentLogFile, err)
		}
	})
	return serving, logTail
}

func getAgentDaemonSet() (*appsv1.DaemonSet, error) {
	ds := &appsv1.DaemonSet{}
	err := fw.K8sClient.Get(ctx, client.ObjectKey{Name: agentDaemonSet, Namespace: agentNamespace}, ds)
	return ds, err
}

func agentContainerOf(spec *v1.PodSpec) *v1.Container {
	for i := range spec.Containers {
		if spec.Containers[i].Name == agentContainer {
			return &spec.Containers[i]
		}
	}
	return nil
}

func currentAgentImage() string {
	ds, err := getAgentDaemonSet()
	Expect(err).ToNot(HaveOccurred())
	c := agentContainerOf(&ds.Spec.Template.Spec)
	Expect(c).ToNot(BeNil(), "container %s not found in DaemonSet %s/%s", agentContainer, agentNamespace, agentDaemonSet)
	return c.Image
}

// setAgentImage retries on conflict: the vpc-cni addon manager and kubectl can
// update aws-node between our read and write.
func setAgentImage(image string) {
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		ds, err := getAgentDaemonSet()
		if err != nil {
			return err
		}
		c := agentContainerOf(&ds.Spec.Template.Spec)
		if c == nil {
			return fmt.Errorf("container %s not found in DaemonSet %s/%s", agentContainer, agentNamespace, agentDaemonSet)
		}
		c.Image = image
		return fw.K8sClient.Update(ctx, ds)
	})
	Expect(err).ToNot(HaveOccurred())
}

// waitForAgentRollout waits until the DaemonSet has rolled out and every agent
// pod runs image and is ready. DaemonSet status alone does not show which image
// the pods run.
func waitForAgentRollout(image string) {
	Eventually(func() error {
		ds, err := getAgentDaemonSet()
		if err != nil {
			return err
		}
		s := ds.Status
		if s.ObservedGeneration < ds.Generation || s.UpdatedNumberScheduled != s.DesiredNumberScheduled ||
			s.NumberReady != s.DesiredNumberScheduled || s.NumberAvailable != s.DesiredNumberScheduled {
			return fmt.Errorf("DaemonSet not rolled out: %+v", s)
		}
		pods, err := listAgentPods(ds)
		if err != nil {
			return err
		}
		if int32(len(pods)) != s.DesiredNumberScheduled {
			return fmt.Errorf("%d agent pods, want %d", len(pods), s.DesiredNumberScheduled)
		}
		for _, p := range pods {
			if err := agentRunsImage(&p, image); err != nil {
				return err
			}
		}
		return nil
	}, rolloutTimeout, 5*time.Second).Should(Succeed(), "agent should roll out to %s", image)
}

// listAgentPods returns the aws-node pods that are not being deleted.
func listAgentPods(ds *appsv1.DaemonSet) ([]v1.Pod, error) {
	list := &v1.PodList{}
	err := fw.K8sClient.List(ctx, list, client.InNamespace(agentNamespace),
		client.MatchingLabels(ds.Spec.Selector.MatchLabels))
	if err != nil {
		return nil, err
	}
	var pods []v1.Pod
	for _, p := range list.Items {
		if p.DeletionTimestamp == nil {
			pods = append(pods, p)
		}
	}
	return pods, nil
}

func agentRunsImage(p *v1.Pod, image string) error {
	c := agentContainerOf(&p.Spec)
	if c == nil {
		return fmt.Errorf("pod %s has no %s container", p.Name, agentContainer)
	}
	if c.Image != image {
		return fmt.Errorf("pod %s runs %s, want %s", p.Name, c.Image, image)
	}
	for _, cs := range p.Status.ContainerStatuses {
		if cs.Name == agentContainer {
			if !cs.Ready {
				return fmt.Errorf("pod %s: %s not ready", p.Name, agentContainer)
			}
			return nil
		}
	}
	return fmt.Errorf("pod %s: no status for %s", p.Name, agentContainer)
}

// agentPodOnNode returns the agent pod running on nodeName.
func agentPodOnNode(nodeName string) v1.Pod {
	ds, err := getAgentDaemonSet()
	Expect(err).ToNot(HaveOccurred())
	pods, err := listAgentPods(ds)
	Expect(err).ToNot(HaveOccurred())
	for _, p := range pods {
		if p.Spec.NodeName == nodeName {
			return p
		}
	}
	Fail(fmt.Sprintf("no agent pod on node %s", nodeName))
	return v1.Pod{}
}

// buildServerPod is a pod that serves HTTP on serverPort and has python3 to
// open connections with.
func buildServerPod(name string, labels map[string]string) *v1.Pod {
	bind := "0.0.0.0"
	if fw.Options.IpFamily == "IPv6" {
		bind = "::"
	}
	return &v1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: labels},
		Spec: v1.PodSpec{
			Containers: []v1.Container{{
				Name:    "server",
				Image:   utils.PythonImage,
				Command: []string{"python3", "-m", "http.server", fmt.Sprint(serverPort), "--bind", bind},
				Ports:   []v1.ContainerPort{{ContainerPort: serverPort}},
			}},
		},
	}
}

// buildTestNetworkPolicy selects the workload and allows the peer, on the server
// port, in both directions. Everything else to and from the workload is denied.
func buildTestNetworkPolicy(suffix string) *network.NetworkPolicy {
	tcp := v1.ProtocolTCP
	port := intstr.FromInt32(serverPort)
	peers := []network.NetworkPolicyPeer{{
		PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"role": "peer-" + suffix}},
	}}
	ports := []network.NetworkPolicyPort{{Protocol: &tcp, Port: &port}}
	return &network.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrade-test-policy-" + suffix, Namespace: namespace},
		Spec: network.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "upgrade-test-" + suffix}},
			PolicyTypes: []network.PolicyType{network.PolicyTypeIngress, network.PolicyTypeEgress},
			Ingress:     []network.NetworkPolicyIngressRule{{From: peers, Ports: ports}},
			Egress:      []network.NetworkPolicyEgressRule{{To: peers, Ports: ports}},
		},
	}
}

// buildAllowAllPolicy selects the pods with label key=value and allows all their
// traffic.
func buildAllowAllPolicy(name, key, value string) *network.NetworkPolicy {
	return &network.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "upgrade-test-allow-" + name, Namespace: namespace},
		Spec: network.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{key: value}},
			PolicyTypes: []network.PolicyType{network.PolicyTypeIngress, network.PolicyTypeEgress},
			Ingress:     []network.NetworkPolicyIngressRule{{}},
			Egress:      []network.NetworkPolicyEgressRule{{}},
		},
	}
}

// withCheckPod runs f with a privileged pod on nodeName that can chroot into
// the host.
func withCheckPod(nodeName string, f func(podName string)) {
	checkPod := utils.BuildBPFCheckPod(namespace, nodeName)
	checkPod, err := fw.PodManager.CreateAndWaitTillPodIsRunning(ctx, checkPod, podReadyTimeout)
	Expect(err).ToNot(HaveOccurred())
	defer fw.PodManager.DeleteAndWaitTillPodIsDeleted(ctx, checkPod)
	f(checkPod.Name)
}

// hashHostBinaries returns the sha256 of each eBPF binary the agent installed
// on the host, as seen from a check pod.
func hashHostBinaries(podName string) map[string]string {
	hashes, err := fw.PodManager.ExecInPod(namespace, podName,
		[]string{"sh", "-c", "cd " + hostBinaryDir + " && sha256sum *.bpf.o"})
	Expect(err).ToNot(HaveOccurred(), "failed to hash eBPF binaries in %s", hostBinaryDir)
	binaries, err := parseSHA256Sums(hashes)
	Expect(err).ToNot(HaveOccurred(), "failed to parse sha256sum output:\n%s", hashes)
	return binaries
}

// modifyHostBinary appends a byte to the host copy of file, which the agent
// compares its own copy with at startup, and returns the hashes after.
func modifyHostBinary(nodeName, file string) map[string]string {
	var modified map[string]string
	withCheckPod(nodeName, func(podName string) {
		_, err := fw.PodManager.ExecInPod(namespace, podName,
			[]string{"sh", "-c", "printf x >> " + hostBinaryDir + "/" + file})
		Expect(err).ToNot(HaveOccurred(), "failed to modify %s", file)
		modified = hashHostBinaries(podName)
	})
	return modified
}

// captureBPFState reads the agent's pins and the installed eBPF binaries on
// nodeName. The pin probe runs on the host's python3, as the nodes have no
// bpftool.
func captureBPFState(nodeName string) nodeState {
	var state nodeState
	withCheckPod(nodeName, func(podName string) {
		out, err := fw.PodManager.ExecInPod(namespace, podName, []string{"chroot", "/host", "python3", "-c",
			pinProbeScript, agentutils.BPF_PROGRAMS_PIN_PATH_DIRECTORY, agentutils.BPF_MAPS_PIN_PATH_DIRECTORY})
		Expect(err).ToNot(HaveOccurred(), "pin probe failed: %s", out)
		pins, err := parsePinProbeOutput(out)
		Expect(err).ToNot(HaveOccurred(), "unparseable pin probe output:\n%s", out)
		state = nodeState{pinState: pins, Binaries: hashHostBinaries(podName)}
	})
	return state
}
