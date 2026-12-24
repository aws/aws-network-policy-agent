package ebpf

import (
	"fmt"
	"strings"

	"github.com/aws/aws-network-policy-agent/test/framework"
	"github.com/aws/aws-network-policy-agent/test/framework/manifest"
	"github.com/aws/aws-network-policy-agent/test/framework/utils"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	v1 "k8s.io/api/core/v1"
	network "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

/*
TCP behind a Hop-by-Hop header

Policy must match the protocol and ports of the transport header behind a Hop-by-Hop
header. The client sets IPV6_HOPOPTS on its TCP socket, so every segment of the
connection carries the header.
*/
var _ = Describe("TCP behind a Hop-by-Hop header", func() {

	const (
		allowedPort = 80
		otherPort   = 8080
		serverApp   = "hbh-srv-l4"
		clientApp   = "hbh-cli-l4"
	)

	var (
		serverPod *v1.Pod
		clientPod *v1.Pod
		serverIP  string
		policy    *network.NetworkPolicy
	)

	BeforeEach(func() {
		if framework.GlobalOptions.IpFamily != "IPv6" {
			Skip("Hop-by-Hop handling is IPv6 only")
		}

		By("Creating server deployment")
		serverDeployment := hbhDeployment(serverApp, []string{"python3", "-c", fmt.Sprintf(hbhL4ServerScript, allowedPort, otherPort)}, nil)
		DeferCleanup(fw.DeleteDeploymentAndWaitForPodGone, ctx, serverDeployment)
		serverPod = fw.CreateSingleReplicaAndGetPod(ctx, serverDeployment)
		serverIP = serverPod.Status.PodIP
		Expect(isV6(serverIP)).To(BeTrue(), "server must have an IPv6 address")

		By("Creating client deployment on the same node")
		clientDeployment := hbhDeployment(clientApp, []string{"sleep", "infinity"}, map[string]string{
			"kubernetes.io/os":       "linux",
			"kubernetes.io/hostname": serverPod.Spec.NodeName,
		})
		DeferCleanup(fw.DeleteDeploymentAndWaitForPodGone, ctx, clientDeployment)
		clientPod = fw.CreateSingleReplicaAndGetPod(ctx, clientDeployment)

		By("Both ports are served before any policy, so a denial is the policy's")
		for _, port := range []int{allowedPort, otherPort} {
			Eventually(func() (string, error) {
				return hbhConnect(clientPod.Name, serverIP, port)
			}, utils.ProbeTimeout, utils.ProbeInterval).Should(Equal(connected))
		}
	})

	AfterEach(func() {
		if policy != nil {
			fw.NetworkPolicyManager.DeleteNetworkPolicy(ctx, policy)
			policy = nil
		}
	})

	enforce := func(spec network.NetworkPolicySpec) {
		policy = &network.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "hbh-l4-allow-port", Namespace: namespace},
			Spec:       spec,
		}
		Expect(fw.NetworkPolicyManager.CreateNetworkPolicy(ctx, policy)).To(Succeed())
		Eventually(func() (string, error) {
			return tryConnect(namespace, clientPod.Name, serverIP, otherPort, 0)
		}, utils.EnforcementTimeout, utils.ProbeInterval).Should(Equal(blocked),
			"port-specific allow never took effect")
	}

	verify := func() {
		By("Hop-by-Hop TCP to the allowed port connects")
		Eventually(func() (string, error) {
			return hbhConnect(clientPod.Name, serverIP, allowedPort)
		}, utils.ProbeTimeout, utils.ProbeInterval).Should(Equal(connected))

		By("Hop-by-Hop TCP to another port is denied")
		Consistently(func() (string, error) {
			return hbhConnect(clientPod.Name, serverIP, otherPort)
		}, utils.StabilityWindow, utils.ProbeInterval).Should(Equal(blocked))
	}

	tcpPort := func(port int) []network.NetworkPolicyPort {
		protocol := v1.ProtocolTCP
		p := intstr.FromInt32(int32(port))
		return []network.NetworkPolicyPort{{Protocol: &protocol, Port: &p}}
	}

	It("matches the transport port behind Hop-by-Hop on ingress", func() {
		enforce(network.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": serverApp}},
			PolicyTypes: []network.PolicyType{network.PolicyTypeIngress},
			Ingress: []network.NetworkPolicyIngressRule{{
				From:  []network.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": clientApp}}}},
				Ports: tcpPort(allowedPort),
			}},
		})
		verify()
	})

	It("matches the transport port behind Hop-by-Hop on egress", func() {
		enforce(network.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": clientApp}},
			PolicyTypes: []network.PolicyType{network.PolicyTypeEgress},
			Egress: []network.NetworkPolicyEgressRule{{
				To:    []network.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": serverApp}}}},
				Ports: tcpPort(allowedPort),
			}},
		})
		verify()
	})
})

func hbhDeployment(name string, command []string, nodeSelector map[string]string) *appsv1.Deployment {
	builder := manifest.NewDefaultDeploymentBuilder().
		Name(name).Namespace(namespace).Replicas(1).AddLabel("app", name).
		Container(v1.Container{
			Name:    name,
			Image:   "public.ecr.aws/docker/library/python:3.11-slim",
			Command: command,
			SecurityContext: &v1.SecurityContext{
				Capabilities: &v1.Capabilities{Add: []v1.Capability{"NET_RAW"}},
			},
		})
	if nodeSelector != nil {
		builder.NodeSelector(nodeSelector)
	}
	return builder.Build()
}

// hbhConnect connects from pod to ip:port with a PadN-only Hop-by-Hop header on every
// segment.
func hbhConnect(pod, ip string, port int) (string, error) {
	out, err := execInPod(namespace, pod, "hbhConnect", fmt.Sprintf(hbhConnectScript, ip, port))
	if err != nil {
		return "", err
	}
	if strings.Contains(out, connected) {
		return connected, nil
	}
	return blocked, nil
}

const hbhConnectScript = `import socket
s=socket.socket(socket.AF_INET6,socket.SOCK_STREAM);s.settimeout(3)
s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_HOPOPTS,b'\x00\x00\x01\x04\x00\x00\x00\x00')
try:
 s.connect(('%s',%d));s.send(b'hi');s.recv(64);print('CONNECTED')
except:
 print('BLOCKED')
finally:
 s.close()`

const hbhL4ServerScript = `import socket,threading
def serve(p):
 s=socket.socket(socket.AF_INET6,socket.SOCK_STREAM);s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
 s.bind(('::',p));s.listen(16)
 while True:
  c,_=s.accept()
  try:c.recv(512);c.send(b'ok\n')
  finally:c.close()
for p in (%d,%d):threading.Thread(target=serve,args=(p,),daemon=True).start()
threading.Event().wait()`
