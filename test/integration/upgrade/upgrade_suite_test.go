package upgrade

import (
	"context"
	"flag"
	"strings"
	"testing"

	"github.com/aws/aws-network-policy-agent/test/framework"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var (
	fw        *framework.Framework
	ctx       context.Context
	namespace = "upgrade-test"

	// Set by the flags below. Defined here rather than in framework.Options
	// because only this suite uses them.
	upgradeFromImages imageList
	upgradeToImage    string

	// The agent image on the cluster when the suite started. It is the image
	// under test unless -upgrade-to-image overrides it, and the suite puts it
	// back when it finishes.
	originalAgentImage string
	toImage            string

	// From images whose scenario skipped because the agent never came up.
	skippedFromImages []string
)

// imageList is a repeatable string flag that also takes comma-separated values.
type imageList []string

func (l *imageList) String() string { return strings.Join(*l, ",") }

func (l *imageList) Set(v string) error {
	for _, image := range strings.Split(v, ",") {
		if image = strings.TrimSpace(image); image != "" {
			*l = append(*l, image)
		}
	}
	return nil
}

func init() {
	flag.Var(&upgradeFromImages, "upgrade-from-image",
		"Required. Agent image to upgrade from and roll back to, e.g. the one the vpc-cni addon ships. "+
			"Repeat the flag or separate images with commas for more scenarios")
	flag.StringVar(&upgradeToImage, "upgrade-to-image", "",
		"Agent image to upgrade to. Defaults to the agent image already on the cluster, i.e. the image under test")
}

func TestAgentUpgrade(t *testing.T) {
	// Checked here rather than in BeforeSuite: with no from image there are no
	// specs, Ginkgo skips BeforeSuite and the suite would pass having run nothing.
	if len(upgradeFromImages) == 0 {
		t.Fatal("-upgrade-from-image is required")
	}
	RegisterFailHandler(Fail)
	RunSpecs(t, "Agent Upgrade Test Suite")
}

var _ = BeforeSuite(func() {
	fw = framework.New(framework.GlobalOptions)
	ctx = context.Background()

	originalAgentImage = currentAgentImage()
	toImage = upgradeToImage
	if toImage == "" {
		toImage = originalAgentImage
	}
	GinkgoWriter.Printf("Agent image at suite start: %s\nUpgrade target: %s\n", originalAgentImage, toImage)

	// Upgrading to the image already running is a no-op that would pass without
	// testing anything. A run aborted before it restored the image can leave a
	// from image on the cluster, which then becomes the default target.
	for _, from := range upgradeFromImages {
		Expect(from).ToNot(Equal(toImage),
			"from image is the same as the upgrade target %s; pass a different -upgrade-from-image, "+
				"or -upgrade-to-image if a previous run left a from image on aws-node", toImage)
	}

	// Cleanups are separate nodes, so the namespace is deleted even if the
	// restore fails. They run last-registered first.
	err := fw.NamespaceManager.CreateNamespace(ctx, namespace)
	Expect(err).ToNot(HaveOccurred())
	DeferCleanup(func() {
		err := fw.NamespaceManager.DeleteAndWaitTillNamespaceDeleted(ctx, namespace)
		Expect(err).ToNot(HaveOccurred())
	})

	// Later suites run against whatever image this suite leaves behind, so put
	// the original one back even if a scenario failed partway.
	DeferCleanup(func() {
		if currentAgentImage() != originalAgentImage {
			By("Restoring the original agent image: " + originalAgentImage)
			setAgentImage(originalAgentImage)
			waitForAgentRollout(originalAgentImage)
		}
	})
})

// A run where every scenario skipped tested nothing, so it fails rather than
// passing with 0 specs run.
var _ = AfterSuite(func() {
	if len(skippedFromImages) > 0 && len(skippedFromImages) == len(upgradeFromImages) {
		Fail("every from image was skipped, so no upgrade was tested: " + strings.Join(skippedFromImages, ", "))
	}
})
