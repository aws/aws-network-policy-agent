package ebpf

import (
	"net/netip"
	"testing"

	goelf "github.com/aws/aws-ebpf-sdk-go/pkg/elfparser"
	"github.com/aws/aws-network-policy-agent/pkg/utils"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestRecoverPodProgramsKernel checks that an agent restarted with the same
// binaries finds both of a pod's programs with all their maps. Recovery fails
// for the whole node if any program's map isn't pinned.
func TestRecoverPodProgramsKernel(t *testing.T) {
	dir, _ := requireBPFKernelTests(t)
	for _, fam := range []family{
		{"v4", netip.AddrPort{}, netip.AddrPort{}, EVENTS_BINARY, TC_EGRESS_BINARY, []string{TC_INGRESS_BINARY}},
		{"v6", netip.AddrPort{}, netip.AddrPort{}, EVENTS_V6_BINARY, TC_V6_EGRESS_BINARY, []string{TC_V6_INGRESS_BINARY}},
	} {
		t.Run(fam.name, func(t *testing.T) {
			loadFamily(t, dir, fam, fam.ingressBinaries[0])
			sdk := goelf.New(goelf.Config{NamespacedMaps: utils.NamespacedBPFMaps})
			_, err := sdk.RecoverGlobalMaps()
			require.NoError(t, err)
			recovered, err := sdk.RecoverAllBpfProgramsAndMaps()
			require.NoError(t, err)
			for _, direction := range []string{"ingress", "egress"} {
				prog, ok := recovered[utils.GetBPFPinPathFromPodIdentifier(testPinPrefix+"POD", direction)]
				require.True(t, ok, "%s program recovered", direction)
				t.Cleanup(func() { unix.Close(prog.Program.ProgFD) })
				for _, name := range utils.NamespacedBPFMapsForDirection(direction) {
					require.NotZero(t, prog.Maps[name].MapFD, "%s program's %s recovered", direction, name)
				}
			}
		})
	}
}
