package ebpf

import "fmt"

// WritePodState writes ingressState and egressState for podIdentifier under key
// (POD_STATE_MAP_KEY or CLUSTER_POLICY_POD_STATE_MAP_KEY). Equal states go in one
// UpdatePodStateEbpfMaps call, unequal states in one call per direction. In both cases the
// client writes the ingress and egress maps separately and joins the errors, so a failure
// can leave one direction written and the other not; callers return the error so the
// reconcile is retried.
func WritePodState(c BpfClient, podIdentifier string, key, ingressState, egressState int) error {
	if ingressState == egressState {
		return c.UpdatePodStateEbpfMaps(podIdentifier, key, ingressState, true, true)
	}
	if err := c.UpdatePodStateEbpfMaps(podIdentifier, key, ingressState, true, false); err != nil {
		return fmt.Errorf("ingress: %w", err)
	}
	if err := c.UpdatePodStateEbpfMaps(podIdentifier, key, egressState, false, true); err != nil {
		return fmt.Errorf("egress: %w", err)
	}
	return nil
}
