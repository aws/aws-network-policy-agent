package ebpf

// WritePodState writes ingressState and egressState for podIdentifier under key
// (POD_STATE_MAP_KEY or CLUSTER_POLICY_POD_STATE_MAP_KEY). The client writes a shared
// generation with both directional states so reverse-tuple conntrack hits can tell when
// either direction's rules changed.
func WritePodState(c BpfClient, podIdentifier string, key, ingressState, egressState int) error {
	return c.UpdatePodStateEbpfMaps(podIdentifier, key, ingressState, egressState, true, true)
}
