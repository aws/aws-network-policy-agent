package fwruleprocessor

import "net/netip"

type cidrTrieNode struct {
	children [2]*cidrTrieNode
	cidrKey  netip.Prefix
}

// cidrTrie keeps IPv4 and IPv6 in separate sub-tries to avoid cross-family prefix collisions.
type cidrTrie struct {
	v4Root *cidrTrieNode
	v6Root *cidrTrieNode
}

func newCIDRTrie() *cidrTrie {
	return &cidrTrie{
		v4Root: &cidrTrieNode{},
		v6Root: &cidrTrieNode{},
	}
}

func (t *cidrTrie) rootFor(isV6 bool) *cidrTrieNode {
	if isV6 {
		return t.v6Root
	}
	return t.v4Root
}

// insert adds a CIDR key to the trie at the position determined by the network
// prefix bits. The key is stored at the node corresponding to the last prefix bit,
// so findContainingKeys can collect it when traversing an address that falls within
// this prefix.
func (t *cidrTrie) insert(prefix netip.Prefix) {
	if !prefix.IsValid() {
		return
	}
	prefix = canonicalPrefix(prefix)
	ip := prefix.Addr().AsSlice()

	node := t.rootFor(prefix.Addr().Is6())
	for i := range prefix.Bits() {
		byteIdx := i / 8
		bitIdx := 7 - (i % 8)
		bit := (ip[byteIdx] >> uint(bitIdx)) & 1

		if node.children[bit] == nil {
			node.children[bit] = &cidrTrieNode{}
		}
		node = node.children[bit]
	}
	// Store the canonical form (host bits masked) so the key matches
	// what the caller uses in the nonHostCIDRs map.
	node.cidrKey = prefix
}

// coversCIDR reports whether some key in the trie contains the whole of
// target, that is a key no longer than target's prefix that matches its
// leading bits. A longer key that only shares target's network address does
// not count. The walk stops at target's prefix length, so it visits at most
// one node per prefix bit however many keys the trie holds.
func (t *cidrTrie) coversCIDR(target netip.Prefix) bool {
	if !target.IsValid() {
		return false
	}
	target = canonicalPrefix(target)
	ip := target.Addr().AsSlice()
	node := t.rootFor(target.Addr().Is6())
	for i := range target.Bits() {
		if node.cidrKey.IsValid() {
			return true
		}
		bit := (ip[i/8] >> uint(7-i%8)) & 1
		node = node.children[bit]
		if node == nil {
			return false
		}
	}
	return node.cidrKey.IsValid()
}

// findContainingKeys walks the trie from root to leaf along the bits of ip,
// collecting all CIDR keys whose prefix contains the given address.
// Returns results from shortest prefix (closest to root) to longest.
func (t *cidrTrie) findContainingKeys(ip netip.Addr) []netip.Prefix {
	var result []netip.Prefix

	if !ip.IsValid() {
		return result
	}
	ip = ip.Unmap()
	ipBytes := ip.AsSlice()

	node := t.rootFor(ip.Is6())
	if node.cidrKey.IsValid() {
		result = append(result, node.cidrKey)
	}

	for i := range ip.BitLen() {
		byteIdx := i / 8
		bitIdx := 7 - (i % 8)
		bit := (ipBytes[byteIdx] >> uint(bitIdx)) & 1

		if node.children[bit] == nil {
			break
		}
		node = node.children[bit]

		if node.cidrKey.IsValid() {
			result = append(result, node.cidrKey)
		}
	}

	return result
}
