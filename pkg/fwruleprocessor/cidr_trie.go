package fwruleprocessor

import (
	"net"
)

type cidrTrieNode struct {
	children [2]*cidrTrieNode
	cidrKey  string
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

// normalizeIP returns the IP in its canonical form (4 bytes for IPv4, 16 for IPv6)
// and whether it belongs to the v6 family. v4-mapped IPv6 addresses (::ffff:x.x.x.x)
// are normalized to their 4-byte IPv4 form so they match against the v4 sub-trie.
func normalizeIP(ip net.IP) (normalized net.IP, isV6 bool) {
	if v4 := ip.To4(); v4 != nil {
		return v4, false
	}
	if v6 := ip.To16(); v6 != nil {
		return v6, true
	}
	return nil, false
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
func (t *cidrTrie) insert(cidrStr string) {
	_, ipNet, err := net.ParseCIDR(cidrStr)
	if err != nil || ipNet == nil {
		log().Debugf("cidrTrie.insert: skipping key %q: parse error: %v", cidrStr, err)
		return
	}
	ip, isV6 := normalizeIP(ipNet.IP)
	if ip == nil {
		log().Debugf("cidrTrie.insert: skipping key %q: unparseable network IP", cidrStr)
		return
	}

	ones, bits := ipNet.Mask.Size()
	if bits == 0 {
		log().Debugf("cidrTrie.insert: skipping key %q: non-canonical mask", cidrStr)
		return
	}

	if !isV6 && bits == 128 {
		// v4-mapped IPv6 CIDR (e.g. ::ffff:10.0.0.0/104): normalizeIP converted
		// the IP to 4-byte v4 form, but the mask still reports 128-bit width.
		// Subtract the 96-bit v6 prefix to get the effective v4 prefix length.
		ones -= 96
	}

	maxBits := len(ip) * 8
	if ones < 0 || ones > maxBits {
		log().Debugf("cidrTrie.insert: skipping key %q: prefix length %d out of range for %d-bit family", cidrStr, ones, maxBits)
		return
	}

	node := t.rootFor(isV6)
	for i := 0; i < ones; i++ {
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
	node.cidrKey = ipNet.String()
}

// coversCIDR reports whether some key in the trie contains the whole of
// target, that is a key no longer than target's prefix that matches its
// leading bits. A longer key that only shares target's network address does
// not count. The walk stops at target's prefix length, so it visits at most
// one node per prefix bit however many keys the trie holds.
func (t *cidrTrie) coversCIDR(target *net.IPNet) bool {
	if target == nil {
		return false
	}
	ipBytes, isV6 := normalizeIP(target.IP)
	if ipBytes == nil {
		return false
	}
	ones, bits := target.Mask.Size()
	if bits == 0 {
		return false
	}
	if !isV6 && bits == 128 {
		// v4-mapped IPv6 CIDR: same adjustment as insert.
		ones -= 96
	}
	if ones < 0 || ones > len(ipBytes)*8 {
		return false
	}
	node := t.rootFor(isV6)
	for i := 0; ; i++ {
		if node.cidrKey != "" {
			return true
		}
		if i == ones {
			return false
		}
		bit := (ipBytes[i/8] >> uint(7-(i%8))) & 1
		if node.children[bit] == nil {
			return false
		}
		node = node.children[bit]
	}
}

// findContainingKeys walks the trie from root to leaf along the bits of ip,
// collecting all CIDR keys whose prefix contains the given address.
// Returns results from shortest prefix (closest to root) to longest.
func (t *cidrTrie) findContainingKeys(ip net.IP) []string {
	var result []string

	ipBytes, isV6 := normalizeIP(ip)
	if ipBytes == nil {
		return result
	}

	node := t.rootFor(isV6)
	if node.cidrKey != "" {
		result = append(result, node.cidrKey)
	}

	maxBits := len(ipBytes) * 8
	for i := 0; i < maxBits; i++ {
		byteIdx := i / 8
		bitIdx := 7 - (i % 8)
		bit := (ipBytes[byteIdx] >> uint(bitIdx)) & 1

		if node.children[bit] == nil {
			break
		}
		node = node.children[bit]

		if node.cidrKey != "" {
			result = append(result, node.cidrKey)
		}
	}

	return result
}
