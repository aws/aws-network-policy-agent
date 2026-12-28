package restart

import "testing"

func TestCountDumpKeys(t *testing.T) {
	ipv4 := "Key: 10.0.1.5/32\nValue ***\nProtocol - 6\n*****\nKey: 10.0.2.0/24\nValue ***\n"
	ipv6 := "Key : IP/Prefixlen - fd00::5/128 \n  Protocol 6\nKey : IP/Prefixlen - fd00:1::/64 \n  Protocol 17\n"
	for name, tc := range map[string]struct {
		dump string
		want int
	}{
		"ipv4":  {ipv4, 2},
		"ipv6":  {ipv6, 2},
		"empty": {"", 0},
		"other": {"Keysize 8 Valuesize 4\nMap ID: 3\n", 0},
	} {
		if got := countDumpKeys(tc.dump); got != tc.want {
			t.Errorf("%s: got %d, want %d", name, got, tc.want)
		}
	}
}
