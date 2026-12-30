package conntrack

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRecheckerGroupsRequests(t *testing.T) {
	var r Rechecker
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() { defer wg.Done(); r.Request("eni1", "eni2") }()
	}
	wg.Wait()
	assert.Len(t, r.wake, 1)
	assert.ElementsMatch(t, []string{"eni1", "eni2"}, r.take())
	assert.Empty(t, r.take())

	r.Request("eni3")
	assert.Equal(t, []string{"eni3"}, r.take())
}

func TestRecheckerIgnoresEmptyRequest(t *testing.T) {
	var r Rechecker
	r.Request()
	assert.Nil(t, r.wake)
}

func TestResolveIfindexesSkipsMissingInterfaces(t *testing.T) {
	ifindexes, err := resolveIfindexes([]string{"lo", "no-such-veth"})
	require.NoError(t, err)
	assert.Len(t, ifindexes, 1)
}
