package controllers

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func manyPolicySpecs(n int) []sliceSpec {
	specs := make([]sliceSpec, n)
	for i := range specs {
		parent := fmt.Sprintf("np-%04d", i)
		specs[i] = sliceSpec{name: parent + "-aaaaa", parent: parent,
			pods: []podRef{localPod("web-aaa", "10.1.1.1")}, ingress: []ruleRef{allow("10.0.0.0/24")}}
	}
	return specs
}

// Many ADDs that start while the seed runs all return, and every one that waited reads the whole index.
func TestIndexSeed_ManyAddsRaceTheSeed(t *testing.T) {
	const policies, adds = 500, 64
	specs := manyPolicySpecs(policies)
	fx := newPEFixture(t)
	fx.setSlices(specs...)
	id := identifierOf("web-aaa")

	seedDone := make(chan error, 1)
	go func() { seedDone <- fx.reconcileEvent(specs[0].name) }()
	require.Eventually(t, func() bool { return fx.r.seeding.Load() != nil || fx.r.indexSeeded.Load() }, 5*time.Second, 10*time.Microsecond)

	var wg sync.WaitGroup
	var partial, returned atomic.Int32
	for i := 0; i < adds; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fx.r.WaitForIndexSeed(context.Background(), 10*time.Second)
			returned.Add(1)
			if fx.r.ArePoliciesAvailableInLocalCache(id) && len(fx.identifierRefs(id)) != policies {
				partial.Add(1)
			}
		}()
	}
	wg.Wait()
	require.NoError(t, <-seedDone)
	assert.EqualValues(t, adds, returned.Load(), "every ADD must return")
	assert.Zero(t, partial.Load(), "an ADD read a partly filled index")
}

// An ADD whose bound ends just before, at, or just after the seed finishes returns within the
// bound whichever way it falls, and the index is complete once the seed is done.
func TestIndexSeed_AddAtTheBoundEdge(t *testing.T) {
	const bound = 60 * time.Millisecond
	for _, delta := range []time.Duration{-10 * time.Millisecond, -2 * time.Millisecond, 0, 2 * time.Millisecond, 10 * time.Millisecond} {
		t.Run(fmt.Sprintf("seed ends bound%+v", delta), func(t *testing.T) {
			fx, release, done := seedFixture(t)
			time.AfterFunc(bound+delta, release)
			start := time.Now()
			fx.r.WaitForIndexSeed(context.Background(), bound)
			assert.Less(t, time.Since(start), bound+500*time.Millisecond)
			require.NoError(t, <-done)
			assert.True(t, fx.r.WaitForIndexSeed(context.Background(), bound))
			assert.Len(t, fx.identifierRefs(identifierOf("web-aaa")), 2)
		})
	}
}

// A failed seed releases every waiter, and the next reconcile seeds for the waiters that follow.
func TestIndexSeed_ListErrorThenRetry(t *testing.T) {
	fx, release, done := seedFixture(t)
	fx.listErr = errors.New("cache not ready")
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.False(t, fx.r.WaitForIndexSeed(context.Background(), 10*time.Second))
		}()
	}
	time.AfterFunc(20*time.Millisecond, release)
	waited := make(chan struct{})
	go func() { wg.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Fatal("a waiter outlived the failed seed")
	}
	require.Error(t, <-done)
	assert.Empty(t, fx.identifierRefs(identifierOf("web-aaa")), "a failed seed writes nothing")

	fx.listErr = nil
	require.NoError(t, fx.reconcileEvent("np-1-aaaaa"))
	assert.True(t, fx.r.WaitForIndexSeed(context.Background(), time.Second))
	assert.Len(t, fx.identifierRefs(identifierOf("web-aaa")), 2)
}

// After the seed, PolicyEndpoint events (a relist re-delivers them all) do not start another seed,
// no ADD waits, and the pod's index never shrinks while they run.
func TestIndexSeed_RelistAfterSeeding(t *testing.T) {
	const policies = 200
	specs := manyPolicySpecs(policies)
	fx := newPEFixture(t)
	fx.setSlices(specs...)
	id := identifierOf("web-aaa")
	require.NoError(t, fx.reconcileEvent(specs[0].name))
	require.True(t, fx.r.indexSeeded.Load())

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var shrunk, waited atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if !fx.r.WaitForIndexSeed(cancelled, time.Nanosecond) {
					waited.Add(1)
				}
				if len(fx.identifierRefs(id)) != policies {
					shrunk.Add(1)
				}
				runtime.Gosched()
			}
		}()
	}
	for round := 0; round < 2; round++ {
		for _, s := range specs {
			require.NoError(t, fx.reconcileEvent(s.name))
			require.Nil(t, fx.r.seeding.Load(), "a relist must not start another seed")
		}
	}
	close(stop)
	wg.Wait()
	assert.Zero(t, shrunk.Load(), "the index changed size during the relist")
	assert.Zero(t, waited.Load(), "the index reported unseeded after the seed")
	assert.True(t, fx.r.indexSeeded.Load())
}
