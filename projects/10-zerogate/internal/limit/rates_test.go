package limit

import (
	"fmt"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestABurstAndThenOneAfterTheOther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rates := NewRates(120, 3) // one in 500 ms
		for i := range 3 {
			if wait := rates.Allow("alice"); wait != 0 {
				t.Errorf("request %d of the burst must wait for %s", i, wait)
			}
		}
		// The ones that are refused do not count. Otherwise, who asks too often would never come in again.
		for range 1000 {
			if wait := rates.Allow("alice"); wait != 500*time.Millisecond {
				t.Fatalf("one too many: it must wait for %s", wait)
			}
		}
		if wait := rates.Allow("bob"); wait != 0 {
			t.Errorf("bob must wait for %s, because alice has sent too much", wait)
		}
		time.Sleep(500*time.Millisecond - 1)
		if wait := rates.Allow("alice"); wait != 1 {
			t.Errorf("a nanosecond too early: it must wait for %s", wait)
		}
		time.Sleep(1)
		if wait := rates.Allow("alice"); wait != 0 {
			t.Errorf("after the time that we told her, she must wait for %s more", wait)
		}
		// A quiet night is not worth more than one burst.
		time.Sleep(12 * time.Hour)
		if got := count(rates, "alice", 100); got != 3 {
			t.Errorf("%d requests at once after a quiet night", got)
		}
	})
}

// count says how many of these requests come through.
func count(rates *Rates, client string, requests int) (good int) {
	for range requests {
		if rates.Allow(client) == 0 {
			good++
		}
	}
	return good
}

func TestWhoAsksAllTheTimeGetsExactlyTheLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rates, good := NewRates(60, 10), 0
		for range 10 * 60 * 100 { // 10 minutes, each 10 ms
			good += count(rates, "alice", 1)
			time.Sleep(10 * time.Millisecond)
		}
		if good != 10+10*60-1 {
			t.Errorf("%d requests in 10 minutes", good)
		}
	})
}

// slowRates does the same as Rates in a simple way: it fills each bucket, and forgets nobody.
type slowRates struct {
	perSecond, burst float64
	tokens           map[string]float64
	last             map[string]time.Time
}

func (s *slowRates) allow(client string) bool {
	now := time.Now()
	tokens, known := s.tokens[client]
	if !known {
		tokens = s.burst
	} else {
		tokens = min(s.burst, tokens+now.Sub(s.last[client]).Seconds()*s.perSecond)
	}
	good := tokens > 1-1e-6 // floating point numbers are not exact
	if good {
		tokens--
	}
	s.tokens[client], s.last[client] = tokens, now
	return good
}

// Rates forgets clients. Nobody must notice it, and above all, nobody must get more because of it.
func TestForgettingMakesNoDifference(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		random := rand.New(rand.NewPCG(1, 2))
		rates := NewRates(60, 5)
		slow := &slowRates{perSecond: 1, burst: 5, tokens: map[string]float64{}, last: map[string]time.Time{}}
		turns, refused := 0, 0
		for i := range 200_000 {
			client, turned := fmt.Sprint(random.IntN(20)), rates.turned
			got, want := rates.Allow(client) == 0, slow.allow(client)
			if got != want {
				t.Fatalf("request %d of client %s: %v, and not %v", i, client, got, want)
			}
			if !got {
				refused++
			}
			if rates.turned != turned {
				turns++
			}
			// Mostly busy, and sometimes a pause in which some of them, or all, owe nothing any more.
			pause := random.IntN(80)
			if random.IntN(100) == 0 {
				pause = random.IntN(12_000)
			}
			time.Sleep(time.Duration(pause) * time.Millisecond)
		}
		if turns < 1000 || refused < 1000 {
			t.Errorf("this test tests nothing: %d turns, %d refused", turns, refused)
		}
	})
}

func TestAnAttackerWithManyAddresses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rates := NewRates(60, 5)
		count(rates, "alice", 2) // she has 3 left
		good := 0
		for i := range 3 * maxClients {
			good += count(rates, fmt.Sprint("attacker ", i), 1)
		}
		// Each has his own share until there is no space. Then all others have one together.
		if want := maxClients - 1 + 5; good != want {
			t.Errorf("%d requests came through, and not %d", good, want)
		}
		if got := count(rates, "alice", 10); got != 3 {
			t.Errorf("alice has %d left", got)
		}
		time.Sleep(5 * time.Second)
		if got := count(rates, "alice", 10); got != 5 { // now she is in the other half
			t.Errorf("after 5 seconds, alice has %d", got)
		}
		if known := len(rates.recent) + len(rates.older); known > maxClients+2 {
			t.Errorf("there are still %d names", known)
		}
		time.Sleep(5 * time.Second)
		rates.Allow("bob")
		if known := len(rates.recent) + len(rates.older); known != 2 { // bob and alice
			t.Errorf("10 seconds later, there are still %d names", known)
		}
	})
}

// Somebody from the first half must keep his debts when there is no space in the second one.
func TestAKnownClientKeepsHisDebtsWhenItIsFull(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rates := NewRates(60, 5)
		rates.Allow("somebody")
		time.Sleep(4 * time.Second)
		count(rates, "mallory", 5)
		time.Sleep(time.Second)
		for i := range maxClients { // this is the second half, and mallory is in the first one
			rates.Allow(fmt.Sprint(i))
		}
		if got := count(rates, "mallory", 10); got != 1 {
			t.Errorf("mallory can send %d, but in one second he has earned only 1", got)
		}
	})
}

func TestManyAtTheSameTime(t *testing.T) {
	rates, good := NewRates(1, 50), atomic.Int32{}
	var all sync.WaitGroup
	for range 20 {
		all.Go(func() { good.Add(int32(count(rates, "alice", 20))) })
	}
	all.Wait()
	if good.Load() != 50 {
		t.Errorf("%d of 400 requests came through, and not 50", good.Load())
	}
}
