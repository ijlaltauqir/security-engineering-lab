package limit

import (
	"testing"
	"testing/synctest"
	"time"
)

const pause = 10 * time.Second

// fails is a request that gets no answer. It says if this has opened the breaker.
func fails(b *Breaker, client string) bool {
	return b.Done(client, time.Now(), false)
}

// opened is a breaker that has just opened, because alice, bob and carol got no answer.
func opened(t *testing.T) *Breaker {
	t.Helper()
	b := NewBreaker(3, pause)
	if fails(b, "alice") || fails(b, "bob") || !fails(b, "carol") {
		t.Fatal("it must open after the third client")
	}
	return b
}

func TestTheBreakerOpensAndCloses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := opened(t)
		if NewBreaker(3, pause).IsOpen() || !b.IsOpen() {
			t.Error("a new one is closed, and this one is open")
		}
		time.Sleep(pause - 1)
		for _, client := range []string{"alice", "dave"} {
			if wait := b.Try(client); wait != 1 {
				t.Errorf("in the pause, %s must wait for %s", client, wait)
			}
		}
		time.Sleep(1)
		// Now there are chances for 3 clients, and for each only one.
		for _, step := range []struct {
			client string
			want   time.Duration
		}{{"alice", 0}, {"alice", pause}, {"dave", 0}, {"erin", 0}, {"frank", pause}, {"dave", pause}} {
			if wait := b.Try(step.client); wait != step.want {
				t.Errorf("%s must wait for %s, and not for %s", step.client, wait, step.want)
			}
		}
		if fails(b, "alice") || fails(b, "dave") {
			t.Error("it says that it opens, but it is open already")
		}
		if b.Try("frank") == 0 {
			t.Error("the chances did not work, but it is closed")
		}
		if !b.IsOpen() {
			t.Error("some can try, but this does not close it")
		}
		if !b.Done("erin", time.Now(), true) || b.IsOpen() {
			t.Error("erin got an answer, and it does not close")
		}
		for range 10 {
			if wait := b.Try("frank"); wait != 0 {
				t.Errorf("it is closed, but frank must wait for %s", wait)
			}
		}
		// And it begins again with nothing.
		if fails(b, "alice") || fails(b, "bob") {
			t.Error("it opens too early the second time")
		}
		if !fails(b, "carol") {
			t.Error("it does not open the second time")
		}
	})
}

// Each pause gives new chances, also if the service is dead for hours and only one person wants it.
func TestEachPauseGivesNewChances(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := opened(t)
		for i := range 100 {
			time.Sleep(pause)
			if wait := b.Try("alice"); wait != 0 {
				t.Fatalf("pause %d: alice must wait for %s", i, wait)
			}
			fails(b, "alice")
			if wait := b.Try("alice"); wait != pause {
				t.Fatalf("pause %d: after her chance, alice must wait for %s", i, wait)
			}
		}
	})
}

// This is the attack against a breaker that counts requests: a page that is always too slow.
func TestOneClientCannotOpenIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := NewBreaker(3, pause)
		for range 1000 {
			if fails(b, "mallory") || b.Try("alice") != 0 {
				t.Fatal("mallory alone has closed the service for everybody")
			}
		}
		// He has an account more, but somebody else gets an answer in between.
		for range 1000 {
			if fails(b, "mallory") || fails(b, "mallory-2") {
				t.Fatal("two clients have opened it")
			}
			time.Sleep(time.Millisecond)
			if b.Done("alice", time.Now(), true) {
				t.Fatal("it was not open, so it cannot close")
			}
			time.Sleep(time.Millisecond)
		}
	})
}

// And this is the same attack when it is open, for a good reason.
func TestOneClientCannotKeepItOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := opened(t)
		time.Sleep(pause)
		for range 1000 { // he is always faster
			if b.Try("mallory") == 0 {
				fails(b, "mallory")
			}
		}
		if wait := b.Try("alice"); wait != 0 {
			t.Errorf("mallory has taken every chance, and alice must wait for %s", wait)
		}
	})
}

// The service hangs for 30 seconds, and works again. Only then, the requests from before run into their
// timeout, all at the same moment.
func TestOldFailuresSayNothingAboutNow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, began := NewBreaker(3, pause), time.Now()
		time.Sleep(29 * time.Second)
		b.Done("erin", time.Now(), true)
		time.Sleep(time.Second)
		for _, client := range []string{"alice", "bob", "carol", "dave"} {
			if b.Done(client, began, false) {
				t.Errorf("%s has opened it", client)
			}
		}
		if !(!fails(b, "alice") && !fails(b, "bob") && fails(b, "carol")) {
			t.Error("new failures do not open it")
		}
		// An old answer closes it, too: at this moment, the service has answered.
		if !b.Done("erin", began, true) {
			t.Error("there was an answer, and it does not close")
		}
	})
}
