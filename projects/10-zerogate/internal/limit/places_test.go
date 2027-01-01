package limit

import (
	"sync"
	"testing"
)

func TestPlaces(t *testing.T) {
	places := NewPlaces(2, 3)
	for i, step := range []struct {
		client string
		want   error
	}{
		{"alice", nil}, {"alice", nil}, {"alice", ErrTooMany}, {"alice", ErrTooMany},
	} {
		if err := places.Enter(step.client); err != step.want {
			t.Errorf("step %d: %v, and not %v", i, err, step.want)
		}
	}
	// The ones with an error leave too. After this, alice has 2 open.
	places.Leave("alice")
	places.Leave("alice")
	if err := places.Enter("bob"); err != nil {
		t.Errorf("bob: %v", err)
	}
	if err := places.Enter("bob"); err != ErrFull {
		t.Errorf("there are 4 in 3 places: %v", err)
	}
	places.Leave("bob")
	if err := places.Enter("carol"); err != ErrFull {
		t.Errorf("there are 4 in 3 places again: %v", err)
	}
	if open := places.Total(); open != 4 {
		t.Errorf("%d are open, with the one that got an error", open)
	}
	places.Leave("carol")
	places.Leave("alice")
	if err := places.Enter("carol"); err != nil {
		t.Errorf("there is a place again, but %v", err)
	}
}

func TestPlacesForgetWhoHasLeft(t *testing.T) {
	places := NewPlaces(10, 1000)
	var all sync.WaitGroup
	for _, client := range []string{"a", "b", "c", "a", "b"} {
		all.Go(func() {
			for range 1000 {
				places.Enter(client)
				places.Leave(client)
			}
		})
	}
	all.Wait()
	if len(places.open) != 0 || places.total != 0 {
		t.Errorf("nobody is there, but there is %v, and together %d", places.open, places.total)
	}
}
