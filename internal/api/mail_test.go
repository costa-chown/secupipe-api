package api

import (
	"context"
	"sync"
	"testing"
	"time"
)

type sentMail struct {
	to            []string
	subject, body string
}

// fakeMails sammelt Mails statt sie zu verschicken.
type fakeMails struct {
	mu  sync.Mutex
	got []sentMail
	ch  chan struct{}
}

var testMails = &fakeMails{ch: make(chan struct{}, 100)}

func (f *fakeMails) Send(_ context.Context, to []string, subject, body string) error {
	f.mu.Lock()
	f.got = append(f.got, sentMail{to, subject, body})
	f.mu.Unlock()
	f.ch <- struct{}{}
	return nil
}

// wait liefert die nächste Mail (Versand läuft im Hintergrund).
func (f *fakeMails) wait(t *testing.T) sentMail {
	t.Helper()
	select {
	case <-f.ch:
	case <-time.After(5 * time.Second):
		t.Fatal("keine Mail verschickt")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.got[0]
	f.got = f.got[1:]
	return m
}

// count wartet kurz und zählt noch nicht abgeholte Mails.
func (f *fakeMails) count() int {
	time.Sleep(200 * time.Millisecond)
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.got)
}
