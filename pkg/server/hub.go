package server

import (
	"sync"

	"aksmig/pkg/watch"
)

// Envelope is a sequenced event, as delivered to dashboard clients.
type Envelope struct {
	ID    uint64      `json:"id"`
	Event watch.Event `json:"event"`
}

// Hub fans events out to subscribers and keeps a bounded replay buffer so
// reconnecting clients (SSE Last-Event-ID) miss nothing that is still buffered.
type Hub struct {
	mu   sync.Mutex
	size int
	seq  uint64
	ring []Envelope
	subs map[*subscriber]struct{}
}

type subscriber struct {
	ch chan Envelope
}

// subscriberBuffer bounds memory per client. A client that falls this far
// behind is disconnected; its browser reconnects and replays from the ring.
const subscriberBuffer = 512

// NewHub creates a hub retaining the last size events.
func NewHub(size int) *Hub {
	if size <= 0 {
		size = 5000
	}
	return &Hub{size: size, subs: map[*subscriber]struct{}{}}
}

// Publish sequences e and delivers it to every subscriber without blocking.
func (h *Hub) Publish(e watch.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	env := Envelope{ID: h.seq, Event: e}
	h.ring = append(h.ring, env)
	if len(h.ring) > h.size {
		h.ring = append([]Envelope(nil), h.ring[len(h.ring)-h.size:]...)
	}
	for s := range h.subs {
		select {
		case s.ch <- env:
		default:
			close(s.ch)
			delete(h.subs, s)
		}
	}
}

// Recent returns up to n of the newest events, oldest first.
func (h *Hub) Recent(n int) []Envelope {
	h.mu.Lock()
	defer h.mu.Unlock()
	if n <= 0 || n > len(h.ring) {
		n = len(h.ring)
	}
	return append([]Envelope(nil), h.ring[len(h.ring)-n:]...)
}

// Subscribe atomically returns buffered events after `after` plus a channel
// for new ones, so there is no gap between backlog and live stream. The
// channel is closed if the subscriber falls too far behind.
func (h *Hub) Subscribe(after uint64) (backlog []Envelope, ch <-chan Envelope, cancel func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, e := range h.ring {
		if e.ID > after {
			backlog = append(backlog, e)
		}
	}
	s := &subscriber{ch: make(chan Envelope, subscriberBuffer)}
	h.subs[s] = struct{}{}
	return backlog, s.ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if _, ok := h.subs[s]; ok {
			delete(h.subs, s)
			close(s.ch)
		}
	}
}

// Reset clears the replay buffer and disconnects subscribers (used when a
// new session starts). Sequence numbers keep increasing so stale
// Last-Event-IDs can never match new events.
func (h *Hub) Reset() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ring = nil
	for s := range h.subs {
		close(s.ch)
		delete(h.subs, s)
	}
}

// Subscribers returns the number of connected clients.
func (h *Hub) Subscribers() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}
