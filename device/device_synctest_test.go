//go:build go1.25

//go:debug asynctimerchan=0

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"expvar"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestPeerIfRunningWaitQueueActors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		device := newSynctestCapableDevice(t)
		peer := &Peer{device: device}
		// unbuffered so we can durably block and verify [Peer.waitQueueActors]
		// drains.
		peer.queue.inbound = make(chan *QueueInboundElementsContainer)
		peer.queue.outbound = make(chan *QueueOutboundElementsContainer)

		// mark peer as running
		peer.runningState.isRunning.Store(true)

		elems := device.GetOutboundElementsContainer()
		actorDone := make(chan bool, 1)
		go func() {
			actorDone <- peer.doIfRunning(func() {
				peer.queue.outbound <- elems
			})
		}()

		// actor should be blocked writing to the unbuffered channel
		synctest.Wait()
		if got := peer.runningState.queueWriters.Load(); got != 1 {
			t.Fatalf("queue writers = %d, want 1", got)
		}

		// mark peer as stopping
		peer.runningState.isRunning.Store(false)

		// waitQueueActors should drain the channel, unblock the actor, and
		// wait until it exits its critical section
		peer.waitQueueActors()

		if ran := <-actorDone; !ran {
			t.Fatal("ifRunning crit did not run")
		}
		if got := peer.runningState.queueWriters.Load(); got != 0 {
			t.Fatalf("queue writers = %d, want 0", got)
		}
	})
}

func TestMessageInitiationMetrics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var initial, retry expvar.Int
		dev := newSynctestCapableDevice(t,
			WithMetrics(Metrics{
				MessageInitiationTXAttemptInitial: &initial,
				MessageInitiationTXAttemptRetry:   &retry,
			}),
		)

		sk, err := newPrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		peer, err := dev.NewPeer(sk.publicKey())
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()

		// We intentionally leave the [Device] down, to suppress timer-triggered
		// handshakes, but start the [Peer] so it creates the handshakes.
		peer.Start()

		// We intentionally leave [Peer.endpoint] unconfigured, so that
		// [Peer.SendBuffers] returns an error. We expect network send attempt
		// counters to still increment.
		if err := peer.SendHandshakeInitiation(false); err == nil {
			t.Fatal("expected send error")
		}
		if got := initial.Value(); got != 1 {
			t.Fatalf("initial attempts = %d, want 1", got)
		}
		if got := retry.Value(); got != 0 {
			t.Fatalf("retry attempts = %d, want 0", got)
		}

		// Since we didn't advance the clock, SendHandshakeInitiation should
		// suppress due to [RekeyTimeout], and counters should remain unchanged.
		if err := peer.SendHandshakeInitiation(false); err != nil {
			t.Fatal(err)
		}
		if got := initial.Value(); got != 1 {
			t.Fatalf("initial attempts after suppression = %d, want 1", got)
		}
		if got := retry.Value(); got != 0 {
			t.Fatalf("retry attempts after suppression = %d, want 0", got)
		}

		time.Sleep(RekeyTimeout)

		if err := peer.SendHandshakeInitiation(true); err == nil {
			t.Fatal("expected send error")
		}
		if got := initial.Value(); got != 1 {
			t.Fatalf("initial attempts = %d, want 1", got)
		}
		if got := retry.Value(); got != 1 {
			t.Fatalf("retry attempts = %d, want 1", got)
		}
	})
}

func TestHandshakeMetrics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var initial, retry, response, initiatorCompleted, responderCompleted expvar.Int
		pair := genTestPair(t, false, false, WithMetrics(Metrics{
			MessageInitiationTXAttemptInitial: &initial,
			MessageInitiationTXAttemptRetry:   &retry,
			MessageResponseTXAttempt:          &response,
			HandshakeInitiatorCompleted:       &initiatorCompleted,
			HandshakeResponderCompleted:       &responderCompleted,
		}))

		pair.Send(t, Ping, nil)
		// pair.Send returns only after the encrypted packet crosses the tunnel,
		// so the handshake must have completed. Within the synctest bubble, the
		// handshake runs without advancing fake time, so no initiation retry
		// can race with the assertions below.
		metricAssertions := []struct {
			name    string
			counter *expvar.Int
			want    int64
		}{
			{"initial attempts", &initial, 1},
			{"retry attempts", &retry, 0},
			{"response attempts", &response, 1},
			{"initiator completions", &initiatorCompleted, 1},
			{"responder completions", &responderCompleted, 1},
		}
		for _, tt := range metricAssertions {
			if got := tt.counter.Value(); got != tt.want {
				t.Errorf("%s = %d, want %d", tt.name, got, tt.want)
			}
		}
	})
}

func TestHybridHandshakeMetrics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var initial, retry, response, initiatorCompleted, responderCompleted expvar.Int
		pair := genTestPair(t, false, true, WithMetrics(Metrics{
			MessageHybridInitiationTXAttemptInitial: &initial,
			MessageHybridInitiationTXAttemptRetry:   &retry,
			MessageHybridResponseTXAttempt:          &response,
			HandshakeHybridInitiatorCompleted:       &initiatorCompleted,
			HandshakeHybridResponderCompleted:       &responderCompleted,
		}))

		pair.Send(t, Ping, nil)
		// pair.Send returns only after the encrypted packet crosses the tunnel,
		// so the handshake must have completed. Within the synctest bubble, the
		// handshake runs without advancing fake time, so no initiation retry
		// can race with the assertions below.
		metricAssertions := []struct {
			name    string
			counter *expvar.Int
			want    int64
		}{
			{"initial attempts", &initial, 1},
			{"retry attempts", &retry, 0},
			{"response attempts", &response, 1},
			{"initiator completions", &initiatorCompleted, 1},
			{"responder completions", &responderCompleted, 1},
		}
		for _, tt := range metricAssertions {
			if got := tt.counter.Value(); got != tt.want {
				t.Errorf("%s = %d, want %d", tt.name, got, tt.want)
			}
		}
	})
}

func TestPeerSessionInfo(t *testing.T) {
	expiries := []struct {
		name   string
		expire func(pair testPair)
	}{
		{"aged", func(testPair) { time.Sleep(RejectAfterTime) }},
		{"expired", func(pair testPair) {
			for i := range pair {
				pair[i].dev.LookupPeer(pair[i^1].dev.staticIdentity.publicKey).ExpireCurrentKeypairs()
			}
		}},
	}
	for _, hybrid := range []bool{false, true} {
		for _, expiry := range expiries {
			t.Run(fmt.Sprintf("hybrid=%v/%s", hybrid, expiry.name), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var last [2]atomic.Pointer[PeerSessionInfo]
					pair := genTestPair(t, false, hybrid)
					for i := range pair {
						i := i
						pair[i].dev.SetSessionStateFunc(func(_ NoisePublicKey, si PeerSessionInfo) {
							last[i].Store(&si)
						})
					}

					pair.Send(t, Ping, nil)
					synctest.Wait()
					for i := range pair {
						got := last[i].Load()
						want := PeerSessionInfo{State: PeerSessionEstablished, Hybrid: hybrid}
						if got == nil || *got != want {
							t.Errorf("peer %d: session info = %+v, want %+v", i, got, want)
						}
					}

					expiry.expire(pair)
					synctest.Wait()
					for i := range pair {
						got := last[i].Load()
						want := PeerSessionInfo{State: PeerSessionExpired}
						if got == nil || *got != want {
							t.Errorf("peer %d: session info = %+v, want %+v", i, got, want)
						}
					}
				})
			})
		}
	}
}

func TestWithQueueStagedGlobalLimit(t *testing.T) {
	tests := []struct {
		name string
		opts []Option
		want int64
	}{
		{"default", nil, int64(DefaultQueueStagedGlobalLimit)},
		{"disabled", []Option{WithQueueStagedGlobalLimit(0)}, 0},
		{"raised", []Option{WithQueueStagedGlobalLimit(1)}, 2},
		{"preserved", []Option{WithQueueStagedGlobalLimit(3)}, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := append([]Option{WithQueueStagedSize(2)}, tt.opts...)
			dev := newSynctestCapableDevice(t, opts...)
			if got := dev.config.queueStagedGlobalLimit; got != tt.want {
				t.Fatalf("global limit = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestStagedGlobalLimitAccounting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dev := newSynctestCapableDevice(t,
			WithQueueStagedSize(2), WithQueueStagedGlobalLimit(2))
		if err := dev.Up(); err != nil {
			t.Fatal(err)
		}
		var peers [2]*Peer
		for i := range peers {
			sk, err := newPrivateKey()
			if err != nil {
				t.Fatal(err)
			}
			peers[i], err = dev.NewPeer(sk.publicKey())
			if err != nil {
				t.Fatal(err)
			}
			peers[i].Start()
		}
		stage := func(peer *Peer) {
			elem := dev.GetOutboundElement()
			elem.buffer = dev.getSmallPacketBuf()
			container := dev.GetOutboundElementsContainer()
			container.elems = append(container.elems, elem)
			peer.SendStagedPackets(peer.StagePackets(container))
		}
		wantStagedLens := func(want0, want1 int) {
			t.Helper()
			for i, want := range []int{want0, want1} {
				if got := len(peers[i].queue.staged); got != want {
					t.Fatalf("peer %d staged = %d, want %d", i, got, want)
				}
			}
			if got := dev.queue.stagedCount.Load(); got != int64(want0+want1) {
				t.Fatalf("staged count = %d, want %d", got, want0+want1)
			}
		}

		// Neither peer can complete a handshake w/o explicit endpoints, and
		// we're in a synctest bubble that prevents handshake failure from
		// flushing, so containers remain staged.
		stage(peers[0])
		stage(peers[0])
		wantStagedLens(2, 0) // At global limit.
		stage(peers[1])      // The global limit applies across peers, this should be dropped.
		wantStagedLens(2, 0)
		stage(peers[0]) // Replacing a full queue's oldest container is net zero.
		wantStagedLens(2, 0)

		peers[0].FlushStagedPackets(1) // Explicitly flush one container, leaving one outstanding.
		wantStagedLens(1, 0)
		stage(peers[1]) // Flushing returns capacity to the device-wide limit.
		wantStagedLens(1, 1)
		for _, peer := range peers {
			peer.FlushStagedPackets(0)
		}
		wantStagedLens(0, 0)
	})
}
