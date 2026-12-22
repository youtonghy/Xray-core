package wireguard

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
)

type atomicCounter struct {
	v atomic.Int64
}

func (c *atomicCounter) Value() int64      { return c.v.Load() }
func (c *atomicCounter) Set(v int64) int64 { return c.v.Swap(v) }
func (c *atomicCounter) Add(v int64) int64 { return c.v.Add(v) }

func TestBindRoundTripReservedAndCounters(t *testing.T) {
	rxCounter := &atomicCounter{}
	txCounter := &atomicCounter{}

	sender := &bind{
		ctx:      context.Background(),
		reserved: []byte{0x11, 0x22, 0x33},
		listenFunc: func(ctx context.Context) (net.PacketConn, error) {
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			return &PacketCounterConnection{
				PacketConn:   pc,
				WriteCounter: txCounter,
			}, nil
		},
	}
	receiver := &bind{
		ctx: context.Background(),
		listenFunc: func(ctx context.Context) (net.PacketConn, error) {
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			return &PacketCounterConnection{
				PacketConn:  pc,
				ReadCounter: rxCounter,
			}, nil
		},
	}

	_, _, err := sender.Open(0)
	if err != nil {
		t.Fatalf("sender.Open: %v", err)
	}
	defer sender.Close()

	rxFns, rxPort, err := receiver.Open(0)
	if err != nil {
		t.Fatalf("receiver.Open: %v", err)
	}
	defer receiver.Close()

	ep := &conn.StdNetEndpoint{
		AddrPort: netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), rxPort),
	}

	pkt1 := []byte{0x04, 0x00, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'}
	pkt2 := []byte{0x04, 0x00, 0x00, 0x00, 'w', 'o', 'r', 'l', 'd'}
	if err := sender.Send([][]byte{pkt1, pkt2}, ep); err != nil {
		t.Fatalf("sender.Send: %v", err)
	}
	if pkt1[1] != 0x11 || pkt1[2] != 0x22 || pkt1[3] != 0x33 {
		t.Fatalf("reserved bytes not applied on send: %x", pkt1[:4])
	}

	wantBytes := int64(len(pkt1) + len(pkt2))
	if got := txCounter.Value(); got != wantBytes {
		t.Fatalf("txCounter = %d, want %d", got, wantBytes)
	}

	bufs := [][]byte{make([]byte, 64), make([]byte, 64)}
	sizes := make([]int, 2)
	eps := make([]conn.Endpoint, 2)

	var received [][]byte
	for len(received) < 2 {
		n, err := rxFns[0](bufs, sizes, eps)
		if err != nil {
			t.Fatalf("receive: %v", err)
		}
		for i := 0; i < n; i++ {
			cp := append([]byte(nil), bufs[i][:sizes[i]]...)
			received = append(received, cp)
		}
	}

	for i, pkt := range received {
		if pkt[1] != 0 || pkt[2] != 0 || pkt[3] != 0 {
			t.Fatalf("packet %d reserved bytes not cleared on recv: %x", i, pkt[:4])
		}
	}
	if got := rxCounter.Value(); got != wantBytes {
		t.Fatalf("rxCounter = %d, want %d", got, wantBytes)
	}
}
