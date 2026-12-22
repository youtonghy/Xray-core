//go:build linux

package wireguard

import (
	"net"
	"sync"

	"github.com/xtls/xray-core/features/stats"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.zx2c4.com/wireguard/conn"
)

func batchSize() int {
	return conn.IdealBatchSize
}

type linuxBatchConn struct {
	pc4          *ipv4.PacketConn
	pc6          *ipv6.PacketConn
	readCounter  stats.Counter
	writeCounter stats.Counter
	msgsPool     sync.Pool
}

func newPacketBatchConn(c net.PacketConn) packetBatchConn {
	udpConn, readCounter, writeCounter := unwrapUDPConn(c)
	if udpConn == nil {
		return nil
	}
	laddr, ok := udpConn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil
	}
	bc := &linuxBatchConn{
		readCounter:  readCounter,
		writeCounter: writeCounter,
		msgsPool: sync.Pool{
			New: func() any {
				msgs := make([]ipv6.Message, conn.IdealBatchSize)
				for i := range msgs {
					msgs[i].Buffers = make(net.Buffers, 1)
				}
				return &msgs
			},
		},
	}
	if laddr.IP.To4() != nil {
		bc.pc4 = ipv4.NewPacketConn(udpConn)
	} else {
		bc.pc6 = ipv6.NewPacketConn(udpConn)
	}
	return bc
}

func (bc *linuxBatchConn) ReadBatch(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	msgsPtr := bc.msgsPool.Get().(*[]ipv6.Message)
	defer bc.msgsPool.Put(msgsPtr)

	count := min(len(bufs), len(*msgsPtr))
	msgs := (*msgsPtr)[:count]
	for i := 0; i < count; i++ {
		msgs[i].Buffers[0] = bufs[i]
		msgs[i].Addr = nil
		msgs[i].N = 0
	}

	var n int
	var err error
	if bc.pc4 != nil {
		n, err = bc.pc4.ReadBatch(msgs, 0)
	} else {
		n, err = bc.pc6.ReadBatch(msgs, 0)
	}
	if err != nil {
		return 0, err
	}

	var total int64
	for i := 0; i < n; i++ {
		sizes[i] = msgs[i].N
		total += int64(msgs[i].N)
		eps[i] = &conn.StdNetEndpoint{AddrPort: unmapAddrPort(msgs[i].Addr)}
		msgs[i].Buffers[0] = nil
	}
	for i := n; i < count; i++ {
		msgs[i].Buffers[0] = nil
	}
	if bc.readCounter != nil && total > 0 {
		bc.readCounter.Add(total)
	}
	return n, nil
}

func (bc *linuxBatchConn) WriteBatch(bufs [][]byte, ep *net.UDPAddr) (int, error) {
	msgsPtr := bc.msgsPool.Get().(*[]ipv6.Message)
	defer bc.msgsPool.Put(msgsPtr)

	count := min(len(bufs), len(*msgsPtr))
	msgs := (*msgsPtr)[:count]
	for i := 0; i < count; i++ {
		msgs[i].Buffers[0] = bufs[i]
		msgs[i].Addr = ep
		msgs[i].N = 0
	}

	var n int
	var err error
	if bc.pc4 != nil {
		n, err = bc.pc4.WriteBatch(msgs, 0)
	} else {
		n, err = bc.pc6.WriteBatch(msgs, 0)
	}

	var total int64
	for i := 0; i < n; i++ {
		total += int64(len(bufs[i]))
	}
	for i := 0; i < count; i++ {
		msgs[i].Buffers[0] = nil
		msgs[i].Addr = nil
	}
	if bc.writeCounter != nil && total > 0 {
		bc.writeCounter.Add(total)
	}
	return n, err
}
