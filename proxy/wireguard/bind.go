package wireguard

import (
	"context"
	goerrors "errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/features/stats"
	"golang.zx2c4.com/wireguard/conn"
)

// socketBufferSize matches wireguard-go's StdNetBind (7 MiB) so UDP bursts
// during CPU preemption or high-BDP downloads do not overflow the kernel's
// default rmem_default/wmem_default socket buffer.
const socketBufferSize = 7 * 1024 * 1024

type packetBatchConn interface {
	ReadBatch(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error)
	WriteBatch(bufs [][]byte, ep *net.UDPAddr) (int, error)
}

type bind struct {
	ctx         context.Context
	resolveFunc func(host string) (net.IP, error)
	listenFunc  func(ctx context.Context) (net.PacketConn, error)
	downFunc    func() error
	reserved    []byte

	net.PacketConn
	batchConn packetBatchConn
	closeCh   chan struct{}
	mu        sync.Mutex
}

func (b *bind) SetCtx(ctx context.Context) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ctx = ctx
}

func unwrapUDPConn(c net.PacketConn) (*net.UDPConn, stats.Counter, stats.Counter) {
	var readCounter, writeCounter stats.Counter
	if pc, ok := c.(*PacketCounterConnection); ok {
		readCounter = pc.ReadCounter
		writeCounter = pc.WriteCounter
		c = pc.PacketConn
	}
	if udpConn, ok := c.(*net.UDPConn); ok {
		return udpConn, readCounter, writeCounter
	}
	return nil, readCounter, writeCounter
}

func unmapAddrPort(addr net.Addr) netip.AddrPort {
	ap := addr.(*net.UDPAddr).AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func configureSocketBuffers(c net.PacketConn) {
	udpConn, _, _ := unwrapUDPConn(c)
	if udpConn == nil {
		return
	}
	_ = udpConn.SetReadBuffer(socketBufferSize)
	_ = udpConn.SetWriteBuffer(socketBufferSize)
}

func (b *bind) Open(port uint16) (fns []conn.ReceiveFunc, actualPort uint16, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.PacketConn != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}

	c, err := b.listenFunc(b.ctx)
	if err != nil {
		return nil, 0, err
	}
	configureSocketBuffers(c)
	b.PacketConn = c
	b.batchConn = newPacketBatchConn(c)
	batchConn := b.batchConn
	ch := make(chan struct{})
	b.closeCh = ch

	return []conn.ReceiveFunc{
		func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (n int, err error) {
			for {
				if batchConn != nil {
					n, err = batchConn.ReadBatch(bufs, sizes, eps)
				} else {
					var addr net.Addr
					var size int
					size, addr, err = c.ReadFrom(bufs[0])
					if err == nil {
						sizes[0] = size
						eps[0] = &conn.StdNetEndpoint{AddrPort: unmapAddrPort(addr)}
						n = 1
					}
				}
				if err != nil {
					if goerrors.Is(err, io.EOF) || goerrors.Is(err, io.ErrClosedPipe) || goerrors.Is(err, net.ErrClosed) {
						select {
						case <-ch:
						default:
							errors.LogErrorInner(context.Background(), err, "unexpected closed")
							if b.downFunc != nil {
								go func() {
									common.Must(b.downFunc())
								}()
							}
						}
						return 0, net.ErrClosed
					}
					errors.LogErrorInner(context.Background(), err, "bind recv err")
					continue
				}
				for i := 0; i < n; i++ {
					if sizes[i] > 3 {
						bufs[i][1] = 0
						bufs[i][2] = 0
						bufs[i][3] = 0
					}
				}
				return n, nil
			}
		},
	}, uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.PacketConn != nil {
		close(b.closeCh)
		_ = b.PacketConn.Close()
		b.PacketConn = nil
		b.batchConn = nil
	}
	return nil
}

func (b *bind) SetMark(mark uint32) error {
	return nil
}

func (b *bind) Send(bufs [][]byte, ep conn.Endpoint) (err error) {
	b.mu.Lock()
	c := b.PacketConn
	batchConn := b.batchConn
	b.mu.Unlock()

	if c == nil {
		return syscall.EAFNOSUPPORT
	}

	dst := net.UDPAddrFromAddrPort(ep.(*conn.StdNetEndpoint).AddrPort)
	if len(b.reserved) == 3 {
		for i := range bufs {
			if len(bufs[i]) > 3 {
				bufs[i][1] = b.reserved[0]
				bufs[i][2] = b.reserved[1]
				bufs[i][3] = b.reserved[2]
			}
		}
	}

	if batchConn != nil && len(bufs) > 0 {
		for start := 0; start < len(bufs); {
			n, writeErr := batchConn.WriteBatch(bufs[start:], dst)
			if writeErr != nil {
				errors.LogErrorInner(context.Background(), writeErr, "bind send err")
				return writeErr
			}
			if n == 0 {
				return io.ErrShortWrite
			}
			start += n
		}
		return nil
	}

	for i := range bufs {
		_, err = c.WriteTo(bufs[i], dst)
		if err != nil {
			errors.LogErrorInner(context.Background(), err, "bind send err")
			break
		}
	}
	return err
}

func (b *bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if b.resolveFunc == nil {
		e, err := netip.ParseAddrPort(s)
		if err != nil {
			return nil, err
		}
		return &conn.StdNetEndpoint{
			AddrPort: e,
		}, nil
	}
	host, sport, err := net.SplitHostPort(s)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(sport)
	if err != nil {
		return nil, err
	}
	if port < 0 || port > 65535 {
		return nil, errors.New("invalid port " + sport)
	}
	ip, err := b.resolveFunc(host)
	if err != nil {
		return nil, err
	}
	addr, _ := netip.AddrFromSlice(ip)
	return &conn.StdNetEndpoint{
		AddrPort: netip.AddrPortFrom(addr.Unmap(), uint16(port)),
	}, nil
}

func (b *bind) BatchSize() int {
	return batchSize()
}
