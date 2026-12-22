//go:build !linux

package wireguard

import "net"

func batchSize() int {
	return 1
}

func newPacketBatchConn(net.PacketConn) packetBatchConn {
	return nil
}
