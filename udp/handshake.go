package udp

import (
	"net"
	"slices"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	// A flow lasts until the next handshake, as another one may reach another server behind a load balancer.
	handshakeFlowTimeout = 3 * time.Minute
	// Every retry of an initiation gets a new flow, while the replaced one is still read.
	silentHandshakeTimeout = 4 * time.Second
)

type handshakeFlow struct {
	*Socket
	timeout *time.Timer
}

func (b *binding) sendHandshake(packets []*buf.Buffer, destination M.Socksaddr) error {
	flow, err := b.dialHandshake(destination)
	if err != nil {
		buf.ReleaseMulti(packets)
		return err
	}
	flow.timeout.Reset(handshakeFlowTimeout)
	flow.unanswered.CompareAndSwap(0, time.Now().UnixNano())
	err = flow.batch.write(flow.Socket, packets, destination, packetInfo{})
	if err != nil {
		flow.Close()
	}
	return err
}

// trackLocked has Unbind close a socket that is none of the binding's own pair.
func (b *binding) trackLocked(socket *Socket) {
	b.tracked = append(slices.DeleteFunc(b.tracked, (*Socket).Closed), socket)
}

func (b *binding) dialHandshake(destination M.Socksaddr) (*handshakeFlow, error) {
	b.handshakeAccess.Lock()
	defer b.handshakeAccess.Unlock()
	if b.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	flow := b.handshakeFlows[destination]
	if flow != nil && !flow.Closed() && !flow.silent(silentHandshakeTimeout) {
		return flow, nil
	}
	conn, err := b.options.HandshakeDetour.DialContext(b.ctx, N.NetworkUDP, destination)
	if err != nil {
		return nil, err
	}
	socket := newConnectedSocket(conn, destination, b.readOptions)
	socket.reserveHeadroom()
	socket.handshake = true
	flow = &handshakeFlow{Socket: socket}
	socket.stop = func() { flow.timeout.Stop() }
	flow.timeout = time.AfterFunc(handshakeFlowTimeout, func() { socket.Close() })
	if b.handshakeFlows == nil {
		b.handshakeFlows = make(map[M.Socksaddr]*handshakeFlow)
	}
	b.handshakeFlows[destination] = flow
	b.options.Logger.Trace("opened handshake flow to ", destination)
	b.trackLocked(socket)
	b.readers.Go(func() { b.receive(0, socket) })
	return flow, nil
}
