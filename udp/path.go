package udp

import (
	"bytes"
	"encoding/binary"
	"slices"
	"time"

	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	pathSearchInterval = 500 * time.Millisecond
	pathSearchRounds   = 8
	pathSearchSockets  = 48
	pathSearchPackets  = 4
)

// directPath searches for a source port that a load balancer maps to the server that made the handshake, as no other one replies.
type directPath struct {
	binding *binding
	session uint32
	// socket is the one a search has found. Without it, the binding picks one.
	socket *Socket
	search *pathSearch
	failed bool
}

type pathSearch struct {
	started bool
	sockets []*Socket
	packets [][]byte
}

// sessionIndex ignores data on a handshake flow, which can still belong to an earlier session.
func (s *Socket) sessionIndex(message []byte) uint32 {
	switch {
	case len(message) < 12:
	case message[0] == byte(wireguard.MessageResponse):
		return binary.LittleEndian.Uint32(message[8:])
	case message[0] == byte(wireguard.MessageTransport) && !s.handshake:
		return binary.LittleEndian.Uint32(message[4:])
	}
	return 0
}

func (e *endpoint) updatePathLocked(s *source) {
	if e.path == nil || e.path.binding != s.binding {
		e.path = &directPath{binding: s.binding}
	}
	path := e.path
	if s.socket.handshake {
		if s.session != 0 && s.session != path.session {
			path.session = s.session
			path.finishSearch(nil)
			path.search = new(pathSearch)
		}
		return
	}
	// The peer may still reply on the path of the previous session.
	if path.search == nil || s.session != 0 && s.session != path.session || s.socket.Closed() {
		return
	}
	path.finishSearch(s.socket)
	path.failed = false
}

func (p *directPath) finishSearch(winner *Socket) {
	if p.search == nil {
		return
	}
	for _, socket := range p.search.sockets {
		if socket != winner {
			socket.Close()
			continue
		}
		if p.socket != nil {
			p.socket.Close()
		}
		p.socket = winner
	}
	p.search = nil
}

// pathSocket returns the socket for packets to the peer, and has them sent again if a search follows.
func (e *endpoint) pathSocket(b *binding, packets []*buf.Buffer, destination M.Socksaddr) *Socket {
	if !b.tracksPath() {
		return nil
	}
	e.access.Lock()
	defer e.access.Unlock()
	path := e.path
	if path == nil || path.binding != b {
		return nil
	}
	search := path.search
	if search == nil {
		return path.socket
	}
	for _, packet := range packets {
		// A keepalive gets no reply.
		if packet.Len() > wireguard.HeaderSize+wireguard.Tailroom {
			search.packets = append(search.packets, bytes.Clone(packet.Bytes()))
		}
	}
	search.packets = search.packets[max(0, len(search.packets)-pathSearchPackets):]
	if !search.started && len(search.packets) > 0 {
		search.started = true
		rounds := pathSearchRounds
		if path.failed {
			rounds = 1
		}
		go e.searchPath(path, search, destination, rounds)
	}
	return path.socket
}

func (e *endpoint) searchPath(path *directPath, search *pathSearch, destination M.Socksaddr, rounds int) {
	b := path.binding
	for round := range rounds + 1 {
		select {
		case <-b.ctx.Done():
		case <-time.After(pathSearchInterval):
		}
		var sockets []*Socket
		if round < rounds {
			sockets = b.openPathSockets(destination)
		}
		e.access.Lock()
		if path.search != search || b.ctx.Err() != nil {
			e.access.Unlock()
			closeAll(sockets)
			return
		}
		previous := search.sockets
		search.sockets = sockets
		packets := slices.Clone(search.packets)
		if round == rounds {
			path.search = nil
			path.failed = true
		}
		e.access.Unlock()
		closeAll(previous)
		for _, socket := range sockets {
			var copies []*buf.Buffer
			for _, packet := range packets {
				copies = append(copies, buf.As(packet))
			}
			_ = e.batch.write(socket, b.withPrelude(copies), destination, packetInfo{})
		}
	}
	b.options.Logger.Warn("no reply from ", destination, " on the direct path: UDP is blocked, or the handshake detour reaches another data center")
}

func (b *binding) openPathSockets(destination M.Socksaddr) []*Socket {
	index := 0
	if destination.IsIPv6() {
		index = 1
	}
	sockets := make([]*Socket, 0, pathSearchSockets)
	for range pathSearchSockets {
		socket, err := listenPathSocket(b.ctx, b.options.UDPListener, index, b.readOptions)
		if err != nil {
			b.options.Logger.Debug("open a socket for the direct path: ", err)
			break
		}
		sockets = append(sockets, socket)
	}
	b.handshakeAccess.Lock()
	defer b.handshakeAccess.Unlock()
	if b.ctx.Err() != nil {
		return sockets
	}
	for _, socket := range sockets {
		b.trackLocked(socket)
		b.readers.Go(func() { b.receive(index, socket) })
	}
	return sockets
}

func closeAll(sockets []*Socket) {
	for _, socket := range sockets {
		socket.Close()
	}
}
