package udp

import (
	"context"
	"net/netip"

	"github.com/sagernet/sing-wireguard/internal/rio"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/windows"
)

// The value of syscall.EADDRINUSE on Windows is made up.
const errAddressInUse = windows.WSAEADDRINUSE

// Windows reserves port ranges for each address family separately.
func isPortTaken(err error) bool {
	return E.IsMulti(err, errAddressInUse, windows.WSAEACCES)
}

func listenSocket(ctx context.Context, network string, address netip.AddrPort, configure control.Func, options N.ReadWaitOptions) (*Socket, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := rio.ListenPacket(network, address, options.MTU+options.ReadOverhead, configure)
	if err == rio.ErrUnavailable {
		return listenStdSocket(ctx, network, address, configure, options)
	}
	if err != nil {
		return nil, err
	}
	return newSocket(conn, options), nil
}

func dialSocket(ctx context.Context, destination M.Socksaddr, configure control.Func, options N.ReadWaitOptions) (*Socket, error) {
	return dialStdSocket(ctx, destination, configure, options)
}
