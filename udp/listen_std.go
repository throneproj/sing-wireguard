//go:build !windows

package udp

import (
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"
)

const errAddressInUse = syscall.EADDRINUSE

var (
	listenSocket = listenStdSocket
	dialSocket   = dialStdSocket
)

func isPortTaken(err error) bool {
	return E.IsMulti(err, errAddressInUse)
}
