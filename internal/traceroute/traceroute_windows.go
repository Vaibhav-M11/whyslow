package traceroute

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// IP_STATUS values from ipexport.h.
const (
	ipStatusBase          = 11000
	ipSuccess             = 0
	ipDestNetUnreachable  = 11002
	ipDestPortUnreachable = 11005 // 11003 and 11004 are host and protocol
	ipNoResources         = 11006
	ipReqTimedOut         = 11010
	ipTTLExpiredTransit   = 11013
	ipStatusMax           = 11050
)

// Room for one ICMP_ECHO_REPLY, the echoed data, and an ICMP error.
const replyBufferSize = 1500

var (
	iphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile   = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle  = iphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho     = iphlpapi.NewProc("IcmpSendEcho")
	procGetIPErrorString = iphlpapi.NewProc("GetIpErrorString")
)

// ipOptionInformation mirrors IP_OPTION_INFORMATION.
type ipOptionInformation struct {
	TTL, TOS, Flags, OptionsSize uint8
	OptionsData                  uintptr
}

// echoReply holds the fields used from ICMP_ECHO_REPLY.
type echoReply struct {
	addr   net.IP
	status uint32
	rtt    time.Duration
}

// sendFunc sends one echo request. A non-nil error means no reply arrived and
// carries the GetLastError code.
type sendFunc func(ttl int, timeout time.Duration) (echoReply, error)

// CanTraceroute always reports true on Windows. Linux and macOS need a raw
// socket, and therefore privileges, whereas the Windows ICMP API is open to
// every process and delivers intermediate "time exceeded" replies itself.
func CanTraceroute() bool {
	return true
}

func newProber(_ context.Context, dst net.IP) (probeFunc, func(), error) {
	for _, proc := range []*windows.LazyProc{procIcmpCreateFile, procIcmpCloseHandle, procIcmpSendEcho} {
		if err := proc.Find(); err != nil {
			return nil, nil, fmt.Errorf("load Windows ICMP API: %w", err)
		}
	}
	r, _, err := procIcmpCreateFile.Call()
	handle := windows.Handle(r)
	if handle == windows.InvalidHandle {
		return nil, nil, fmt.Errorf("open ICMP handle: %w", err)
	}
	closeHandle := func() { procIcmpCloseHandle.Call(uintptr(handle)) }
	return apiProber(icmpSender(handle, dst), dst), closeHandle, nil
}

func icmpSender(handle windows.Handle, dst net.IP) sendFunc {
	// IPAddr is a uint32 whose bytes in memory are in network order.
	address := binary.LittleEndian.Uint32(dst.To4())
	data := []byte("whyslow")

	return func(ttl int, timeout time.Duration) (echoReply, error) {
		options := ipOptionInformation{TTL: uint8(ttl)}
		buf := make([]byte, replyBufferSize)
		replies, _, err := procIcmpSendEcho.Call(
			uintptr(handle),
			uintptr(address),
			uintptr(unsafe.Pointer(&data[0])),
			uintptr(len(data)),
			uintptr(unsafe.Pointer(&options)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			uintptr(max(timeout.Milliseconds(), 1)),
		)
		if replies == 0 {
			return echoReply{}, err
		}
		return parseReply(buf), nil
	}
}

// parseReply reads the leading Address, Status and RoundTripTime fields of
// ICMP_ECHO_REPLY.
//
// RoundTripTime is used rather than timing the call ourselves. Wall-clock time
// includes the delay before this goroutine runs again: in testing it exceeded
// the API value by under about 2ms when idle, but by as much as 565ms while the
// process was saturating the CPU, which would show up as a slow hop. The cost
// is 1ms resolution.
func parseReply(buf []byte) echoReply {
	return echoReply{
		addr:   net.IPv4(buf[0], buf[1], buf[2], buf[3]),
		status: binary.LittleEndian.Uint32(buf[4:8]),
		rtt:    time.Duration(binary.LittleEndian.Uint32(buf[8:12])) * time.Millisecond,
	}
}

func apiProber(send sendFunc, dst net.IP) probeFunc {
	return func(ctx context.Context, ttl int, timeout time.Duration) (Probe, bool, error) {
		probe := Probe{Address: NoReply}

		cappedByContext := false
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < timeout {
			timeout, cappedByContext = time.Until(deadline), true
		}

		reply, err := send(ttl, timeout)
		status := reply.status
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return probe, false, ctxErr
			}
			var errno syscall.Errno
			if !errors.As(err, &errno) {
				probe.Err = fmt.Errorf("%w: %w", ErrProbeFailed, err)
				return probe, false, nil
			}
			status = uint32(errno)
		}

		if status == ipReqTimedOut {
			if cappedByContext {
				return probe, false, context.DeadlineExceeded
			}
			return probe, false, nil
		}
		if err != nil {
			probe.Err = statusError(status)
			return probe, false, nil
		}

		probe.Address = reply.addr.String()
		probe.RTT = reply.rtt
		switch {
		case status == ipSuccess:
			probe.Final = true
			return probe, true, nil
		case status == ipTTLExpiredTransit:
			return probe, false, nil
		case status >= ipDestNetUnreachable && status <= ipDestPortUnreachable:
			probe.Err = ErrUnreachable
			probe.Final = reply.addr.Equal(dst)
			return probe, true, nil
		default:
			probe.Err = statusError(status)
			return probe, false, nil
		}
	}
}

// ipStatus describes IP_STATUS codes, which the generic Windows error
// formatting mislabels: it renders "request timed out" (11010) as "Error due
// to lack of resources".
type ipStatus uint32

func (s ipStatus) Error() string {
	var text [256]uint16
	size := uint32(len(text))
	if procGetIPErrorString.Find() == nil {
		r, _, _ := procGetIPErrorString.Call(uintptr(s), uintptr(unsafe.Pointer(&text[0])), uintptr(unsafe.Pointer(&size)))
		if r == 0 {
			return fmt.Sprintf("IP status %d: %s", uint32(s), windows.UTF16ToString(text[:]))
		}
	}
	return fmt.Sprintf("IP status %d", uint32(s))
}

// statusError wraps a failure code, which is either an IP_STATUS or an
// ordinary Win32 error.
func statusError(code uint32) error {
	var cause error = syscall.Errno(code)
	if code > ipStatusBase && code <= ipStatusMax {
		cause = ipStatus(code)
	}
	return fmt.Errorf("%w: %w", ErrProbeFailed, cause)
}
