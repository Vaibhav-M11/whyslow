package runner

import (
	"net"
	"sync"

	"github.com/Vaibhav-M11/whyslow/internal/dns"
	"github.com/Vaibhav-M11/whyslow/internal/traceroute"
)

// Event is progress reported by Run while it measures. It is one of
// LookupDone, DNSDone, TargetResolved, HopDone or TraceDone. There is no event
// for the end of the run: the Report that Run returns holds the diagnosis and
// is the authoritative record.
//
// Run guarantees that:
//
//   - calls to its callback never overlap;
//   - no call is made after Run returns;
//   - every benchmark hostname and resolver pair gets exactly one LookupDone,
//     including pairs left unmeasured, and DNSDone follows the last of them;
//   - TargetResolved, if sent, comes before any HopDone, hops arrive in TTL
//     order, and TraceDone follows the last of them;
//   - DNSDone and TraceDone are each sent exactly once, whatever happens.
//
// DNS and trace events interleave in no particular order. Because the last
// guarantee holds even when the trace is skipped or fails, or the context
// ends, a missing TraceDone always means the trace is still running.
type Event interface{ event() }

// LookupDone reports one hostname measured through one resolver. Check
// Result.Unmeasured before reading its timing.
type LookupDone struct {
	Host   string
	Result dns.Result
}

// DNSDone reports the end of the DNS benchmark. Note is Report.DNSNote.
type DNSDone struct{ Note string }

// TargetResolved reports the address about to be traced.
type TargetResolved struct{ IP net.IP }

// HopDone reports one completed hop of the trace.
type HopDone struct{ Hop traceroute.Hop }

// TraceDone reports the end of the trace, matching Report.TraceStop and
// Report.TraceNote.
//
// Stop is StopNone if the trace was skipped for lack of privileges, the target
// could not be resolved, or the trace failed. None of those makes Run return
// an error; Note says what happened. Stop is also StopNone, with an empty
// Note, if the context ended, and then Run returns the context's error.
type TraceDone struct {
	Stop traceroute.StopReason
	Note string
}

func (LookupDone) event()     {}
func (DNSDone) event()        {}
func (TargetResolved) event() {}
func (HopDone) event()        {}
func (TraceDone) event()      {}

// emitter delivers events to a callback one at a time.
type emitter struct {
	mu      sync.Mutex
	onEvent func(Event)
}

func (e *emitter) emit(event Event) {
	if e.onEvent == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onEvent(event)
}
