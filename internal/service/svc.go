//go:build windows

package service

import (
	"context"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/debug"

	"socksit/internal/secret"
)

// ServiceName is the Windows service identifier.
const ServiceName = "SocksIt"

// stopGrace bounds how long Execute waits for the runtime to unwind on Stop.
// Kept below the SCM's stop timeout: if the runtime is wedged we return anyway,
// which exits the process — its job object then closes and the engine dies via
// kill-on-close, so the service never gets stuck in StopPending.
const stopGrace = 15 * time.Second

func secretStore() *secret.Store { return secret.New(credentialEntropy) }

// handler adapts Runtime to the SCM lifecycle.
type handler struct{ rt *Runtime }

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- h.rt.Run(ctx) }() // heavy init runs async so we report Running fast

	status <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-errc:
				case <-time.After(stopGrace):
					// Runtime didn't unwind in time — stop anyway. Returning exits
					// the process; its job object closes and the engine is reaped by
					// kill-on-close. Prevents a wedged StopPending.
				}
				return false, 0
			}
		case <-errc:
			// Runtime gave up on its own (it could not start, or an engine would not
			// stop). The non-zero exit code is what makes the SCM apply the recovery
			// policy and start a fresh process — see ensureRecovery.
			return false, 1
		}
	}
}

// Run starts SocksIt under the Windows Service Control Manager.
func Run(rt *Runtime) error {
	rt.underSCM = true
	return svc.Run(ServiceName, &handler{rt: rt})
}

// RunInteractive runs the identical handler on the console for development.
func RunInteractive(rt *Runtime) error { return debug.Run(ServiceName, &handler{rt: rt}) }
