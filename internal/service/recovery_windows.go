//go:build windows

package service

import (
	"fmt"
	"time"

	"golang.org/x/sys/windows/svc/mgr"
)

// recoveryResetSeconds is how long the service has to run without a failure
// before the SCM forgets the earlier ones and starts again from the first delay.
const recoveryResetSeconds = 60 * 60

// recoveryActions is what the SCM does when the service fails: bring it back,
// backing off. The SCM repeats the last entry for every later failure, so the
// list must end in a restart — a trailing "do nothing" would leave the machine
// without its tunnel until someone starts the service by hand, with nothing on
// screen to say so.
func recoveryActions() []mgr.RecoveryAction {
	return []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 2 * time.Minute},
	}
}

// applyRecovery makes the SCM restart s after a failure.
func applyRecovery(s *mgr.Service) error {
	if err := s.SetRecoveryActions(recoveryActions(), recoveryResetSeconds); err != nil {
		return fmt.Errorf("set recovery actions: %w", err)
	}
	// By default the SCM reacts only to a process that dies without reporting.
	// Ours reports SERVICE_STOPPED with a non-zero exit code when the runtime
	// gives up (handler.Execute), and that is exactly the case to recover from.
	// A requested stop exits with zero and is left alone.
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("enable recovery after an error exit: %w", err)
	}
	return nil
}

// ensureRecovery applies the recovery policy to the installed service. It is
// called by the service itself on start; LocalSystem may change its own config.
func ensureRecovery() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(ServiceName)
	if err != nil {
		return fmt.Errorf("open service: %w", err)
	}
	defer s.Close()
	return applyRecovery(s)
}
