//go:build windows

package ipc

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

func TestCallTimesOutWaitingForResponse(t *testing.T) {
	sid, err := CurrentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	pipe := fmt.Sprintf(`\\.\pipe\socksit-timeout-%d`, os.Getpid())
	listener, err := winio.ListenPipe(pipe, &winio.PipeConfig{SecurityDescriptor: BuildSDDL(sid)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	release := make(chan struct{})
	defer close(release)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := bufio.NewReader(conn).ReadBytes('\n'); err != nil {
			return
		}
		<-release // Read the request, but never send a response.
	}()
	start := time.Now()
	_, err = Call(pipe, Request{Op: OpStatus}, 500*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "read response") {
		t.Fatalf("expected a response timeout, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("call exceeded its timeout: %s", elapsed)
	}
}
