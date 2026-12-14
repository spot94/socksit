//go:build windows

package ipc

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/Microsoft/go-winio"
)

// Call dials the pipe, sends one request, and returns the response.
func Call(pipeName string, req Request, timeout time.Duration) (Response, error) {
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	conn, err := winio.DialPipe(pipeName, &timeout)
	if err != nil {
		return Response{}, fmt.Errorf("dial pipe: %w", err)
	}
	defer conn.Close()
	if !deadline.IsZero() {
		if err := conn.SetDeadline(deadline); err != nil {
			return Response{}, fmt.Errorf("set pipe deadline: %w", err)
		}
	}
	b, err := json.Marshal(req)
	if err != nil {
		return Response{}, err
	}
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return Response{}, fmt.Errorf("write request: %w", err)
	}
	const maxResponseBytes = 16 << 20
	line, err := bufio.NewReader(io.LimitReader(conn, maxResponseBytes+1)).ReadBytes('\n')
	if err != nil {
		return Response{}, fmt.Errorf("read response: %w", err)
	}
	if len(line) > maxResponseBytes {
		return Response{}, fmt.Errorf("response exceeds %d bytes", maxResponseBytes)
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return Response{}, fmt.Errorf("decode response: %w", err)
	}
	return resp, nil
}
