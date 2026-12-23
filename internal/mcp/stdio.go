package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"sync"
)

const maxMessage = 1 << 20 // 1 MiB, for both transports

const maxInFlight = 16

// ServeStdio reads one JSON-RPC message per line until EOF. Requests run
// concurrently so that a cancellation can reach a query that is still running.
func (s *Server) ServeStdio(ctx context.Context, p Principal, in io.Reader, out io.Writer) error {
	var (
		wg       sync.WaitGroup
		writeMu  sync.Mutex
		mu       sync.Mutex
		inFlight = map[string]context.CancelFunc{}
		legacy   bool
	)
	defer wg.Wait()

	write := func(b []byte) {
		writeMu.Lock()
		defer writeMu.Unlock()
		if _, err := out.Write(append(b, '\n')); err != nil {
			s.Log.Error("write stdout", "error", err)
		}
	}

	lines := bufio.NewReaderSize(in, 64<<10)
	for {
		line, tooLong, err := readLine(lines)
		if err == io.EOF {
			return nil
		} else if err != nil {
			return fmt.Errorf("read stdin: %w", err)
		}
		if tooLong {
			write(encodeResponse(nil, nil, newError(http.StatusRequestEntityTooLarge, codeInvalidRequest, "message is larger than %d bytes", maxMessage)))
			continue
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		req, rerr := parseRequest(line)
		if rerr != nil {
			if req == nil {
				write(encodeResponse(nil, nil, rerr))
			} else {
				write(encodeResponse(req.ID, nil, rerr))
			}
			continue
		}
		if req.isNotification() {
			if req.Method == "notifications/cancelled" {
				mu.Lock()
				if cancel, ok := inFlight[cancelledID(req)]; ok {
					cancel()
				}
				mu.Unlock()
			}
			continue
		}
		env, rerr := parseEnvelope(req.Params)
		if rerr != nil {
			write(encodeResponse(req.ID, nil, rerr))
			continue
		}
		if _, modern := env.metaProtocol(); req.Method == "initialize" && !modern {
			legacy = true
		}

		id := string(req.ID)
		mu.Lock()
		if _, dup := inFlight[id]; dup {
			mu.Unlock()
			write(encodeResponse(req.ID, nil, newError(http.StatusBadRequest, codeInvalidRequest, "id %s is already in use", id)))
			continue
		}
		if len(inFlight) >= maxInFlight {
			// Refuse rather than block: a blocked reader could not see cancellations.
			mu.Unlock()
			write(encodeResponse(req.ID, nil, newError(http.StatusServiceUnavailable, codeInternal, "too many requests in flight")))
			continue
		}
		reqCtx, cancel := context.WithCancel(ctx)
		inFlight[id] = cancel
		mu.Unlock()

		legacyOK := legacy
		wg.Go(func() {
			result, rerr := s.handle(reqCtx, p, req, env, legacyOK)
			mu.Lock()
			cancelled := reqCtx.Err() != nil
			delete(inFlight, id)
			mu.Unlock()
			cancel()
			if !cancelled { // a cancelled request must not be answered
				write(encodeResponse(req.ID, result, rerr))
			}
		})
	}
}

// readLine returns the next line. A line over maxMessage is read to its end but
// not kept, so one bad message does not end the session.
func readLine(r *bufio.Reader) (line []byte, tooLong bool, err error) {
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > maxMessage {
			line, tooLong = nil, true
		} else if !tooLong {
			line = append(line, part...)
		}
		switch {
		case err == bufio.ErrBufferFull:
		case err == io.EOF && (len(line) > 0 || tooLong):
			return line, tooLong, nil // a last line without a newline
		default:
			return line, tooLong, err
		}
	}
}

func cancelledID(r *request) string {
	var p struct {
		RequestID jsontext.Value `json:"requestId"`
	}
	if json.Unmarshal(r.Params, &p) != nil {
		return ""
	}
	return string(p.RequestID)
}
