// Package rpctrace records request-local measurements for the HTTP RPC server.
package rpctrace

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"sync"
)

type requestKey struct{}

type envelope struct {
	mu    sync.Mutex
	calls map[string][]*Call
}

type message struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	ID     json.RawMessage `json:"id"`
}

type row struct {
	Endpoint     string           `json:"endpoint"`
	Method       string           `json:"method"`
	ID           json.RawMessage  `json:"rpc_id"`
	ParamsSHA256 string           `json:"params_sha256"`
	Scope        string           `json:"scope"`
	Start        int64            `json:"start_ns"`
	End          int64            `json:"end_ns"`
	Spans        []Span           `json:"spans"`
	Rounds       []Round          `json:"rounds"`
	Cache        map[string]Cache `json:"cache"`
	Peers        []Peer           `json:"peers"`
}

type Sink struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func NewSink(out io.Writer) *Sink { return &Sink{enc: json.NewEncoder(out)} }

func (s *Sink) write(r row) {
	s.mu.Lock()
	err := s.enc.Encode(r)
	s.mu.Unlock()
	if err != nil {
		log.Printf("RPC trace: %v", err)
	}
}

type capturedBody struct {
	io.Reader
	io.Closer
}

// Wrap observes the bytes the original RPC server chose to read. HTTP
// validation, decoding, dispatch, notifications and responses stay with it.
func (s *Sink) Wrap(endpoint string, next http.Handler) http.Handler {
	if s == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		start := now()
		env := &envelope{calls: make(map[string][]*Call)}
		var body bytes.Buffer
		r := req.WithContext(context.WithValue(req.Context(), requestKey{}, env))
		if r.Body != nil {
			r.Body = capturedBody{io.TeeReader(r.Body, &body), r.Body}
		}
		next.ServeHTTP(w, r)
		end := now()

		// The vendor decoder reads the first JSON value and may pre-read
		// trailing bytes. Decode exactly that first value here too.
		var raw json.RawMessage
		if json.NewDecoder(&body).Decode(&raw) != nil {
			return
		}
		batch := raw[0] == '['
		items := []json.RawMessage{raw}
		if batch && json.Unmarshal(raw, &items) != nil {
			return
		}
		counts := make(map[string]int)
		var msgs []message
		for _, item := range items {
			var msg message
			if json.Unmarshal(item, &msg) == nil && msg.Method != "" {
				counts[msg.Method]++
				msgs = append(msgs, msg)
			}
		}

		env.mu.Lock()
		defer env.mu.Unlock()
		for _, msg := range msgs {
			scope := "http"
			left, right := start, end
			var c *Call
			calls := env.calls[msg.Method]
			if batch {
				// The upstream HTTP server dispatches batch callbacks in
				// input order. Partial dispatch of a repeated method
				// (e.g. invalid arguments) leaves identity ambiguous.
				scope = "batch_envelope"
				if len(calls) == counts[msg.Method] {
					c = calls[0]
					env.calls[msg.Method] = calls[1:]
					counts[msg.Method]--
					left, right, scope = c.start, c.end, "callback"
				}
			} else if len(calls) == 1 {
				c = calls[0]
			}

			var compact bytes.Buffer
			_ = json.Compact(&compact, msg.Params)
			out := row{
				Endpoint: endpoint, Method: msg.Method, ID: msg.ID,
				ParamsSHA256: digest(compact.Bytes()), Scope: scope, Start: left, End: right,
				Spans: []Span{}, Rounds: []Round{}, Cache: map[string]Cache{}, Peers: []Peer{},
			}
			if c != nil {
				c.mu.Lock()
				out.Spans = append(out.Spans, c.spans...)
				out.Rounds = append(out.Rounds, c.rounds...)
				if c.cache != nil {
					out.Cache = c.cache
				}
				for _, p := range c.peers {
					attempt := *p
					if attempt.Outcome == "" || attempt.End > right {
						attempt.End, attempt.Outcome = right, "in_flight_at_end"
					}
					out.Peers = append(out.Peers, attempt)
				}
				c.mu.Unlock()
			}
			s.write(out)
		}
	})
}

// Enter starts one application callback. It is a no-op without a traced HTTP
// envelope. Child operations use the returned context for their observations.
func Enter(ctx context.Context, method string) (context.Context, *Call) {
	env, _ := ctx.Value(requestKey{}).(*envelope)
	if env == nil {
		return ctx, nil
	}
	c := &Call{start: now()}
	env.mu.Lock()
	env.calls[method] = append(env.calls[method], c)
	env.mu.Unlock()
	return context.WithValue(ctx, contextKey{}, c), c
}

func (c *Call) Leave() {
	if c != nil {
		c.end = now()
	}
}
