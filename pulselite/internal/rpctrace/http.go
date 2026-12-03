// Package rpctrace records request-local measurements for the HTTP RPC server.
package rpctrace

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"maps"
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
	io.ReadCloser
	mu   sync.Mutex
	data bytes.Buffer
}

func (b *capturedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.mu.Lock()
	b.data.Write(p[:n])
	b.mu.Unlock()
	return n, err
}

func (b *capturedBody) decode() (json.RawMessage, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var raw json.RawMessage
	err := json.NewDecoder(&b.data).Decode(&raw)
	return raw, err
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
		if req.Body == nil {
			next.ServeHTTP(w, req)
			return
		}
		body := &capturedBody{ReadCloser: req.Body}
		r := req.WithContext(context.WithValue(req.Context(), requestKey{}, env))
		r.Body = body
		next.ServeHTTP(w, r)
		end := now()

		// The vendor decoder reads the first JSON value and may pre-read
		// trailing bytes. Decode exactly that first value here too.
		raw, err := body.decode()
		if err != nil {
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
		observed := maps.Clone(env.calls)
		env.mu.Unlock()
		for _, msg := range msgs {
			scope := "http"
			left, right := start, end
			var c *Call
			calls := observed[msg.Method]
			if batch {
				// The upstream HTTP server dispatches batch callbacks in
				// input order. Partial dispatch of a repeated method
				// (e.g. invalid arguments) leaves identity ambiguous.
				scope = "batch_envelope"
				if len(calls) == counts[msg.Method] && calls[0].start <= end {
					c = calls[0]
					observed[msg.Method] = calls[1:]
					counts[msg.Method]--
					c.mu.Lock()
					left, right, scope = c.start, c.end, "callback"
					c.mu.Unlock()
					if right == 0 || right > end {
						right, scope = end, "callback_censored"
					}
				}
			} else if len(calls) == 1 && calls[0].start <= end {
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
					out.Cache = maps.Clone(c.cache)
				}
				for _, p := range c.peers {
					if p.Start > right {
						continue
					}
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
	if ctx == nil {
		return ctx, nil
	}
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
		end := now()
		c.mu.Lock()
		c.end = end
		c.mu.Unlock()
	}
}
