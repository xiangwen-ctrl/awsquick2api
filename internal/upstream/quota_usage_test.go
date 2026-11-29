package upstream

import (
	"testing"

	"github.com/gorilla/websocket"
)

func TestChatErrorReturnsOnlyKnownUsage(t *testing.T) {
	srv, _ := newMockQuick(t, func(_ int, _ *websocket.Conn, send func(map[string]any), _ func([]byte)) {
		send(map[string]any{"type": "text_delta", "payload": map[string]any{"delta": "unvalidated partial output"}})
		send(map[string]any{"type": "turn_usage", "payload": map[string]any{"input_tokens": 5, "cache_read_tokens": 2, "output_tokens": 3}})
		send(map[string]any{"type": "turn_usage", "payload": map[string]any{"input_tokens": -4, "cache_read_tokens": 6.5, "output_tokens": "NaN"}})
	})
	client, acct := mockClient(srv, 65536)
	res, err := chatOnce(client, acct, "turn-fails", []map[string]any{{"role": "user", "content": "hi"}}, nil)
	if err == nil || res.Text != "" || res.Reasoning != "" || len(res.ToolCalls) != 0 {
		t.Fatalf("upstream failure exposed incomplete output or lost the error: result=%+v err=%v", res, err)
	}
	if usage := res.Usage; usage.PromptTokens != 7 || usage.CompletionTokens != 3 ||
		usage.TotalTokens != 10 || usage.OutputTokensKnown {
		t.Fatalf("upstream failure lost known usage or included invalid counts: %+v", usage)
	}
}
