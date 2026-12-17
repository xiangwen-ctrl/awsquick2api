package upstream

// chatStreamGuard keeps the privacy window on the current block. An independent
// window per channel could emit a thinking tail after answer text had started.
type chatStreamGuard struct {
	redactor *privacyStreamRedactor
	emit     func(ChatEvent)
	kind     string
	pending  []pendingBlock
}

type pendingBlock struct {
	kind string
	size int // bytes in the corresponding ChatResult field
}

func newChatStreamGuard(policy *accountPrivacyPolicy, emit func(ChatEvent)) *chatStreamGuard {
	g := &chatStreamGuard{emit: emit}
	g.redactor = newPrivacyPolicyStreamRedactor(policy, func(text string) {
		emit(ChatEvent{Type: g.kind, Text: text})
	})
	return g
}

func (g *chatStreamGuard) Push(ev ChatEvent) {
	if ev.Text == "" {
		return
	}
	if len(g.pending) == 0 && ev.Type != g.kind {
		if g.redactor.canEndBlock() {
			g.redactor.Finish()
		} else {
			// A later block of this kind could complete a sensitive span.
			// Keep just the boundaries; executeWSTurn already retains the bytes.
			g.pending = append(g.pending, pendingBlock{g.kind, len(g.redactor.buf)})
		}
		g.kind = ev.Type
	}
	if len(g.pending) == 0 {
		g.redactor.Push(ev.Text)
		return
	}
	last := len(g.pending) - 1
	if g.pending[last].kind == ev.Type {
		g.pending[last].size += len(ev.Text)
	} else {
		g.pending = append(g.pending, pendingBlock{ev.Type, len(ev.Text)})
	}
}

func (g *chatStreamGuard) Finish(res ChatResult) {
	if len(g.pending) == 0 {
		g.redactor.Finish()
		return
	}

	// Scrub each channel across interruptions, then replay unchanged spans in
	// order. If redaction changed a channel, its byte offsets no longer apply:
	// emit that sanitized suffix once at the first pending block of its kind.
	sizes := map[string]int{}
	for _, b := range g.pending {
		sizes[b.kind] += b.size
	}
	remaining := map[string]string{"reasoning": res.Reasoning, "text": res.Text}
	changed := map[string]bool{}
	for kind, n := range sizes {
		s := remaining[kind]
		suffix := s[len(s)-n:]
		remaining[kind] = g.redactor.policy.Scrub(suffix)
		changed[kind] = remaining[kind] != suffix
	}
	for _, b := range g.pending {
		s := remaining[b.kind]
		if s == "" {
			continue
		}
		if changed[b.kind] {
			b.size = len(s)
		}
		g.emit(ChatEvent{Type: b.kind, Text: s[:b.size]})
		remaining[b.kind] = s[b.size:]
	}
}
