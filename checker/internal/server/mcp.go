package server

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"

	"github.com/tanDivina/pq-agent-trust/checker/internal/check"
)

// Minimal stateless MCP server over Streamable HTTP (docs/ARCHITECTURE.md 5.2).
// One tool, check_pq_readiness. Responses are plain application/json (no SSE),
// which the Streamable HTTP transport allows for single responses.
//
// Two protocol generations are served from the same endpoint:
//   - 2024-11-05 to 2025-11-25: initialize / notifications/initialized / ping,
//     then tools/list and tools/call.
//   - 2026-07-28 (stateless): no handshake, server/discover, version in
//     params._meta, results carry resultType, list results carry ttlMs and
//     cacheScope.

const latestProtocol = "2026-07-28"

var supportedProtocols = []string{"2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

const toolName = "check_pq_readiness"

var serverInfo = map[string]any{"name": "pq-agent-trust-checker", "version": check.Version}

var toolDef = map[string]any{
	"name":  toolName,
	"title": "Check post-quantum TLS readiness",
	"description": "Probe an HTTPS site or agent endpoint for post-quantum TLS: whether it negotiates the hybrid " +
		"X25519MLKEM768 key exchange, its TLS versions, certificate, HSTS, and whether it publishes an agent manifest " +
		"and a PQ Agent Card. Returns the pq-agent-trust/readiness/v1 JSON report with a 0-100 score and fixes.",
	"inputSchema": map[string]any{
		"type": "object",
		"properties": map[string]any{
			"url": map[string]any{"type": "string", "description": "https URL or bare host name, e.g. https://example.com"},
		},
		"required":             []string{"url"},
		"additionalProperties": false,
	},
	"annotations": map[string]any{"readOnlyHint": true, "openWorldHint": true, "idempotentHint": true},
}

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10+1))
	if err != nil || len(body) > 64<<10 {
		writeRPC(w, nil, nil, &rpcErr{Code: -32700, Message: "request too large or unreadable"})
		return
	}
	var req rpcReq
	if err := json.Unmarshal(body, &req); err != nil || req.JSONRPC != "2.0" || req.Method == "" {
		writeRPC(w, nil, nil, &rpcErr{Code: -32600, Message: "invalid JSON-RPC request (batches are not supported)"})
		return
	}
	if len(req.ID) == 0 || string(req.ID) == "null" { // notification
		w.WriteHeader(http.StatusAccepted)
		return
	}
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
		Name            string `json:"name"`
		Arguments       struct {
			URL string `json:"url"`
		} `json:"arguments"`
		Meta map[string]any `json:"_meta"`
	}
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &p); err != nil {
			writeRPC(w, req.ID, nil, &rpcErr{Code: -32602, Message: "invalid params"})
			return
		}
	}
	// 2026-07-28 carries the version per request in _meta.
	stateless := false
	if v, ok := p.Meta["io.modelcontextprotocol/protocolVersion"].(string); ok {
		if !slices.Contains(supportedProtocols, v) {
			// UNSUPPORTED_PROTOCOL_VERSION (-32022), HTTP 400 per the 2026-07-28 schema.
			writeRPCStatus(w, http.StatusBadRequest, req.ID, nil, &rpcErr{Code: -32022, Message: "Unsupported protocol version",
				Data: map[string]any{"supported": supportedProtocols, "requested": v}})
			return
		}
		stateless = v >= latestProtocol
	}
	result := func(m map[string]any) map[string]any {
		if stateless || req.Method == "server/discover" {
			m["resultType"] = "complete"
			meta, _ := m["_meta"].(map[string]any)
			if meta == nil {
				meta = map[string]any{}
			}
			meta["io.modelcontextprotocol/serverInfo"] = serverInfo
			m["_meta"] = meta
		}
		return m
	}

	switch req.Method {
	case "initialize":
		v := p.ProtocolVersion
		if !slices.Contains(supportedProtocols, v) || v >= latestProtocol {
			v = "2025-11-25" // newest version that still has initialize
		}
		writeRPC(w, req.ID, map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      serverInfo,
			"instructions":    "Call " + toolName + " with an https URL to get a post-quantum TLS readiness report.",
		}, nil)
	case "ping":
		writeRPC(w, req.ID, map[string]any{}, nil)
	case "server/discover":
		writeRPC(w, req.ID, result(map[string]any{
			"supportedVersions": supportedProtocols,
			"capabilities":      map[string]any{"tools": map[string]any{"listChanged": false}},
			"instructions":      "Call " + toolName + " with an https URL to get a post-quantum TLS readiness report.",
			"ttlMs":             3600000,
			"cacheScope":        "public",
		}), nil)
	case "tools/list":
		writeRPC(w, req.ID, result(map[string]any{
			"tools":      []any{toolDef},
			"ttlMs":      3600000,
			"cacheScope": "public",
		}), nil)
	case "tools/call":
		if p.Name != toolName {
			writeRPC(w, req.ID, nil, &rpcErr{Code: -32602, Message: "unknown tool " + p.Name})
			return
		}
		rep, _, aerr := s.run(r.Context(), s.clientIP(r), p.Arguments.URL)
		if aerr != nil {
			// Tool execution errors go in the result so the model can read them.
			msg := map[string]any{"error": aerr.Code, "detail": aerr.Detail}
			if aerr.Report != nil {
				msg["report"] = aerr.Report
			}
			txt, _ := json.Marshal(msg)
			writeRPC(w, req.ID, result(map[string]any{
				"content": []any{map[string]any{"type": "text", "text": string(txt)}},
				"isError": true,
			}), nil)
			return
		}
		txt, _ := json.Marshal(rep)
		writeRPC(w, req.ID, result(map[string]any{
			"content":           []any{map[string]any{"type": "text", "text": string(txt)}},
			"structuredContent": rep,
			"isError":           false,
		}), nil)
	default:
		writeRPC(w, req.ID, nil, &rpcErr{Code: -32601, Message: "method not found: " + req.Method})
	}
}

func writeRPC(w http.ResponseWriter, id json.RawMessage, result any, e *rpcErr) {
	writeRPCStatus(w, http.StatusOK, id, result, e)
}

func writeRPCStatus(w http.ResponseWriter, status int, id json.RawMessage, result any, e *rpcErr) {
	resp := map[string]any{"jsonrpc": "2.0"}
	if len(id) > 0 {
		resp["id"] = id
	} else {
		resp["id"] = nil
	}
	if e != nil {
		resp["error"] = e
	} else {
		resp["result"] = result
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}
