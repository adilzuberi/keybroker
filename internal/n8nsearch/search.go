// Package n8nsearch implements a narrowly scoped, not-yet-wired broker adapter.
package n8nsearch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const endpoint = "https://n8n.adilzuberi.com/mcp-server/http"
const maxBody = 256 << 10
const protocolVersion = "2025-03-26"

var sessionPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,256}$`)

// Authority must authenticate the worker and current private session outside
// model-controlled arguments. The public Keybroker alpha does not provide it.
type Authority interface{ Authorize(context.Context) bool }

// Credentials belongs inside the trusted broker. It must own OAuth, expiry,
// refresh, revocation and custody; never implement it using model arguments.
type Credentials interface {
	AccessToken(context.Context) (string, error)
	GrantValid(context.Context) bool
}
type Audit interface {
	Record(context.Context, string, string) error
}

type Workflow struct {
	ID     string  `json:"id"`
	Name   *string `json:"name"`
	Active *bool   `json:"active"`
}

type Searcher struct {
	authority   Authority
	credentials Credentials
	audit       Audit
	client      *http.Client
}

// New fixes the upstream destination and rejects all redirects.
func New(authority Authority, credentials Credentials, audit Audit) (*Searcher, error) {
	transport := &http.Transport{Proxy: nil, ForceAttemptHTTP2: true}
	return newWithTransport(authority, credentials, audit, transport)
}
func newWithTransport(authority Authority, credentials Credentials, audit Audit, transport http.RoundTripper) (*Searcher, error) {
	if authority == nil || credentials == nil || audit == nil {
		return nil, errors.New("authority, credentials and audit required")
	}
	return &Searcher{authority, credentials, audit, &http.Client{Timeout: 10 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (s *Searcher) Search(ctx context.Context, query string, limit int) (workflows []Workflow, resultErr error) {
	if err := s.audit.Record(ctx, "n8n.workflow.search", "attempt"); err != nil {
		return nil, errors.New("audit unavailable")
	}
	auditContext := ctx
	outcome := "failed"
	defer func() {
		if err := s.audit.Record(auditContext, "n8n.workflow.search", outcome); err != nil {
			workflows = nil
			resultErr = errors.New("audit unavailable")
		}
	}()
	if !s.authority.Authorize(ctx) {
		outcome = "denied"
		return nil, errors.New("caller denied")
	}
	query = strings.TrimSpace(query)
	if query == "" || len(query) > 128 || strings.IndexFunc(query, unicode.IsControl) >= 0 || limit < 1 || limit > 10 {
		outcome = "denied"
		return nil, errors.New("invalid search")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	token, err := s.credentials.AccessToken(ctx)
	if err != nil || token == "" || strings.ContainsAny(token, "\r\n") || !s.credentials.GrantValid(ctx) {
		outcome = "denied"
		return nil, errors.New("n8n authorisation unavailable")
	}
	initial, session, err := s.rpc(ctx, token, "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": protocolVersion, "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "mastra-n8n-search", "version": "1.0"}}})
	if err != nil || initial.Error != nil || !supportsSearchProtocol(initial.Result) {
		return nil, errors.New("n8n handshake failed")
	}
	if _, _, err = s.rpc(ctx, token, session, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		return nil, errors.New("n8n handshake failed")
	}
	if !s.authority.Authorize(ctx) || !s.credentials.GrantValid(ctx) {
		outcome = "denied"
		return nil, errors.New("caller or grant no longer authorised")
	}
	result, _, err := s.rpc(ctx, token, session, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": "search_workflows", "arguments": map[string]any{"query": query, "limit": limit}}})
	if err != nil || result.Error != nil {
		return nil, errors.New("n8n search failed")
	}
	var payload struct {
		IsError    bool            `json:"isError"`
		Structured json.RawMessage `json:"structuredContent"`
		Content    []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if json.Unmarshal(result.Result, &payload) != nil || payload.IsError || len(payload.Content) != 1 || payload.Content[0].Type != "text" {
		return nil, errors.New("invalid n8n response")
	}
	workflows, err = workflowPreview([]byte(payload.Content[0].Text), token, limit)
	if err != nil {
		return nil, errors.New("invalid n8n response")
	}
	if len(payload.Structured) != 0 && !sameJSON(payload.Structured, []byte(payload.Content[0].Text)) {
		return nil, errors.New("inconsistent n8n response")
	}
	if !s.authority.Authorize(ctx) || !s.credentials.GrantValid(ctx) {
		outcome = "denied"
		return nil, errors.New("caller or grant no longer authorised")
	}
	outcome = "success"
	return workflows, nil
}

// workflowVisibility requires the pinned native flag, including its exact
// spelling. Duplicate or malformed flags must not override a hidden row.
func workflowVisibility(raw json.RawMessage) (bool, error) {
	const key = "availableInMCP"
	invalid := errors.New("invalid n8n workflow visibility")
	decoder := json.NewDecoder(bytes.NewReader(raw))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return false, invalid
	}
	var found, visible bool
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return false, invalid
		}
		name, ok := token.(string)
		var value json.RawMessage
		if !ok || decoder.Decode(&value) != nil {
			return false, invalid
		}
		if !strings.EqualFold(name, key) {
			continue
		}
		if found || name != key {
			return false, invalid
		}
		switch string(value) {
		case "true":
			visible = true
		case "false":
		default:
			return false, invalid
		}
		found = true
	}
	if !found {
		return false, invalid
	}
	return visible, nil
}

func workflowPreview(raw []byte, token string, limit int) ([]Workflow, error) {
	var data struct {
		Data  []json.RawMessage `json:"data"`
		Count *int              `json:"count"`
		Error json.RawMessage   `json:"error"`
	}
	if json.Unmarshal(raw, &data) != nil || data.Data == nil || len(data.Data) > limit ||
		data.Count == nil || *data.Count < len(data.Data) || len(data.Error) != 0 {
		return nil, errors.New("invalid n8n response")
	}
	out := make([]Workflow, 0, len(data.Data))
	for _, row := range data.Data {
		visible, err := workflowVisibility(row)
		if err != nil {
			return nil, err
		}
		if !visible {
			continue
		}
		var item struct {
			ID     string          `json:"id"`
			Name   json.RawMessage `json:"name"`
			Active json.RawMessage `json:"active"`
		}
		if err := json.Unmarshal(row, &item); err != nil {
			return nil, errors.New("invalid n8n workflow")
		}
		workflow := Workflow{ID: item.ID}
		if !validWorkflowText(item.ID, token, 128) || json.Unmarshal(item.Name, &workflow.Name) != nil ||
			json.Unmarshal(item.Active, &workflow.Active) != nil ||
			workflow.Name != nil && !validWorkflowText(*workflow.Name, token, 256) {
			return nil, errors.New("invalid n8n workflow")
		}
		out = append(out, workflow)
	}
	return out, nil
}

func validWorkflowText(text, token string, max int) bool {
	return text != "" && len(text) <= max && strings.IndexFunc(text, unicode.IsControl) < 0 && !strings.Contains(text, token)
}

func sameJSON(left, right []byte) bool {
	var a, b any
	return json.Unmarshal(left, &a) == nil && json.Unmarshal(right, &b) == nil && reflect.DeepEqual(a, b)
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int            `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   json.RawMessage `json:"error"`
}

func supportsSearchProtocol(raw json.RawMessage) bool {
	var initial struct {
		Version      string `json:"protocolVersion"`
		Capabilities struct {
			Tools map[string]json.RawMessage `json:"tools"`
		} `json:"capabilities"`
	}
	return json.Unmarshal(raw, &initial) == nil &&
		initial.Version == protocolVersion && initial.Capabilities.Tools != nil
}

func (s *Searcher) rpc(ctx context.Context, token, session string, message map[string]any) (rpcResponse, string, error) {
	body, err := json.Marshal(message)
	if err != nil {
		return rpcResponse{}, "", errors.New("invalid request")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return rpcResponse{}, "", errors.New("invalid request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if message["method"] != "initialize" {
		req.Header.Set("MCP-Protocol-Version", protocolVersion)
	}
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	response, err := s.client.Do(req)
	if err != nil {
		return rpcResponse{}, "", errors.New("upstream unavailable")
	}
	defer response.Body.Close()
	sessions := response.Header.Values("Mcp-Session-Id")
	if len(sessions) > 1 {
		return rpcResponse{}, "", errors.New("invalid upstream session")
	}
	newSession := response.Header.Get("Mcp-Session-Id")
	if newSession != "" && (!sessionPattern.MatchString(newSession) ||
		message["method"] != "initialize" && newSession != session) {
		return rpcResponse{}, "", errors.New("invalid upstream session")
	}
	if message["method"] == "notifications/initialized" {
		if response.StatusCode != http.StatusAccepted {
			return rpcResponse{}, "", errors.New("upstream refused notification")
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, 1))
		if err != nil || len(data) != 0 {
			return rpcResponse{}, "", errors.New("invalid upstream notification")
		}
		return rpcResponse{}, session, nil
	}
	if response.StatusCode != http.StatusOK {
		return rpcResponse{}, "", errors.New("upstream refused request")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	if err != nil || len(data) > maxBody {
		return rpcResponse{}, "", errors.New("invalid upstream response")
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || (mediaType != "application/json" && mediaType != "text/event-stream") {
		return rpcResponse{}, "", errors.New("invalid upstream response format")
	}
	if mediaType == "text/event-stream" {
		var found string
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "data:") {
				if found != "" {
					return rpcResponse{}, "", errors.New("multiple events")
				}
				found = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			}
		}
		data = []byte(found)
	}
	var result rpcResponse
	if json.Unmarshal(data, &result) != nil {
		return rpcResponse{}, "", errors.New("invalid upstream response")
	}
	if requestID, ok := message["id"].(int); !ok || result.JSONRPC != "2.0" || result.ID == nil || *result.ID != requestID {
		return rpcResponse{}, "", errors.New("invalid upstream response")
	}
	if newSession == "" {
		newSession = session
	}
	return result, newSession, nil
}
