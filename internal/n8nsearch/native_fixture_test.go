//go:build n8n_native_fixture

package n8nsearch

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const fixtureOrigin = "https://n8n-fixture.invalid:25678"
const fixtureMCP = fixtureOrigin + "/mcp-server/http"
const fixtureCallback = "http://127.0.0.1:25679/fixture-callback"
const fixtureQuery = "Nodecraft Synthetic Broker"
const fixtureVisible = fixtureQuery + " visible"

type fixtureClient struct {
	t              *testing.T
	administration *http.Client
	transport      *http.Transport
}

type fixtureGrant struct {
	token string
	valid bool
}

func (g fixtureGrant) AccessToken(context.Context) (string, error) { return g.token, nil }
func (g fixtureGrant) GrantValid(context.Context) bool             { return g.valid }

func nativeFixture(t *testing.T) fixtureClient {
	t.Helper()
	if os.Getenv("KEYBROKER_N8N_DISPOSABLE") != "native-2.45.7" {
		t.Fatal("explicit disposable fixture setting required")
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) == 0 {
		t.Fatal("could not verify fixture namespace")
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback == 0 {
			t.Fatal("fixture requires a loopback-only network namespace")
		}
	}
	pem, err := os.ReadFile("/fixture/tls/n8n-ca.pem")
	if err != nil {
		t.Fatal("fixture CA unavailable")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid fixture CA")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || (address != "n8n.adilzuberi.com:443" && address != "n8n-fixture.invalid:25678") {
				return nil, errors.New("unapproved fixture destination")
			}
			return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp4", "127.0.0.1:25678")
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("fixture cookie store unavailable")
	}
	admin := &http.Client{Transport: transport, Jar: jar, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	return fixtureClient{t: t, administration: admin, transport: transport}
}

func (f fixtureClient) request(client *http.Client, stage, method, path, mediaType string, payload io.Reader, want ...int) ([]byte, http.Header) {
	f.t.Helper()
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		f.t.Fatal("invalid fixture resource path")
	}
	req, err := http.NewRequest(method, fixtureOrigin+path, payload)
	if err != nil {
		f.t.Fatalf("%s: request construction failed", stage)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Origin", fixtureOrigin)
	req.Header.Set("Referer", fixtureOrigin+"/")
	req.Header.Set("Browser-Id", "7c45eca3-0ca9-4549-9886-290012dfc5d2")
	if mediaType != "" {
		req.Header.Set("Content-Type", mediaType)
	}
	res, err := client.Do(req)
	if err != nil {
		f.t.Fatalf("%s: loopback request failed", stage)
	}
	defer res.Body.Close()
	if !slices.Contains(want, res.StatusCode) {
		f.t.Fatalf("%s: unexpected HTTP status %d", stage, res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil || len(raw) > maxBody {
		f.t.Fatalf("%s: response exceeded fixture bounds", stage)
	}
	return raw, res.Header
}

func (f fixtureClient) json(stage, method, path string, input, output any, want ...int) {
	f.t.Helper()
	var body io.Reader
	mediaType := ""
	if input != nil {
		data, err := json.Marshal(input)
		if err != nil {
			f.t.Fatalf("%s: invalid fixture input", stage)
		}
		body, mediaType = bytes.NewReader(data), "application/json"
	}
	raw, _ := f.request(f.administration, stage, method, path, mediaType, body, want...)
	if output != nil && json.Unmarshal(raw, output) != nil {
		f.t.Fatalf("%s: malformed JSON envelope", stage)
	}
}

func (f fixtureClient) form(stage, path string, input url.Values, want ...int) []byte {
	f.t.Helper()
	// Token requests never carry the fixture owner cookie.
	anon := &http.Client{Transport: f.transport, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	raw, _ := f.request(anon, stage, "POST", path, "application/x-www-form-urlencoded", strings.NewReader(input.Encode()), want...)
	return raw
}

func (f fixtureClient) seed() (visibleID, hiddenID string) {
	f.t.Helper()
	f.json("synthetic owner setup", "POST", "/rest/owner/setup", map[string]string{
		"email": "n8n-broker-fixture@example.invalid", "firstName": "Synthetic", "lastName": "Owner",
		"password": "FixtureOnly_N8n-83!x",
	}, nil, 200, 201)
	f.json("fixture enable MCP", "PATCH", "/rest/mcp/settings", map[string]bool{
		"mcpAccessEnabled": true, "autoExposeNewWorkflows": false,
	}, nil, 200)
	f.json("fixture allow one callback", "PATCH", "/rest/mcp/oauth/allowed-redirect-uris",
		map[string][]string{"uris": {fixtureCallback}}, nil, 200)
	create := func(name string) string {
		var out struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		f.json("fixture create inactive workflow", "POST", "/rest/workflows", map[string]any{
			"name": name, "nodes": []any{}, "connections": map[string]any{}, "settings": map[string]any{},
		}, &out, 200, 201)
		if !validWorkflowText(out.Data.ID, "__fixture_invalid__", 128) {
			f.t.Fatal("missing fixture workflow identity")
		}
		return out.Data.ID
	}
	visibleID, hiddenID = create(fixtureVisible), create(fixtureQuery+" hidden")
	if visibleID == hiddenID {
		f.t.Fatal("fixture workflow identities collided")
	}
	f.json("fixture expose one workflow", "PATCH", "/rest/mcp/workflows/toggle-access",
		map[string]any{"availableInMCP": true, "workflowIds": []string{visibleID}}, nil, 200)
	return visibleID, hiddenID
}

func fixtureRandom(t *testing.T) string {
	t.Helper()
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		t.Fatal("local fixture randomness unavailable")
	}
	return base64.RawURLEncoding.EncodeToString(value)
}

func (f fixtureClient) oauth() (clientID, token string) {
	f.t.Helper()
	var client struct {
		ID string `json:"client_id"`
	}
	f.json("synthetic OAuth client registration", "POST", "/mcp-oauth/register", map[string]any{
		"client_name":   "Disposable broker fixture",
		"redirect_uris": []string{fixtureCallback}, "token_endpoint_auth_method": "none",
		"grant_types": []string{"authorization_code"}, "response_types": []string{"code"},
	}, &client, 201)
	if client.ID == "" {
		f.t.Fatal("fixture OAuth client identity absent")
	}
	verifier, state := fixtureRandom(f.t), fixtureRandom(f.t)
	challenge := sha256.Sum256([]byte(verifier))
	params := url.Values{
		"response_type": {"code"}, "client_id": {client.ID}, "redirect_uri": {fixtureCallback},
		"resource": {fixtureMCP}, "scope": {"workflow:read"}, "state": {state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}
	_, headers := f.request(f.administration, "n8n OAuth authorisation", "GET", "/mcp-oauth/authorize?"+params.Encode(),
		"", nil, 302, 303)
	pending, err := url.Parse(headers.Get("Location"))
	if err != nil || (pending.Host != "" && (pending.Scheme != "https" || pending.Host != "n8n-fixture.invalid:25678")) {
		f.t.Fatal("fixture consent location escaped the local origin")
	}
	flow := pending.Query().Get("flow")
	if !regexp.MustCompile(`^[a-z0-9]{6,12}-[a-f0-9]{24}$`).MatchString(flow) {
		f.t.Fatal("n8n did not start a disposable consent flow")
	}
	var details struct {
		Data struct {
			Scopes []string `json:"scopes"`
		} `json:"data"`
	}
	f.json("read disposable consent", "GET", "/rest/consent/details?flow="+url.QueryEscape(flow), nil, &details, 200)
	if !slices.Contains(details.Data.Scopes, "workflow:read") {
		f.t.Fatal("fixture workflow:read scope unavailable")
	}
	var approval struct {
		Data struct {
			Redirect string `json:"redirectUrl"`
		} `json:"data"`
	}
	f.json("approve synthetic read scope only", "POST", "/rest/consent/approve",
		map[string]any{"approved": true, "scopes": []string{"workflow:read"}, "flow": flow}, &approval, 200)
	callback, err := url.Parse(approval.Data.Redirect)
	if err != nil || callback.User != nil || callback.Fragment != "" ||
		callback.Scheme+"://"+callback.Host+callback.Path != fixtureCallback ||
		callback.Query().Get("state") != state || callback.Query().Get("code") == "" {
		f.t.Fatal("n8n did not return the exact synthetic callback and state")
	}
	var grant struct {
		Token string `json:"access_token"`
		Type  string `json:"token_type"`
		Scope string `json:"scope"`
	}
	response := f.form("native authorization-code exchange", "/mcp-oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "client_id": {client.ID}, "redirect_uri": {fixtureCallback},
		"code": {callback.Query().Get("code")}, "code_verifier": {verifier}, "resource": {fixtureMCP},
	}, 200)
	if json.Unmarshal(response, &grant) != nil || grant.Token == "" || !strings.EqualFold(grant.Type, "Bearer") || grant.Scope != "workflow:read" {
		f.t.Fatal("n8n did not mint an exact read-only synthetic grant")
	}
	return client.ID, grant.Token
}

// Record how the actual native endpoint marked the two disposable rows.
// Report no workflow IDs or raw results while diagnosing the disclosure boundary.
func witnessNativeVisibility(t *testing.T, broker *Searcher, bearer, visibleID, hiddenID string) {
	t.Helper()
	out, session, err := broker.rpc(context.Background(), bearer, "", map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": map[string]any{
			"name": "search_workflows", "arguments": map[string]any{"query": fixtureQuery, "limit": 2},
		},
	})
	var result struct {
		Structured struct {
			Data []json.RawMessage `json:"data"`
		} `json:"structuredContent"`
	}
	if err != nil || session != "" || out.Error != nil || json.Unmarshal(out.Result, &result) != nil {
		t.Fatal("native visibility witness could not read the pinned preview")
	}
	var available, hidden bool
	for _, row := range result.Structured.Data {
		var item struct {
			ID string `json:"id"`
		}
		status, err := workflowVisibility(row)
		if err != nil || json.Unmarshal(row, &item) != nil {
			t.Fatal("native workflow visibility flag was malformed")
		}
		switch {
		case item.ID == visibleID && status:
			available = true
		case item.ID == hiddenID && !status:
			hidden = true
		default:
			t.Fatal("native workflow visibility did not match the disposable setup")
		}
	}
	if len(result.Structured.Data) != 2 || !available || !hidden {
		t.Fatal("native search did not return both fixture visibility states")
	}
	t.Log("Native search returned one available and one hidden row before broker filtering.")
}

func TestDisposableNativeN8nReadOnly(t *testing.T) {
	f := nativeFixture(t)
	visible, hidden := f.seed()
	clientID, bearer := f.oauth()
	log := &audit{}
	var receipts []int
	wire := roundTrip(func(request *http.Request) (*http.Response, error) {
		if request.URL.String() != endpoint || request.Method != "POST" {
			return nil, errors.New("broker escaped its fixed MCP destination")
		}
		response, err := f.transport.RoundTrip(request)
		if err == nil {
			receipts = append(receipts, response.StatusCode)
			t.Logf("Native MCP response %d: HTTP %d", len(receipts), response.StatusCode)
			if response.Header.Get("Mcp-Session-Id") != "" {
				response.Body.Close()
				return nil, errors.New("pinned n8n unexpectedly supplied a session ID")
			}
		}
		return response, err
	})
	broker, err := newWithTransport(authority(true), fixtureGrant{token: bearer, valid: true}, log, wire)
	if err != nil {
		t.Fatal("broker fixture setup failed")
	}
	results, err := broker.Search(context.Background(), fixtureQuery, 2)
	if err != nil {
		t.Fatalf("fixed native broker error: %v", err)
	}
	if len(results) != 1 || results[0].ID != visible || results[0].ID == hidden ||
		results[0].Name == nil || *results[0].Name != fixtureVisible || results[0].Active == nil || *results[0].Active {
		t.Fatal("exact native MCP workflow preview failed or exposed the hidden workflow")
	}
	if !slices.Equal(receipts, []int{200, 202, 200}) ||
		!reflect.DeepEqual(log.events, []string{"attempt", "success"}) {
		t.Fatal("unexpected native MCP receipt or broker audit")
	}
	witnessNativeVisibility(t, broker, bearer, visible, hidden)
	list, session, err := broker.rpc(context.Background(), bearer, "", map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/list",
	})
	var tools struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err != nil || session != "" || list.Error != nil || json.Unmarshal(list.Result, &tools) != nil {
		t.Fatal("native MCP stateless tool list failed")
	}
	// The pinned native workflow:read mapping can expose these other reads and
	// validation tools. The production broker still allows only search_workflows.
	readOnlyTools := []string{
		"search_workflows", "get_workflow_details", "get_workflow_history", "get_workflow_version",
		"get_workflow_versions_diff", "search_nodes", "get_node_types", "get_workflow_best_practices",
		"get_workflow_sdk_reference", "validate_workflow", "validate_node_config", "get_instance_context",
		"get_instance_activity", "expand_instance_activity", "get_node_usage",
	}
	searchVisible := false
	for _, tool := range tools.Tools {
		if !slices.Contains(readOnlyTools, tool.Name) {
			t.Fatal("native OAuth listed a tool outside the pinned read-only scope")
		}
		searchVisible = searchVisible || tool.Name == "search_workflows"
	}
	if !searchVisible {
		t.Fatal("search tool absent from the issued scope")
	}
	f.form("native OAuth grant revocation", "/mcp-oauth/revoke",
		url.Values{"token": {bearer}, "token_type_hint": {"access_token"}, "client_id": {clientID}}, 200)
	if items, err := broker.Search(context.Background(), fixtureQuery, 2); err == nil || items != nil ||
		!slices.Equal(receipts, []int{200, 202, 200, 200, 200, 401}) {
		t.Fatal("native n8n did not stop at the revoked-grant handshake")
	}
	t.Log("Native n8n displayed only one enabled inactive workflow, denied mutation capabilities, and refused the revoked read grant.")
}
