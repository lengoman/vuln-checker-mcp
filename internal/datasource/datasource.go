package datasource

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"vuln-checker-mcp/internal/model"
)

const (
	// UserAgent identifies this MCP server to upstream vulnerability APIs.
	UserAgent = "vuln-checker-mcp/1.0 (+https://github.com/modelcontextprotocol)"
	// MaxResponseBytes caps upstream HTTP response bodies at 50 MiB (sufficient for KEV & GoVulnDB index).
	MaxResponseBytes = 50 << 20
)

// ErrNotFound is returned when an upstream API reports 404 Not Found.
var ErrNotFound = errors.New("not found")

// ErrRateLimited is returned when an upstream API returns 429 or a rate-limit 403.
var ErrRateLimited = errors.New("rate limited")

// HTTPError captures non-2xx responses from upstream APIs.
type HTTPError struct {
	Source     string
	StatusCode int
	Body       string
}

func (e *HTTPError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("%s returned HTTP %d", e.Source, e.StatusCode)
	}
	return fmt.Sprintf("%s returned HTTP %d: %s", e.Source, e.StatusCode, e.Body)
}

func (e *HTTPError) Is(target error) bool {
	if target == ErrNotFound && e.StatusCode == http.StatusNotFound {
		return true
	}
	if target == ErrRateLimited && (e.StatusCode == http.StatusTooManyRequests) {
		return true
	}
	return false
}

// NewHTTPClient creates an HTTP client configured with sensible timeouts and connection pooling.
func NewHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 20,
		IdleConnTimeout:     90 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
}

func doJSON(ctx context.Context, client *http.Client, source, method, rawURL string, body any, headers map[string]string, out any) error {
	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("%s marshal request: %w", source, err)
		}
		reqBody = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, rawURL, reqBody)
	if err != nil {
		return fmt.Errorf("%s build request: %w", source, err)
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%s request failed: %w", source, err)
	}
	defer resp.Body.Close()

	data, err := readAllCapped(resp.Body, MaxResponseBytes)
	if err != nil {
		return fmt.Errorf("%s read response: %w", source, err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if resp.StatusCode == http.StatusTooManyRequests {
			return fmt.Errorf("%w: %s returned HTTP 429", ErrRateLimited, source)
		}
		if resp.StatusCode == http.StatusForbidden && isRateLimitResponse(resp.Header, data) {
			return fmt.Errorf("%w: %s returned HTTP 403 rate limit", ErrRateLimited, source)
		}
		snippet := strings.TrimSpace(string(data))
		if len(snippet) > 300 {
			snippet = snippet[:300] + "..."
		}
		return &HTTPError{
			Source:     source,
			StatusCode: resp.StatusCode,
			Body:       snippet,
		}
	}

	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("%s decode response: %w", source, err)
		}
	}
	return nil
}

func readAllCapped(r io.Reader, limit int64) ([]byte, error) {
	lr := io.LimitReader(r, limit+1)
	b, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("response body exceeded %d bytes", limit)
	}
	return b, nil
}

func isRateLimitResponse(h http.Header, body []byte) bool {
	if h.Get("X-RateLimit-Remaining") == "0" || h.Get("Retry-After") != "" {
		return true
	}
	lower := strings.ToLower(string(body))
	return strings.Contains(lower, "rate limit") || strings.Contains(lower, "secondary rate limit")
}

// PackageQueryResult bundles vulnerabilities and optional metadata returned by a source.
type PackageQueryResult struct {
	Vulnerabilities []model.Vulnerability
	Metadata        *model.PackageMetadata
}

// StatusFromError converts a datasource error into a normalized SourceStatus.
func StatusFromError(source string, err error, latency time.Duration) model.SourceStatus {
	st := model.SourceStatus{
		Source:    source,
		LatencyMs: latency.Milliseconds(),
	}
	switch {
	case err == nil:
		st.Status = "ok"
	case errors.Is(err, ErrNotFound):
		st.Status = "not_found"
	case errors.Is(err, ErrRateLimited):
		st.Status = "rate_limited"
		st.Error = err.Error()
	default:
		st.Status = "error"
		st.Error = err.Error()
	}
	return st
}

// dedupeStrings preserves order while removing empty and duplicate strings.
func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// parseEcosystemFromOSV maps OSV ecosystem strings back to model.Ecosystem.
func parseEcosystemFromOSV(s string) model.Ecosystem {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "go":
		return model.EcosystemGo
	case "pypi":
		return model.EcosystemPython
	case "maven":
		return model.EcosystemJava
	case "npm":
		return model.EcosystemJavaScript
	case "crates.io", "cargo", "rust":
		return model.EcosystemRust
	default:
		return model.Ecosystem(strings.ToLower(strings.TrimSpace(s)))
	}
}
