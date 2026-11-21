package main

import (
	"bufio"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

type endpoint struct {
	host   string
	port   int
	scheme string
	url    string
}

func (e endpoint) key() string {
	if e.url != "" {
		return e.url
	}
	return e.host + ":" + strconv.Itoa(e.port)
}

// readFileLines reads one target per line, skipping blanks and '#' comments.
func readFileLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, sc.Err()
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func normalizeURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		return "http://" + raw
	}
	return raw
}

// parseEndpoints accepts URLs, host:port pairs and bare hosts.
func parseEndpoints(items []string) []endpoint {
	seen := make(map[string]bool)
	var out []endpoint
	for _, raw := range items {
		ep, ok := parseEndpoint(raw)
		if !ok {
			continue
		}
		key := ep.key()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ep)
	}
	return out
}

func parseEndpoint(raw string) (endpoint, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "#") {
		return endpoint{}, false
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(normalizeURL(raw))
		if err != nil || u.Hostname() == "" {
			return endpoint{}, false
		}
		port := 0
		if ps := u.Port(); ps != "" {
			port, _ = strconv.Atoi(ps)
		} else if u.Scheme == "https" {
			port = 443
		} else {
			port = 80
		}
		return endpoint{host: u.Hostname(), port: port, scheme: u.Scheme, url: u.String()}, true
	}
	if host, ps, err := net.SplitHostPort(raw); err == nil {
		port, err := strconv.Atoi(ps)
		if err != nil || port < 1 || port > 65535 {
			return endpoint{}, false
		}
		return endpoint{host: host, port: port}, true
	}
	// bare host or domain: try https:443 then http:80
	return endpoint{host: raw}, true
}
