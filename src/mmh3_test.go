package main

import "testing"

func TestMMH3(t *testing.T) {
	if got := mmh3([]byte("hello")); got != 613153351 {
		t.Fatalf("mmh3(hello) = %d, want 613153351", got)
	}
}

// Reference value produced by python-mmh3:
//
//	mmh3.hash(base64.encodebytes(b"\x00\x00\x01\x00fakeiconbytes"))
func TestFofaHash(t *testing.T) {
	got := fofaHash([]byte("\x00\x00\x01\x00fakeiconbytes"))
	if got != 416461831 {
		t.Fatalf("fofaHash = %d, want 416461831", got)
	}
}

func TestParseEndpoint(t *testing.T) {
	cases := []struct {
		in     string
		host   string
		port   int
		scheme string
	}{
		{"https://example.com/x", "example.com", 443, "https"},
		{"http://example.com:8080/x", "example.com", 8080, "http"},
		{"10.0.0.5:18080", "10.0.0.5", 18080, ""},
		{"example.com", "example.com", 0, ""},
		{"[::1]:8443", "::1", 8443, ""},
	}
	for _, c := range cases {
		ep, ok := parseEndpoint(c.in)
		if !ok || ep.host != c.host || ep.port != c.port || ep.scheme != c.scheme {
			t.Fatalf("%q -> %+v ok=%v", c.in, ep, ok)
		}
	}
}
