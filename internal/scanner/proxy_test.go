package scanner

import "testing"

func TestNormalizeProxyURL(t *testing.T) {
	good := []struct {
		in, want string
	}{
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080"},
		{"127.0.0.1:8080", "http://127.0.0.1:8080"},
		{"localhost:8080", "http://localhost:8080"},
		{"//127.0.0.1:8080", "http://127.0.0.1:8080"},
		{" 127.0.0.1:8080 ", "http://127.0.0.1:8080"},
		{"user:pass@127.0.0.1:8080", "http://user:pass@127.0.0.1:8080"},
		{"https://proxy.example:443", "https://proxy.example:443"},
		{"socks5://127.0.0.1:1080", "socks5://127.0.0.1:1080"},
		{"SOCKS5H://127.0.0.1:1080", "socks5h://127.0.0.1:1080"},
		{"[::1]:8080", "http://[::1]:8080"},
		{"", ""},
	}
	for _, tc := range good {
		got, err := NormalizeProxyURL(tc.in)
		if err != nil {
			t.Errorf("NormalizeProxyURL(%q) error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeProxyURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	bad := []string{"not a url", "http://", "ftp://127.0.0.1:21", "://host"}
	for _, in := range bad {
		if got, err := NormalizeProxyURL(in); err == nil {
			t.Errorf("NormalizeProxyURL(%q) = %q, want error", in, got)
		}
	}
}

func TestOptionsNormalizeProxy(t *testing.T) {
	o := Options{ProxyURL: "127.0.0.1:8080"}
	if err := o.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if o.ProxyURL != "http://127.0.0.1:8080" {
		t.Errorf("ProxyURL = %q, want http://127.0.0.1:8080", o.ProxyURL)
	}
}
