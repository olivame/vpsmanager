package main

import "testing"

func TestMakeKnownHostsLine(t *testing.T) {
	tests := []struct {
		host string
		port int
		want string
	}{
		{"129.225.197.59", 22222, "[129.225.197.59]:22222 ssh-ed25519 key"},
		{"example.com", 22222, "[example.com]:22222 ssh-ed25519 key"},
		{"example.com", 22, "example.com ssh-ed25519 key"},
		{"2001:db8::1", 22, "2001:db8::1 ssh-ed25519 key"},
		{"2001:db8::1", 22222, "[2001:db8::1]:22222 ssh-ed25519 key"},
	}
	for _, tt := range tests {
		if got := makeKnownHostsLine(tt.host, tt.port, "ssh-ed25519 key"); got != tt.want {
			t.Errorf("makeKnownHostsLine(%q, %d) = %q, want %q", tt.host, tt.port, got, tt.want)
		}
	}
}
