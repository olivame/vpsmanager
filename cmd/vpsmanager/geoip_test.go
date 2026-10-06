package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGeoLocationRegionValue(t *testing.T) {
	tests := []struct {
		name     string
		location geoLocation
		want     string
	}{
		{
			name:     "country and subdivision",
			location: geoLocation{CountryCode: "us", RegionCode: "ca"},
			want:     "US-CA",
		},
		{
			name:     "country without standard subdivision",
			location: geoLocation{CountryCode: "hk", RegionCode: "HCW"},
			want:     "HK",
		},
		{
			name:     "name fallback",
			location: geoLocation{RegionName: "California"},
			want:     "California",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.location.regionValue(); got != test.want {
				t.Fatalf("regionValue() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestLookupGeoIP(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/8.8.8.8" {
			t.Errorf("unexpected request path %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"country":"United States","country_code":"US","region":"California","region_code":"CA","city":"Los Angeles"}`))
	}))
	defer provider.Close()

	location, err := lookupGeoIP(context.Background(), provider.URL+"/{ip}", net.ParseIP("8.8.8.8"))
	if err != nil {
		t.Fatalf("lookupGeoIP() error = %v", err)
	}
	if location.regionValue() != "US-CA" {
		t.Fatalf("regionValue() = %q, want US-CA", location.regionValue())
	}
	if location.displayName() != "United States / California / Los Angeles" {
		t.Fatalf("displayName() = %q", location.displayName())
	}
}

func TestResolvePublicIPRejectsPrivateAddress(t *testing.T) {
	if _, err := resolvePublicIP(context.Background(), "192.168.1.10"); err == nil {
		t.Fatal("resolvePublicIP() accepted a private address")
	}
}
