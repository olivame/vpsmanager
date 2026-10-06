package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const geoIPTimeout = 4 * time.Second

type geoLocation struct {
	IP          string
	Country     string
	CountryCode string
	RegionName  string
	RegionCode  string
	City        string
}

type geoLookupResponse struct {
	Success     *bool  `json:"success"`
	Error       bool   `json:"error"`
	Message     string `json:"message"`
	Reason      string `json:"reason"`
	Country     string `json:"country"`
	CountryCode string `json:"country_code"`
	Region      string `json:"region"`
	RegionName  string `json:"region_name"`
	RegionCode  string `json:"region_code"`
	City        string `json:"city"`
}

type geoLookupView struct {
	IP          string `json:"ip"`
	Region      string `json:"region"`
	Country     string `json:"country"`
	CountryCode string `json:"country_code"`
	RegionName  string `json:"region_name"`
	RegionCode  string `json:"region_code"`
	City        string `json:"city"`
}

func (g geoLocation) regionValue() string {
	country := strings.ToUpper(strings.TrimSpace(g.CountryCode))
	regionCode := strings.ToUpper(strings.TrimSpace(g.RegionCode))
	if country != "" {
		// Use the compact ISO-style subdivision form where the provider gives
		// a two-letter code, e.g. US-CA. Some providers return non-standard
		// three-letter city codes for Hong Kong, so keep those as HK.
		if isAlphaCode(regionCode, 2) {
			return country + "-" + regionCode
		}
		return country
	}
	if strings.TrimSpace(g.RegionName) != "" {
		return strings.TrimSpace(g.RegionName)
	}
	return strings.TrimSpace(g.City)
}

func (g geoLocation) displayName() string {
	parts := make([]string, 0, 3)
	if value := strings.TrimSpace(g.Country); value != "" {
		parts = append(parts, value)
	} else if value := strings.TrimSpace(g.CountryCode); value != "" {
		parts = append(parts, strings.ToUpper(value))
	}
	if value := strings.TrimSpace(g.RegionName); value != "" {
		parts = append(parts, value)
	}
	if value := strings.TrimSpace(g.City); value != "" {
		parts = append(parts, value)
	}
	return strings.Join(parts, " / ")
}

func (g geoLocation) view() geoLookupView {
	return geoLookupView{
		IP:          g.IP,
		Region:      g.regionValue(),
		Country:     g.Country,
		CountryCode: strings.ToUpper(strings.TrimSpace(g.CountryCode)),
		RegionName:  g.RegionName,
		RegionCode:  strings.ToUpper(strings.TrimSpace(g.RegionCode)),
		City:        g.City,
	}
}

func isAlphaCode(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for _, char := range value {
		if (char < 'A' || char > 'Z') && (char < 'a' || char > 'z') {
			return false
		}
	}
	return true
}

func isPublicIP(ip net.IP) bool {
	return ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !ip.IsMulticast()
}

func resolvePublicIP(ctx context.Context, hostname string) (net.IP, error) {
	hostname = strings.TrimSpace(hostname)
	hostname = strings.TrimPrefix(hostname, "[")
	hostname = strings.TrimSuffix(hostname, "]")
	if ip := net.ParseIP(hostname); ip != nil {
		if isPublicIP(ip) {
			return ip, nil
		}
		return nil, errors.New("host is not a public IP address")
	}
	if hostname == "" {
		return nil, errors.New("hostname is empty")
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", hostname)
	if err != nil {
		return nil, fmt.Errorf("resolve hostname: %w", err)
	}
	// Prefer IPv4 because public IP geolocation providers tend to have more
	// consistent IPv4 coverage, while still supporting IPv6-only hosts.
	for _, ip := range ips {
		if ip.To4() != nil && isPublicIP(ip) {
			return ip, nil
		}
	}
	for _, ip := range ips {
		if isPublicIP(ip) {
			return ip, nil
		}
	}
	return nil, errors.New("hostname has no public IP address")
}

func lookupGeoIP(ctx context.Context, endpoint string, ip net.IP) (geoLocation, error) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return geoLocation{}, errors.New("geoip endpoint is empty")
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return geoLocation{}, errors.New("invalid geoip endpoint")
	}
	if !isPublicIP(ip) {
		return geoLocation{}, errors.New("cannot geolocate a non-public IP")
	}
	ipText := ip.String()
	if strings.Contains(endpoint, "{ip}") {
		endpoint = strings.ReplaceAll(endpoint, "{ip}", url.PathEscape(ipText))
	} else {
		parsed.Path = strings.TrimRight(parsed.Path, "/") + "/" + ipText
		endpoint = parsed.String()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return geoLocation{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "vpsmanager/0.1")
	client := &http.Client{Timeout: geoIPTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return geoLocation{}, fmt.Errorf("geoip request: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return geoLocation{}, fmt.Errorf("read geoip response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return geoLocation{}, fmt.Errorf("geoip service returned %s", resp.Status)
	}
	var result geoLookupResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return geoLocation{}, fmt.Errorf("decode geoip response: %w", err)
	}
	if result.Success != nil && !*result.Success {
		message := strings.TrimSpace(result.Message)
		if message == "" {
			message = strings.TrimSpace(result.Reason)
		}
		if message == "" {
			message = "provider rejected lookup"
		}
		return geoLocation{}, errors.New(message)
	}
	if result.Error {
		message := strings.TrimSpace(result.Message)
		if message == "" {
			message = strings.TrimSpace(result.Reason)
		}
		if message == "" {
			message = "provider rejected lookup"
		}
		return geoLocation{}, errors.New(message)
	}
	location := geoLocation{
		IP:          ipText,
		Country:     strings.TrimSpace(result.Country),
		CountryCode: strings.TrimSpace(result.CountryCode),
		RegionName:  strings.TrimSpace(result.Region),
		RegionCode:  strings.TrimSpace(result.RegionCode),
		City:        strings.TrimSpace(result.City),
	}
	if location.RegionName == "" {
		location.RegionName = strings.TrimSpace(result.RegionName)
	}
	if location.regionValue() == "" {
		return geoLocation{}, errors.New("geoip response has no usable region")
	}
	return location, nil
}

func (a *App) detectGeoLocation(hostname string) (geoLocation, error) {
	ctx, cancel := context.WithTimeout(context.Background(), geoIPTimeout)
	defer cancel()
	ip, err := resolvePublicIP(ctx, hostname)
	if err != nil {
		return geoLocation{}, err
	}
	return lookupGeoIP(ctx, a.cfg.GeoIPURL, ip)
}

func (a *App) backfillBlankRegions() {
	rows, err := a.db.Query(`SELECT id, hostname FROM servers WHERE TRIM(region) = ''`)
	if err != nil {
		a.logger.Printf("region backfill query failed: %v", err)
		return
	}
	type serverAddress struct {
		id       string
		hostname string
	}
	addresses := make([]serverAddress, 0)
	for rows.Next() {
		var address serverAddress
		if err := rows.Scan(&address.id, &address.hostname); err != nil {
			_ = rows.Close()
			a.logger.Printf("region backfill scan failed: %v", err)
			return
		}
		addresses = append(addresses, address)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		a.logger.Printf("region backfill query failed: %v", err)
		return
	}
	if err := rows.Close(); err != nil {
		a.logger.Printf("region backfill close failed: %v", err)
		return
	}
	for _, address := range addresses {
		location, err := a.detectGeoLocation(address.hostname)
		if err != nil {
			a.logger.Printf("region detection for %s failed: %v", address.hostname, err)
			continue
		}
		region := location.regionValue()
		result, err := a.db.Exec(`UPDATE servers SET region = ?, updated_at = ? WHERE id = ? AND TRIM(region) = ''`, region, time.Now().Unix(), address.id)
		if err != nil {
			a.logger.Printf("region backfill update for %s failed: %v", address.hostname, err)
			continue
		}
		if count, _ := result.RowsAffected(); count > 0 {
			a.logger.Printf("auto-detected region for %s: %s (%s)", address.hostname, region, location.displayName())
		}
	}
}
