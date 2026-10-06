package main

import (
	"crypto/aes"
	"crypto/cipher"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const defaultCertTTL = 8 * time.Hour

type Config struct {
	Addr           string
	DBPath         string
	CAPublicKey    string
	SignerSocket   string
	AppSecret      string
	SetupToken     string
	BaseURL        string
	GeoIPURL       string
	CertificateTTL time.Duration
}

func loadConfig() (Config, error) {
	c := Config{
		Addr:           envOr("VPSMANAGER_ADDR", ":8080"),
		DBPath:         envOr("VPSMANAGER_DB", "/data/manager/manager.db"),
		CAPublicKey:    envOr("VPSMANAGER_CA_PUBLIC_KEY", "/data/ca/ssh_user_ca.pub"),
		SignerSocket:   envOr("VPSMANAGER_SIGNER_SOCKET", "/run/vpsmanager/signer.sock"),
		AppSecret:      os.Getenv("VPSMANAGER_APP_SECRET"),
		SetupToken:     os.Getenv("VPSMANAGER_SETUP_TOKEN"),
		BaseURL:        strings.TrimRight(envOr("VPSMANAGER_BASE_URL", "https://vps-auth.olivame.xyz"), "/"),
		GeoIPURL:       envOr("VPSMANAGER_GEOIP_URL", "https://ipwho.is/{ip}"),
		CertificateTTL: defaultCertTTL,
	}
	if raw := os.Getenv("VPSMANAGER_CERT_TTL"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < time.Minute || d > 24*time.Hour {
			return Config{}, fmt.Errorf("invalid VPSMANAGER_CERT_TTL: %q", raw)
		}
		c.CertificateTTL = d
	}
	if c.AppSecret == "" {
		return Config{}, errors.New("VPSMANAGER_APP_SECRET is required")
	}
	if len(c.AppSecret) < 32 {
		return Config{}, errors.New("VPSMANAGER_APP_SECRET must contain at least 32 characters")
	}
	return c, nil
}

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(cryptorand.Reader, b); err != nil {
		return nil, err
	}
	return b, nil
}

func randomToken() (string, error) {
	b, err := randomBytes(32)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func randomID(prefix string) (string, error) {
	b, err := randomBytes(16)
	if err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b), nil
}

func hashToken(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func pairingCodeHash(appSecret, pairingID, code string) string {
	sum := sha256.Sum256([]byte(appSecret + "\x00" + pairingID + "\x00" + code))
	return hex.EncodeToString(sum[:])
}

func deriveKey(secret string) []byte {
	sum := sha256.Sum256([]byte("vpsmanager/v1/" + secret))
	return sum[:]
}

func seal(secret, plaintext string) (string, error) {
	block, err := aes.NewCipher(deriveKey(secret))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce, err := randomBytes(gcm.NonceSize())
	if err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nil, nonce, []byte(plaintext), nil)
	return base64.RawURLEncoding.EncodeToString(append(nonce, ciphertext...)), nil
}

func unseal(secret, encoded string) (string, error) {
	block, err := aes.NewCipher(deriveKey(secret))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(data) < gcm.NonceSize() {
		return "", errors.New("invalid sealed value")
	}
	plaintext, err := gcm.Open(nil, data[:gcm.NonceSize()], data[gcm.NonceSize():], nil)
	if err != nil {
		return "", errors.New("could not unseal value")
	}
	return string(plaintext), nil
}

func ensureParent(path string) error {
	parent := filepath.Dir(path)
	if parent == "." || parent == "/" {
		return nil
	}
	return os.MkdirAll(parent, 0750)
}

func parsePositiveInt(value string, fallback int) int {
	n, err := strconv.Atoi(value)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}
