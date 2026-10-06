package main

import (
	cryptorand "crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"vpsmanager/internal/protocol"
)

var signerNamePattern = regexp.MustCompile(`^[A-Za-z0-9._:@+,-]{1,128}$`)

func runSigner() error {
	caPath := envOr("VPSMANAGER_CA_PRIVATE_KEY", "/data/ca/ssh_user_ca")
	socketPath := envOr("VPSMANAGER_SIGNER_SOCKET", "/run/vpsmanager/signer.sock")
	maxTTL := defaultCertTTL
	if raw := os.Getenv("VPSMANAGER_CERT_TTL"); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed >= time.Minute && parsed <= 24*time.Hour {
			maxTTL = parsed
		}
	}
	keyData, err := os.ReadFile(caPath)
	if err != nil {
		return fmt.Errorf("read CA private key: %w", err)
	}
	caSigner, err := ssh.ParsePrivateKey(keyData)
	if err != nil {
		return fmt.Errorf("parse CA private key: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(socketPath), 0770); err != nil {
		return err
	}
	if info, statErr := os.Lstat(socketPath); statErr == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("signer socket path exists and is not a socket: %s", socketPath)
		}
		if err := os.Remove(socketPath); err != nil {
			return fmt.Errorf("remove stale signer socket: %w", err)
		}
	}
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("listen on signer socket: %w", err)
	}
	defer listener.Close()
	defer os.Remove(socketPath)
	if err := os.Chmod(socketPath, 0660); err != nil {
		return err
	}

	for {
		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		go handleSignConnection(conn, caSigner, maxTTL)
	}
}

func handleSignConnection(conn net.Conn, caSigner ssh.Signer, maxTTL time.Duration) {
	defer conn.Close()
	decoder := json.NewDecoder(io.LimitReader(conn, 16*1024))
	var request protocol.SignRequest
	if err := decoder.Decode(&request); err != nil {
		writeSignResponse(conn, protocol.SignResponse{Error: "invalid signer request"})
		return
	}
	response, err := signCertificate(request, caSigner, maxTTL)
	if err != nil {
		writeSignResponse(conn, protocol.SignResponse{Error: err.Error()})
		return
	}
	writeSignResponse(conn, response)
}

func writeSignResponse(conn net.Conn, response protocol.SignResponse) {
	_ = json.NewEncoder(conn).Encode(response)
}

func signCertificate(request protocol.SignRequest, caSigner ssh.Signer, maxTTL time.Duration) (protocol.SignResponse, error) {
	if !signerNamePattern.MatchString(request.Principal) || strings.Contains(request.Principal, "-") && strings.HasPrefix(request.Principal, "-") {
		return protocol.SignResponse{}, errors.New("invalid certificate principal")
	}
	if !signerNamePattern.MatchString(request.KeyID) {
		return protocol.SignResponse{}, errors.New("invalid certificate key id")
	}
	publicKey, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(request.PublicKey)))
	if err != nil || len(rest) != 0 {
		return protocol.SignResponse{}, errors.New("invalid device public key")
	}
	if strings.HasSuffix(publicKey.Type(), "-cert-v01@openssh.com") {
		return protocol.SignResponse{}, errors.New("device key must not already be a certificate")
	}
	ttl := time.Duration(request.TTL) * time.Second
	if ttl <= 0 || ttl > maxTTL {
		ttl = maxTTL
	}
	now := time.Now()
	validAfter := uint64(now.Add(-time.Minute).Unix())
	validBefore := uint64(now.Add(ttl).Unix())
	serialBytes := make([]byte, 8)
	if _, err := io.ReadFull(cryptorand.Reader, serialBytes); err != nil {
		return protocol.SignResponse{}, err
	}
	serial := binary.BigEndian.Uint64(serialBytes)
	// SQLite INTEGER is signed int64 while SSH certificate serials are
	// uint64. Keep the serial in SQLite's positive range without losing the
	// uniqueness property that matters for the audit table.
	serial &= ^uint64(1 << 63)
	if serial == 0 {
		serial = 1
	}
	certificate := &ssh.Certificate{
		Key:             publicKey,
		CertType:        ssh.UserCert,
		KeyId:           request.KeyID,
		ValidPrincipals: []string{request.Principal},
		ValidAfter:      validAfter,
		ValidBefore:     validBefore,
		// OpenSSH treats certificate extensions as explicit capabilities.
		// In particular, without permit-pty authentication succeeds but an
		// interactive shell fails with "PTY allocation request failed".
		// Keep the same standard session capabilities ssh-keygen provides for
		// a normal user certificate.
		Permissions: ssh.Permissions{Extensions: map[string]string{
			"permit-X11-forwarding":   "",
			"permit-agent-forwarding": "",
			"permit-port-forwarding":  "",
			"permit-pty":              "",
			"permit-user-rc":          "",
		}},
		Serial: serial,
	}
	if err := certificate.SignCert(cryptorand.Reader, caSigner); err != nil {
		return protocol.SignResponse{}, fmt.Errorf("sign certificate: %w", err)
	}
	return protocol.SignResponse{
		Certificate: string(ssh.MarshalAuthorizedKey(certificate)),
		Serial:      serial,
		ValidBefore: validBefore,
	}, nil
}
