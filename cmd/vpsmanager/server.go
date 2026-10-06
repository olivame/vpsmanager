package main

import (
	"crypto/hmac"
	cryptorand "crypto/rand"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"

	"vpsmanager/internal/protocol"
)

//go:embed web/index.html
var indexHTML string

var (
	namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	userPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)
	tagPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,31}$`)
)

type App struct {
	cfg      Config
	db       *DB
	caPublic string
	logger   *log.Logger
}

type authContext struct {
	UserID     string
	Username   string
	DeviceID   string
	DeviceName string
	Web        bool
	CSRFHash   string
}

type errorResponse struct {
	Error string `json:"error"`
}

type setupRequest struct {
	Token    string `json:"token"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type pairingStartRequest struct {
	DeviceName string `json:"device_name"`
	PublicKey  string `json:"public_key"`
}

type pairingApproveRequest struct {
	PairingID string `json:"pairing_id"`
	Code      string `json:"code"`
}

type serverInput struct {
	Name        string   `json:"name"`
	Hostname    string   `json:"hostname"`
	Port        int      `json:"port"`
	DefaultUser string   `json:"default_user"`
	Provider    string   `json:"provider"`
	Region      string   `json:"region"`
	Description string   `json:"description"`
	HostKey     string   `json:"host_key"`
	Tags        []string `json:"tags"`
}

type certificateRequest struct {
	Server string `json:"server"`
}

type deviceView struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key"`
	CreatedAt   int64  `json:"created_at"`
	LastSeenAt  int64  `json:"last_seen_at"`
	RevokedAt   *int64 `json:"revoked_at,omitempty"`
	Status      string `json:"status"`
}

type serverView struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Hostname           string   `json:"hostname"`
	Port               int      `json:"port"`
	DefaultUser        string   `json:"default_user"`
	Provider           string   `json:"provider"`
	Region             string   `json:"region"`
	Description        string   `json:"description"`
	HostKeyAlgorithm   string   `json:"host_key_algorithm"`
	HostKey            string   `json:"host_key"`
	HostKeyFingerprint string   `json:"host_key_fingerprint"`
	Tags               []string `json:"tags"`
	CreatedAt          int64    `json:"created_at"`
	UpdatedAt          int64    `json:"updated_at"`
	LastConnectedAt    *int64   `json:"last_connected_at,omitempty"`
}

func newApp(cfg Config, db *DB) (*App, error) {
	data, err := os.ReadFile(cfg.CAPublicKey)
	if err != nil {
		return nil, fmt.Errorf("read CA public key: %w", err)
	}
	publicKey, _, _, rest, err := ssh.ParseAuthorizedKey(data)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("invalid CA public key")
	}
	return &App{
		cfg:      cfg,
		db:       db,
		caPublic: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(publicKey))),
		logger:   log.New(os.Stdout, "vpsmanager ", log.LstdFlags|log.LUTC),
	}, nil
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'")
	if r.URL.Path == "/healthz" {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		a.handleAPI(w, r)
		return
	}
	if r.Method == http.MethodGet && (r.URL.Path == "/" || r.URL.Path == "/setup" || r.URL.Path == "/pair") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, indexHTML)
		return
	}
	http.NotFound(w, r)
}

func (a *App) handleAPI(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimRight(r.URL.Path, "/")
	switch {
	case path == "/api/status" && r.Method == http.MethodGet:
		a.handleStatus(w, r)
	case path == "/api/setup" && r.Method == http.MethodPost:
		a.handleSetup(w, r)
	case path == "/api/auth/login" && r.Method == http.MethodPost:
		a.handleLogin(w, r)
	case path == "/api/auth/logout" && r.Method == http.MethodPost:
		a.handleLogout(w, r)
	case path == "/api/me" && r.Method == http.MethodGet:
		a.handleMe(w, r)
	case path == "/api/pairings/start" && r.Method == http.MethodPost:
		a.handlePairingStart(w, r)
	case path == "/api/pairings/status" && r.Method == http.MethodGet:
		a.handlePairingStatus(w, r)
	case path == "/api/pairings/approve" && r.Method == http.MethodPost:
		a.handlePairingApprove(w, r)
	case path == "/api/devices" && r.Method == http.MethodGet:
		a.handleDevices(w, r)
	case path == "/api/servers" && r.Method == http.MethodGet:
		a.handleServers(w, r)
	case path == "/api/servers" && r.Method == http.MethodPost:
		a.handleCreateServer(w, r)
	case path == "/api/ca/public-key" && r.Method == http.MethodGet:
		a.handleCAPublicKey(w, r)
	case path == "/api/geo/lookup" && r.Method == http.MethodGet:
		a.handleGeoLookup(w, r)
	case path == "/api/certificates" && r.Method == http.MethodPost:
		a.handleCertificate(w, r)
	case strings.HasPrefix(path, "/api/devices/"):
		a.handleDeviceResource(w, r, strings.TrimPrefix(path, "/api/devices/"))
	case strings.HasPrefix(path, "/api/servers/"):
		a.handleServerResource(w, r, strings.TrimPrefix(path, "/api/servers/"))
	case path == "/api/audit" && r.Method == http.MethodGet:
		a.handleAudit(w, r)
	default:
		writeError(w, http.StatusNotFound, "not found")
	}
}

func (a *App) handleStatus(w http.ResponseWriter, _ *http.Request) {
	initialized, err := a.db.hasUser()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"initialized": initialized,
		"version":     "0.1.0-mvp",
		"base_url":    a.cfg.BaseURL,
	})
}

func (a *App) handleSetup(w http.ResponseWriter, r *http.Request) {
	initialized, err := a.db.hasUser()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database unavailable")
		return
	}
	if initialized {
		writeError(w, http.StatusConflict, "manager is already initialized")
		return
	}
	var request setupRequest
	if !decodeJSON(w, r, &request, 16*1024) {
		return
	}
	if a.cfg.SetupToken == "" || !hmac.Equal([]byte(hashToken(request.Token)), []byte(hashToken(a.cfg.SetupToken))) {
		writeError(w, http.StatusUnauthorized, "invalid setup token")
		return
	}
	username := request.Username
	if username == "" {
		username = "admin"
	}
	if !userPattern.MatchString(username) {
		writeError(w, http.StatusBadRequest, "username must contain only letters, numbers, dot, underscore or hyphen")
		return
	}
	if len(request.Password) < 12 || len(request.Password) > 256 {
		writeError(w, http.StatusBadRequest, "password must be 12 to 256 characters")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(request.Password), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create password hash")
		return
	}
	userID, err := randomID("usr_")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create user")
		return
	}
	if _, err := a.db.Exec(`INSERT INTO users(id, username, password_hash, created_at) VALUES(?,?,?,?)`, userID, username, string(hash), time.Now().Unix()); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			writeError(w, http.StatusConflict, "manager is already initialized")
			return
		}
		writeError(w, http.StatusInternalServerError, "could not create user")
		return
	}
	a.db.audit(userID, "user.created", username, "initial administrator")
	writeJSON(w, http.StatusCreated, map[string]string{"username": username})
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	var request loginRequest
	if !decodeJSON(w, r, &request, 16*1024) {
		return
	}
	var userID, passwordHash string
	err := a.db.QueryRow(`SELECT id, password_hash FROM users WHERE username = ?`, request.Username).Scan(&userID, &passwordHash)
	if err != nil || bcrypt.CompareHashAndPassword([]byte(passwordHash), []byte(request.Password)) != nil {
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	sessionToken, err := randomToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create session")
		return
	}
	csrfToken, err := randomToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create session")
		return
	}
	now := time.Now().Unix()
	if _, err := a.db.Exec(`INSERT INTO sessions(token_hash, csrf_hash, user_id, expires_at, created_at) VALUES(?,?,?,?,?)`, hashToken(sessionToken), hashToken(csrfToken), userID, now+7*24*3600, now); err != nil {
		writeError(w, http.StatusInternalServerError, "could not create session")
		return
	}
	setCookie(w, "vps_session", sessionToken, true, now+7*24*3600)
	setCookie(w, "vps_csrf", csrfToken, false, now+7*24*3600)
	a.db.audit(userID, "user.login", request.Username, "web session")
	writeJSON(w, http.StatusOK, map[string]string{"username": request.Username, "csrf_token": csrfToken})
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie("vps_session"); err == nil {
		_, _ = a.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, hashToken(cookie.Value))
	}
	setCookie(w, "vps_session", "", true, 0)
	setCookie(w, "vps_csrf", "", false, 0)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleMe(w http.ResponseWriter, r *http.Request) {
	auth, ok := a.authenticate(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":     auth.UserID,
		"username":    auth.Username,
		"device_id":   auth.DeviceID,
		"device_name": auth.DeviceName,
	})
}

func (a *App) handlePairingStart(w http.ResponseWriter, r *http.Request) {
	var request pairingStartRequest
	if !decodeJSON(w, r, &request, 16*1024) {
		return
	}
	name := strings.TrimSpace(request.DeviceName)
	if name == "" {
		name = "Unnamed device"
	}
	if len(name) > 64 || strings.ContainsAny(name, "\r\n") {
		writeError(w, http.StatusBadRequest, "invalid device name")
		return
	}
	publicKey, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(request.PublicKey)))
	if err != nil || len(rest) != 0 || strings.HasSuffix(publicKey.Type(), "-cert-v01@openssh.com") {
		writeError(w, http.StatusBadRequest, "invalid device public key")
		return
	}
	canonicalKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(publicKey)))
	pairingID, err := randomID("pair_")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create pairing")
		return
	}
	max := big.NewInt(1000000)
	codeNumber, err := cryptorand.Int(cryptorand.Reader, max)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create pairing")
		return
	}
	code := fmt.Sprintf("%06d", codeNumber.Int64())
	expires := time.Now().Add(10 * time.Minute).Unix()
	if _, err := a.db.Exec(`INSERT INTO pairings(id, code_hash, public_key, device_name, expires_at) VALUES(?,?,?,?,?)`, pairingID, pairingCodeHash(a.cfg.AppSecret, pairingID, code), canonicalKey, name, expires); err != nil {
		writeError(w, http.StatusInternalServerError, "could not create pairing")
		return
	}
	pairURL := a.cfg.BaseURL + "/pair?id=" + url.QueryEscape(pairingID) + "&code=" + url.QueryEscape(code)
	writeJSON(w, http.StatusCreated, map[string]any{
		"pairing_id": pairingID,
		"code":       code,
		"expires_at": expires,
		"url":        pairURL,
	})
}

func (a *App) handlePairingStatus(w http.ResponseWriter, r *http.Request) {
	pairingID := strings.TrimSpace(r.URL.Query().Get("id"))
	if pairingID == "" || len(pairingID) > 128 {
		writeError(w, http.StatusBadRequest, "pairing id is required")
		return
	}
	var expires int64
	var approved sql.NullInt64
	var deviceID, sealedToken sql.NullString
	err := a.db.QueryRow(`SELECT expires_at, approved_at, device_id, sealed_token FROM pairings WHERE id = ?`, pairingID).Scan(&expires, &approved, &deviceID, &sealedToken)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "pairing not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database unavailable")
		return
	}
	if time.Now().Unix() > expires {
		writeJSON(w, http.StatusGone, map[string]string{"status": "expired"})
		return
	}
	if !approved.Valid || !deviceID.Valid || !sealedToken.Valid {
		writeJSON(w, http.StatusOK, map[string]string{"status": "waiting"})
		return
	}
	token, err := unseal(a.cfg.AppSecret, sealedToken.String)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not recover device token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "approved", "device_id": deviceID.String, "device_token": token})
}

func (a *App) handlePairingApprove(w http.ResponseWriter, r *http.Request) {
	auth, ok := a.requireWebAuth(w, r)
	if !ok || !a.requireCSRF(w, r, auth) {
		return
	}
	var request pairingApproveRequest
	if !decodeJSON(w, r, &request, 16*1024) {
		return
	}
	request.PairingID = strings.TrimSpace(request.PairingID)
	request.Code = strings.TrimSpace(request.Code)
	var storedHash, publicKey, deviceName string
	var expires int64
	var approved sql.NullInt64
	var existingDevice sql.NullString
	err := a.db.QueryRow(`SELECT code_hash, public_key, device_name, expires_at, approved_at, device_id FROM pairings WHERE id = ?`, request.PairingID).Scan(&storedHash, &publicKey, &deviceName, &expires, &approved, &existingDevice)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "pairing not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database unavailable")
		return
	}
	if !hmac.Equal([]byte(storedHash), []byte(pairingCodeHash(a.cfg.AppSecret, request.PairingID, request.Code))) {
		writeError(w, http.StatusUnauthorized, "invalid pairing code")
		return
	}
	if time.Now().Unix() > expires && !approved.Valid {
		writeError(w, http.StatusGone, "pairing has expired")
		return
	}
	if approved.Valid && existingDevice.Valid {
		writeJSON(w, http.StatusOK, map[string]string{"status": "approved", "device_id": existingDevice.String})
		return
	}
	deviceID, err := randomID("dev_")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create device")
		return
	}
	deviceToken, err := randomToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create device")
		return
	}
	sealedToken, err := seal(a.cfg.AppSecret, deviceToken)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not protect device token")
		return
	}
	now := time.Now().Unix()
	tx, err := a.db.Begin()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database unavailable")
		return
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO devices(id, user_id, name, public_key, fingerprint, auth_token_hash, created_at, last_seen_at) VALUES(?,?,?,?,?,?,?,?)`, deviceID, auth.UserID, deviceName, publicKey, fingerprintForKey(publicKey), hashToken(deviceToken), now, now); err != nil {
		writeError(w, http.StatusInternalServerError, "could not register device")
		return
	}
	if _, err := tx.Exec(`UPDATE pairings SET approved_at = ?, device_id = ?, sealed_token = ? WHERE id = ?`, now, deviceID, sealedToken, request.PairingID); err != nil {
		writeError(w, http.StatusInternalServerError, "could not approve pairing")
		return
	}
	if err := tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "could not approve pairing")
		return
	}
	a.db.audit(auth.UserID, "device.registered", deviceID, deviceName)
	writeJSON(w, http.StatusCreated, map[string]string{"status": "approved", "device_id": deviceID})
}

func (a *App) handleDevices(w http.ResponseWriter, r *http.Request) {
	auth, ok := a.requireAuth(w, r)
	if !ok {
		return
	}
	rows, err := a.db.Query(`SELECT id, name, public_key, fingerprint, created_at, last_seen_at, revoked_at FROM devices WHERE user_id = ? ORDER BY created_at DESC`, auth.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database unavailable")
		return
	}
	defer rows.Close()
	devices := make([]deviceView, 0)
	for rows.Next() {
		var device deviceView
		var revoked sql.NullInt64
		if err := rows.Scan(&device.ID, &device.Name, &device.PublicKey, &device.Fingerprint, &device.CreatedAt, &device.LastSeenAt, &revoked); err != nil {
			writeError(w, http.StatusInternalServerError, "database unavailable")
			return
		}
		if revoked.Valid {
			device.RevokedAt = &revoked.Int64
			device.Status = "revoked"
		} else {
			device.Status = "active"
		}
		devices = append(devices, device)
	}
	writeJSON(w, http.StatusOK, devices)
}

func (a *App) handleDeviceResource(w http.ResponseWriter, r *http.Request, rawID string) {
	deviceID, _ := url.PathUnescape(rawID)
	auth, ok := a.requireAuth(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost || !strings.HasSuffix(deviceID, "/revoke") {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	deviceID = strings.TrimSuffix(deviceID, "/revoke")
	if !a.requireCSRF(w, r, auth) {
		return
	}
	result, err := a.db.Exec(`UPDATE devices SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL`, time.Now().Unix(), deviceID, auth.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database unavailable")
		return
	}
	if count, _ := result.RowsAffected(); count == 0 {
		writeError(w, http.StatusNotFound, "device not found or already revoked")
		return
	}
	a.db.audit(auth.UserID, "device.revoked", deviceID, "manual revoke")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleServers(w http.ResponseWriter, r *http.Request) {
	auth, ok := a.requireAuth(w, r)
	if !ok {
		return
	}
	query := `SELECT id, name, hostname, port, default_user, provider, region, description, host_key_algorithm, host_key, host_key_fingerprint, created_at, updated_at, last_connected_at FROM servers WHERE 1=1`
	args := make([]any, 0, 2)
	if region := strings.TrimSpace(r.URL.Query().Get("region")); region != "" {
		query += ` AND (LOWER(region) = LOWER(?) OR LOWER(region) LIKE LOWER(?) || '-%')`
		args = append(args, region, region)
	}
	if tag := strings.TrimSpace(r.URL.Query().Get("tag")); tag != "" {
		if !tagPattern.MatchString(tag) {
			writeError(w, http.StatusBadRequest, "invalid tag")
			return
		}
		query += ` AND EXISTS (SELECT 1 FROM server_tags st WHERE st.server_id = servers.id AND st.tag = ?)`
		args = append(args, tag)
	}
	query += ` ORDER BY name`
	rows, err := a.db.Query(query, args...)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database unavailable")
		return
	}
	defer rows.Close()
	servers, err := scanServers(a.db, rows)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database unavailable")
		return
	}
	_ = auth
	writeJSON(w, http.StatusOK, servers)
}

func scanServers(db *DB, rows *sql.Rows) ([]serverView, error) {
	servers := make([]serverView, 0)
	for rows.Next() {
		var server serverView
		var lastConnected sql.NullInt64
		if err := rows.Scan(&server.ID, &server.Name, &server.Hostname, &server.Port, &server.DefaultUser, &server.Provider, &server.Region, &server.Description, &server.HostKeyAlgorithm, &server.HostKey, &server.HostKeyFingerprint, &server.CreatedAt, &server.UpdatedAt, &lastConnected); err != nil {
			return nil, err
		}
		if lastConnected.Valid {
			server.LastConnectedAt = &lastConnected.Int64
		}
		servers = append(servers, server)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// The database uses one connection to keep SQLite predictable. Close the
	// parent cursor before issuing the per-server tag queries, otherwise a
	// nested query waits forever for the same connection.
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for i := range servers {
		var err error
		servers[i].Tags, err = getTags(db, servers[i].ID)
		if err != nil {
			return nil, err
		}
	}
	return servers, nil
}

func getTags(db *DB, serverID string) ([]string, error) {
	rows, err := db.Query(`SELECT tag FROM server_tags WHERE server_id = ? ORDER BY tag`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tags := make([]string, 0)
	for rows.Next() {
		var tag string
		if err := rows.Scan(&tag); err != nil {
			return nil, err
		}
		tags = append(tags, tag)
	}
	return tags, rows.Err()
}

func (a *App) handleCreateServer(w http.ResponseWriter, r *http.Request) {
	auth, ok := a.requireAuth(w, r)
	if !ok || !a.requireCSRF(w, r, auth) {
		return
	}
	var input serverInput
	if !decodeJSON(w, r, &input, 32*1024) {
		return
	}
	input.Name = strings.TrimSpace(input.Name)
	input.Hostname = strings.TrimSpace(input.Hostname)
	input.DefaultUser = strings.TrimSpace(input.DefaultUser)
	input.Provider = strings.TrimSpace(input.Provider)
	input.Region = strings.TrimSpace(input.Region)
	input.Description = strings.TrimSpace(input.Description)
	if !namePattern.MatchString(input.Name) {
		writeError(w, http.StatusBadRequest, "invalid server name")
		return
	}
	if input.Hostname == "" || len(input.Hostname) > 253 || strings.ContainsAny(input.Hostname, " \t\r\n/") {
		writeError(w, http.StatusBadRequest, "invalid hostname")
		return
	}
	if input.Port == 0 {
		input.Port = 22
	}
	if input.Port < 1 || input.Port > 65535 {
		writeError(w, http.StatusBadRequest, "invalid port")
		return
	}
	if !userPattern.MatchString(input.DefaultUser) {
		writeError(w, http.StatusBadRequest, "invalid default user")
		return
	}
	publicKey, algorithm, fingerprint, err := normalizePublicKey(input.HostKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid SSH host key: "+err.Error())
		return
	}
	tags, err := normalizeTags(input.Tags)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if input.Region == "" {
		if location, detectErr := a.detectGeoLocation(input.Hostname); detectErr == nil {
			input.Region = location.regionValue()
			a.logger.Printf("auto-detected region for %s: %s (%s)", input.Hostname, input.Region, location.displayName())
		} else {
			// Region is metadata, so an unavailable geolocation provider must not
			// prevent a server from being added. The field remains editable.
			a.logger.Printf("region detection for %s failed: %v", input.Hostname, detectErr)
		}
	}
	serverID, err := randomID("srv_")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create server")
		return
	}
	now := time.Now().Unix()
	tx, err := a.db.Begin()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database unavailable")
		return
	}
	defer tx.Rollback()
	_, err = tx.Exec(`INSERT INTO servers(id, name, hostname, port, default_user, provider, region, description, host_key_algorithm, host_key, host_key_fingerprint, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, serverID, input.Name, input.Hostname, input.Port, input.DefaultUser, input.Provider, input.Region, input.Description, algorithm, publicKey, fingerprint, now, now)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			// A bootstrap may have completed the insert before a later client
			// step failed. Reusing an exact identity makes vps add retryable;
			// a different host with the same name remains a hard conflict.
			_ = tx.Rollback()
			existing, loadErr := a.loadServer(input.Name)
			if loadErr == nil && existing.Hostname == input.Hostname && existing.Port == input.Port && existing.HostKeyFingerprint == fingerprint {
				if existing.Region == "" && input.Region != "" {
					updatedAt := time.Now().Unix()
					if _, updateErr := a.db.Exec(`UPDATE servers SET region = ?, updated_at = ? WHERE id = ? AND TRIM(region) = ''`, input.Region, updatedAt, existing.ID); updateErr == nil {
						existing.Region = input.Region
						existing.UpdatedAt = updatedAt
					}
				}
				writeJSON(w, http.StatusOK, existing)
				return
			}
			writeError(w, http.StatusConflict, "server name already exists")
		} else {
			writeError(w, http.StatusInternalServerError, "could not create server")
		}
		return
	}
	for _, tag := range tags {
		if _, err := tx.Exec(`INSERT INTO server_tags(server_id, tag) VALUES(?,?)`, serverID, tag); err != nil {
			writeError(w, http.StatusInternalServerError, "could not save server tags")
			return
		}
	}
	if err := tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "could not create server")
		return
	}
	a.db.audit(auth.UserID, "server.created", serverID, input.Name)
	server, err := a.loadServer(input.Name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server created but could not load it")
		return
	}
	writeJSON(w, http.StatusCreated, server)
}

func (a *App) handleServerResource(w http.ResponseWriter, r *http.Request, rawPath string) {
	decoded, err := url.PathUnescape(rawPath)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid server name")
		return
	}
	if strings.HasSuffix(decoded, "/connected") {
		serverName := strings.TrimSuffix(decoded, "/connected")
		a.handleServerConnected(w, r, serverName)
		return
	}
	auth, ok := a.requireAuth(w, r)
	if !ok {
		return
	}
	serverName := strings.Trim(decoded, "/")
	if serverName == "" {
		writeError(w, http.StatusNotFound, "server not found")
		return
	}
	server, err := a.loadServer(serverName)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "server not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database unavailable")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, server)
	case http.MethodDelete:
		if !a.requireCSRF(w, r, auth) {
			return
		}
		if _, err := a.db.Exec(`DELETE FROM servers WHERE id = ?`, server.ID); err != nil {
			writeError(w, http.StatusInternalServerError, "could not remove server")
			return
		}
		a.db.audit(auth.UserID, "server.deleted", server.ID, server.Name)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (a *App) handleServerConnected(w http.ResponseWriter, r *http.Request, serverName string) {
	auth, ok := a.requireDeviceAuth(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	result, err := a.db.Exec(`UPDATE servers SET last_connected_at = ?, updated_at = ? WHERE name = ?`, time.Now().Unix(), time.Now().Unix(), serverName)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database unavailable")
		return
	}
	if count, _ := result.RowsAffected(); count == 0 {
		writeError(w, http.StatusNotFound, "server not found")
		return
	}
	a.db.audit(auth.UserID, "server.connected", serverName, auth.DeviceID)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleCAPublicKey(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w, r); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"public_key": a.caPublic})
}

func (a *App) handleGeoLookup(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireAuth(w, r); !ok {
		return
	}
	hostname := strings.TrimSpace(r.URL.Query().Get("hostname"))
	if hostname == "" || len(hostname) > 253 || strings.ContainsAny(hostname, " \t\r\n/") {
		writeError(w, http.StatusBadRequest, "invalid hostname")
		return
	}
	location, err := a.detectGeoLocation(hostname)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "could not detect region: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, location.view())
}

func (a *App) handleCertificate(w http.ResponseWriter, r *http.Request) {
	auth, ok := a.requireDeviceAuth(w, r)
	if !ok {
		return
	}
	var request certificateRequest
	if !decodeJSON(w, r, &request, 16*1024) {
		return
	}
	serverName := strings.TrimSpace(request.Server)
	server, err := a.loadServer(serverName)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "server not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database unavailable")
		return
	}
	var publicKey string
	err = a.db.QueryRow(`SELECT public_key FROM devices WHERE id = ? AND user_id = ? AND revoked_at IS NULL`, auth.DeviceID, auth.UserID).Scan(&publicKey)
	if err != nil {
		writeError(w, http.StatusForbidden, "device is not active")
		return
	}
	serial, certificate, validBefore, err := a.sign(publicKey, server.DefaultUser, auth.DeviceID+":"+server.Name)
	if err != nil {
		a.logger.Printf("sign certificate for %s/%s: %v", auth.DeviceID, server.Name, err)
		writeError(w, http.StatusServiceUnavailable, "certificate signer unavailable")
		return
	}
	issued := time.Now().Unix()
	if _, err := a.db.Exec(`INSERT INTO certificate_logs(serial, user_id, device_id, server_id, principal, issued_at, expires_at) VALUES(?,?,?,?,?,?,?)`, serial, auth.UserID, auth.DeviceID, server.ID, server.DefaultUser, issued, int64(validBefore)); err != nil {
		a.logger.Printf("could not record certificate serial=%d server=%s: %v", serial, server.Name, err)
		writeError(w, http.StatusInternalServerError, "could not record certificate")
		return
	}
	a.db.audit(auth.UserID, "certificate.issued", server.Name, auth.DeviceID)
	writeJSON(w, http.StatusOK, map[string]any{
		"certificate": certificate,
		"serial":      serial,
		"issued_at":   issued,
		"expires_at":  validBefore,
		"principal":   server.DefaultUser,
	})
}

func (a *App) sign(publicKey, principal, keyID string) (uint64, string, uint64, error) {
	conn, err := net.DialTimeout("unix", a.cfg.SignerSocket, 5*time.Second)
	if err != nil {
		return 0, "", 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	request := protocol.SignRequest{PublicKey: publicKey, Principal: principal, KeyID: keyID, TTL: int64(a.cfg.CertificateTTL / time.Second)}
	if err := json.NewEncoder(conn).Encode(request); err != nil {
		return 0, "", 0, err
	}
	var response protocol.SignResponse
	if err := json.NewDecoder(io.LimitReader(conn, 32*1024)).Decode(&response); err != nil {
		return 0, "", 0, err
	}
	if response.Error != "" {
		return 0, "", 0, errors.New(response.Error)
	}
	return response.Serial, response.Certificate, response.ValidBefore, nil
}

func (a *App) handleAudit(w http.ResponseWriter, r *http.Request) {
	auth, ok := a.requireAuth(w, r)
	if !ok {
		return
	}
	limit := parsePositiveInt(r.URL.Query().Get("limit"), 50)
	if limit > 200 {
		limit = 200
	}
	rows, err := a.db.Query(`SELECT action, target, detail, created_at FROM audit_logs WHERE user_id = ? ORDER BY id DESC LIMIT ?`, auth.UserID, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database unavailable")
		return
	}
	defer rows.Close()
	logs := make([]map[string]any, 0)
	for rows.Next() {
		var action, target, detail string
		var created int64
		if err := rows.Scan(&action, &target, &detail, &created); err != nil {
			writeError(w, http.StatusInternalServerError, "database unavailable")
			return
		}
		logs = append(logs, map[string]any{"action": action, "target": target, "detail": detail, "created_at": created})
	}
	writeJSON(w, http.StatusOK, logs)
}

func (a *App) loadServer(name string) (serverView, error) {
	var server serverView
	var lastConnected sql.NullInt64
	err := a.db.QueryRow(`SELECT id, name, hostname, port, default_user, provider, region, description, host_key_algorithm, host_key, host_key_fingerprint, created_at, updated_at, last_connected_at FROM servers WHERE name = ?`, name).Scan(&server.ID, &server.Name, &server.Hostname, &server.Port, &server.DefaultUser, &server.Provider, &server.Region, &server.Description, &server.HostKeyAlgorithm, &server.HostKey, &server.HostKeyFingerprint, &server.CreatedAt, &server.UpdatedAt, &lastConnected)
	if err != nil {
		return serverView{}, err
	}
	if lastConnected.Valid {
		server.LastConnectedAt = &lastConnected.Int64
	}
	server.Tags, err = getTags(a.db, server.ID)
	return server, err
}

func (a *App) authenticate(r *http.Request) (authContext, bool) {
	if header := r.Header.Get("Authorization"); strings.HasPrefix(header, "Bearer ") {
		token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
		if token == "" {
			return authContext{}, false
		}
		var auth authContext
		err := a.db.QueryRow(`SELECT d.id, d.name, d.user_id, u.username FROM devices d JOIN users u ON u.id = d.user_id WHERE d.auth_token_hash = ? AND d.revoked_at IS NULL`, hashToken(token)).Scan(&auth.DeviceID, &auth.DeviceName, &auth.UserID, &auth.Username)
		if err != nil {
			return authContext{}, false
		}
		_, _ = a.db.Exec(`UPDATE devices SET last_seen_at = ? WHERE id = ?`, time.Now().Unix(), auth.DeviceID)
		return auth, true
	}
	cookie, err := r.Cookie("vps_session")
	if err != nil || cookie.Value == "" {
		return authContext{}, false
	}
	var auth authContext
	err = a.db.QueryRow(`SELECT s.user_id, u.username, s.csrf_hash FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?`, hashToken(cookie.Value), time.Now().Unix()).Scan(&auth.UserID, &auth.Username, &auth.CSRFHash)
	if err != nil {
		return authContext{}, false
	}
	auth.Web = true
	return auth, true
}

func (a *App) requireAuth(w http.ResponseWriter, r *http.Request) (authContext, bool) {
	auth, ok := a.authenticate(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "authentication required")
	}
	return auth, ok
}

func (a *App) requireWebAuth(w http.ResponseWriter, r *http.Request) (authContext, bool) {
	auth, ok := a.authenticate(r)
	if !ok || !auth.Web {
		writeError(w, http.StatusUnauthorized, "web authentication required")
		return authContext{}, false
	}
	return auth, true
}

func (a *App) requireDeviceAuth(w http.ResponseWriter, r *http.Request) (authContext, bool) {
	auth, ok := a.authenticate(r)
	if !ok || auth.DeviceID == "" {
		writeError(w, http.StatusUnauthorized, "device authentication required")
		return authContext{}, false
	}
	return auth, true
}

func (a *App) requireCSRF(w http.ResponseWriter, r *http.Request, auth authContext) bool {
	if !auth.Web {
		return true
	}
	cookie, err := r.Cookie("vps_csrf")
	provided := r.Header.Get("X-CSRF-Token")
	if err != nil || provided == "" || !hmac.Equal([]byte(auth.CSRFHash), []byte(hashToken(provided))) || cookie.Value != provided {
		writeError(w, http.StatusForbidden, "CSRF validation failed")
		return false
	}
	return true
}

func normalizePublicKey(raw string) (string, string, string, error) {
	publicKey, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(raw)))
	if err != nil || len(rest) != 0 {
		return "", "", "", errors.New("expected an OpenSSH public key")
	}
	if strings.HasSuffix(publicKey.Type(), "-cert-v01@openssh.com") {
		return "", "", "", errors.New("host key certificates are not supported")
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(publicKey))), publicKey.Type(), ssh.FingerprintSHA256(publicKey), nil
}

func fingerprintForKey(raw string) string {
	_, _, _, _, err := ssh.ParseAuthorizedKey([]byte(raw))
	if err != nil {
		return ""
	}
	publicKey, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(raw))
	return ssh.FingerprintSHA256(publicKey)
}

func normalizeTags(raw []string) ([]string, error) {
	seen := make(map[string]bool)
	tags := make([]string, 0, len(raw))
	for _, item := range raw {
		tag := strings.TrimSpace(item)
		if tag == "" {
			continue
		}
		if !tagPattern.MatchString(tag) {
			return nil, fmt.Errorf("invalid tag: %s", tag)
		}
		if !seen[tag] {
			seen[tag] = true
			tags = append(tags, tag)
		}
		if len(tags) > 32 {
			return nil, errors.New("at most 32 tags are allowed")
		}
	}
	return tags, nil
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination any, maxBytes int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(destination); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON request")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, errorResponse{Error: message})
}

func setCookie(w http.ResponseWriter, name, value string, httpOnly bool, expires int64) {
	maxAge := 0
	if expires == 0 {
		maxAge = -1
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Expires:  time.Unix(expires, 0),
		MaxAge:   maxAge,
		HttpOnly: httpOnly,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

func fingerprintFromPublicKeyLine(raw string) string {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(raw))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(key)
}

// Keep strconv linked in older Go toolchains where the compiler otherwise
// reports an unused import when the limit helper is optimized.
var _ = strconv.IntSize
