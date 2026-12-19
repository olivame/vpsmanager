package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type cliConfig struct {
	ManagerURL  string               `json:"manager_url"`
	DeviceID    string               `json:"device_id"`
	DeviceToken string               `json:"device_token"`
	PublicKey   string               `json:"public_key"`
	PrivateKey  string               `json:"private_key"`
	Certs       map[string]certCache `json:"certificates,omitempty"`
}

type certCache struct {
	Path      string `json:"path"`
	Principal string `json:"principal"`
	ExpiresAt int64  `json:"expires_at"`
}

type apiClient struct {
	BaseURL string
	Token   string
}

type apiError struct {
	Error string `json:"error"`
}

type server struct {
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

type device struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key"`
	CreatedAt   int64  `json:"created_at"`
	LastSeenAt  int64  `json:"last_seen_at"`
	RevokedAt   *int64 `json:"revoked_at,omitempty"`
	Status      string `json:"status"`
}

type pairingStart struct {
	PairingID string `json:"pairing_id"`
	Code      string `json:"code"`
	ExpiresAt int64  `json:"expires_at"`
	URL       string `json:"url"`
}

type pairingStatus struct {
	Status      string `json:"status"`
	DeviceID    string `json:"device_id"`
	DeviceToken string `json:"device_token"`
}

type certificate struct {
	Certificate string `json:"certificate"`
	Serial      uint64 `json:"serial"`
	IssuedAt    int64  `json:"issued_at"`
	ExpiresAt   int64  `json:"expires_at"`
	Principal   string `json:"principal"`
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		return
	}
	var err error
	switch os.Args[1] {
	case "login":
		err = commandLogin(os.Args[2:])
	case "ls", "list":
		err = commandList(os.Args[2:])
	case "find":
		err = commandFind(os.Args[2:])
	case "info":
		err = commandInfo(os.Args[2:])
	case "add":
		err = commandAdd(os.Args[2:])
	case "remove", "rm":
		err = commandRemove(os.Args[2:])
	case "ssh":
		err = commandSSH(os.Args[2:])
	case "device":
		err = commandDevice(os.Args[2:])
	case "sync":
		err = commandSync(os.Args[2:])
	case "export":
		err = commandExport(os.Args[2:])
	case "version", "--version":
		fmt.Println(versionLine(cliVersion))
	case "update":
		err = commandUpdate(os.Args[2:])
	case "doctor":
		err = commandDoctor(os.Args[2:])
	case "help", "--help", "-h":
		printUsage()
	default:
		printUsage()
		err = fmt.Errorf("unknown command: %s", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "vps:", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("vps — VPS Manager CLI\n\nUsage:\n  vps login [--server URL] [--name DEVICE]\n  vps ls [--tag TAG] [--region REGION]\n  vps find TEXT\n  vps info SERVER\n  vps add [user@]host --name NAME [--port 22] [--user USER] [--yes]\n  vps ssh SERVER [-- COMMAND ...]\n  vps remove SERVER\n  vps device ls\n  vps device revoke DEVICE_ID\n  vps sync\n  vps export ssh-config\n  vps doctor\n  vps version\n  vps update [--check]\n\nDevice private keys are generated and kept under ~/.vpsmanager/.")
}

func paths() (base, configPath, privateKey, publicKey, certDir, knownHosts string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", "", "", "", "", err
	}
	base = filepath.Join(home, ".vpsmanager")
	return base, filepath.Join(base, "config.json"), filepath.Join(base, "device_ed25519"), filepath.Join(base, "device_ed25519.pub"), filepath.Join(base, "cert"), filepath.Join(base, "known_hosts"), nil
}

func loadCLIConfig() (cliConfig, string, error) {
	_, configPath, _, _, _, _, err := paths()
	if err != nil {
		return cliConfig{}, "", err
	}
	data, err := os.ReadFile(configPath)
	if errors.Is(err, os.ErrNotExist) {
		return cliConfig{Certs: make(map[string]certCache)}, configPath, nil
	}
	if err != nil {
		return cliConfig{}, configPath, err
	}
	var cfg cliConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cliConfig{}, configPath, fmt.Errorf("invalid %s: %w", configPath, err)
	}
	if cfg.Certs == nil {
		cfg.Certs = make(map[string]certCache)
	}
	return cfg, configPath, nil
}

func saveCLIConfig(cfg cliConfig) error {
	base, configPath, _, _, _, _, err := paths()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(base, 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(configPath, append(data, '\n'), 0600); err != nil {
		return err
	}
	return os.Chmod(configPath, 0600)
}

func newAPI(cfg cliConfig) (*apiClient, error) {
	if cfg.ManagerURL == "" || cfg.DeviceToken == "" {
		return nil, errors.New("not logged in; run vps login first")
	}
	if err := validateManagerURL(cfg.ManagerURL); err != nil {
		return nil, err
	}
	return &apiClient{BaseURL: strings.TrimRight(cfg.ManagerURL, "/"), Token: cfg.DeviceToken}, nil
}

func validateManagerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Scheme == "" {
		return errors.New("manager URL must include scheme and host")
	}
	if u.Scheme != "https" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" {
		return errors.New("manager URL must use HTTPS")
	}
	return nil
}

func (c *apiClient) request(method, path string, body any, result any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, c.BaseURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var apiErr apiError
		_ = json.Unmarshal(data, &apiErr)
		if apiErr.Error == "" {
			apiErr.Error = resp.Status
		}
		return errors.New(apiErr.Error)
	}
	if result != nil && len(bytes.TrimSpace(data)) > 0 {
		return json.Unmarshal(data, result)
	}
	return nil
}

func commandLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	managerURL := fs.String("server", "", "manager URL")
	deviceName := fs.String("name", "", "device name")
	noBrowser := fs.Bool("no-browser", false, "do not open browser")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, _, err := loadCLIConfig()
	if err != nil {
		return err
	}
	if *managerURL != "" {
		cfg.ManagerURL = strings.TrimRight(strings.TrimSpace(*managerURL), "/")
	}
	if cfg.ManagerURL == "" {
		return errors.New("first login requires --server https://vps-auth.olivame.xyz")
	}
	if err := validateManagerURL(cfg.ManagerURL); err != nil {
		return err
	}
	base, _, privateKey, publicKeyPath, _, _, err := paths()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(base, 0700); err != nil {
		return err
	}
	if err := ensureDeviceKey(privateKey, publicKeyPath, *deviceName); err != nil {
		return err
	}
	publicKey, err := os.ReadFile(publicKeyPath)
	if err != nil {
		return err
	}
	name := strings.TrimSpace(*deviceName)
	if name == "" {
		name, _ = os.Hostname()
		if name == "" {
			name = runtime.GOOS + " device"
		}
	}
	client := &apiClient{BaseURL: cfg.ManagerURL}
	var pairing pairingStart
	if err := client.request(http.MethodPost, "/api/pairings/start", map[string]string{"device_name": name, "public_key": strings.TrimSpace(string(publicKey))}, &pairing); err != nil {
		return err
	}
	fmt.Printf("请在浏览器中批准设备 %q。\n配对码：%s\n审批地址：%s\n", name, pairing.Code, pairing.URL)
	if !*noBrowser {
		_ = openBrowser(pairing.URL)
	}
	fmt.Println("等待审批…")
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		var status pairingStatus
		if err := client.request(http.MethodGet, "/api/pairings/status?id="+url.QueryEscape(pairing.PairingID), nil, &status); err != nil {
			return err
		}
		if status.Status == "approved" && status.DeviceToken != "" {
			cfg.DeviceID = status.DeviceID
			cfg.DeviceToken = status.DeviceToken
			cfg.PublicKey = strings.TrimSpace(string(publicKey))
			cfg.PrivateKey = privateKey
			if cfg.Certs == nil {
				cfg.Certs = make(map[string]certCache)
			}
			if err := saveCLIConfig(cfg); err != nil {
				return err
			}
			fmt.Printf("设备已注册：%s\n配置已保存到 %s\n", cfg.DeviceID, filepath.Join(base, "config.json"))
			return commandSync(nil)
		}
		time.Sleep(2 * time.Second)
	}
	return errors.New("等待设备审批超时")
}

func ensureDeviceKey(privateKey, publicKey, name string) error {
	if _, err := os.Stat(privateKey); errors.Is(err, os.ErrNotExist) {
		comment := "vpsmanager-device"
		if strings.TrimSpace(name) != "" {
			comment = "vpsmanager-" + strings.NewReplacer(" ", "-", "\t", "-").Replace(strings.TrimSpace(name))
		}
		cmd := exec.Command("ssh-keygen", "-t", "ed25519", "-f", privateKey, "-N", "", "-C", comment)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("generate device key: %w", err)
		}
		_ = os.Chmod(privateKey, 0600)
	} else if err != nil {
		return err
	}
	if _, err := os.Stat(publicKey); errors.Is(err, os.ErrNotExist) {
		cmd := exec.Command("ssh-keygen", "-y", "-f", privateKey)
		out, err := cmd.Output()
		if err != nil {
			return fmt.Errorf("derive device public key: %w", err)
		}
		if err := os.WriteFile(publicKey, append(out, '\n'), 0644); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return nil
}

func commandList(args []string) error {
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	tag := fs.String("tag", "", "filter by tag")
	region := fs.String("region", "", "filter by region (case-insensitive; matches subdivisions such as US-CA)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, _, err := loadCLIConfig()
	if err != nil {
		return err
	}
	client, err := newAPI(cfg)
	if err != nil {
		return err
	}
	values := url.Values{}
	if *tag != "" {
		values.Set("tag", *tag)
	}
	if *region != "" {
		values.Set("region", *region)
	}
	path := "/api/servers"
	if len(values) > 0 {
		path += "?" + values.Encode()
	}
	var servers []server
	if err := client.request(http.MethodGet, path, nil, &servers); err != nil {
		return err
	}
	if len(servers) == 0 {
		fmt.Println("暂无纳管服务器")
		return nil
	}
	fmt.Printf("%-20s %-28s %-16s %-12s %s\n", "NAME", "ADDRESS", "USER", "REGION", "TAGS")
	for _, s := range servers {
		fmt.Printf("%-20s %-28s %-16s %-12s %s\n", s.Name, fmt.Sprintf("%s:%d", s.Hostname, s.Port), s.DefaultUser, s.Region, strings.Join(s.Tags, ","))
	}
	return nil
}

func commandFind(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: vps find TEXT")
	}
	cfg, _, err := loadCLIConfig()
	if err != nil {
		return err
	}
	client, err := newAPI(cfg)
	if err != nil {
		return err
	}
	var servers []server
	if err := client.request(http.MethodGet, "/api/servers", nil, &servers); err != nil {
		return err
	}
	needle := strings.ToLower(args[0])
	for _, s := range servers {
		haystack := strings.ToLower(strings.Join([]string{s.Name, s.Hostname, s.Provider, s.Region, s.Description, strings.Join(s.Tags, " ")}, " "))
		if strings.Contains(haystack, needle) {
			fmt.Printf("%-20s %s@%s:%d [%s]\n", s.Name, s.DefaultUser, s.Hostname, s.Port, strings.Join(s.Tags, ","))
		}
	}
	return nil
}

func commandInfo(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: vps info SERVER")
	}
	cfg, _, err := loadCLIConfig()
	if err != nil {
		return err
	}
	client, err := newAPI(cfg)
	if err != nil {
		return err
	}
	var s server
	if err := client.request(http.MethodGet, "/api/servers/"+url.PathEscape(args[0]), nil, &s); err != nil {
		return err
	}
	fmt.Printf("名称: %s\n地址: %s:%d\n用户: %s\nProvider: %s\nRegion: %s\n标签: %s\nHost Key: %s\nFingerprint: %s\n", s.Name, s.Hostname, s.Port, s.DefaultUser, s.Provider, s.Region, strings.Join(s.Tags, ", "), s.HostKeyAlgorithm, s.HostKeyFingerprint)
	return nil
}

func commandAdd(args []string) error {
	target, flagArgs := extractTarget(args)
	if target == "" {
		return errors.New("usage: vps add [user@]host --name NAME")
	}
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	name := fs.String("name", "", "server name")
	port := fs.Int("port", 22, "SSH port")
	user := fs.String("user", "", "login user")
	provider := fs.String("provider", "", "provider")
	region := fs.String("region", "", "region")
	description := fs.String("description", "", "description")
	tagsRaw := fs.String("tags", "", "comma-separated tags")
	yes := fs.Bool("yes", false, "accept displayed host key")
	identity := fs.String("identity", "", "SSH identity file")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if *name == "" {
		return errors.New("--name is required")
	}
	loginUser, host, err := splitTarget(target)
	if err != nil {
		return err
	}
	if *user == "" {
		*user = loginUser
	}
	if *user == "" {
		return errors.New("target must be user@host or provide --user")
	}
	cfg, _, err := loadCLIConfig()
	if err != nil {
		return err
	}
	client, err := newAPI(cfg)
	if err != nil {
		return err
	}
	_, _, _, _, _, knownHosts, err := paths()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(knownHosts), 0700); err != nil {
		return err
	}
	keyLine, err := scanHostKey(host, *port)
	if err != nil {
		return err
	}
	publicKey, algorithm, fingerprint, err := normalizeSSHKey(keyLine)
	if err != nil {
		return err
	}
	fmt.Printf("目标 %s:%d 的 SSH Host Key：%s %s\n", host, *port, algorithm, fingerprint)
	if !*yes {
		fmt.Print("确认这是正确的服务器吗？请输入大写 YES：")
		answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(answer) != "YES" {
			return errors.New("未确认 Host Key，已取消")
		}
	}
	var ca struct {
		PublicKey string `json:"public_key"`
	}
	if err := client.request(http.MethodGet, "/api/ca/public-key", nil, &ca); err != nil {
		return err
	}
	knownLine := makeKnownHostsLine(host, *port, publicKey)
	tempKnown, err := os.CreateTemp("", "vpsmanager-known-")
	if err != nil {
		return err
	}
	tempPath := tempKnown.Name()
	defer os.Remove(tempPath)
	if err := os.Chmod(tempPath, 0600); err != nil {
		return err
	}
	if _, err := tempKnown.WriteString(knownLine + "\n"); err != nil {
		return err
	}
	if err := tempKnown.Close(); err != nil {
		return err
	}
	fmt.Println("正在通过现有 SSH 凭据配置证书登录；如提示 sudo 密码，请输入远端用户的密码…")
	bootstrapTarget := *user + "@" + host
	if err := bootstrapRemote(bootstrapTarget, *port, *identity, ca.PublicKey, tempPath); err != nil {
		return err
	}
	input := map[string]any{
		"name":         *name,
		"hostname":     host,
		"port":         *port,
		"default_user": *user,
		"provider":     *provider,
		"region":       *region,
		"description":  *description,
		"host_key":     publicKey,
		"tags":         splitTags(*tagsRaw),
	}
	var created server
	if err := client.request(http.MethodPost, "/api/servers", input, &created); err != nil {
		// A previous run may have completed the remote bootstrap and server
		// insert before a later step failed. Reuse it only when the identity
		// matches exactly; never silently attach a different host.
		var existing server
		if getErr := client.request(http.MethodGet, "/api/servers/"+url.PathEscape(*name), nil, &existing); getErr != nil || existing.Hostname != host || existing.Port != *port || existing.HostKeyFingerprint != fingerprint {
			return fmt.Errorf("远端已安装 CA，但平台记录失败：%w", err)
		}
		created = existing
	}
	if err := appendKnownHost(knownHosts, knownLine); err != nil {
		return err
	}
	if strings.TrimSpace(*region) == "" && created.Region != "" {
		fmt.Printf("已根据公网 IP 自动识别地区：%s\n", created.Region)
	}
	// Re-nanaging a server is also a convenient way to apply updated CA or
	// sshd settings. Do not keep a certificate issued by an older signer.
	delete(cfg.Certs, created.Name)
	fmt.Println("正在申请测试证书并验证直连…")
	cert, err := getCertificate(cfg, client, created)
	if err != nil {
		return err
	}
	if err := runSSH(created, cfg.PrivateKey, cert.Path, knownHosts, nil, true); err != nil {
		return fmt.Errorf("Certificate 登录测试失败：%w", err)
	}
	_ = client.request(http.MethodPost, "/api/servers/"+url.PathEscape(created.Name)+"/connected", nil, nil)
	fmt.Printf("已纳管 %s，可执行：vps ssh %s\n", created.Name, created.Name)
	return nil
}

func extractTarget(args []string) (string, []string) {
	var target string
	flags := make([]string, 0, len(args))
	skipNext := false
	valueFlags := map[string]bool{"--name": true, "--port": true, "--user": true, "--provider": true, "--region": true, "--description": true, "--tags": true, "--identity": true}
	for _, arg := range args {
		if skipNext {
			flags = append(flags, arg)
			skipNext = false
			continue
		}
		if target == "" && !strings.HasPrefix(arg, "-") {
			target = arg
			continue
		}
		flags = append(flags, arg)
		if valueFlags[arg] {
			skipNext = true
		}
	}
	return target, flags
}

func splitTarget(raw string) (string, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, " \t\r\n/") {
		return "", "", errors.New("invalid SSH target")
	}
	index := strings.LastIndex(raw, "@")
	user, host := "", raw
	if index > 0 {
		user, host = raw[:index], raw[index+1:]
	}
	if host == "" {
		return "", "", errors.New("invalid SSH host")
	}
	return user, host, nil
}

func scanHostKey(host string, port int) (string, error) {
	// ssh-keyscan expects key families here (ed25519, ecdsa, rsa), not the
	// wire-level signature algorithm names. The latter happen to work on some
	// OpenSSH releases but fail on others, especially Ubuntu LTS builds.
	cmd := exec.Command("ssh-keyscan", "-4", "-T", "10", "-p", strconv.Itoa(port), "-t", "ed25519,ecdsa,rsa", host)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return "", fmt.Errorf("ssh-keyscan failed: %w (%s); 请检查目标 VPS 的 SSH 端口、防火墙和本机到目标的网络连通性", err, detail)
		}
		return "", fmt.Errorf("ssh-keyscan failed: %w; 请检查目标 VPS 的 SSH 端口、防火墙和本机到目标的网络连通性", err)
	}
	lines := strings.Split(string(out), "\n")
	preferred := []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"}
	for _, want := range preferred {
		for _, line := range lines {
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[1] == want {
				return fields[1] + " " + fields[2], nil
			}
		}
	}
	return "", errors.New("没有获取到 SSH Host Key")
}

func normalizeSSHKey(raw string) (string, string, string, error) {
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(raw)))
	if err != nil || len(rest) != 0 {
		return "", "", "", errors.New("invalid SSH public key")
	}
	if strings.HasSuffix(key.Type(), "-cert-v01@openssh.com") {
		return "", "", "", errors.New("SSH certificate is not a host key")
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), key.Type(), ssh.FingerprintSHA256(key), nil
}

func makeKnownHostsLine(host string, port int, key string) string {
	hostToken := host
	if port != 22 {
		hostToken = "[" + host + "]:" + strconv.Itoa(port)
	}
	return hostToken + " " + key
}

func appendKnownHost(path, line string) error {
	if data, err := os.ReadFile(path); err == nil {
		for _, existing := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(existing) == strings.TrimSpace(line) {
				return nil
			}
		}
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = file.WriteString(line + "\n")
	return err
}

func bootstrapRemote(host string, port int, identity, caPublic, tempKnown string) error {
	encoded := base64.StdEncoding.EncodeToString([]byte(caPublic))
	script := fmt.Sprintf(`set -eu
ca_b64='%s'
tmp="$(mktemp)"
printf '%%s' "$ca_b64" | base64 -d > "$tmp"
if [ "$(id -u)" -eq 0 ]; then sudo_cmd=""; else sudo_cmd="sudo"; fi
$sudo_cmd install -d -m 755 /etc/ssh/vpsmanager
$sudo_cmd install -m 644 "$tmp" /etc/ssh/vpsmanager/trusted_user_ca_keys
rm -f "$tmp"
conf=/etc/ssh/sshd_config.d/90-vpsmanager.conf
printf 'TrustedUserCAKeys /etc/ssh/vpsmanager/trusted_user_ca_keys\nPubkeyAuthentication yes\nPermitTTY yes\n' | $sudo_cmd tee "$conf" >/dev/null
$sudo_cmd sshd -t
if command -v systemctl >/dev/null 2>&1; then
  ($sudo_cmd systemctl reload ssh 2>/dev/null || $sudo_cmd systemctl reload sshd 2>/dev/null || true)
fi
`, encoded)
	args := []string{"-tt", "-x", "-p", strconv.Itoa(port), "-o", "ConnectTimeout=10", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + tempKnown}
	if identity != "" {
		args = append(args, "-i", identity)
	}
	// Pass the script as a shell-quoted command so stdin remains available for
	// sudo's password prompt on the remote terminal.
	args = append(args, host, "bash -c "+shellQuote(script))
	cmd := exec.Command("ssh", args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return runSSHCommand(cmd, true)
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func splitTags(raw string) []string {
	parts := strings.Split(raw, ",")
	tags := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			tags = append(tags, part)
		}
	}
	return tags
}

func getCertificate(cfg cliConfig, client *apiClient, s server) (certCache, error) {
	if cached, ok := cfg.Certs[s.Name]; ok && cached.Path != "" && cached.ExpiresAt > time.Now().Add(2*time.Minute).Unix() {
		if _, err := os.Stat(cached.Path); err == nil {
			return cached, nil
		}
	}
	var result certificate
	if err := client.request(http.MethodPost, "/api/certificates", map[string]string{"server": s.Name}, &result); err != nil {
		return certCache{}, err
	}
	_, _, _, _, certDir, _, err := paths()
	if err != nil {
		return certCache{}, err
	}
	if err := os.MkdirAll(certDir, 0700); err != nil {
		return certCache{}, err
	}
	safe := strings.NewReplacer("/", "_", "\\", "_", ":", "_").Replace(s.Name + "-" + s.DefaultUser)
	path := filepath.Join(certDir, safe+"-cert.pub")
	if err := os.WriteFile(path, []byte(result.Certificate), 0600); err != nil {
		return certCache{}, err
	}
	cache := certCache{Path: path, Principal: result.Principal, ExpiresAt: result.ExpiresAt}
	if cfg.Certs == nil {
		cfg.Certs = make(map[string]certCache)
	}
	cfg.Certs[s.Name] = cache
	if err := saveCLIConfig(cfg); err != nil {
		return certCache{}, err
	}
	return cache, nil
}

func commandSSH(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: vps ssh SERVER [-- COMMAND ...]")
	}
	serverName := args[0]
	remoteArgs := args[1:]
	if len(remoteArgs) > 0 && remoteArgs[0] == "--" {
		remoteArgs = remoteArgs[1:]
	}
	cfg, _, err := loadCLIConfig()
	if err != nil {
		return err
	}
	client, err := newAPI(cfg)
	if err != nil {
		return err
	}
	var s server
	if err := client.request(http.MethodGet, "/api/servers/"+url.PathEscape(serverName), nil, &s); err != nil {
		return err
	}
	_, _, _, _, _, knownHosts, err := paths()
	if err != nil {
		return err
	}
	if err := appendKnownHost(knownHosts, makeKnownHostsLine(s.Hostname, s.Port, s.HostKey)); err != nil {
		return err
	}
	cache, err := getCertificate(cfg, client, s)
	if err != nil {
		return err
	}
	sshErr := runSSH(s, cfg.PrivateKey, cache.Path, knownHosts, remoteArgs, false)
	if sshErr != nil && len(remoteArgs) == 0 && strings.Contains(sshErr.Error(), "PTY allocation request failed") {
		// A certificate issued before permit-pty was enabled may still be in
		// the local 8-hour cache. Discard it and obtain one with the current
		// signer capabilities before reporting the connection failure.
		delete(cfg.Certs, s.Name)
		if err := saveCLIConfig(cfg); err != nil {
			return fmt.Errorf("刷新 SSH Certificate 缓存失败：%w", err)
		}
		fmt.Fprintln(os.Stderr, "当前 SSH Certificate 不允许交互终端，正在刷新证书…")
		cache, err = getCertificate(cfg, client, s)
		if err != nil {
			return err
		}
		sshErr = runSSH(s, cfg.PrivateKey, cache.Path, knownHosts, remoteArgs, false)
	}
	if sshErr != nil {
		return sshErr
	}
	_ = client.request(http.MethodPost, "/api/servers/"+url.PathEscape(s.Name)+"/connected", nil, nil)
	return nil
}

func runSSH(s server, privateKey, certPath, knownHosts string, remoteArgs []string, test bool) error {
	target := s.DefaultUser + "@" + s.Hostname
	args := []string{"-p", strconv.Itoa(s.Port), "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + knownHosts, "-o", "IdentityFile=" + privateKey, "-o", "CertificateFile=" + certPath}
	// When no remote command is supplied, this is an interactive login.  Go's
	// exec.Cmd inherits the terminal file descriptors, but ssh should still be
	// told explicitly to allocate a remote PTY.  Without it some shells print
	// the MOTD but do not initialize/display their normal interactive prompt.
	interactive := !test && len(remoteArgs) == 0
	if interactive {
		args = append(args, "-tt")
	}
	if test {
		args = append(args, target, "true")
	} else {
		args = append(args, target)
		args = append(args, remoteArgs...)
	}
	cmd := exec.Command("ssh", args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	var stderr bytes.Buffer
	cmd.Stderr = io.MultiWriter(os.Stderr, &stderr)
	if err := runSSHCommand(cmd, interactive); err != nil {
		if detail := strings.TrimSpace(stderr.String()); detail != "" {
			return fmt.Errorf("%w: %s", err, detail)
		}
		return err
	}
	return nil
}

func commandRemove(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: vps remove SERVER")
	}
	cfg, _, err := loadCLIConfig()
	if err != nil {
		return err
	}
	client, err := newAPI(cfg)
	if err != nil {
		return err
	}
	if err := client.request(http.MethodDelete, "/api/servers/"+url.PathEscape(args[0]), nil, nil); err != nil {
		return err
	}
	delete(cfg.Certs, args[0])
	_ = saveCLIConfig(cfg)
	fmt.Println("已删除平台记录；远端 VPS 未修改。")
	return nil
}

func commandDevice(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: vps device ls|revoke DEVICE_ID")
	}
	cfg, _, err := loadCLIConfig()
	if err != nil {
		return err
	}
	client, err := newAPI(cfg)
	if err != nil {
		return err
	}
	switch args[0] {
	case "ls", "list":
		var devices []device
		if err := client.request(http.MethodGet, "/api/devices", nil, &devices); err != nil {
			return err
		}
		for _, d := range devices {
			fmt.Printf("%-38s %-20s %-9s %s\n", d.ID, d.Name, d.Status, d.Fingerprint)
		}
		return nil
	case "revoke":
		if len(args) != 2 {
			return errors.New("usage: vps device revoke DEVICE_ID")
		}
		if err := client.request(http.MethodPost, "/api/devices/"+url.PathEscape(args[1])+"/revoke", nil, nil); err != nil {
			return err
		}
		fmt.Println("设备已撤销。")
		return nil
	default:
		return errors.New("usage: vps device ls|revoke DEVICE_ID")
	}
}

func commandSync(args []string) error {
	_ = args
	cfg, _, err := loadCLIConfig()
	if err != nil {
		return err
	}
	client, err := newAPI(cfg)
	if err != nil {
		return err
	}
	var servers []server
	if err := client.request(http.MethodGet, "/api/servers", nil, &servers); err != nil {
		return err
	}
	_, _, _, _, _, knownHosts, err := paths()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(knownHosts), 0700); err != nil {
		return err
	}
	for _, s := range servers {
		if err := appendKnownHost(knownHosts, makeKnownHostsLine(s.Hostname, s.Port, s.HostKey)); err != nil {
			return err
		}
	}
	fmt.Printf("已同步 %d 台服务器和 Host Identity。\n", len(servers))
	return nil
}

func commandExport(args []string) error {
	if len(args) != 1 || args[0] != "ssh-config" {
		return errors.New("usage: vps export ssh-config")
	}
	cfg, _, err := loadCLIConfig()
	if err != nil {
		return err
	}
	client, err := newAPI(cfg)
	if err != nil {
		return err
	}
	var servers []server
	if err := client.request(http.MethodGet, "/api/servers", nil, &servers); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".ssh", "config.d")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	path := filepath.Join(dir, "vpsmanager")
	var output strings.Builder
	output.WriteString("# Generated by vps export ssh-config. Certificates are refreshed by vps ssh.\n")
	for _, s := range servers {
		output.WriteString("\nHost " + s.Name + "\n")
		output.WriteString("  HostName " + s.Hostname + "\n")
		output.WriteString("  User " + s.DefaultUser + "\n")
		output.WriteString("  Port " + strconv.Itoa(s.Port) + "\n")
		output.WriteString("  IdentityFile " + cfg.PrivateKey + "\n")
		output.WriteString("  UserKnownHostsFile " + filepath.Join(home, ".vpsmanager", "known_hosts") + "\n")
		output.WriteString("  IdentitiesOnly yes\n")
		if cached, ok := cfg.Certs[s.Name]; ok && cached.Path != "" {
			output.WriteString("  CertificateFile " + cached.Path + "\n")
		}
	}
	if err := os.WriteFile(path, []byte(output.String()), 0600); err != nil {
		return err
	}
	fmt.Printf("已写入 %s；请在 ~/.ssh/config 中加入：Include %s\n", path, path)
	return nil
}

func commandDoctor(args []string) error {
	_ = args
	cfg, _, err := loadCLIConfig()
	if err != nil {
		return err
	}
	fmt.Println("本地配置:", cfg.ManagerURL)
	if _, err := os.Stat(cfg.PrivateKey); err != nil {
		return fmt.Errorf("设备私钥不可用: %w", err)
	}
	fmt.Println("设备私钥: OK")
	client, err := newAPI(cfg)
	if err != nil {
		return err
	}
	var status map[string]any
	if err := client.request(http.MethodGet, "/api/status", nil, &status); err != nil {
		return err
	}
	fmt.Println("Control Plane: OK")
	var servers []server
	if err := client.request(http.MethodGet, "/api/servers", nil, &servers); err != nil {
		return err
	}
	fmt.Printf("服务器清单: %d 台\n", len(servers))
	return nil
}

func openBrowser(target string) error {
	var command string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		command, args = "open", []string{target}
	case "windows":
		command, args = "rundll32", []string{"url.dll,FileProtocolHandler", target}
	default:
		command, args = "xdg-open", []string{target}
	}
	return exec.Command(command, args...).Start()
}
