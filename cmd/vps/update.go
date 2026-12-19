package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

// Set by deploy/build-cli.sh. Updates never read the device token or SSH CA.
var cliVersion = "dev"
var releasePublicKey string

const downloadBase = "https://vps-auth.olivame.xyz/download/"

func versionLine(version string) string {
	return fmt.Sprintf("vps %s %s/%s", version, runtime.GOOS, runtime.GOARCH)
}

func commandUpdate(args []string) error {
	flags := flag.NewFlagSet("vps update", flag.ContinueOnError)
	check := flags.Bool("check", false, "只检查新版本")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("usage: vps update [--check]")
	}

	der, err := base64.StdEncoding.DecodeString(releasePublicKey)
	if err != nil || len(der) == 0 || !stableVersion(cliVersion) {
		return errors.New("此构建未配置更新密钥或正式版本号，请先安装签名发行版")
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	key, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok {
		return errors.New("无效的更新公钥")
	}
	path, err := os.Executable()
	if err != nil {
		return err
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}

	client := &http.Client{Timeout: 90 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return updateCLI(client, downloadBase, key, cliVersion, path, *check)
}

func stableVersion(v string) bool {
	return semver.IsValid(v) && semver.Canonical(v) == v && semver.Prerelease(v) == ""
}

func fetchRelease(client *http.Client, url string, output io.Writer, limit int64) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载 %s 失败 (HTTP %d)", url, resp.StatusCode)
	}
	n, err := io.Copy(output, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if n == 0 || n > limit {
		return fmt.Errorf("下载文件大小异常 (%d 字节)", n)
	}
	return nil
}

func updateCLI(client *http.Client, base string, key ed25519.PublicKey, current, path string, check bool) error {
	// Pin the file before any network I/O. An update that finishes while
	// this process is fetching the manifest must not be overwritten.
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("更新目标不是普通文件")
	}
	var buf strings.Builder
	if err := fetchRelease(client, base+"vps-release.json", &buf, 32<<10); err != nil {
		return err
	}
	var envelope struct{ Payload, Signature []byte }
	if err := json.Unmarshal([]byte(buf.String()), &envelope); err != nil || !ed25519.Verify(key, envelope.Payload, envelope.Signature) {
		return errors.New("更新清单签名校验失败")
	}
	var release struct {
		Version string
		SHA256  map[string]string
	}
	if err := json.Unmarshal(envelope.Payload, &release); err != nil || !stableVersion(release.Version) {
		return errors.New("更新清单版本无效")
	}
	name := "vps-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	digest := release.SHA256[name]
	if b, err := hex.DecodeString(digest); err != nil || len(b) != sha256.Size {
		return fmt.Errorf("清单中缺少 %s 的有效摘要", name)
	}
	if semver.Compare(release.Version, current) <= 0 {
		fmt.Printf("当前 %s，无更新可用（发布版本 %s）\n", current, release.Version)
		return nil
	}
	fmt.Printf("vps %s → %s\n", current, release.Version)
	if check {
		return nil
	}

	// Stage on the same volume. A concurrent updater cannot use this directory.
	work := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".update")
	if err := os.Mkdir(work, 0700); err != nil {
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("安装目录不可写，请以安装时的权限执行 vps update: %w", err)
		}
		return fmt.Errorf("无法创建更新目录，请检查是否已有更新进程: %w", err)
	}
	defer os.Remove(work)
	if now, err := os.Lstat(path); err != nil || !os.SameFile(info, now) {
		return errors.New("检查更新期间安装文件已变化，请重新执行 vps update")
	}
	staged := filepath.Join(work, name)
	f, err := os.OpenFile(staged, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(staged)
	h := sha256.New()
	err = fetchRelease(client, base+name, io.MultiWriter(f, h), 64<<20)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != digest {
		return errors.New("下载文件校验失败，原程序保持不变")
	}
	if err = os.Chmod(staged, info.Mode().Perm()); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, staged, "version").Output()
	if err != nil || strings.TrimSpace(string(out)) != versionLine(release.Version) {
		return errors.New("新程序启动或版本检查失败，原程序保持不变")
	}
	if now, err := os.Lstat(path); err != nil || !os.SameFile(info, now) {
		return errors.New("更新期间安装文件已变化，已中止替换")
	}
	if err := installCLI(path, staged); err != nil {
		return err
	}
	fmt.Printf("更新完成，旧版已保留在 %s.old\n", path)
	return nil
}

func installCLI(path, staged string) error {
	backup := path + ".old"
	if runtime.GOOS == "windows" {
		return replaceRunningCLI(path, staged, backup)
	}
	// Keep the original path valid until the final atomic rename.
	link := filepath.Join(filepath.Dir(staged), "previous")
	if err := os.Link(path, link); err != nil {
		return err
	}
	defer os.Remove(link)
	if err := os.Rename(link, backup); err != nil {
		return err
	}
	return os.Rename(staged, path)
}

// Windows permits renaming a running image but not writing over it.
func replaceRunningCLI(path, staged, backup string) error {
	if err := os.Rename(path, backup); err != nil {
		return err
	}
	if err := os.Rename(staged, path); err != nil {
		if restoreErr := os.Rename(backup, path); restoreErr != nil {
			return fmt.Errorf("替换失败 (%v)，还原失败，旧版在 %s: %w", err, backup, restoreErr)
		}
		return err
	}
	return nil
}
