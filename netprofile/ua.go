// Package netprofile 统一管理发往被测目标的自定义网络画像（User-Agent 与请求头模板）。
//
// 默认（ARTEX_UA_MODE 未设置或为 stealth）不向目标暴露各工具的原生标识：
//   - wafw00f 不再使用自带的 Firefox/130 固定头集合
//   - ZAP 不再使用 network 插件的 Chrome/141 固定默认 UA
//
// 设置 ARTEX_UA_MODE=tool 可整体回退到改动前行为，用于 A/B 对照与排障。
package netprofile

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"
)

// ModeTool 让各调用点回退到改动前的原生 User-Agent / 头集合。
const ModeTool = "tool"

// ModeStealth 是默认模式。
const ModeStealth = "stealth"

// defaultPool 是内置浏览器 UA 池，编译进二进制，不依赖任何外部文件。
//
// 选型原则：
//  1. 只收 Chromium 家族。headerTemplate 是 Chrome 形态的，混入 Firefox/Safari 会造成
//     "UA 说 Firefox、Accept 却带 image/avif" 这类跨字段矛盾，比固定 UA 更好识别。
//  2. 版本号必须避开安全工具的默认常量。已知需要避开：
//     ZAP 2.17 默认 Chrome/141、ZAP 旧 network 插件默认 Chrome/131、
//     wafw00f 2.4.2 默认 Firefox/130。所以这里刻意选 125~127。
var defaultPool = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/127.0.0.0 Safari/537.36 Edg/127.0.0.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
}

// headerTemplate 是 wafw00f -H 需要的一份完整浏览器请求头。
// wafw00f 的 -H 是"整体替换"其默认头集合，因此不能只给 UA 一行，
// 否则会丢掉 Accept / Accept-Language / Sec-Fetch-*，只剩 4 个头的裸请求
// 反而比固定 UA 更容易被判自动化。
//
// Accept-Encoding 刻意只写 gzip, deflate：wafw00f 用 requests，未装 brotli/zstd
// 时声明 br 会拿到无法解码的响应体，影响其 WAF 判定。
var headerTemplate = []string{
	"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
	"Accept-Language: en-US,en;q=0.9,zh-CN;q=0.8",
	"Accept-Encoding: gzip, deflate",
	"Upgrade-Insecure-Requests: 1",
	"Sec-Fetch-Dest: document",
	"Sec-Fetch-Mode: navigate",
	"Sec-Fetch-Site: none",
	"Sec-Fetch-User: ?1",
	"Connection: keep-alive",
}

func mode() string {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_UA_MODE")), ModeTool) {
		return ModeTool
	}
	return ModeStealth
}

// Enabled 报告某个调用点是否应被 UA 覆盖。target 取 scripts / wafw00f / zap。
func Enabled(target string) bool {
	if mode() == ModeTool {
		return false
	}
	raw := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_UA_TARGETS")))
	switch raw {
	case "", "all":
		return true
	case "off", "none":
		return false
	}
	for _, item := range strings.Split(raw, ",") {
		if strings.EqualFold(strings.TrimSpace(item), target) {
			return true
		}
	}
	return false
}

// UserAgent 返回本次调用应使用的 User-Agent；空字符串表示调用方保持工具原生行为。
func UserAgent(target string) string {
	if !Enabled(target) {
		return ""
	}
	if explicit := sanitize(os.Getenv("ARTEX_UA")); explicit != "" {
		return explicit
	}
	pool := defaultPool
	if path := strings.TrimSpace(os.Getenv("ARTEX_UA_POOL")); path != "" {
		if loaded, err := loadPool(path); err == nil && len(loaded) > 0 {
			pool = loaded
		}
	}
	return pool[randIndex(len(pool))]
}

// 粘性 UA：同一进程内同一 target 只抽样一次。
//
// 动机：wafw00f 每次探测都调 UserAgent，若每次都重抽，同一任务内会几秒内换浏览器
// （Chrome/126 → Edge/127 → Chrome/125）。同 IP 短时间多 UA 正是代理池/爬虫风控的
// 典型判据，比固定 UA 更危险。ZAP 每次启动取一次，天然稳定，不需要走这里。
var (
	stickyMu    sync.Mutex
	stickyCache = map[string]stickyEntry{}
)

type stickyEntry struct {
	signature string // 生成该值时的环境指纹；环境变了就重抽
	value     string
}

func stickySignature() string {
	return strings.Join([]string{
		mode(),
		os.Getenv("ARTEX_UA_TARGETS"),
		os.Getenv("ARTEX_UA"),
		os.Getenv("ARTEX_UA_POOL"),
	}, "\x00")
}

// UserAgentSticky 与 UserAgent 语义相同，但在环境不变时对同一 target 返回同一个值。
func UserAgentSticky(target string) string {
	sig := stickySignature()
	stickyMu.Lock()
	defer stickyMu.Unlock()
	if entry, ok := stickyCache[target]; ok && entry.signature == sig {
		return entry.value
	}
	value := UserAgent(target)
	stickyCache[target] = stickyEntry{signature: sig, value: value}
	return value
}

// WAFW00FHeaderFile 写出 wafw00f 用的 -H 头文件，返回路径与清理函数。
// 返回空路径表示本次不覆盖请求头（tool 模式或 targets 未包含 wafw00f）。
func WAFW00FHeaderFile() (string, func(), error) {
	noop := func() {}
	ua := UserAgentSticky("wafw00f")
	if ua == "" {
		return "", noop, nil
	}
	if path := strings.TrimSpace(os.Getenv("ARTEX_UA_HEADERS_FILE")); path != "" {
		if _, err := os.Stat(path); err != nil {
			return "", noop, fmt.Errorf("ARTEX_UA_HEADERS_FILE 不可用: %w", err)
		}
		return path, noop, nil
	}

	lines := make([]string, 0, len(headerTemplate)+1)
	lines = append(lines, headerTemplate...)
	lines = append(lines, "User-Agent: "+ua)

	// wafw00f 的 getheaders 用 line.split(':', 2) 并要求恰好两段：值里再出现冒号，
	// 该行会被静默丢弃；全部被丢弃时它退回自带默认头集合。这里直接拒绝，
	// 避免出现"配置了 UA 但实际没生效"的假成功。
	for _, line := range lines {
		if strings.Count(line, ":") != 1 {
			return "", noop, fmt.Errorf("请求头行不符合 wafw00f 解析规则（必须恰好一个冒号）: %q", line)
		}
	}

	file, err := os.CreateTemp("", "waf-headers-*.txt")
	if err != nil {
		return "", noop, err
	}
	cleanup := func() { _ = os.Remove(file.Name()) }
	if _, err := file.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
		_ = file.Close()
		cleanup()
		return "", noop, err
	}
	if err := file.Close(); err != nil {
		cleanup()
		return "", noop, err
	}
	return file.Name(), cleanup, nil
}

// sanitize 去掉控制字符，防止头注入。
func sanitize(value string) string {
	value = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, value)
	return strings.TrimSpace(value)
}

func loadPool(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := make([]string, 0, 8)
	seen := make(map[string]struct{}, 8)
	for _, line := range strings.Split(string(raw), "\n") {
		line = sanitize(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, dup := seen[line]; dup {
			continue
		}
		seen[line] = struct{}{}
		pool = append(pool, line)
	}
	return pool, nil
}

func randIndex(n int) int {
	if n <= 1 {
		return 0
	}
	picked, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(picked.Int64())
}
