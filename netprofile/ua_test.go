package netprofile

import (
	"os"
	"strings"
	"testing"
)

// 注意：本文件中的测试都用 t.Setenv，不能与 t.Parallel() 共存。
func TestWAFW00FHeaderFile(t *testing.T) {
	t.Setenv("ARTEX_UA_MODE", "stealth")
	t.Setenv("ARTEX_UA", "Mozilla/5.0 (X11; Linux x86_64) ARTEX-VERIFY-UA")
	t.Setenv("ARTEX_UA_TARGETS", "")
	t.Setenv("ARTEX_UA_POOL", "")
	t.Setenv("ARTEX_UA_HEADERS_FILE", "")

	path, cleanup, err := WAFW00FHeaderFile()
	if err != nil {
		t.Fatal(err)
	}
	if path == "" {
		t.Fatal("stealth mode must produce a header file")
	}
	t.Cleanup(cleanup)

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	contents := string(raw)
	if !strings.Contains(contents, "User-Agent: Mozilla/5.0 (X11; Linux x86_64) ARTEX-VERIFY-UA") {
		t.Fatalf("header file missing expected UA:\n%s", contents)
	}
	lines := strings.Split(strings.TrimSuffix(contents, "\n"), "\n")
	if len(lines) != len(headerTemplate)+1 {
		t.Fatalf("header lines = %d, want %d:\n%s", len(lines), len(headerTemplate)+1, contents)
	}
	// wafw00f 的 getheaders 要求每行恰好一个冒号，否则整行被静默丢弃。
	for _, line := range lines {
		if strings.Count(line, ":") != 1 {
			t.Fatalf("header line does not satisfy wafw00f parser: %q", line)
		}
	}
	if strings.Contains(contents, "spa-api-recon") {
		t.Fatalf("header file carries tool fingerprint:\n%s", contents)
	}

	cleanup()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("cleanup left header file behind: %v", err)
	}
}

func TestWAFW00FHeaderFileFallsBackInToolMode(t *testing.T) {
	t.Setenv("ARTEX_UA_MODE", "tool")

	path, cleanup, err := WAFW00FHeaderFile()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if path != "" {
		t.Fatalf("tool mode must not override headers, got %q", path)
	}
}

func TestWAFW00FHeaderFileRejectsColonInValue(t *testing.T) {
	t.Setenv("ARTEX_UA_MODE", "stealth")
	t.Setenv("ARTEX_UA", "Mozilla/5.0 (X11; Linux x86_64) ARTEX:VERIFY")
	t.Setenv("ARTEX_UA_HEADERS_FILE", "")

	if _, _, err := WAFW00FHeaderFile(); err == nil {
		t.Fatal("a colon inside a header value must be rejected")
	}
}

func TestUserAgentHonoursExplicitValueAndTargets(t *testing.T) {
	t.Setenv("ARTEX_UA_MODE", "stealth")
	t.Setenv("ARTEX_UA", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ARTEX-VERIFY-UA")
	t.Setenv("ARTEX_UA_TARGETS", "")

	if got := UserAgent("zap"); got != "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ARTEX-VERIFY-UA" {
		t.Fatalf("zap UA = %q", got)
	}

	t.Setenv("ARTEX_UA_TARGETS", "wafw00f")
	if got := UserAgent("zap"); got != "" {
		t.Fatalf("zap UA with ARTEX_UA_TARGETS=wafw00f = %q, want empty", got)
	}
	if got := UserAgent("wafw00f"); got == "" {
		t.Fatal("wafw00f UA must stay enabled")
	}

	for _, raw := range []string{"off", "none"} {
		t.Setenv("ARTEX_UA_TARGETS", raw)
		if got := UserAgent("scripts"); got != "" {
			t.Fatalf("ARTEX_UA_TARGETS=%s produced UA %q", raw, got)
		}
	}

	t.Setenv("ARTEX_UA_MODE", "tool")
	t.Setenv("ARTEX_UA_TARGETS", "")
	if got := UserAgent("scripts"); got != "" {
		t.Fatalf("tool mode produced UA %q", got)
	}
}

func TestUserAgentPicksFromPoolAndExternalFile(t *testing.T) {
	t.Setenv("ARTEX_UA_MODE", "stealth")
	t.Setenv("ARTEX_UA", "")
	t.Setenv("ARTEX_UA_TARGETS", "")
	t.Setenv("ARTEX_UA_POOL", "")

	if got := UserAgent("scripts"); got == "" || strings.Contains(got, "spa-api-recon") {
		t.Fatalf("default pool UA = %q", got)
	}

	pool := t.TempDir() + "/ua.txt"
	if err := os.WriteFile(pool, []byte("# comment\nMozilla/5.0 (X11; Linux x86_64) ARTEX-POOL-UA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_UA_POOL", pool)
	if got := UserAgent("scripts"); got != "Mozilla/5.0 (X11; Linux x86_64) ARTEX-POOL-UA" {
		t.Fatalf("external pool UA = %q", got)
	}
}

// TestDumpWAFW00FHeaderFileForVerify 只在手工验证时启用（V3 方式 B）：
// 直接读进程环境（不 t.Setenv），用于证明外部 ARTEX_UA 真的穿透到生成器。
func TestDumpWAFW00FHeaderFileForVerify(t *testing.T) {
	if os.Getenv("ARTEX_UA_VERIFY_DUMP") == "" {
		t.Skip("仅手工验证时启用")
	}
	path, cleanup, err := WAFW00FHeaderFile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	if path == "" {
		t.Fatal("no header file produced")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("header file: %s\n%s", path, raw)
}

// TestPoolAvoidsKnownToolDefaults 守护"池里不能放安全工具的默认 UA 常量"。
// 已知常量：ZAP 2.17 = Chrome/141，ZAP 旧 network 插件 = Chrome/131，
// wafw00f 2.4.2 = Firefox/130。池里出现任何一个都等于用一个旧指纹换新指纹。
func TestPoolAvoidsKnownToolDefaults(t *testing.T) {
	banned := []string{
		"Chrome/141.0.0.0",
		"Chrome/131.0.0.0",
		"Firefox/130.0",
	}
	for _, ua := range defaultPool {
		for _, bad := range banned {
			if strings.Contains(ua, bad) {
				t.Fatalf("池内含安全工具默认常量 %q: %s", bad, ua)
			}
		}
	}
}

// TestPoolIsChromiumOnly 守护"UA 家族与 headerTemplate 一致"。
// headerTemplate 是 Chrome 形态（含 image/avif），混入 Firefox/Safari 会自相矛盾。
func TestPoolIsChromiumOnly(t *testing.T) {
	for _, ua := range defaultPool {
		if !strings.Contains(ua, "Chrome/") {
			t.Fatalf("池内非 Chromium 家族 UA: %s", ua)
		}
		if strings.Contains(ua, "Firefox/") || strings.Contains(ua, "Version/") {
			t.Fatalf("池内混入非 Chromium UA: %s", ua)
		}
	}
}

// TestUserAgentStickyIsStable 守护"同一进程内 wafw00f 不换浏览器"。
func TestUserAgentStickyIsStable(t *testing.T) {
	t.Setenv("ARTEX_UA_MODE", "stealth")
	t.Setenv("ARTEX_UA", "")
	t.Setenv("ARTEX_UA_TARGETS", "")
	t.Setenv("ARTEX_UA_POOL", "")

	first := UserAgentSticky("wafw00f")
	if first == "" {
		t.Fatal("sticky UA must not be empty in stealth mode")
	}
	for i := 0; i < 20; i++ {
		if got := UserAgentSticky("wafw00f"); got != first {
			t.Fatalf("sticky UA changed within process: %q -> %q", first, got)
		}
	}
}

// TestUserAgentStickyFollowsEnvChange 守护"环境变化后粘性值要失效"，
// 否则 tool 模式回退或临时换 UA 会被缓存吞掉。
func TestUserAgentStickyFollowsEnvChange(t *testing.T) {
	t.Setenv("ARTEX_UA_MODE", "stealth")
	t.Setenv("ARTEX_UA_TARGETS", "")
	t.Setenv("ARTEX_UA_POOL", "")

	t.Setenv("ARTEX_UA", "Mozilla/5.0 (X11; Linux x86_64) STICKY-A")
	if got := UserAgentSticky("customtool"); got != "Mozilla/5.0 (X11; Linux x86_64) STICKY-A" {
		t.Fatalf("sticky A = %q", got)
	}
	t.Setenv("ARTEX_UA", "Mozilla/5.0 (X11; Linux x86_64) STICKY-B")
	if got := UserAgentSticky("customtool"); got != "Mozilla/5.0 (X11; Linux x86_64) STICKY-B" {
		t.Fatalf("sticky must follow env change, got %q", got)
	}
}

// TestSanitizeStripsControlChars 守护防头注入的唯一屏障。
func TestSanitizeStripsControlChars(t *testing.T) {
	got := sanitize("Mozilla/5.0 (X)\r\nX-Injected: 1\x00 ")
	if strings.ContainsAny(got, "\r\n\x00") {
		t.Fatalf("sanitize left control chars: %q", got)
	}
	// sanitize 的职责是"删掉分隔符"，不是"过滤内容"：CR/LF 被删后，
	// 注入串会退化成一整段普通文本（不再是新的一行头），这就是它要防的东西。
	if !strings.Contains(got, "X-Injected") {
		t.Fatalf("expected payload text to survive as plain text, got %q", got)
	}
}
