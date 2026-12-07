package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/wpsec/ARTEX-local/db"
)

func TestExecuteWAFW00FUsesSingleLowNoiseJSONProbe(t *testing.T) {
	// t.Setenv 与 t.Parallel() 互斥：本测试必须保持串行。
	t.Setenv("ARTEX_UA_MODE", "stealth")
	t.Setenv("ARTEX_UA", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ARTEX-TEST-UA")
	t.Setenv("ARTEX_UA_TARGETS", "")
	t.Setenv("ARTEX_UA_POOL", "")
	t.Setenv("ARTEX_UA_HEADERS_FILE", "")

	previousLookPath := wafw00fLookPath
	previousCommand := runWAFW00FCommand
	t.Cleanup(func() {
		wafw00fLookPath = previousLookPath
		runWAFW00FCommand = previousCommand
	})
	wafw00fLookPath = func(name string) (string, error) {
		if name != "wafw00f" {
			t.Fatalf("unexpected binary lookup: %s", name)
		}
		return "/test/bin/wafw00f", nil
	}
	var gotBinary string
	var gotArgs []string
	var headerContents string
	runWAFW00FCommand = func(_ context.Context, binary string, args []string) ([]byte, error) {
		gotBinary = binary
		gotArgs = append([]string(nil), args...)
		for i, a := range args {
			if a == "-H" && i+1 < len(args) {
				if raw, err := os.ReadFile(args[i+1]); err == nil {
					headerContents = string(raw)
				}
			}
		}
		return []byte(`info: probe started
[{"url":"https://app.example.test/","detected":true,"firewall":"Cloudflare","manufacturer":"Cloudflare, Inc.","trigger_url":"https://app.example.test/probe"},{"url":"https://app.example.test/","detected":true,"firewall":"Cloudflare","manufacturer":"Cloudflare, Inc.","trigger_url":"https://app.example.test/probe"}]`), nil
	}

	ctx := WithRunInfo(context.Background(), RunInfo{EgressProxy: "http://127.0.0.1:43111"})
	result, err := executeWAFW00F(ctx, "https://app.example.test/", 7)
	if err != nil {
		t.Fatal(err)
	}
	if gotBinary != "/test/bin/wafw00f" {
		t.Fatalf("binary = %q", gotBinary)
	}
	wantPrefix := []string{"-o", "-", "-f", "json", "--no-colors", "-r", "-T", "7", "-p", "http://127.0.0.1:43111"}
	if len(gotArgs) != len(wantPrefix)+3 {
		t.Fatalf("args = %#v, want prefix + [-H file target]", gotArgs)
	}
	if !reflect.DeepEqual(gotArgs[:len(wantPrefix)], wantPrefix) {
		t.Fatalf("args prefix = %#v, want %#v", gotArgs[:len(wantPrefix)], wantPrefix)
	}
	if gotArgs[len(wantPrefix)] != "-H" {
		t.Fatalf("args[%d] = %q, want -H", len(wantPrefix), gotArgs[len(wantPrefix)])
	}
	if gotArgs[len(wantPrefix)+2] != "https://app.example.test/" {
		t.Fatalf("target = %q", gotArgs[len(wantPrefix)+2])
	}
	if !strings.Contains(headerContents, "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) ARTEX-TEST-UA") {
		t.Fatalf("header file missing expected UA, got %q", headerContents)
	}
	if strings.Contains(headerContents, "spa-api-recon") {
		t.Fatalf("header file still carries tool fingerprint: %q", headerContents)
	}
	if !result.Available || !result.Detected || result.Source != "wafw00f" || !reflect.DeepEqual(result.Fingerprints, []string{"Cloudflare (Cloudflare, Inc.)"}) || !reflect.DeepEqual(result.TriggerURLs, []string{"https://app.example.test/probe"}) {
		t.Fatalf("result = %+v", result)
	}
}

func TestExecuteWAFW00FKeepsLegacyArgsInToolMode(t *testing.T) {
	// t.Setenv 与 t.Parallel() 互斥：本测试必须保持串行。
	t.Setenv("ARTEX_UA_MODE", "tool")
	t.Setenv("ARTEX_UA", "")
	t.Setenv("ARTEX_UA_TARGETS", "")
	t.Setenv("ARTEX_UA_POOL", "")
	t.Setenv("ARTEX_UA_HEADERS_FILE", "")

	previousLookPath := wafw00fLookPath
	previousCommand := runWAFW00FCommand
	t.Cleanup(func() {
		wafw00fLookPath = previousLookPath
		runWAFW00FCommand = previousCommand
	})
	wafw00fLookPath = func(string) (string, error) { return "/test/bin/wafw00f", nil }
	var gotArgs []string
	runWAFW00FCommand = func(_ context.Context, _ string, args []string) ([]byte, error) {
		gotArgs = append([]string(nil), args...)
		return []byte(`[{"url":"https://app.example.test/","detected":false}]`), nil
	}

	ctx := WithRunInfo(context.Background(), RunInfo{EgressProxy: "http://127.0.0.1:43111"})
	if _, err := executeWAFW00F(ctx, "https://app.example.test/", 7); err != nil {
		t.Fatal(err)
	}
	wantArgs := []string{"-o", "-", "-f", "json", "--no-colors", "-r", "-T", "7", "-p", "http://127.0.0.1:43111", "https://app.example.test/"}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("tool-mode args = %#v, want %#v", gotArgs, wantArgs)
	}
}

// TestExecuteWAFW00FWithShim 走真实 exec 验证 argv 顺序与 -H 文件内容，
// 用 PATH 里的替身 wafw00f 记录参数（本机未安装真实 wafw00f 时的验证手段）：
//
//	mkdir -p /tmp/uashim && 写入替身脚本 && PATH=/tmp/uashim:$PATH go test ./agent -run TestExecuteWAFW00FWithShim -v
func TestExecuteWAFW00FWithShim(t *testing.T) {
	t.Setenv("ARTEX_UA_MODE", "stealth")
	t.Setenv("ARTEX_UA", "Mozilla/5.0 (X11; Linux x86_64) ARTEX-SHIM-UA")
	t.Setenv("ARTEX_UA_TARGETS", "")
	t.Setenv("ARTEX_UA_POOL", "")
	t.Setenv("ARTEX_UA_HEADERS_FILE", "")

	binary, err := exec.LookPath("wafw00f")
	if err != nil {
		t.Skip("PATH 中没有 wafw00f，跳过真实 exec 验证")
	}
	shimDir := filepath.Dir(binary)
	argvPath := filepath.Join(shimDir, "argv.txt")
	headerPath := filepath.Join(shimDir, "headers.txt")
	for _, path := range []string{argvPath, headerPath} {
		_ = os.Remove(path)
	}

	ctx := WithRunInfo(context.Background(), RunInfo{EgressProxy: "http://127.0.0.1:43111"})
	result, err := executeWAFW00F(ctx, "https://app.example.test/", 7)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Available || result.Detected {
		t.Fatalf("result = %+v", result)
	}
	rawArgv, err := os.ReadFile(argvPath)
	if err != nil {
		t.Skipf("PATH 中的 wafw00f 不是记录型替身（%v），跳过 argv 断言", err)
	}
	argv := strings.Split(strings.TrimSuffix(string(rawArgv), "\n"), "\n")
	wantPrefix := []string{"-o", "-", "-f", "json", "--no-colors", "-r", "-T", "7", "-p", "http://127.0.0.1:43111"}
	if len(argv) != len(wantPrefix)+3 {
		t.Fatalf("shim argv = %#v, want prefix + [-H file target]", argv)
	}
	if !reflect.DeepEqual(argv[:len(wantPrefix)], wantPrefix) {
		t.Fatalf("shim argv prefix = %#v, want %#v", argv[:len(wantPrefix)], wantPrefix)
	}
	if argv[len(wantPrefix)] != "-H" {
		t.Fatalf("shim argv[%d] = %q, want -H", len(wantPrefix), argv[len(wantPrefix)])
	}
	if argv[len(wantPrefix)+2] != "https://app.example.test/" {
		t.Fatalf("shim target = %q", argv[len(wantPrefix)+2])
	}
	if _, err := os.Stat(argv[len(wantPrefix)+1]); !os.IsNotExist(err) {
		t.Fatalf("header file was not cleaned up: %v", err)
	}
	rawHeader, err := os.ReadFile(headerPath)
	if err != nil {
		t.Fatalf("shim did not capture the -H file: %v", err)
	}
	headerContents := string(rawHeader)
	if !strings.Contains(headerContents, "User-Agent: Mozilla/5.0 (X11; Linux x86_64) ARTEX-SHIM-UA") {
		t.Fatalf("header file missing expected UA:\n%s", headerContents)
	}
	if strings.Contains(headerContents, "spa-api-recon") {
		t.Fatalf("header file carries tool fingerprint:\n%s", headerContents)
	}
	lines := strings.Split(strings.TrimSuffix(headerContents, "\n"), "\n")
	if len(lines) != 9 {
		t.Fatalf("header lines = %d, want 9:\n%s", len(lines), headerContents)
	}
	for _, line := range lines {
		if strings.Count(line, ":") != 1 {
			t.Fatalf("header line not parseable by wafw00f: %q", line)
		}
	}
}

func TestExecuteWAFW00FRequiresStructuredOutput(t *testing.T) {
	previousLookPath := wafw00fLookPath
	previousCommand := runWAFW00FCommand
	t.Cleanup(func() {
		wafw00fLookPath = previousLookPath
		runWAFW00FCommand = previousCommand
	})
	wafw00fLookPath = func(string) (string, error) { return "/test/bin/wafw00f", nil }
	runWAFW00FCommand = func(context.Context, string, []string) ([]byte, error) {
		return []byte("not JSON"), errors.New("probe failed")
	}
	ctx := WithRunInfo(context.Background(), RunInfo{EgressProxy: "http://127.0.0.1:43111"})
	if _, err := executeWAFW00F(ctx, "https://app.example.test/", 7); err == nil {
		t.Fatal("expected malformed output to fail")
	}
}

func TestToolSetCachesSuccessfulWAFW00FProbeWithinWork(t *testing.T) {
	previousLookPath := wafw00fLookPath
	previousCommand := runWAFW00FCommand
	t.Cleanup(func() {
		wafw00fLookPath = previousLookPath
		runWAFW00FCommand = previousCommand
	})
	wafw00fLookPath = func(string) (string, error) { return "/test/bin/wafw00f", nil }
	called := 0
	runWAFW00FCommand = func(context.Context, string, []string) ([]byte, error) {
		called++
		return []byte(`[{"url":"https://app.example.test/","detected":false}]`), nil
	}
	ctx := WithRunInfo(context.Background(), RunInfo{EgressProxy: "http://127.0.0.1:43111"})
	tools := NewToolSet(nil, "worker")
	first, err := tools.executeWAFW00FOnce(ctx, "https://app.example.test/", 7)
	if err != nil || first.Cached {
		t.Fatalf("first probe = %+v, err=%v", first, err)
	}
	second, err := tools.executeWAFW00FOnce(ctx, "https://app.example.test/", 7)
	if err != nil || !second.Cached || called != 1 {
		t.Fatalf("second probe = %+v, called=%d, err=%v", second, called, err)
	}
}

func TestWAFW00FPreflightDeduplicatesDeclaredWebServices(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("waf preflight", "verify service preflight", db.TaskCreateOptions{
		CyberspaceAuthorizationConfirmed: true,
		CyberspaceAuthorizationScopes:    []string{"app.example.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTaskCascade(task.ID, true, false) })

	previousLookPath := wafw00fLookPath
	previousCommand := runWAFW00FCommand
	t.Cleanup(func() {
		wafw00fLookPath = previousLookPath
		runWAFW00FCommand = previousCommand
	})
	wafw00fLookPath = func(string) (string, error) { return "/test/bin/wafw00f", nil }
	called := 0
	runWAFW00FCommand = func(context.Context, string, []string) ([]byte, error) {
		called++
		return []byte(`[{"url":"https://app.example.invalid/","detected":true,"firewall":"Cloudflare"}]`), nil
	}

	tools := NewToolSet(nil, "worker")
	tools.SetAssetStore(d.Assets(), d.Companies())
	tools.SetTaskID(task.ID)
	intent := &db.Node{Payload: []byte(`{"scope_host":"app.example.invalid","candidate_domain":"app.example.invalid","service_hints":[{"host":"app.example.invalid","port":"443","protocol":"https"},{"host":"app.example.invalid","port":"443","protocol":"https"}]}`)}
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: task.ID, NetworkRestricted: true, EgressProxy: "http://127.0.0.1:43111"})
	var activities []db.Activity
	if !tools.preflightWAFW00F(ctx, intent, func(activity db.Activity) { activities = append(activities, activity) }) {
		t.Fatal("detected WAF preflight must enable the worker noise-reduction path")
	}
	if called != 1 || len(activities) != 1 {
		t.Fatalf("preflight calls=%d activities=%+v", called, activities)
	}
	var result WAFW00FProbeResult
	if err := json.Unmarshal([]byte(activities[0].Detail), &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != db.TaskCyberspaceWAFStatusDetected || !result.Detected || result.Target != "https://app.example.invalid/" {
		t.Fatalf("preflight result = %+v", result)
	}
}

func TestWAFW00FPreflightUsesDefaultWebPortsForFullAssetWithoutServiceHints(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("waf default preflight", "verify full asset fallback", db.TaskCreateOptions{
		CyberspaceAuthorizationConfirmed: true,
		CyberspaceAuthorizationScopes:    []string{"app.example.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTaskCascade(task.ID, true, false) })

	previousLookPath := wafw00fLookPath
	previousCommand := runWAFW00FCommand
	t.Cleanup(func() {
		wafw00fLookPath = previousLookPath
		runWAFW00FCommand = previousCommand
	})
	wafw00fLookPath = func(string) (string, error) { return "/test/bin/wafw00f", nil }
	var targets []string
	runWAFW00FCommand = func(_ context.Context, _ string, args []string) ([]byte, error) {
		target := args[len(args)-1]
		targets = append(targets, target)
		return []byte(`[{"url":"` + target + `","detected":false}]`), nil
	}

	tools := NewToolSet(nil, "worker")
	tools.SetAssetStore(d.Assets(), d.Companies())
	tools.SetTaskID(task.ID)
	intent := &db.Node{Payload: []byte(`{"execution_mode":"full_asset","scope_host":"app.example.invalid","candidate_domain":"app.example.invalid"}`)}
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: task.ID, NetworkRestricted: true, EgressProxy: "http://127.0.0.1:43111"})
	var activities []db.Activity
	tools.preflightWAFW00F(ctx, intent, func(activity db.Activity) { activities = append(activities, activity) })
	if got, want := targets, []string{"https://app.example.invalid/", "http://app.example.invalid/"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("preflight targets = %v, want %v", got, want)
	}
	if len(activities) != 2 {
		t.Fatalf("activities = %+v", activities)
	}
}

func TestWAFW00FPreflightDoesNotDefaultApprovedServicesWithoutProfiles(t *testing.T) {
	tools := NewToolSet(nil, "worker")
	intent := &db.Node{Payload: []byte(`{"execution_mode":"approved_services","scope_host":"app.example.invalid"}`)}
	ctx := WithRunInfo(context.Background(), RunInfo{NetworkRestricted: true})
	if targets := tools.wafw00fPreflightTargets(ctx, intent); len(targets) != 0 {
		t.Fatalf("approved-services fallback targets = %+v", targets)
	}
}

func TestWAFW00FPreflightMarksExplicitSNIProfileNotApplicable(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("waf profile preflight", "verify explicit SNI is preserved", db.TaskCreateOptions{
		CyberspaceAuthorizationConfirmed: true,
		CyberspaceAuthorizationScopes:    []string{"app.example.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTaskCascade(task.ID, true, false) })

	previousLookPath := wafw00fLookPath
	t.Cleanup(func() { wafw00fLookPath = previousLookPath })
	wafw00fLookPath = func(string) (string, error) {
		t.Fatal("wafw00f must not run against an explicit SNI profile")
		return "", nil
	}

	tools := NewToolSet(nil, "worker")
	tools.SetAssetStore(d.Assets(), d.Companies())
	tools.SetTaskID(task.ID)
	tools.SetApprovedTaskServices([]approvedTaskService{{
		Host: "app.example.invalid", Port: 443, Scheme: "https", TLSMode: "explicit", TLSServerName: "legacy.example.invalid",
	}})
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: task.ID, NetworkRestricted: true, EgressProxy: "http://127.0.0.1:43111"})
	var activities []db.Activity
	tools.preflightWAFW00F(ctx, &db.Node{}, func(activity db.Activity) { activities = append(activities, activity) })
	if len(activities) != 1 {
		t.Fatalf("activities = %+v", activities)
	}
	var result WAFW00FProbeResult
	if err := json.Unmarshal([]byte(activities[0].Detail), &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != db.TaskCyberspaceWAFStatusNotApplicable || !strings.Contains(result.Detail, "不改变已批准服务画像") {
		t.Fatalf("explicit SNI preflight result = %+v", result)
	}
}

func TestWAFW00FPreflightMarksInsecureTLSProfileNotApplicable(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("WAF 非标准 TLS 预检", "验证允许证书例外的服务不运行 wafw00f", db.TaskCreateOptions{
		CyberspaceAuthorizationConfirmed: true,
		CyberspaceAuthorizationScopes:    []string{"app.example.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTaskCascade(task.ID, true, false) })

	previousLookPath := wafw00fLookPath
	t.Cleanup(func() { wafw00fLookPath = previousLookPath })
	wafw00fLookPath = func(string) (string, error) {
		t.Fatal("wafw00f must not run against a profile that allows insecure TLS")
		return "", nil
	}

	tools := NewToolSet(nil, "worker")
	tools.SetAssetStore(d.Assets(), d.Companies())
	tools.SetTaskID(task.ID)
	tools.SetApprovedTaskServices([]approvedTaskService{{
		Host: "app.example.invalid", Port: 443, Scheme: "https", AllowInsecureTLS: true,
	}})
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: task.ID, NetworkRestricted: true, EgressProxy: "http://127.0.0.1:43111"})
	var activities []db.Activity
	tools.preflightWAFW00F(ctx, &db.Node{}, func(activity db.Activity) { activities = append(activities, activity) })
	if len(activities) != 1 {
		t.Fatalf("activities = %+v", activities)
	}
	var result WAFW00FProbeResult
	if err := json.Unmarshal([]byte(activities[0].Detail), &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != db.TaskCyberspaceWAFStatusNotApplicable {
		t.Fatalf("insecure TLS preflight result = %+v", result)
	}
}

func TestWAFW00FStandardServiceHintRejectsSemanticOverrides(t *testing.T) {
	if !wafw00fStandardServiceHint(db.TaskCyberspaceServiceHint{Protocol: "https", Port: "443"}) {
		t.Fatal("standard HTTPS service was rejected")
	}
	for _, service := range []db.TaskCyberspaceServiceHint{
		{ConnectAddress: "192.0.2.10"},
		{HTTPHost: "legacy.example.invalid"},
		{TLSMode: "none"},
		{TLSMode: "explicit", TLSServerName: "legacy.example.invalid"},
		{AllowInsecureTLS: true},
	} {
		if wafw00fStandardServiceHint(service) {
			t.Fatalf("semantic override was incorrectly treated as standard: %+v", service)
		}
	}
}
