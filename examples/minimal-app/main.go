// 最小接入示例：一个新应用要接到这套底座上，最少需要写多少代码。
//
// 这个文件是「出口条件四：新应用接入 ≤ 1 天」的证据，不是产品代码。它只做四件事：
//
//	1 拿一枚调用方令牌（这里由参数给；真应用走 SSO 登录）
//	2 拿公钥            GET  /api/ticket/pubkey
//	3 换一张票          POST /api/ticket/issue
//	4 拿票去读数据      exec note-cli --ticket ... --pubkey ...
//
// 刻意**不引任何依赖**（只有标准库）：如果接入需要先理解一套 SDK，
// 「≤ 1 天」就不成立了。这里能跑通，说明的最小代价是「四次 HTTP/一次 exec」。
//
// 注意这里少了一步：**建权限、给主体授权**。那是运维在接入之前用管理接口做完的
// （`POST /api/permission/create` + `/grant-direct`），不是应用代码的一部分 ——
// 应用的运行期不该有「给自己授权」这个动作。完整的两方流程见 README
// 「接入一个新应用（从零到读数据）」。
//
// 用法：
//
//	go run ./examples/minimal-app \
//	  --permission http://127.0.0.1:18082 \
//	  --token agent-token \
//	  --note-cli ../LandcNote/rust/target/debug/note-cli.exe \
//	  --db /tmp/demo/note.json
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"time"
)

type envelope struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func main() {
	perm := flag.String("permission", "http://127.0.0.1:18082", "控制平面地址")
	token := flag.String("token", os.Getenv("TOKEN"), "调用方令牌（真应用从 SSO 登录拿）")
	noteCLI := flag.String("note-cli", "note-cli", "数据平面 CLI 路径")
	revocations := flag.String("revocations", os.Getenv("LANDC_REVOCATIONS"),
		"撤销表路径（控制平面 --dir 下的 revocations.txt）")
	db := flag.String("db", "", "资料库路径（note-cli --db）")
	capability := flag.String("cap", `[{"resource":"note","actions":["read"]}]`, "申请的能力（JSON）")
	query := flag.String("query", "接入演练", "读数据时搜索的关键词")
	flag.Parse()

	if *token == "" {
		fail("缺 --token（或 TOKEN 环境变量）")
	}
	start := time.Now()

	// --- 1. 公钥 ---------------------------------------------------------
	// 数据平面要它来验签。它不随票下发：票是公开的、可能被转手，公钥跟着票走
	// 等于让持有者自己决定「用哪把钥匙验自己」。
	pub := mustGet(*perm+"/api/ticket/pubkey", *token)
	var pubData struct {
		PublicKey string `json:"public_key"`
	}
	decode(pub.Data, &pubData)
	step("拿到公钥（%d hex）", len(pubData.PublicKey))

	// --- 2. 换票 ---------------------------------------------------------
	body := fmt.Sprintf(`{"capabilities":%s}`, *capability)
	issued := mustPost(*perm+"/api/ticket/issue", *token, body)
	var issueData struct {
		Ticket    string `json:"ticket"`
		ExpiresAt int64  `json:"expires_at"`
		Nonce     string `json:"nonce"`
	}
	decode(issued.Data, &issueData)
	if issueData.Ticket == "" {
		fail("签票成功但没有 ticket 字段：" + string(issued.Data))
	}
	step("换到票（nonce=%s）", issueData.Nonce)

	// --- 3. 拿票读数据 ---------------------------------------------------
	// 这里 exec 一个 CLI，而不是内嵌库：数据平面的「一次调用」就是一次进程。
	// 真应用二选一都行，但 CLI 这条路不需要链接 Rust。
	// 撤销表**必须给**：数据平面是 fail-closed 的，查不到撤销表就拒掉所有票。
	// 这是本次「最小接入」里第三个必须自己知道的约定（它不在签票响应里）。
	args := []string{"--json", "--ticket", issueData.Ticket, "--pubkey", pubData.PublicKey}
	if *revocations != "" {
		args = append(args, "--revocations", *revocations)
	}
	if *db != "" {
		args = append(args, "--db", *db)
	}
	// 用 `search` 而不是 `tasks`：后者要 `task:read`，而本示例只申请了 `note:read`。
	// 这个差别本身就是一条约定 —— 「申请什么能力」决定了「能用哪些命令」。
	args = append(args, "search", *query)
	out, err := exec.Command(*noteCLI, args...).Output()
	if err != nil {
		fail(fmt.Sprintf("调数据平面失败：%v（输出：%s）", err, out))
	}
	var outEnv struct {
		OK    bool            `json:"ok"`
		Data  json.RawMessage `json:"data"`
		Error json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out), &outEnv); err != nil {
		fail("数据平面的输出不是 JSON：" + string(out))
	}
	// 数据平面的封套是 `{ok:true,data}`，控制平面的是 `{code:10000,data}` ——
	// 两个平面的形状不一样，这是本次「最小接入」里唯一需要额外知道的约定。
	if !outEnv.OK {
		fail("数据平面返回错误：" + string(outEnv.Error))
	}
	step("读到数据（%d 字节）", len(outEnv.Data))

	fmt.Printf("总耗时 %s\n", time.Since(start).Round(time.Millisecond))
}

func step(format string, args ...any) {
	fmt.Printf("  ✔ "+format+"\n", args...)
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "  ✘ "+msg)
	os.Exit(1)
}

func decode(raw json.RawMessage, v any) {
	if err := json.Unmarshal(raw, v); err != nil {
		fail("解析 data 失败：" + err.Error())
	}
}

func mustGet(url, token string) envelope {
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	return do(req)
}

func mustPost(url, token, body string) envelope {
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	return do(req)
}

func do(req *http.Request) envelope {
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fail("请求 " + req.URL.Path + " 失败：" + err.Error())
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		fail("响应不是 JSON：" + string(raw))
	}
	// 控制平面的成功码是 10000（框架约定），不是 0。用「有没有 data」判断更稳，
	// 但仍要拦住明确的错误码 —— 否则会把 401 当成「签出了空票」。
	if env.Data == nil || len(env.Data) == 0 || string(env.Data) == "null" {
		fail(fmt.Sprintf("%s 返回错误：code=%d %s", req.URL.Path, env.Code, env.Message))
	}
	return env
}
