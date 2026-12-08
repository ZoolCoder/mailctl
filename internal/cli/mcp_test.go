package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zoolcoder/mailctl/internal/engine"
	"github.com/zoolcoder/toolshell/mcp"
)

// mcpSession sends each request line to a fresh server and decodes the replies.
func mcpSession(t *testing.T, lines ...string) []mcp.Response {
	t.Helper()
	var out bytes.Buffer
	if err := runMCP(strings.NewReader(strings.Join(lines, "\n")), &out); err != nil {
		t.Fatalf("runMCP: %v", err)
	}
	var replies []mcp.Response
	dec := json.NewDecoder(&out)
	for dec.More() {
		var r mcp.Response
		if err := dec.Decode(&r); err != nil {
			t.Fatalf("decode reply: %v\n%s", err, out.String())
		}
		replies = append(replies, r)
	}
	return replies
}

// callTool runs one tools/call and returns the text and whether it is an error.
func callTool(t *testing.T, name string, args map[string]any) (string, bool) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args}})
	replies := mcpSession(t, string(raw))
	if len(replies) != 1 || replies[0].Error != nil {
		t.Fatalf("tools/call %s: %+v", name, replies)
	}
	var result struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	b, _ := json.Marshal(replies[0].Result)
	if err := json.Unmarshal(b, &result); err != nil {
		t.Fatal(err)
	}
	return result.Content[0].Text, result.IsError
}

func TestMCPListsToolsWithAnnotationsAndSkillPrompts(t *testing.T) {
	replies := mcpSession(t,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"prompts/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"mail-setup"}}`)
	if len(replies) != 4 {
		t.Fatalf("got %d replies, want 4 (the notification gets none)", len(replies))
	}
	tools, _ := json.Marshal(replies[1].Result)
	for _, want := range []string{`"mail_plan"`, `"mail_apply"`, `"readOnlyHint":true`, `"destructiveHint":true`} {
		if !bytes.Contains(tools, []byte(want)) {
			t.Errorf("tools/list lacks %s", want)
		}
	}
	for _, refused := range []string{`"run"`, `"mailbox_passwd"`, `"apppass_rm"`} {
		if bytes.Contains(tools, []byte(refused)) {
			t.Errorf("tools/list exposes %s", refused)
		}
	}
	prompts, _ := json.Marshal(replies[2].Result)
	if !bytes.Contains(prompts, []byte(`"mailctl-setup"`)) {
		t.Errorf("prompts/list = %s", prompts)
	}
	prompt, _ := json.Marshal(replies[3].Result)
	if !bytes.Contains(prompt, []byte("Onboard a domain")) {
		t.Errorf("prompts/get mail-setup = %s", prompt)
	}
}

func TestMCPPlanThenApply(t *testing.T) {
	server := fakeServer(t)
	t.Setenv("MAILCTL_CONFIG", writeTestConfig(t, server.URL))
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("CLOUDFLARE_API_TOKEN", "cf-tok")
	t.Setenv("PURELYMAIL_API_TOKEN", "pm-tok")
	mcpMode = true
	t.Cleanup(func() { mcpMode = false })

	text, isError := callTool(t, "mail_plan", map[string]any{"domain": []any{"test.com"}})
	if isError {
		t.Fatalf("mail_plan: %s", text)
	}
	var planned struct {
		PlanID string `json:"plan_id"`
	}
	if err := json.Unmarshal([]byte(text), &planned); err != nil || planned.PlanID == "" {
		t.Fatalf("mail_plan reply is not {plan_id, plan}: %v\n%s", err, text)
	}

	text, isError = callTool(t, "mail_apply", map[string]any{"plan_id": planned.PlanID})
	if isError {
		t.Fatalf("mail_apply: %s", text)
	}
	if strings.Contains(text, "box@test.com\t") {
		t.Errorf("generated credential in the MCP reply:\n%s", text)
	}

	text, isError = callTool(t, "mail_apply", map[string]any{"plan_id": planned.PlanID})
	if !isError || !strings.Contains(text, "no saved plan") {
		t.Errorf("a plan_id applied twice: %s", text)
	}
}

func TestMCPApplyRejectsAPlanIDThatIsAPath(t *testing.T) {
	text, isError := callTool(t, "mail_apply", map[string]any{"plan_id": "../../etc/passwd"})
	if !isError || !strings.Contains(text, "not one the plan tool returned") {
		t.Errorf("mail_apply with a path: %s", text)
	}
}

func TestMCPRejectsAPositionalThatLooksLikeAFlag(t *testing.T) {
	text, isError := callTool(t, "mailbox_rm", map[string]any{"address": "-prune"})
	if !isError || !strings.Contains(text, "not valid") {
		t.Errorf("mailbox_rm -prune: %s", text)
	}
}

func TestMCPAppCredentialNeverReachesTheReply(t *testing.T) {
	server := fakeServer(t)
	t.Setenv("MAILCTL_CONFIG", writeTestConfig(t, server.URL))
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("PURELYMAIL_API_TOKEN", "pm-tok")
	mcpMode = true
	t.Cleanup(func() { mcpMode = false })

	text, isError := callTool(t, "apppass_create", map[string]any{"address": "box@test.com", "name": "phone"})
	if isError {
		t.Fatalf("apppass_create: %s", text)
	}
	if strings.Contains(text, "generated-app-pw") {
		t.Errorf("credential in the MCP reply:\n%s", text)
	}
	if !strings.Contains(text, "Wrote 1 generated credential(s) to ") {
		t.Errorf("reply should name where the credential went:\n%s", text)
	}
}

// fakePlanServer is the MCP server with a CLI that prints a plan and runs
// apply as onApply says; it records each apply's arguments.
func fakePlanServer(t *testing.T, onApply func(args []string) error) (*mcp.Server, *[][]string) {
	t.Helper()
	s := mcpServer()
	s.StateDir = t.TempDir()
	var applies [][]string
	s.Run = func(args []string, _ io.Reader, stdout, _ io.Writer) error {
		if args[0] == "plan" {
			fmt.Fprint(stdout, `{"schemaVersion":1,"actions":[]}`)
			return nil
		}
		applies = append(applies, args)
		return onApply(args)
	}
	return s, &applies
}

func planID(t *testing.T, s *mcp.Server, in map[string]any) string {
	t.Helper()
	text, err := s.Call("mail_plan", in)
	if err != nil {
		t.Fatalf("mail_plan: %v", err)
	}
	var planned struct {
		PlanID string `json:"plan_id"`
	}
	if err := json.Unmarshal([]byte(text), &planned); err != nil {
		t.Fatalf("mail_plan reply %q: %v", text, err)
	}
	return planned.PlanID
}

// Apply runs as "apply -plan=<file>" with the flags the plan was made with,
// so the scope cannot change between plan and apply.
func TestMCPApplyRepeatsThePlanFlags(t *testing.T) {
	s, applies := fakePlanServer(t, func([]string) error { return nil })
	id := planID(t, s, map[string]any{"domain": []any{"test.com"}, "prune": true})
	if _, err := s.Call("mail_apply", map[string]any{"plan_id": id}); err != nil {
		t.Fatal(err)
	}
	got := (*applies)[0]
	want := []string{"apply", "-plan=" + filepath.Join(s.StateDir, "plans", id+".plan"), "-domain=test.com", "-prune"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("apply args = %q, want %q", got, want)
	}
}

// A plan that deletes stops at the confirmation the server cannot answer:
// the agent gets the terminal command, and the plan stays for it.
func TestMCPDeletionGoesToAPerson(t *testing.T) {
	s, applies := fakePlanServer(t, func([]string) error {
		return fmt.Errorf("%w: expected %q", engine.ErrAborted, "test.com")
	})
	id := planID(t, s, map[string]any{"prune": true})
	_, err := s.Call("mail_apply", map[string]any{"plan_id": id})
	if err == nil || !strings.Contains(err.Error(), "needs the user at a terminal: mailctl apply -plan=") {
		t.Fatalf("mail_apply = %v, want the terminal command", err)
	}
	if _, err := os.Stat(filepath.Join(s.StateDir, "plans", id+".plan")); err != nil {
		t.Errorf("the plan the person must apply is gone: %v", err)
	}
	if _, err := s.Call("mail_apply", map[string]any{"plan_id": id}); err == nil || len(*applies) != 2 {
		t.Errorf("second apply = %v after %d applies, want the same refusal", err, len(*applies))
	}
}

// Only the confirmation sentinel goes to a person; an error that merely
// mentions "aborted:" spends the plan like any other failure.
func TestMCPOtherApplyErrorsSpendThePlan(t *testing.T) {
	s, _ := fakePlanServer(t, func([]string) error { return errors.New("provider said aborted: try later") })
	id := planID(t, s, nil)
	_, err := s.Call("mail_apply", map[string]any{"plan_id": id})
	if err == nil || strings.Contains(err.Error(), "needs the user at a terminal") {
		t.Fatalf("mail_apply = %v, want the provider error", err)
	}
	if _, err := os.Stat(filepath.Join(s.StateDir, "plans", id+".plan")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a failed apply left its plan appliable: %v", err)
	}
}

func TestMCPRefusesAStalePlan(t *testing.T) {
	s, applies := fakePlanServer(t, func([]string) error { return nil })
	id := planID(t, s, nil)
	old := time.Now().Add(-mcp.DefaultPlanTTL - time.Minute)
	for _, ext := range []string{".plan", ".flags.json"} {
		if err := os.Chtimes(filepath.Join(s.StateDir, "plans", id+ext), old, old); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Call("mail_apply", map[string]any{"plan_id": id}); err == nil || len(*applies) != 0 {
		t.Errorf("a stale plan was applied: %v", err)
	}
}

// The annotations and positional order are what the hand-rolled server had.
func TestMCPToolsKeepTheirShape(t *testing.T) {
	writes := map[string]bool{"mail_apply": true, "mailbox_add": true, "mailbox_rm": true,
		"alias_add": true, "alias_rm": true, "apppass_create": true}
	raw, _ := json.Marshal(mcpSession(t, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)[0].Result)
	var list struct {
		Tools []struct {
			Name        string
			Annotations map[string]bool
		}
	}
	if err := json.Unmarshal(raw, &list); err != nil || len(list.Tools) != len(mcpTools) {
		t.Fatalf("tools/list: %v %s", err, raw)
	}
	for _, tool := range list.Tools {
		w := writes[tool.Name]
		want := map[string]bool{"readOnlyHint": !w, "destructiveHint": w, "idempotentHint": !w, "openWorldHint": true}
		for k, v := range want {
			if tool.Annotations[k] != v {
				t.Errorf("%s %s = %v, want %v", tool.Name, k, tool.Annotations[k], v)
			}
		}
	}

	for name, c := range map[string]struct {
		in   map[string]any
		want string
	}{
		"mailbox_add":    {map[string]any{"address": "a@test.com", "password_env": "PW"}, "mailbox add a@test.com -password-env=PW -edit-only"},
		"alias_add":      {map[string]any{"match": "info", "domain": "test.com", "to": []any{"a@x.com", "b@x.com"}}, "alias add info -alias-domain=test.com -to=a@x.com -to=b@x.com -edit-only"},
		"alias_rm":       {map[string]any{"match": "info", "domain": "test.com"}, "alias rm info -alias-domain=test.com"},
		"apppass_create": {map[string]any{"address": "a@test.com", "name": "phone"}, "apppass create a@test.com -name=phone"},
	} {
		for _, tool := range mcpTools {
			if tool.Name != name {
				continue
			}
			args, err := tool.Args(c.in)
			if err != nil || strings.Join(args, " ") != c.want {
				t.Errorf("%s: %q %v, want %q", name, args, err, c.want)
			}
		}
	}
}

func TestMCPNeedsAHomeForItsPlans(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	if err := runMCP(strings.NewReader(""), io.Discard); err == nil {
		t.Fatal("the server ran with its plans in the temp directory")
	}
}
