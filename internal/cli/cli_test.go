package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func run(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = Execute(context.Background(), &out, &errOut, args)
	return code, out.String(), errOut.String()
}

func TestVersion(t *testing.T) {
	code, out, _ := run("version")
	if code != ExitOK || !strings.HasPrefix(out, "aksmig ") {
		t.Fatalf("code=%d out=%q", code, out)
	}
	code, out, _ = run("version", "--json")
	var info map[string]string
	if code != ExitOK || json.Unmarshal([]byte(out), &info) != nil || info["version"] == "" || info["goVersion"] == "" {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestStubsReportPhase(t *testing.T) {
	for _, args := range [][]string{
		{"discover"}, {"assess"}, {"transform"}, {"iac", "generate"},
		{"images", "plan"}, {"images", "sync"}, {"data", "plan"},
		{"validate", "preflight"}, {"validate", "snapshot"}, {"validate", "compare"}, {"cutover", "plan"},
	} {
		code, _, errOut := run(args...)
		if code != ExitError || !strings.Contains(errOut, "not implemented yet") || !strings.Contains(errOut, "phase") {
			t.Errorf("%v: code=%d stderr=%q", args, code, errOut)
		}
	}
}

func TestInvalidLogSettings(t *testing.T) {
	if code, _, errOut := run("--log-level", "loud", "version"); code != ExitError || !strings.Contains(errOut, "invalid log level") {
		t.Errorf("code=%d stderr=%q", code, errOut)
	}
	if code, _, errOut := run("--log-format", "xml", "version"); code != ExitError || !strings.Contains(errOut, "invalid log format") {
		t.Errorf("code=%d stderr=%q", code, errOut)
	}
}

func TestUnknownCommand(t *testing.T) {
	if code, _, _ := run("frobnicate"); code != ExitError {
		t.Errorf("code=%d, want %d", code, ExitError)
	}
}
