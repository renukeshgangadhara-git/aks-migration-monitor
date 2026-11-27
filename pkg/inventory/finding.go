package inventory

import (
	"encoding/json"
	"fmt"
)

// Severity ranks a finding's impact on migration.
type Severity int

const (
	SeverityInfo Severity = iota
	SeverityWarning
	SeverityBlocker
)

func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "info"
	case SeverityWarning:
		return "warning"
	case SeverityBlocker:
		return "blocker"
	default:
		return fmt.Sprintf("severity(%d)", int(s))
	}
}

// ParseSeverity converts a string such as "warning" to a Severity.
func ParseSeverity(s string) (Severity, error) {
	switch s {
	case "info":
		return SeverityInfo, nil
	case "warning":
		return SeverityWarning, nil
	case "blocker":
		return SeverityBlocker, nil
	}
	return 0, fmt.Errorf("unknown severity %q (want info, warning or blocker)", s)
}

func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

func (s *Severity) UnmarshalJSON(b []byte) error {
	var str string
	if err := json.Unmarshal(b, &str); err != nil {
		return err
	}
	v, err := ParseSeverity(str)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Finding is one issue raised by an analyzer rule.
type Finding struct {
	RuleID      string            `json:"ruleId"`
	Severity    Severity          `json:"severity"`
	Target      ResourceRef       `json:"target"`
	Message     string            `json:"message"`
	Remediation string            `json:"remediation,omitempty"`
	AutoFix     bool              `json:"autoFix"`
	Evidence    map[string]string `json:"evidence,omitempty"`
}
