// Package verify implements WP1.1 host, VM, transport, and WP1.2 cluster,
// security, and PKI acceptance verification gates.
package verify

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// CheckStatus represents the outcome of a single verification gate.
type CheckStatus string

const (
	// StatusPass indicates the verification gate satisfied all assertions.
	StatusPass CheckStatus = "PASS"
	// StatusFail indicates one or more gate assertions failed.
	StatusFail CheckStatus = "FAIL"
	// StatusSkip indicates the gate was intentionally skipped.
	StatusSkip CheckStatus = "SKIP"
)

// CheckResult holds the structured outcome for one verification gate.
type CheckResult struct {
	ID      string      `json:"id"`
	Name    string      `json:"name"`
	Status  CheckStatus `json:"status"`
	Details string      `json:"details,omitempty"`
	Error   string      `json:"error,omitempty"`
}

// Report aggregates all gate results for a verification suite execution.
type Report struct {
	Suite   string        `json:"suite"`
	Passed  int           `json:"passed"`
	Failed  int           `json:"failed"`
	Skipped int           `json:"skipped"`
	Results []CheckResult `json:"results"`
}

// AllPassed reports whether at least one gate executed and zero gates failed.
func (r *Report) AllPassed() bool {
	if r == nil || len(r.Results) == 0 {
		return false
	}
	return r.Failed == 0
}

// FormatText writes a human-readable summary of the verification report to w.
func (r *Report) FormatText(w io.Writer) error {
	if r == nil {
		return errors.New("verification report must not be nil")
	}
	if w == nil {
		return errors.New("output writer must not be nil")
	}
	if _, err := fmt.Fprintf(w, "Suite: %s\n", r.Suite); err != nil {
		return err
	}
	for _, res := range r.Results {
		msg := res.Details
		if res.Error != "" {
			msg = res.Error
		}
		if msg != "" {
			if _, err := fmt.Fprintf(w, "[%s] %-6s %s: %s\n", res.Status, res.ID, res.Name, msg); err != nil {
				return err
			}
			continue
		}
		if _, err := fmt.Fprintf(w, "[%s] %-6s %s\n", res.Status, res.ID, res.Name); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(w, "Summary: %d passed, %d failed, %d skipped\n", r.Passed, r.Failed, r.Skipped)
	return err
}

// FormatJSON writes the verification report as deterministic indented JSON to w.
func (r *Report) FormatJSON(w io.Writer) error {
	if r == nil {
		return errors.New("verification report must not be nil")
	}
	if w == nil {
		return errors.New("output writer must not be nil")
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func (r *Report) add(res CheckResult) {
	r.Results = append(r.Results, res)
	switch res.Status {
	case StatusPass:
		r.Passed++
	case StatusFail:
		r.Failed++
	case StatusSkip:
		r.Skipped++
	}
}

func passResult(id, name, details string) CheckResult {
	return CheckResult{
		ID:      id,
		Name:    name,
		Status:  StatusPass,
		Details: details,
	}
}

func failResult(id, name string, err error) CheckResult {
	return CheckResult{
		ID:     id,
		Name:   name,
		Status: StatusFail,
		Error:  err.Error(),
	}
}

func skipResult(id, name, details string) CheckResult {
	return CheckResult{
		ID:      id,
		Name:    name,
		Status:  StatusSkip,
		Details: details,
	}
}
