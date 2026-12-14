package cve

import (
	"encoding/json"
	"testing"
)

func TestMergeSeverity(t *testing.T) {
	cases := []struct{ a, b, want Severity }{
		{SeverityLow, SeverityCritical, SeverityCritical},
		{SeverityCritical, SeverityLow, SeverityCritical},
		{SeverityLow, SeverityHigh, SeverityHigh},
		{SeverityLow, SeverityUnknown, SeverityUnknown},
		{SeverityUnknown, SeverityMedium, SeverityUnknown},
		{SeverityUnknown, SeverityCritical, SeverityCritical},
		{SeverityHigh, SeverityUnknown, SeverityUnknown},
	}
	for _, c := range cases {
		if got := mergeSeverity(c.a, c.b); got != c.want {
			t.Errorf("mergeSeverity(%v,%v)=%v want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestVulnsFromReport_DuplicateKeepsWorst(t *testing.T) {
	var rep trivyReport
	if err := json.Unmarshal([]byte(`{"Results":[
	 {"Class":"os-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-1","Severity":"LOW"}]},
	 {"Class":"lang-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-1","Severity":"CRITICAL"}]}]}`), &rep); err != nil {
		t.Fatal(err)
	}
	got := vulnsFromReport(rep)
	if len(got) != 1 || got[0].Severity != SeverityCritical {
		t.Fatalf("got %+v", got)
	}
}

func TestGrypeVulns_DuplicateKeepsWorst(t *testing.T) {
	var rep grypeReport
	if err := json.Unmarshal([]byte(`{"matches":[
	 {"vulnerability":{"id":"CVE-1","severity":"Low"},"artifact":{"name":"a"}},
	 {"vulnerability":{"id":"CVE-1","severity":"Critical"},"artifact":{"name":"b"}}]}`), &rep); err != nil {
		t.Fatal(err)
	}
	got := grypeVulns(rep)
	if len(got) != 1 || got[0].Severity != SeverityCritical {
		t.Fatalf("got %+v", got)
	}
}
