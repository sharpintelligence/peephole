package config_test

import (
	"strings"
	"testing"

	"github.com/sharpintelligence/peephole/internal/config"
)

func TestReportIsOffByDefault(t *testing.T) {
	t.Parallel()

	parsed, err := config.Parse([]byte(configText))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Report.Enabled || parsed.ReportHour() != 7 || parsed.Report.Issue.Repository != "" || parsed.Report.Webhook.URL != "" {
		t.Errorf("report = %+v", parsed.Report)
	}
}

func TestReportAcceptsEveryOutput(t *testing.T) {
	t.Parallel()

	for _, report := range []string{
		"report: {enabled: true, hour: 0, issue: {repository: acme/reports}}",
		"report: {enabled: true, hour: 23, webhook: {url: \"https://chat.example/hook\", token_file: /run/secrets/hook}}",
		"report: {enabled: true, issue: {repository: acme/reports}, webhook: {url: \"https://chat.example/hook\"}}",
		"report: {issue: {repository: acme/reports}}",
		"report: {enabled: true, issue: {repository: acme/reports, in_place: true}}",
		"report: {enabled: true, webhook: {url: \"http://ntfy.notify.svc.cluster.local/peephole\", token_file: /run/secrets/hook}}",
		"report: {enabled: true, webhook: {url: \"http://ntfy.notify.svc.cluster.local:8080/peephole\"}}",
	} {
		if _, err := config.Parse([]byte(configText + report + "\n")); err != nil {
			t.Errorf("%s: %v", report, err)
		}
	}
}

func TestReportRefuses(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ report, want string }{
		{"report: {enabled: true}", "needs report.issue.repository or report.webhook.url"},
		{"report: {enabled: true, issue: {in_place: true}, webhook: {url: \"https://chat.example/hook\"}}", "report.issue.in_place needs report.issue.repository"},
		{"report: {hour: 24}", "report.hour"},
		{"report: {hour: -1}", "report.hour"},
		{"report: {issue: {repository: reports}}", "report.issue.repository"},
		{"report: {webhook: {url: \"http://chat.example/hook\"}}", `http is only allowed to a cluster Service (<service>.<namespace>.svc.cluster.local), not to "chat.example"`},
		{"report: {webhook: {url: \"http://10.43.0.10/hook\"}}", "only allowed to a cluster Service"},
		{"report: {webhook: {url: \"http://notify.svc.cluster.local/hook\"}}", "only allowed to a cluster Service"},
		{"report: {webhook: {url: \"http://ntfy.notify.svc.cluster.local.example/hook\"}}", "only allowed to a cluster Service"},
		{"report: {webhook: {url: \"http://user:pass@ntfy.notify.svc.cluster.local/hook\"}}", "https URL"},
		{"report: {webhook: {url: \"ftp://ntfy.notify.svc.cluster.local/hook\"}}", "https URL"},
		{"report: {webhook: {url: \"https://user:pass@chat.example/hook\"}}", "https URL"},
		{"report: {webhook: {token_file: /token}}", "needs report.webhook.url"},
		{"report: {webhook: {url: \"https://chat.example\", token: abc}}", "token"},
	} {
		_, err := config.Parse([]byte(configText + test.report + "\n"))
		if err == nil || !strings.Contains(err.Error(), test.want) || strings.Contains(err.Error(), "pass@") {
			t.Errorf("%s: %v", test.report, err)
		}
	}
}

func TestReportIssueRepositoryIsOnlyKnownWhileTheReportIsOn(t *testing.T) {
	t.Parallel()

	for report, want := range map[string]string{
		"report: {enabled: true, issue: {repository: acme/reports}}":     "acme/reports",
		"report: {enabled: false, issue: {repository: acme/reports}}":    "",
		"report: {enabled: true, webhook: {url: \"https://a.example\"}}": "",
	} {
		parsed, err := config.Parse([]byte(configText + report + "\n"))
		if err != nil || parsed.ReportIssueRepository() != want {
			t.Errorf("%s: %q, %v", report, parsed.ReportIssueRepository(), err)
		}
	}
}
