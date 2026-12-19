package chickinfry

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestDependencyAuditWorkflow(t *testing.T) {
	data, err := os.ReadFile(".github/workflows/dependency-audit.yml")
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("dependency audit workflow is not present in this tree")
	} else if err != nil {
		t.Fatal(err)
	}
	workflow := string(data)
	for _, s := range []string{"actions/upload-artifact@", "workflow artifact", "gh release create"} {
		if strings.Contains(workflow, s) {
			t.Errorf("unexpected %q in dependency-audit.yml", s)
		}
	}
	_, sbom, _ := strings.Cut(workflow, "\n  sbom:\n")
	for _, s := range []string{
		"if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')",
		"permissions:\n      contents: write",
		`gh release upload "$GITHUB_REF_NAME" "sbom/$GITHUB_REF_NAME.spdx.json" --clobber`,
	} {
		if !strings.Contains(sbom, s) {
			t.Errorf("missing %q in sbom job", s)
		}
	}
}
