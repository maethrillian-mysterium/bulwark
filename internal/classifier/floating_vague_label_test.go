package classifier

import "testing"

func TestJudgeFloating_ImpreciseEqualLabelsAreUnproven(t *testing.T) {
	for _, c := range []struct{ tag, cur, avl string }{
		{"2", "2", "2"},
		{"16", "16", "16"},
		{"3-alpine", "3", "3"},
		{"2", "2-alpine", "2-alpine"},
	} {
		out, why := judgeFloating(c.tag, &VersionEvidence{Current: c.cur, Available: c.avl})
		t.Logf("tag=%s %s->%s outcome=%d %s", c.tag, c.cur, c.avl, out, why)
		if out != floatingUnproven {
			t.Errorf("tag %q labels %q==%q: imprecise label accepted as rebuild (SAFE by default policy)", c.tag, c.cur, c.avl)
		}
	}
}
