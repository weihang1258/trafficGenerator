package mcp

import "testing"

// 两个任务工具的字段名互为别名：任一键都能用，同时给且不一致必须拒绝。
func TestTaskNameAliasResolves(t *testing.T) {
	cases := []struct {
		gen, mgr              string
		genWant, mgrWant, why string
	}{
		{"t1", "", "t1", "", "task_name only"},
		{"", "t1", "", "t1", "name only"},
		{"t1", "t1", "t1", "t1", "both equal"},
		{"t1", "t2", "", "", "both differ -> error"},
	}
	for _, tc := range cases {
		g, gerr := generateTrafficInput{TaskName: tc.gen, Name: tc.mgr}.taskName()
		m, merr := manageTasksInput{Name: tc.mgr, TaskName: tc.gen}.taskName()
		if tc.why == "both differ -> error" {
			if gerr == nil || merr == nil {
				t.Fatalf("%s: 不一致必须报错 gen=%v mgr=%v", tc.why, gerr, merr)
			}
			continue
		}
		// generate 侧 tc.gen 落在 task_name 上，tc.mgr 落在 name 别名上。
		wantG := tc.gen
		if wantG == "" {
			wantG = tc.mgr
		}
		if gerr != nil || g != wantG {
			t.Fatalf("%s: generate taskName=%q want %q err=%v", tc.why, g, wantG, gerr)
		}
		// manage 侧 tc.gen 落在 TaskName 别名上，tc.mgr 落在 name 上。
		wantM := tc.mgr
		if wantM == "" {
			wantM = tc.gen
		}
		if merr != nil || m != wantM {
			t.Fatalf("%s: manage taskName=%q want %q err=%v", tc.why, m, wantM, merr)
		}
	}
}
