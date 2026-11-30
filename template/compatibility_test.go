package template

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
)

func TestLegacyExecutionAPIs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	tmpl := mustTemplate(t, structuredTemplate)

	executions := []struct {
		name string
		run  func() (*Result, error)
	}{
		{name: "Execute", run: func() (*Result, error) { return tmpl.Execute(srv.URL) }},
		{name: "ExecuteWithOptions nil", run: func() (*Result, error) { return tmpl.ExecuteWithOptions(srv.URL, nil) }},
		{name: "ExecuteWithClient nil", run: func() (*Result, error) { return tmpl.ExecuteWithClient(srv.URL, nil) }},
	}
	for _, execution := range executions {
		t.Run(execution.name, func(t *testing.T) {
			result, err := execution.run()
			if err != nil || result == nil || !result.Matched {
				t.Fatalf("result=%v err=%v, want match", result, err)
			}
			if result.TemplateID != tmpl.Id || result.TemplateName != tmpl.Info.Name || result.Severity != tmpl.Info.Severity {
				t.Fatalf("metadata not populated: %+v", result)
			}
			if result.Request == "" || result.Response == "" {
				t.Fatal("request and response evidence must remain available")
			}
		})
	}
}

func TestLoadFromFSCompatibility(t *testing.T) {
	fsys := fstest.MapFS{
		"templates/test.yaml":  &fstest.MapFile{Data: []byte(structuredTemplate)},
		"templates/ignore.txt": &fstest.MapFile{Data: []byte("ignored")},
	}
	templates, err := LoadFromFS(fsys, "templates")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(templates) != 1 || !templates[0].compiled {
		t.Fatalf("templates=%v, want one compiled template", templates)
	}
}
