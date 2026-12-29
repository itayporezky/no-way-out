package driver

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKey(t *testing.T) {
	const missing, odd = "there is no key", "is not a key"
	for name, test := range map[string]struct {
		environment, file string
		mode              os.FileMode
		want, problem     string
	}{
		"from the environment":          {environment: " key-1\n", file: keyName + "=key-2", mode: 0o600, want: "key-1"},
		"from the file":                 {file: "# notes\n\nOTHER=x\n" + keyName + "=key-2\nMORE=y\n", mode: 0o600, want: "key-2"},
		"with export, spaces and marks": {file: "export " + keyName + " = \"key-2\"\r\n", mode: 0o400, want: "key-2"},
		"no file":                       {problem: missing},
		"not in the file":               {file: "X" + keyName + "=key-2\n#" + keyName + "=key-2\n", mode: 0o600, problem: missing},
		"empty in the file":             {file: keyName + "=\n", mode: 0o600, problem: missing},
		"others may read it":            {file: keyName + "=key-2", mode: 0o640, problem: "chmod 600"},
		"two words":                     {file: keyName + "=key-2 key-3", mode: 0o600, problem: odd},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(keyName, test.environment)
			path := filepath.Join(t.TempDir(), ".env")
			if test.file != "" {
				if err := os.WriteFile(path, []byte(test.file), test.mode); err != nil {
					t.Fatal(err)
				}
			}
			key, err := readKey(path)
			if key != test.want || (err == nil) != (test.problem == "") {
				t.Fatalf("got %q, %v", key, err)
			}
			if err != nil && (!strings.Contains(err.Error(), test.problem) || strings.Contains(err.Error(), "key-")) {
				t.Errorf("got the error %q", err)
			}
			if _, there := os.LookupEnv(keyName); there {
				t.Error("every program that we start would inherit the key")
			}
		})
	}
}

const list = `{"data":[
	{"id":"odd/one","pricing":{"prompt":"free of charge"}},
	{"id":"maker/model-1","pricing":{"prompt":"0.000002","completion":"0.00001","input_cache_write":"0.0000025","web_search":"0.01",
		"overrides":[{"min_prompt_tokens":272000,"prompt":"0.000004","completion":"0.000015","input_cache_write":"0.000005"}]}},
	{"id":"maker/night","pricing":{"prompt":"0.000001","completion":"0.000002",
		"overrides":[{"utc_start":100,"utc_end":1500,"prompt":"0.000003","completion":"0.000006"}]}},
	{"id":"maker/router","pricing":{"prompt":"-1","completion":"-1"}}]}`

// Another address than OpenRouter's is a stand-in, and never sees the key.
func TestConnect(t *testing.T) {
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path+" "+r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/models") {
			_, _ = fmt.Fprint(w, list)
			return
		}
		_, _ = fmt.Fprint(w, final("no").body)
	}))
	defer server.Close()
	t.Setenv(keyName, theKey)
	t.Setenv("OPENAI_ORG_ID", "org-1") // must not be used
	t.Setenv("OPENAI_BASE_URL", server.URL+"/api/v1/")
	api, err := Connect("no such file")
	if err != nil || !api.StandIn {
		t.Fatalf("got %+v, %v", api, err)
	}
	if _, there := os.LookupEnv(keyName); there {
		t.Error("with a stand-in, every program that we start would inherit the key")
	}
	w := newWorld(t)
	w.d.API = api
	if w.d.Model, err = api.Model(t.Context(), "maker/model-1"); err != nil {
		t.Fatal(err)
	}
	if end := w.run(); end.Result != NotFound {
		t.Errorf("got %+v", end)
	}
	if got := strings.Join(seen, ","); got != "/api/v1/models ,/api/v1/chat/completions Bearer no-key" {
		t.Errorf("the stand-in saw %s", got)
	}

	for _, base := range []string{"", openRouter, openRouter + "/"} {
		t.Setenv(keyName, theKey)
		t.Setenv("OPENAI_BASE_URL", base)
		if api, err := Connect("no such file"); err != nil || api.StandIn || api.base != openRouter || api.key != theKey {
			t.Errorf("%q: got %+v, %v", base, api, err)
		}
	}
}

func TestModel(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, list) }))
	defer server.Close()
	api := newAPI(server.URL, "", http.DefaultClient)
	for name, problem := range map[string]string{
		"maker/model-2": "no model", "maker/router": "no fixed price", "odd/one": "read the price",
	} {
		if _, err := api.Model(t.Context(), name); err == nil || !strings.Contains(err.Error(), problem) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	for _, test := range []struct {
		name   string
		prompt int64
		want   float64
	}{
		// Every token written to the cache, a full answer, and three times the price
		{"maker/model-1", 100_000, 3 * (100_000*2.5e-6 + mostTokens*10e-6)},
		{"maker/model-1", 272_000, 3 * (272_000*5e-6 + mostTokens*15e-6)},
		{"maker/night", 1000, 3 * (1000*3e-6 + mostTokens*6e-6)}, // at any hour
	} {
		model, err := api.Model(t.Context(), test.name)
		if err != nil {
			t.Fatal(err)
		}
		if got := model.pricing.highest(test.prompt).worst(test.prompt); math.Abs(got-test.want) > 1e-9 {
			t.Errorf("%s with %d tokens: $%f, want $%f", test.name, test.prompt, got, test.want)
		}
	}
}
