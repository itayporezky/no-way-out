package imports

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// A real report of pip 26.3.1, from which we took descriptions and other long texts.
func TestRealReport(t *testing.T) {
	text, err := os.ReadFile("testdata/dirsearch.json")
	if err != nil {
		t.Fatal(err)
	}
	w := &Worker{Sources: Public}
	wheels, err := w.readReport(text, "dirsearch")
	if err != nil || len(wheels) != 27 {
		t.Fatalf("%d files, %v", len(wheels), err)
	}
	var order []string
	for _, wheel := range wheels {
		order = append(order, wheel.Package)
	}
	for _, pair := range [][2]string{
		{"idna", "requests"}, {"requests", "requests-ntlm"}, {"pycparser", "cffi"}, {"cffi", "cryptography"},
		{"cryptography", "pyopenssl"}, {"h11", "httpcore"}, {"httpcore", "httpx"}, {"httpx", "httpx-ntlm"},
		{"httpx-ntlm", "dirsearch"},
	} {
		if slices.Index(order, pair[0]) > slices.Index(order, pair[1]) {
			t.Errorf("%s comes after %s in %v", pair[0], pair[1], order)
		}
	}
	if order[26] != "dirsearch" {
		t.Errorf("%s is last", order[26])
	}
	idna := wheels[slices.Index(order, "idna")]
	if idna.Name != "idna-3.22-py3-none-any.whl" || idna.Version != "3.22" || !strings.HasSuffix(idna.url, "/"+idna.Name) {
		t.Errorf("got %+v", idna)
	}

	_, first, _ := strings.Cut(string(text), `"install":[`)
	first, _, _ = strings.Cut(first, `,{"download_info"`)
	for _, change := range [][2]string{
		{"https://files.pythonhosted.org/", "http://files.pythonhosted.org/"},
		{"https://files.pythonhosted.org/", "https://files.pythonhosted.org.example.org/"},
		{"https://files.pythonhosted.org/", "https://files.pythonhosted.org@example.org/"},
		{`"sha256":"`, `"sha256":"0`}, {`"sha256":"`, `"md5":"`},
		{`"is_yanked":false`, `"is_yanked":true`}, {`"is_direct":false`, `"is_direct":true`},
		{`"name":"idna"`, `"name":"h11"`}, {`"name":"idna"`, `"name":""`}, {`"name":"idna"`, `"name":"../x"`},
		{`"version":"3.22"`, `"version":"3 22"`}, {`idna-3.22-py3-none-any.whl`, `idna-3.22.tar.gz`},
		{`idna-3.22-py3-none-any.whl`, `idna-3.22%2F..%2Fx.whl`}, {`idna-3.22-py3-none-any.whl`, `idna-3.22%22.whl`},
		{`"install":[`, `"install":[` + first + ","},
		{`"name":"dirsearch"`, `"name":"dirsearc"`}, {`"version":"1"`, `"version":"2"`}, {"{", ""},
	} {
		changed := strings.Replace(string(text), change[0], change[1], 1)
		if changed == string(text) {
			t.Errorf("the report has no %s", change[0])
		}
		var why *outcome
		if _, err := w.readReport([]byte(changed), "dirsearch"); !errors.As(err, &why) || why.result != Refused {
			t.Errorf("%s instead of %s gives %v", change[1], change[0], err)
		}
	}
}

func TestInOrder(t *testing.T) {
	item := func(name string, requires ...string) install {
		var i install
		i.Metadata.Name, i.Metadata.Requires = name, requires
		return i
	}
	for name, test := range map[string]struct {
		installs []install
		want     string
	}{
		"plain": {[]install{item("x", "B_b>=1", "c"), item("c"), item("b.b", "c<3; python_version>'3'")}, "c b-b x"},
		// b needs a only for its own tests, so this is no circle
		"extra that nobody asks for": {[]install{item("x", "b", "a"), item("b", `a; extra == "test"`), item("a", "b")}, "b a x"},
		"extra that is needed":       {[]install{item("x", "b[Fast,z]"), item("b", `a; extra == "fast"`), item("a")}, "a b x"},
		"one of two extras":          {[]install{item("x", "b[fast]"), item("b", `a; extra == "slow" or extra == "fast"`), item("a")}, "a b x"},
		"circle":                     {[]install{item("x", "a"), item("a", "b"), item("b", "a", "x")}, "b a x"},
		"broken text":                {[]install{item("x", "", "[", "; extra =="), item("a")}, "a x"},
	} {
		if got := strings.Join(inOrder("x", test.installs), " "); got != test.want {
			t.Errorf("%s: got %s, want %s", name, got, test.want)
		}
	}
}

// A real answer about ascii2text 1.0, idna 3.10 and idna 3.22. idna 3.10 has holes, and only
// the first is malware.
func TestRealOSV(t *testing.T) {
	text, err := os.ReadFile("testdata/osv.json")
	if err != nil {
		t.Fatal(err)
	}
	files := []File{{Package: "ascii2text", Version: "1.0"}, {Package: "idna", Version: "3.10"}, {Package: "idna", Version: "3.22"}}
	for name, test := range map[string]struct{ answer, want string }{
		"real":       {string(text), "refused: ascii2text 1.0 is listed as malware, MAL-2022-7421"},
		"no malware": {strings.Replace(string(text), "MAL-", "GHSA-", 1), ""},
		"more pages": {`{"results":[{"next_page_token":"x"},{},{}]}`, "later: OSV does not answer, trying again"},
		"too short":  {`{"results":[{},{}]}`, "later: OSV does not answer, trying again"},
		"empty":      {`{}`, "later: OSV does not answer, trying again"},
		"no JSON":    {`<html>`, "later: OSV does not answer, trying again"},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(test.answer)) }))
		w := &Worker{Sources: Sources{OSV: server.URL + "/"}}
		err := w.askOSV(t.Context(), files)
		var why *outcome
		if got := errors.As(err, &why); got != (test.want != "") || got && why.reason != test.want {
			t.Errorf("%s: got %v, want %q", name, err, test.want)
		}
		server.Close()
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	reached := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" {
			reached = true
		}
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer server.Close()
	w := &Worker{Sources: Sources{Index: server.URL + "/"}}
	if err := w.lookUp(t.Context(), "a", time.Now()); err == nil || reached {
		t.Errorf("got %v, reached: %v", err, reached)
	}
}
