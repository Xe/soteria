package soteria

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/lib/challenge"
	"github.com/TecharoHQ/anubis/lib/localization"
	"github.com/TecharoHQ/anubis/web"
)

// Run explicitly after npm ci and playwright install in tests/browser.
func TestBrowserProof(t *testing.T) {
	engine := os.Getenv("SOTERIA_BROWSER")
	if engine == "" {
		t.Skip("set SOTERIA_BROWSER to chromium, firefox or webkit")
	}
	if engine != "chromium" && engine != "firefox" && engine != "webkit" {
		t.Fatal("unknown browser")
	}
	i := &Impl{}
	mux := http.NewServeMux()
	if err := i.Setup(mux); err != nil {
		t.Fatal(err)
	}
	random := sha256.Sum256([]byte(t.Name() + engine))
	c := &challenge.Challenge{ID: "browser-proof", RandomData: hex.EncodeToString(random[:])}
	rule := bot(difficulty)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		body, err := i.Issue(w, r, slog.Default(), &challenge.IssueInput{Rule: rule, Challenge: c})
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		page := web.BaseWithChallengeAndOGTags("Browser proof", body, nil, nil, c, rule.Challenge, nil, localization.GetLocalizer(r))
		if err := page.Render(r.Context(), w); err != nil {
			t.Error(err)
		}
	})
	mux.HandleFunc("GET "+anubis.APIPrefix+"pass-challenge", func(w http.ResponseWriter, r *http.Request) {
		if err := i.Validate(r, slog.Default(), &challenge.ValidateInput{Rule: rule, Challenge: c}); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		fmt.Fprint(w, "verified")
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	cmd := exec.CommandContext(t.Context(), "node", "../../tests/browser/proof.mjs", server.URL, engine)
	output, err := cmd.CombinedOutput()
	t.Log(string(output))
	if err != nil {
		t.Fatal(err)
	}
}
