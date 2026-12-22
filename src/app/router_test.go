package app

import (
	"cloud/src/handlers"
	"cloud/src/services"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"
)

func newTestRouter(t *testing.T, mode string) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	h := handlers.NewHandler(nil, services.NewAuthService(nil), nil, nil, nil, handlers.Settings{Mode: mode})
	r, err := NewRouter(h, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func routes(r *gin.Engine) []string {
	var got []string
	for _, route := range r.Routes() {
		got = append(got, route.Method+" "+route.Path)
	}
	return got
}

var publicRoutes = map[string][]string{
	handlers.ModeCloud: {
		"GET /health", "POST /feedback", "POST /users/login/params", "POST /users/login",
		"POST /users/register", "POST /users/register/start",
		"POST /users/recover/start", "POST /users/recover/finish",
		"POST /users/erase/request", "POST /users/erase/confirm",
	},
	handlers.ModeSelfHosted: {
		"GET /health", "POST /feedback", "POST /users/login/params", "POST /users/login",
		"POST /pair/hello", "POST /pair/finish",
	},
}

func TestRouterProtectsEveryOtherRoute(t *testing.T) {
	for mode, public := range publicRoutes {
		r := newTestRouter(t, mode)
		served := routes(r)
		for _, route := range public {
			if !slices.Contains(served, route) {
				t.Errorf("%s: public route %s is not served", mode, route)
			}
		}
		for _, route := range served {
			if slices.Contains(public, route) {
				continue
			}
			method, path, _ := strings.Cut(route, " ")
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(method, path, nil))
			if w.Code != http.StatusUnauthorized {
				t.Errorf("%s: %s without token = %d, want 401", mode, route, w.Code)
			}
		}
	}
}

func TestRouterRateLimitsAuthRoutes(t *testing.T) {
	r := newTestRouter(t, handlers.ModeCloud)
	var last int
	for range 11 {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/users/login", nil))
		last = w.Code
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("11th login = %d, want 429", last)
	}
}

func TestOpenAPIMatchesRouter(t *testing.T) {
	raw, err := os.ReadFile("../docs/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths      map[string]map[string]any `yaml:"paths"`
		Components struct {
			PathItems map[string]map[string]any `yaml:"pathItems"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	var documented []string
	for path, item := range spec.Paths {
		if ref, ok := item["$ref"].(string); ok {
			item = spec.Components.PathItems[strings.TrimPrefix(ref, "#/components/pathItems/")]
		}
		for method := range item {
			if method != "parameters" && method != "$ref" {
				documented = append(documented, strings.ToUpper(method)+" "+path)
			}
		}
	}

	param := regexp.MustCompile(`:(\w+)`)
	var served []string
	for _, route := range append(routes(newTestRouter(t, handlers.ModeCloud)), routes(newTestRouter(t, handlers.ModeSelfHosted))...) {
		if p := param.ReplaceAllString(route, "{$1}"); !slices.Contains(served, p) {
			served = append(served, p)
		}
	}
	slices.Sort(documented)
	slices.Sort(served)
	if !slices.Equal(documented, served) {
		t.Errorf("openapi.yaml routes =\n%v\nrouter routes =\n%v", documented, served)
	}
}
