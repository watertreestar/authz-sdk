// A local-only SaaS collaboration example. See service.go for authorization.
package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"
)

//go:embed index.html
var page string

func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func decode(w http.ResponseWriter, r *http.Request, v any) error {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("请求内容无效")
	}
	return nil
}
func handler(s *workspace) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(page))
	})
	// Authentication only: the service must authorize every use case, even when
	// called without HTTP. Profile switching is a deliberate local demo feature.
	api := func(pattern string, fn func(http.ResponseWriter, *http.Request, string)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			u, p, ok := r.BasicAuth()
			if !ok || !knownUser(u) || p != u+"-demo" {
				respond(w, 401, map[string]string{"error": "请先选择演示身份"})
				return
			}
			fn(w, r, u)
		})
	}
	result := func(w http.ResponseWriter, v any, err error) {
		if err != nil {
			status := 403
			var bad *inputError
			if errors.As(err, &bad) {
				status = 400
			}
			respond(w, status, map[string]string{"error": err.Error()})
			return
		}
		respond(w, 200, v)
	}
	api("GET /api/workspace", func(w http.ResponseWriter, r *http.Request, u string) {
		v, err := s.view(r.Context(), u)
		result(w, v, err)
	})
	api("POST /api/documents/{id}/move", func(w http.ResponseWriter, r *http.Request, u string) {
		var b struct {
			Folder string `json:"folder"`
		}
		if err := decode(w, r, &b); err != nil {
			respond(w, 400, map[string]string{"error": "请选择有效的目标文件夹"})
			return
		}
		err := s.move(r.Context(), u, r.PathValue("id"), b.Folder)
		result(w, map[string]string{"message": "文档已移动，访问权限已按新位置重新计算"}, err)
	})
	api("PUT /api/documents/{id}/access", func(w http.ResponseWriter, r *http.Request, u string) {
		var b accessChange
		if err := decode(w, r, &b); err != nil {
			respond(w, 400, map[string]string{"error": "访问设置格式不正确"})
			return
		}
		err := s.access(r.Context(), u, r.PathValue("id"), b)
		result(w, map[string]string{"message": "访问权限已更新"}, err)
	})
	api("PUT /api/projects/{id}/members", func(w http.ResponseWriter, r *http.Request, u string) {
		var b memberChange
		if err := decode(w, r, &b); err != nil {
			respond(w, 400, map[string]string{"error": "成员设置格式不正确"})
			return
		}
		err := s.member(r.Context(), u, r.PathValue("id"), b)
		result(w, map[string]string{"message": "项目成员已更新"}, err)
	})
	api("GET /api/settings", func(w http.ResponseWriter, r *http.Request, u string) {
		v, err := s.settings(r.Context(), u)
		result(w, v, err)
	})
	saveRole := func(w http.ResponseWriter, r *http.Request, u string) {
		var b workspaceRole
		if err := decode(w, r, &b); err != nil {
			respond(w, 400, map[string]string{"error": "角色配置格式不正确"})
			return
		}
		v, err := s.saveRole(r.Context(), u, r.PathValue("id"), b)
		result(w, v, err)
	}
	api("POST /api/settings/roles", saveRole)
	api("PUT /api/settings/roles/{id}", saveRole)
	api("PUT /api/settings/assignments", func(w http.ResponseWriter, r *http.Request, u string) {
		var b memberChange
		if err := decode(w, r, &b); err != nil {
			respond(w, 400, map[string]string{"error": "成员配置格式不正确"})
			return
		}
		err := s.assignWorkspaceRole(r.Context(), u, b.User, b.Role)
		result(w, map[string]string{"message": "成员角色已更新"}, err)
	})
	return mux
}
func main() {
	port := flag.Int("port", 8090, "loopback HTTP port")
	flag.Parse()
	s, err := newWorkspace()
	if err != nil {
		log.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	log.Printf("团队空间：http://%s", addr)
	log.Fatal((&http.Server{Addr: addr, Handler: handler(s), ReadHeaderTimeout: 5 * time.Second}).ListenAndServe())
}
