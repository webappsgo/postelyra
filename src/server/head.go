package server

import (
	"fmt"
	"net/http"

	"github.com/webappsgo/postelyra/src/api"
)

type headResponseWriter struct {
	response http.ResponseWriter
	status   int
	length   int
}

func (w *headResponseWriter) Header() http.Header {
	return w.response.Header()
}

func (w *headResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *headResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.length += len(body)
	return len(body), nil
}

func (w *headResponseWriter) flush() {
	header := w.response.Header()
	header.Del("Set-Cookie")
	if header.Get("Content-Length") == "" && w.status != http.StatusNoContent && w.status != http.StatusNotModified {
		header.Set("Content-Length", fmt.Sprint(w.length))
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.response.WriteHeader(w.status)
}

func headAwareHandler(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			handler.ServeHTTP(w, r)
			return
		}
		request := r.Clone(r.Context())
		request.Method = http.MethodGet
		request = api.WithImplicitHead(request)
		response := &headResponseWriter{response: w}
		handler.ServeHTTP(response, request)
		response.flush()
	})
}
