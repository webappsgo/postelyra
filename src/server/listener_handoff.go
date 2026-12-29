package server

import (
	"errors"
	"log"
	"net"
	"net/http"
	"sync"
	"syscall"
	"time"
)

type listenerHandoff struct {
	listener net.Listener
	accepted chan net.Conn
	stop     chan struct{}
	done     chan struct{}
	once     sync.Once
}

func newListenerHandoff(listener net.Listener) *listenerHandoff {
	handoff := &listenerHandoff{listener: listener, accepted: make(chan net.Conn, 256), stop: make(chan struct{}), done: make(chan struct{})}
	go handoff.acceptLoop()
	return handoff
}

func (h *listenerHandoff) acceptLoop() {
	defer close(h.done)
	for {
		connection, err := h.listener.Accept()
		if err != nil {
			select {
			case <-h.stop:
				return
			default:
			}
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.ECONNABORTED) {
				continue
			}
			if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ENOMEM) {
				timer := time.NewTimer(100 * time.Millisecond)
				select {
				case <-timer.C:
				case <-h.stop:
					if !timer.Stop() {
						<-timer.C
					}
					return
				}
				continue
			}
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				timer := time.NewTimer(100 * time.Millisecond)
				select {
				case <-timer.C:
				case <-h.stop:
					if !timer.Stop() {
						<-timer.C
					}
					return
				}
				continue
			}
			return
		}
		select {
		case h.accepted <- connection:
		case <-h.stop:
			_ = connection.Close()
			return
		}
	}
}

func (h *listenerHandoff) view() net.Listener {
	return &listenerHandoffView{handoff: h, closed: make(chan struct{})}
}

func (h *listenerHandoff) close() error {
	h.once.Do(func() { close(h.stop); _ = h.listener.Close() })
	<-h.done
	for {
		select {
		case connection := <-h.accepted:
			if connection != nil {
				_ = connection.Close()
			}
		default:
			return nil
		}
	}
}

type listenerHandoffView struct {
	handoff *listenerHandoff
	closed  chan struct{}
	once    sync.Once
}

func (v *listenerHandoffView) Accept() (net.Conn, error) {
	select {
	case connection := <-v.handoff.accepted:
		if connection == nil {
			return nil, net.ErrClosed
		}
		return connection, nil
	case <-v.closed:
		return nil, net.ErrClosed
	case <-v.handoff.stop:
		return nil, net.ErrClosed
	case <-v.handoff.done:
		return nil, net.ErrClosed
	}
}

func (v *listenerHandoffView) Close() error {
	v.once.Do(func() { close(v.closed) })
	return nil
}

func (v *listenerHandoffView) Addr() net.Addr { return v.handoff.listener.Addr() }

var _ net.Listener = (*listenerHandoffView)(nil)

func serveHTTPServer(server *http.Server, listener net.Listener, useTLS bool) {
	go func() {
		log.Printf("[INFO] Listening on %s", listener.Addr())
		var err error
		if useTLS {
			err = server.ServeTLS(listener, "", "")
		} else {
			err = server.Serve(listener)
		}
		if err != nil && err != http.ErrServerClosed {
			log.Printf("[ERROR] HTTP server error: %v", err)
		}
	}()
}
