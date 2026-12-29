package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	i2pservice "github.com/webappsgo/postelyra/src/i2p"
)

type i2pRestartRequest struct {
	regenerate bool
	done       chan error
}

type i2pRequestContextKey struct{}

func (s *Server) startI2P(ctx context.Context) {
	var failures int
	restartDelay := 5 * time.Second
	for ctx.Err() == nil {
		settings := s.i2pConfigSnapshot()
		if settings.Enabled == nil || !bool(*settings.Enabled) {
			s.setI2PState("disabled")
			if !s.waitI2PRetry(ctx, 10*time.Minute) {
				return
			}
			continue
		}
		report := func(state, provider string) { s.setI2PStatus(state, provider) }
		service, backend, err := i2pservice.StartWithProviderStatus(ctx, settings, s.applicationPaths, report)
		if err != nil {
			if errors.Is(err, i2pservice.ErrDisabled) {
				s.setI2PState("disabled")
			} else if errors.Is(err, i2pservice.ErrNoProvider) {
				s.setI2PState("no_provider")
				log.Printf("[WARN] I2P is enabled but no provider is available")
			} else if errors.Is(err, i2pservice.ErrStartupTimeout) && failures < 3 {
				delay := time.Duration(30<<failures) * time.Second
				failures++
				log.Printf("[WARN] I2P SAM startup timed out; retrying in %s", delay)
				if !s.waitI2PRetry(ctx, delay) {
					return
				}
				continue
			} else if errors.Is(err, i2pservice.ErrStartupTimeout) {
				s.setI2PState("error")
				log.Printf("[WARN] I2P SAM startup retries exhausted; scheduled health retry will retry in 10 minutes")
				if !s.waitI2PRetry(ctx, 10*time.Minute) {
					return
				}
				failures = 0
				continue
			} else if errors.Is(err, i2pservice.ErrDuplicatedDestination) {
				s.setI2PState("error")
				log.Printf("[WARN] I2P destination already has an active session; retrying in 60 seconds")
				if !s.waitI2PRetry(ctx, 60*time.Second) {
					return
				}
				continue
			} else if !errors.Is(err, i2pservice.ErrNoProvider) {
				s.setI2PState("error")
				log.Printf("[WARN] I2P eepsite is unavailable: %v", err)
				if !s.waitI2PRetry(ctx, restartDelay) {
					return
				}
				restartDelay = nextI2PRetryDelay(restartDelay)
				continue
			} else {
				s.setI2PState("no_provider")
				log.Printf("[WARN] I2P is enabled but no provider is available")
			}
			if !s.waitI2PRetry(ctx, 10*time.Minute) {
				return
			}
			continue
		}
		failures = 0
		restartDelay = 5 * time.Second
		backendServer := &http.Server{
			Addr: backend.Addr().String(), Handler: s.i2PBackendHandler(),
			ReadTimeout: configuredLimitDuration(s.cfg.Server.Limits.ReadTimeout, 30*time.Second), WriteTimeout: configuredLimitDuration(s.cfg.Server.Limits.WriteTimeout, 30*time.Second),
			IdleTimeout: configuredLimitDuration(s.cfg.Server.Limits.IdleTimeout, 120*time.Second), ReadHeaderTimeout: 10 * time.Second,
		}
		s.i2pMu.Lock()
		s.i2pService, s.i2pHTTPServer, s.i2pState = service, backendServer, "running"
		s.i2pMu.Unlock()
		log.Printf("[INFO] I2P eepsite is running (%s)", service.Status().Provider)
		s.logI2PAddressOnce(service.Status().EepsiteAddress)
		serveErrors := make(chan error, 1)
		go func() { serveErrors <- backendServer.Serve(backend) }()
		ticker := time.NewTicker(30 * time.Second)
		consecutiveProbeFailures := 0
		shouldRestart := false
		for !shouldRestart {
			select {
			case <-ctx.Done():
				ticker.Stop()
				_ = stopI2PInstance(backendServer, backend, service)
				s.clearI2PInstance(service, backendServer)
				return
			case request := <-s.i2pRestart:
				ticker.Stop()
				if err := stopI2PInstance(backendServer, backend, service); err != nil {
					log.Printf("[WARN] I2P shutdown before restart failed: %v", err)
				}
				s.clearI2PInstance(service, backendServer)
				if request.regenerate {
					siteDirectory := filepath.Join(s.applicationPaths.Data, "i2p", "site")
					if err := os.RemoveAll(siteDirectory); err != nil {
						log.Printf("[WARN] I2P address regeneration could not remove identity: %v", err)
						s.setI2PState("error")
						completeI2PRestart(request, fmt.Errorf("remove I2P identity: %w", err))
						shouldRestart = true
						continue
					}
				}
				completeI2PRestart(request, nil)
				shouldRestart = true
			case serveErr := <-serveErrors:
				ticker.Stop()
				if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
					log.Printf("[WARN] I2P backend listener failed: %v", serveErr)
				}
				_ = stopI2PInstance(backendServer, backend, service)
				s.clearI2PInstance(service, backendServer)
				s.setI2PState("error")
				shouldRestart = true
			case <-ticker.C:
				if err := service.Check(); err != nil {
					if errors.Is(err, i2pservice.ErrSessionLost) || errors.Is(err, i2pservice.ErrProviderExited) {
						log.Printf("[WARN] I2P session or provider was lost; restarting: %v", err)
						ticker.Stop()
						_ = stopI2PInstance(backendServer, backend, service)
						s.clearI2PInstance(service, backendServer)
						s.setI2PState("error")
						shouldRestart = true
						continue
					}
					consecutiveProbeFailures++
					log.Printf("[WARN] I2P provider health check failed (%d/3)", consecutiveProbeFailures)
					if consecutiveProbeFailures >= 3 {
						ticker.Stop()
						_ = stopI2PInstance(backendServer, backend, service)
						s.clearI2PInstance(service, backendServer)
						s.setI2PState("error")
						shouldRestart = true
					}
				} else {
					consecutiveProbeFailures = 0
				}
			}
		}
		if !s.waitI2PRetry(ctx, restartDelay) {
			return
		}
		restartDelay = nextI2PRetryDelay(restartDelay)
	}
}

func nextI2PRetryDelay(current time.Duration) time.Duration {
	if current >= 150*time.Second {
		return 300 * time.Second
	}
	return current * 2
}

func (s *Server) i2PBackendHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for key := range r.Header {
			if strings.HasPrefix(strings.ToLower(key), "x-i2p-") {
				r.Header.Del(key)
			}
		}
		ctx := context.WithValue(r.Context(), i2pRequestContextKey{}, true)
		s.router.ServeHTTP(w, r.WithContext(ctx))
	})
}

func stopI2PInstance(server *http.Server, backend net.Listener, service *i2pservice.Service) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var err error
	if server != nil {
		err = errors.Join(err, server.Shutdown(ctx))
	} else if backend != nil {
		err = errors.Join(err, backend.Close())
	}
	if service != nil {
		err = errors.Join(err, service.Close())
	}
	return err
}

func (s *Server) clearI2PInstance(service *i2pservice.Service, server *http.Server) {
	s.i2pMu.Lock()
	if s.i2pService == service && s.i2pHTTPServer == server {
		s.i2pService, s.i2pHTTPServer = nil, nil
	}
	s.i2pMu.Unlock()
}

func (s *Server) waitI2PRetry(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	case request := <-s.i2pRestart:
		var err error
		if request.regenerate && s.applicationPaths != nil {
			if removeErr := os.RemoveAll(filepath.Join(s.applicationPaths.Data, "i2p", "site")); removeErr != nil {
				err = fmt.Errorf("remove I2P identity: %w", removeErr)
				log.Printf("[WARN] I2P address regeneration failed: %v", err)
			}
		}
		completeI2PRestart(request, err)
		return true
	}
}

func (s *Server) requestI2PRestart(regenerate bool) error {
	_, err := s.queueI2PRestart(regenerate)
	return err
}

func (s *Server) queueI2PRestart(regenerate bool) (<-chan error, error) {
	done := make(chan error, 1)
	select {
	case s.i2pRestart <- i2pRestartRequest{regenerate: regenerate, done: done}:
		return done, nil
	default:
		return nil, fmt.Errorf("an I2P restart is already pending")
	}
}

func awaitI2PRestart(ctx context.Context, done <-chan error) error {
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func completeI2PRestart(request i2pRestartRequest, err error) {
	if request.done == nil {
		return
	}
	select {
	case request.done <- err:
	default:
	}
	close(request.done)
}

func (s *Server) i2pServiceSnapshot() (*i2pservice.Service, string) {
	s.i2pMu.RLock()
	defer s.i2pMu.RUnlock()
	return s.i2pService, s.i2pState
}

func (s *Server) setI2PState(state string) {
	provider := ""
	if state == "disabled" || state == "no_provider" || state == "starting" {
		provider = "none"
	}
	s.setI2PStatus(state, provider)
}

func (s *Server) setI2PStatus(state, provider string) {
	s.i2pMu.Lock()
	s.i2pState = state
	if provider != "" {
		s.i2pProvider = provider
	}
	s.i2pMu.Unlock()
}

func (s *Server) i2pProviderSnapshot() string {
	s.i2pMu.RLock()
	defer s.i2pMu.RUnlock()
	if s.i2pService != nil {
		return s.i2pService.Status().Provider
	}
	if s.i2pProvider == "" {
		return "none"
	}
	return s.i2pProvider
}

func (s *Server) i2pConfigSnapshot() config.I2PConfig {
	s.i2pMu.RLock()
	defer s.i2pMu.RUnlock()
	return s.cfg.Server.I2P
}

func (s *Server) syncI2PHealthTask() {
	if s.scheduler == nil {
		return
	}
	settings := s.i2pConfigSnapshot()
	if settings.Enabled == nil || !bool(*settings.Enabled) {
		s.scheduler.UnregisterTask("i2p_health")
		return
	}
	s.scheduler.RegisterTask("i2p_health", "I2P Provider Health", "*/10 * * * *", func(ctx context.Context) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if current := s.i2pConfigSnapshot(); current.Enabled == nil || !bool(*current.Enabled) {
			return nil
		}
		service, state := s.i2pServiceSnapshot()
		if service == nil {
			if err := s.requestI2PRestart(false); err != nil {
				return err
			}
			return fmt.Errorf("I2P provider is %s", state)
		}
		if err := service.Check(); err != nil {
			if queueErr := s.requestI2PRestart(false); queueErr != nil {
				return errors.Join(err, queueErr)
			}
			return err
		}
		return nil
	}, true)
}
