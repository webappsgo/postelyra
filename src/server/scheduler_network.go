package server

import (
	"context"
	"errors"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/logger"
)

func (s *Server) syncTorHealthTask() {
	if s.scheduler == nil {
		return
	}
	torService, _ := s.torServiceSnapshot()
	if torService == nil {
		s.scheduler.UnregisterTask("tor_health")
		return
	}
	s.scheduler.RegisterTask("tor_health", "Tor Provider Health", "*/10 * * * *", func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		current, _ := s.torServiceSnapshot()
		if current == nil {
			return nil
		}
		if err := current.Check(); err != nil {
			settings := s.torConfigSnapshot()
			restartContext, cancel := context.WithTimeout(ctx, torRestartTimeout(settings))
			defer cancel()
			if restartErr := current.Restart(restartContext, settings); restartErr != nil {
				return errors.Join(err, restartErr)
			}
			logger.Warn("unhealthy Tor provider was restarted by the scheduler")
		}
		return nil
	}, true)
}

func torRestartTimeout(settings config.TorConfig) time.Duration {
	seconds := settings.StartupTimeout + settings.BootstrapTimeout
	if seconds <= 0 {
		seconds = 120
	}
	return time.Duration(seconds) * time.Second
}
