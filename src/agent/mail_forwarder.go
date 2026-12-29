package agent

import (
	"context"
	"errors"
	"math/rand"
	"time"
)

const (
	agentMailForwardBatch = 100
)

func (r *Runtime) forwardSpooledMail(ctx context.Context) error {
	if r.State == nil {
		return errors.New("agent mail forwarding is unavailable")
	}
	items, err := r.State.PendingMail(agentMailForwardBatch, time.Now().UTC())
	if err != nil {
		return err
	}
	if len(items) == 0 {
		return nil
	}
	policy, err := r.State.BackupConfig()
	if err != nil {
		return errors.New("agent SMTP forwarding policy is unavailable")
	}
	secrets := LocalSecrets{}
	if policy.RelayMode == "smtp_auth" {
		secrets, err = LoadLocalSecrets(r.ConfigDir)
		if err != nil {
			return err
		}
	}
	forwardFailed := false
	for _, item := range items {
		if err := forwardSpooledMailSMTP(ctx, r.Config.Server.Timeout, policy, secrets, item); err != nil {
			forwardFailed = true
			if err := r.State.DeferMail(item.ID, time.Now().UTC().Add(agentMailRetryDelay(r.Config.Mail, item.Attempts))); err != nil {
				return err
			}
			continue
		}
		if err := r.State.AcknowledgeMail(item.ID); err != nil {
			return err
		}
	}
	if forwardFailed {
		r.lastErrors = append(r.lastErrors, "agent_mail_handoff_deferred")
		if len(r.lastErrors) > 16 {
			r.lastErrors = r.lastErrors[len(r.lastErrors)-16:]
		}
		if r.Logger != nil {
			r.Logger.Warn("agent mail handoff deferred", "event", "agent.mail_handoff_deferred")
		}
	}
	return nil
}

func agentMailRetryDelay(config MailConfig, attempts int) time.Duration {
	delay, err := time.ParseDuration(config.RetryInterval)
	if err != nil || delay < 30*time.Minute {
		delay = 30 * time.Minute
	}
	maximum, err := time.ParseDuration(config.RetryMaxInterval)
	if err != nil || maximum < delay {
		maximum = delay
	}
	if maximum > 30*24*time.Hour {
		maximum = 30 * 24 * time.Hour
	}
	for attempt := 0; attempt < attempts && delay < maximum; attempt++ {
		if delay > maximum/2 {
			delay = maximum
			break
		}
		delay *= 2
	}
	if delay > maximum {
		delay = maximum
	}
	if config.RetryJitterPercent > 0 && config.RetryJitterPercent <= 50 {
		jitterLimit := int64(delay) * int64(config.RetryJitterPercent) / 100
		if jitterLimit > 0 {
			delay += time.Duration(rand.Int63n(jitterLimit + 1))
		}
	}
	if delay > maximum {
		return maximum
	}
	return delay
}
