package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

func runInlineWizard(stdin io.Reader, stdout io.Writer, configPath string, cfg *cliConfig, namedProfile bool, language string) error {
	reader := bufio.NewReader(stdin)
	if _, err := fmt.Fprintf(stdout, "%s [%s]: ", cliTranslate(language, "wizard_server_url"), cfg.Server.Primary); err != nil {
		return fmt.Errorf("write server URL prompt: %w", err)
	}
	server, err := readWizardLine(reader)
	if err != nil {
		return err
	}
	if server == "" {
		server = strings.TrimSpace(cfg.Server.Primary)
	}
	if err := validateServerURL(server, language); err != nil {
		return fmt.Errorf("server URL: %w", err)
	}
	server = strings.TrimRight(server, "/")
	if _, err := fmt.Fprintf(stdout, "%s: ", cliTranslate(language, "wizard_api_token_optional")); err != nil {
		return fmt.Errorf("write API token prompt: %w", err)
	}
	token, err := readWizardSecret(stdin, reader, stdout)
	if err != nil {
		return fmt.Errorf("read API token: %w", err)
	}
	if _, err := fmt.Fprintf(stdout, "%s [Y/n]: ", cliTranslate(language, "wizard_save_configuration")); err != nil {
		return fmt.Errorf("write save preference prompt: %w", err)
	}
	save, err := readWizardConfirmation(reader, true)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "%s [y/N]: ", cliTranslate(language, "wizard_set_default_server")); err != nil {
		return fmt.Errorf("write default-server prompt: %w", err)
	}
	setDefault, err := readWizardConfirmation(reader, false)
	if err != nil {
		return err
	}
	if err := testWizardConnection(server, token, cfg, language); err != nil {
		return fmt.Errorf("%s: %w", cliTranslate(language, "wizard_connection_failed"), err)
	}
	if _, err := fmt.Fprintln(stdout, cliTranslate(language, "wizard_connection_successful")); err != nil {
		return fmt.Errorf("write connection result: %w", err)
	}
	return applyWizardSettings(configPath, cfg, server, token, save, setDefault, namedProfile)
}

func readWizardLine(reader *bufio.Reader) (string, error) {
	value, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(value), nil
}

func readWizardSecret(stdin io.Reader, reader *bufio.Reader, stdout io.Writer) (string, error) {
	file, ok := stdin.(*os.File)
	if ok && term.IsTerminal(int(file.Fd())) {
		value, err := term.ReadPassword(int(file.Fd()))
		if _, writeErr := fmt.Fprintln(stdout); writeErr != nil {
			return "", writeErr
		}
		return strings.TrimSpace(string(value)), err
	}
	return readWizardLine(reader)
}

func readWizardConfirmation(reader *bufio.Reader, defaultYes bool) (bool, error) {
	for {
		value, err := readWizardLine(reader)
		if err != nil {
			return false, err
		}
		switch strings.ToLower(value) {
		case "":
			return defaultYes, nil
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		default:
			return false, errors.New("answer with y or n")
		}
	}
}
