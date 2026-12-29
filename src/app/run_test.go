package app

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestExitCodePreservesExplicitAndOrdinaryFailures(t *testing.T) {
	if ExitCode(nil) != 0 || ExitCode(errors.New("startup failed")) != 1 {
		t.Fatal("successful and ordinary errors returned incorrect process exit codes")
	}
	withoutMessage := &exitError{code: 7}
	if ExitCode(withoutMessage) != 7 || withoutMessage.Error() != "process exited with status 7" || withoutMessage.Unwrap() != nil {
		t.Fatalf("unmessaged exit error = %q, code %d, unwrap %v", withoutMessage.Error(), ExitCode(withoutMessage), withoutMessage.Unwrap())
	}
	underlying := errors.New("listener failed")
	withMessage := &exitError{code: 9, err: underlying}
	if ExitCode(withMessage) != 9 || withMessage.Error() != underlying.Error() || !errors.Is(withMessage, underlying) {
		t.Fatalf("messaged exit error = %q, code %d", withMessage.Error(), ExitCode(withMessage))
	}
}

func TestRunReturnsForHelpVersionAndCommandHelp(t *testing.T) {
	previousVersion, previousCommitID, previousBuildEpoch := Version, CommitID, BuildEpoch
	previousBuildDate, previousOfficialSite, previousBinaryName := BuildDate, OfficialSite, binaryName
	previousOptions, previousArgs := serverOptions, commandArgs
	previousMaintenanceArgs, previousPassword := maintenanceArgs, maintenancePassword
	previousIncludeSSL, previousIncludeData := maintenanceIncludeSSL, maintenanceIncludeData
	previousConfig := runtimeConfig
	previousStdout := os.Stdout
	t.Cleanup(func() {
		Version, CommitID, BuildEpoch = previousVersion, previousCommitID, previousBuildEpoch
		BuildDate, OfficialSite, binaryName = previousBuildDate, previousOfficialSite, previousBinaryName
		serverOptions, commandArgs = previousOptions, previousArgs
		maintenanceArgs, maintenancePassword = previousMaintenanceArgs, previousPassword
		maintenanceIncludeSSL, maintenanceIncludeData = previousIncludeSSL, previousIncludeData
		runtimeConfig = previousConfig
		os.Stdout = previousStdout
	})
	for _, test := range []struct {
		name    string
		options config.CLIOptions
	}{
		{name: "general help", options: config.CLIOptions{Help: true}},
		{name: "version", options: config.CLIOptions{Version: true}},
		{name: "shell command help", options: config.CLIOptions{Args: []string{"--shell", "--help"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			os.Stdout = writer
			started := false
			err = run(context.Background(), config.ServerConfig{CLI: test.options}, func(context.Context, config.ServerConfig) error {
				started = true
				return errors.New("runtime should not start for help or version")
			})
			closeErr := writer.Close()
			os.Stdout = previousStdout
			if err != nil || closeErr != nil || started {
				t.Fatalf("run() = %v, close = %v, runtime started = %v", err, closeErr, started)
			}
			if _, err := io.Copy(io.Discard, reader); err != nil {
				t.Fatalf("read captured command output: %v", err)
			}
			if err := reader.Close(); err != nil {
				t.Fatalf("close captured command output: %v", err)
			}
		})
	}
}

func TestRunServesRequestAndStopsAfterContextCancellation(t *testing.T) {
	previousVersion, previousCommitID, previousBuildEpoch := Version, CommitID, BuildEpoch
	previousBuildDate, previousOfficialSite, previousBinaryName := BuildDate, OfficialSite, binaryName
	previousOptions, previousArgs := serverOptions, commandArgs
	previousMaintenanceArgs, previousPassword := maintenanceArgs, maintenancePassword
	previousIncludeSSL, previousIncludeData := maintenanceIncludeSSL, maintenanceIncludeData
	previousConfig := runtimeConfig
	t.Cleanup(func() {
		Version, CommitID, BuildEpoch = previousVersion, previousCommitID, previousBuildEpoch
		BuildDate, OfficialSite, binaryName = previousBuildDate, previousOfficialSite, previousBinaryName
		serverOptions, commandArgs = previousOptions, previousArgs
		maintenanceArgs, maintenancePassword = previousMaintenanceArgs, previousPassword
		maintenanceIncludeSSL, maintenanceIncludeData = previousIncludeSSL, previousIncludeData
		runtimeConfig = previousConfig
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)

	done := make(chan error, 1)
	go func() {
		done <- run(ctx, config.ServerConfig{}, func(ctx context.Context, _ config.ServerConfig) error {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return err
			}
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, "ready")
			})}
			go func() {
				_ = server.Serve(listener)
			}()
			ready <- listener.Addr().String()
			<-ctx.Done()
			shutdownCtx, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			return server.Shutdown(shutdownCtx)
		})
	}()

	address := <-ready
	response, err := http.Get("http://" + address)
	if err != nil {
		t.Fatalf("request ready server: %v", err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read server response: %v", err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "ready" {
		t.Fatalf("server response = %d %q", response.StatusCode, body)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run after cancellation: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("run did not stop after context cancellation")
	}
}
