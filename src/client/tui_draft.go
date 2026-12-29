package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type clientTUIDraft struct {
	Cursor int    `json:"cursor"`
	Input  string `json:"input"`
}

func tuiDraftPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "draft", "cli-tui.json")
}

func loadTUIDraft(configPath string) (clientTUIDraft, error) {
	var draft clientTUIDraft
	data, err := os.ReadFile(tuiDraftPath(configPath))
	if err != nil {
		return draft, err
	}
	if err := json.Unmarshal(data, &draft); err != nil {
		return clientTUIDraft{}, err
	}
	return draft, nil
}

func saveTUIDraft(configPath string, cursor int, input string) (resultErr error) {
	path := tuiDraftPath(configPath)
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(clientTUIDraft{Cursor: cursor, Input: input})
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".cli-tui-draft-*.tmp")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() {
		if err := os.Remove(temporary); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		return err
	}
	return os.Chmod(path, 0600)
}

func removeTUIDraft(configPath string) error {
	err := os.Remove(tuiDraftPath(configPath))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
