package securitydata

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

const trivyLayerMediaType = "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"

type trivyMetadata struct {
	Version    int       `json:"Version"`
	NextUpdate time.Time `json:"NextUpdate"`
	UpdatedAt  time.Time `json:"UpdatedAt"`
}

func UpdateTrivy(ctx context.Context, source, directory string, now time.Time) error {
	source = strings.TrimSpace(source)
	if source == "" {
		source = "ghcr.io/aquasecurity/trivy-db:2"
	}
	if metadata, err := readTrivyMetadata(filepath.Join(directory, "metadata.json")); err == nil && metadata.NextUpdate.After(now) {
		if info, statErr := os.Stat(filepath.Join(directory, "trivy.db")); statErr == nil && info.Mode().IsRegular() && info.Size() > 0 {
			return nil
		}
	}
	reference, err := name.ParseReference(source)
	if err != nil {
		return fmt.Errorf("parse Trivy database reference: %w", err)
	}
	image, err := remote.Image(reference, remote.WithContext(ctx))
	if err != nil {
		return fmt.Errorf("pull Trivy database artifact: %w", err)
	}
	layers, err := image.Layers()
	if err != nil {
		return fmt.Errorf("read Trivy artifact manifest: %w", err)
	}
	for _, layer := range layers {
		mediaType, err := layer.MediaType()
		if err != nil {
			return fmt.Errorf("read Trivy database layer media type: %w", err)
		}
		if string(mediaType) != trivyLayerMediaType {
			continue
		}
		reader, err := layer.Uncompressed()
		if err != nil {
			return fmt.Errorf("open Trivy database layer: %w", err)
		}
		db, metadata, extractErr := readTrivyArchive(reader)
		closeErr := reader.Close()
		if extractErr != nil || closeErr != nil {
			return errors.Join(extractErr, closeErr)
		}
		if err := replaceTrivyDirectory(directory, db, metadata, now); err != nil {
			return err
		}
		return nil
	}
	return errors.New("trivy artifact does not contain a supported database layer")
}

func readTrivyArchive(reader io.Reader) ([]byte, []byte, error) {
	archive := tar.NewReader(reader)
	var dbData, metadataData []byte
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("read Trivy database archive: %w", err)
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		var target *[]byte
		switch filepath.Clean(header.Name) {
		case "trivy.db":
			target = &dbData
		case "metadata.json":
			target = &metadataData
		default:
			continue
		}
		if len(*target) != 0 || header.Size <= 0 || header.Size > 1<<30 {
			return nil, nil, errors.New("trivy database archive has a duplicate or invalid file")
		}
		data, err := io.ReadAll(io.LimitReader(archive, header.Size+1))
		if err != nil || int64(len(data)) != header.Size {
			return nil, nil, errors.New("trivy database archive contains a short file")
		}
		*target = data
	}
	if len(dbData) == 0 || len(metadataData) == 0 {
		return nil, nil, errors.New("trivy database archive is missing trivy.db or metadata.json")
	}
	metadata, err := decodeTrivyMetadata(metadataData)
	if err != nil || metadata.NextUpdate.IsZero() {
		return nil, nil, errors.New("trivy database metadata is invalid")
	}
	return dbData, metadataData, nil
}

func decodeTrivyMetadata(data []byte) (trivyMetadata, error) {
	var metadata trivyMetadata
	err := json.Unmarshal(data, &metadata)
	return metadata, err
}

func readTrivyMetadata(path string) (trivyMetadata, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return trivyMetadata{}, err
	}
	metadata, err := decodeTrivyMetadata(data)
	if err != nil || metadata.NextUpdate.IsZero() {
		return trivyMetadata{}, errors.New("trivy database metadata is invalid")
	}
	return metadata, nil
}

func replaceTrivyDirectory(directory string, db, metadata []byte, updated time.Time) error {
	parent := filepath.Dir(directory)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return fmt.Errorf("create Trivy data parent: %w", err)
	}
	staged, err := os.MkdirTemp(parent, ".trivy-stage-")
	if err != nil {
		return fmt.Errorf("create staged Trivy directory: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(staged)
		}
	}()
	if err := os.Chmod(staged, 0700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(staged, "trivy.db"), db, 0600); err != nil {
		return fmt.Errorf("write staged Trivy database: %w", err)
	}
	parsed, err := decodeTrivyMetadata(metadata)
	if err != nil || parsed.NextUpdate.IsZero() {
		return errors.New("trivy database metadata is invalid")
	}
	if err := os.WriteFile(filepath.Join(staged, "metadata.json"), metadata, 0600); err != nil {
		return fmt.Errorf("write staged Trivy metadata: %w", err)
	}
	if err := os.WriteFile(filepath.Join(staged, ".last_updated"), []byte(updated.UTC().Format(time.RFC3339)+"\n"), 0600); err != nil {
		return fmt.Errorf("write staged Trivy freshness marker: %w", err)
	}
	backup := staged + ".old"
	if err := os.Rename(directory, backup); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stage previous Trivy database: %w", err)
	}
	if err := os.Rename(staged, directory); err != nil {
		if _, statErr := os.Stat(backup); statErr == nil {
			if restoreErr := os.Rename(backup, directory); restoreErr != nil {
				return errors.Join(fmt.Errorf("install staged Trivy database: %w", err), fmt.Errorf("restore previous Trivy database: %w", restoreErr))
			}
		}
		return fmt.Errorf("install staged Trivy database: %w", err)
	}
	committed = true
	if _, err := os.Stat(backup); err == nil {
		if err := os.RemoveAll(backup); err != nil {
			return fmt.Errorf("remove replaced Trivy database: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check replaced Trivy database: %w", err)
	}
	return nil
}
