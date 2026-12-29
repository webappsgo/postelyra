package backup

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/webappsgo/postelyra/src/database"
)

type applicationSecret struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	UpdatedAt string `json:"updated_at"`
}

func addApplicationSecrets(ctx context.Context, files *[]archiveFile, db *database.DB) error {
	if db == nil {
		return nil
	}
	records, err := db.ReadAppSecrets(ctx)
	if err != nil {
		return err
	}
	secrets := make([]applicationSecret, 0, len(records))
	for _, record := range records {
		secrets = append(secrets, applicationSecret{Name: record.Name, Value: record.Value, UpdatedAt: record.UpdatedAt})
	}
	data, err := json.Marshal(secrets)
	if err != nil {
		return fmt.Errorf("encode application secrets: %w", err)
	}
	*files = append(*files, archiveFile{name: "app_secrets.json", data: data, mode: 0600})
	return nil
}
