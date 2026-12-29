package main

import (
	"os"
	"testing"

	"github.com/webappsgo/postelyra/src/app"
)

func TestMainLoadsConfigAndPassesBuildMetadata(t *testing.T) {
	originalArgs := os.Args
	originalVersion := Version
	originalCommitID := CommitID
	originalBuildEpoch := BuildEpoch
	originalOfficialSite := OfficialSite
	originalAppVersion := app.Version
	originalAppCommitID := app.CommitID
	originalAppBuildEpoch := app.BuildEpoch
	originalAppOfficialSite := app.OfficialSite
	originalAppBuildDate := app.BuildDate
	t.Cleanup(func() {
		os.Args = originalArgs
		Version = originalVersion
		CommitID = originalCommitID
		BuildEpoch = originalBuildEpoch
		OfficialSite = originalOfficialSite
		app.Version = originalAppVersion
		app.CommitID = originalAppCommitID
		app.BuildEpoch = originalAppBuildEpoch
		app.OfficialSite = originalAppOfficialSite
		app.BuildDate = originalAppBuildDate
	})

	os.Args = []string{"postelyra", "--version"}
	Version = "1.2.3"
	CommitID = "abc1234"
	BuildEpoch = "1800000000"
	OfficialSite = "https://example.invalid"

	main()

	if app.Version != Version || app.CommitID != CommitID || app.BuildEpoch != BuildEpoch || app.OfficialSite != OfficialSite {
		t.Fatalf("app build metadata = (%q, %q, %q, %q), want (%q, %q, %q, %q)",
			app.Version, app.CommitID, app.BuildEpoch, app.OfficialSite,
			Version, CommitID, BuildEpoch, OfficialSite)
	}
	if app.BuildDate != "2027-01-15T08:00:00Z" {
		t.Fatalf("app.BuildDate = %q, want %q", app.BuildDate, "2027-01-15T08:00:00Z")
	}
}
