package server

import (
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
)

func TestPrivacyRequestCardsExposeCleanupFailureWithoutAccountIdentity(t *testing.T) {
	cards := privacyRequestCards([]database.PrivacyRequest{{
		ID: "request-opaque", SubjectID: "subject-opaque", Kind: "delete", State: "processing",
		ErrorCode: "cleanup_failed", CreatedAt: 100, UpdatedAt: 200,
	}})
	if len(cards) != 1 || cards[0].Title != "Data request request-opaque" {
		t.Fatalf("privacy request cards = %+v", cards)
	}
	values := make(map[string]string, len(cards[0].Fields))
	for _, field := range cards[0].Fields {
		values[field.Label] = field.Value
	}
	if values["Error code"] != "cleanup_failed" || values["Subject reference"] != "subject-opaque" {
		t.Fatalf("request failure details are missing: %#v", values)
	}
	if _, found := values["Email"]; found {
		t.Fatal("privacy request cards exposed an account identity")
	}
}

func TestPrivacyFormSettingsValidatesAndAppliesAllFields(t *testing.T) {
	request := httptest.NewRequest("POST", "/", nil)
	request.Form = url.Values{
		"data.sold": {"true"}, "data.stored_on_server": {"false"},
		"consent.show_until_acknowledged": {"true"}, "consent.message": {"Consent"},
		"consent.message_if_sold": {"Sold"}, "consent.policy.text": {"Policy"},
		"consent.policy.url": {"https://example.test/privacy"}, "consent.policy.version": {"v2"},
		"consent.buttons.accept": {"Accept"}, "consent.buttons.decline": {"Decline"},
		"consent.show_preferences": {"true"}, "consent.preferences_text": {"Preferences"},
		"cookies.essential.description": {"Required"}, "cookies.preferences.enabled": {"true"},
		"cookies.preferences.description": {"Preference"}, "cookies.analytics.enabled": {"true"},
		"cookies.analytics.description": {"Analytics"}, "cookies.analytics.description_suffix_not_sold": {"not sold"},
		"cookies.analytics.description_suffix_sold": {"sold"}, "retention.period": {"One year"},
		"retention.export_available": {"true"}, "retention.deletion_available": {"true"},
		"data.sharing":         {`[{"condition":"analytics","when":"consent","data":"metrics"}]`},
		"third_party.services": {`[{"name":"Maps","purpose":"tiles","data_sent":"IP","policy_url":"https://example.test/policy"}]`},
	}
	request.PostForm = request.Form
	settings, message := privacyFormSettings(request, config.PrivacySettings{})
	if message != "" {
		t.Fatalf("valid privacy form rejected: %s", message)
	}
	if !settings.Data.Sold || settings.Data.StoredOnServer || !settings.Consent.ShowUntilAcknowledged || !settings.Consent.ShowPreferences {
		t.Fatalf("privacy booleans were not applied: %#v", settings)
	}
	if !settings.Cookies.Essential.Enabled || !settings.Cookies.Preferences.Enabled || !settings.Cookies.Analytics.Enabled || !settings.Retention.ExportAvailable || !settings.Retention.DeletionAvailable {
		t.Fatalf("cookie or retention settings were not applied: %#v", settings)
	}
	if len(settings.Data.Sharing) != 1 || settings.Consent.Policy.Version != "v2" || len(settings.ThirdParty.Services) != 1 {
		t.Fatalf("privacy structured fields were not decoded: %#v", settings)
	}
	keys := privacyChangedKeys()
	if len(keys) != 2 || keys[0] != "server.privacy" || keys[1] != "server.branding.content.privacy" {
		t.Fatalf("privacy change keys = %#v", keys)
	}
}

func TestPrivacyFormSettingsRejectsInvalidStructuredFields(t *testing.T) {
	request := httptest.NewRequest("POST", "/", nil)
	request.Form = url.Values{"data.sharing": {"{"}, "third_party.services": {"[]"}}
	request.PostForm = request.Form
	if _, message := privacyFormSettings(request, config.PrivacySettings{}); message != "Data sharing must be valid JSON." {
		t.Fatalf("invalid sharing response = %q", message)
	}
	request.Form = url.Values{"data.sharing": {"[]"}, "third_party.services": {"{"}}
	request.PostForm = request.Form
	if _, message := privacyFormSettings(request, config.PrivacySettings{}); message != "Third-party services must be valid JSON." {
		t.Fatalf("invalid service response = %q", message)
	}
}
