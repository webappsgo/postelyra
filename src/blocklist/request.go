package blocklist

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

func RequestDomainTargets(request *http.Request) ([]string, error) {
	var targets []string
	if origin := request.Header.Get("Origin"); origin != "" {
		targets = append(targets, origin)
	} else if referer := request.Header.Get("Referer"); referer != "" {
		targets = append(targets, referer)
	}
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil {
		return targets, nil
	}
	if mediaType != "application/json" && mediaType != "application/x-www-form-urlencoded" && !strings.HasSuffix(mediaType, "+json") {
		return targets, nil
	}
	if request.Body == nil {
		return targets, nil
	}
	const inspectionLimit = 16 << 20
	body, err := io.ReadAll(io.LimitReader(request.Body, inspectionLimit+1))
	if err != nil {
		return nil, err
	}
	if len(body) > inspectionLimit {
		request.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), request.Body))
		return nil, errors.New("request body exceeds blocklist inspection limit")
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	if mediaType == "application/x-www-form-urlencoded" {
		values, parseErr := url.ParseQuery(string(body))
		if parseErr != nil {
			return targets, nil
		}
		for key, entries := range values {
			for _, value := range entries {
				if strings.Contains(strings.ToLower(key), "email") {
					targets = append(targets, value)
				}
				if parsed, parseErr := url.Parse(value); parseErr == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Hostname() != "" {
					targets = append(targets, value)
				}
			}
		}
		return targets, nil
	}
	var value any
	if json.Unmarshal(body, &value) != nil {
		return targets, nil
	}
	collectJSONTargets(&targets, "", value)
	return targets, nil
}

func collectJSONTargets(targets *[]string, key string, value any) {
	switch typed := value.(type) {
	case map[string]any:
		for name, child := range typed {
			collectJSONTargets(targets, name, child)
		}
	case []any:
		for _, child := range typed {
			collectJSONTargets(targets, key, child)
		}
	case string:
		if strings.Contains(strings.ToLower(key), "email") {
			*targets = append(*targets, typed)
		}
		if parsed, err := url.Parse(typed); err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Hostname() != "" {
			*targets = append(*targets, typed)
		}
	}
}
