package mailrelay

import (
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
)

func TestForwardRemovesTrackersAndPreservesAttachments(t *testing.T) {
	boundary := "outer-boundary"
	message := "From: sender@example.net\r\nTo: p123@relay.example.test\r\nBcc: hidden@example.net\r\n" +
		"Content-Type: multipart/mixed; boundary=\"" + boundary + "\"\r\n\r\n" +
		"--" + boundary + "\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" +
		"<html><body><img src=\"https://track.example/pixel\" width=\"1\" height=\"1\"><img src=\"https://img.example/photo?utm_source=test\" width=\"100\" height=\"80\"></body></html>\r\n" +
		"--" + boundary + "\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"sample.bin\"\r\nContent-Transfer-Encoding: base64\r\n\r\nAQIDBA==\r\n--" + boundary + "--\r\n"
	forwarded, err := Forward([]byte(message), "p123@relay.example.test", "r123@relay.example.test")
	if err != nil {
		t.Fatalf("Forward: %v", err)
	}
	parsed, err := mail.ReadMessage(strings.NewReader(string(forwarded)))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Header.Get("To") != "p123@relay.example.test" || parsed.Header.Get("Reply-To") != "r123@relay.example.test" || parsed.Header.Get("Bcc") != "" {
		t.Fatalf("forwarded headers: %#v", parsed.Header)
	}
	mediaType, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/mixed" {
		t.Fatalf("forwarded MIME type = %q, %v", mediaType, err)
	}
	reader := multipart.NewReader(parsed.Body, params["boundary"])
	var htmlBody string
	var attachment []byte
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(part)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(part.Header.Get("Content-Type"), "text/html") {
			htmlBody = string(data)
		}
		if part.FileName() == "sample.bin" {
			attachment = data
		}
	}
	if strings.Contains(htmlBody, "track.example") || !strings.Contains(htmlBody, "https://img.example/photo") || strings.Contains(htmlBody, "utm_source") {
		t.Fatalf("sanitized HTML = %s", htmlBody)
	}
	if string(attachment) != "AQIDBA==" {
		t.Fatalf("attachment was not preserved: %q", attachment)
	}
}

func TestForwardRemovesRemoteImagesWithExplicitZeroDimensions(t *testing.T) {
	message := []byte("From: sender@example.net\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" +
		`<img src="https://track.example/zero" width="0" height="0"><img src="https://track.example/zero-width" width="0" height="40"><img src="https://images.example/photo">`)
	forwarded, err := Forward(message, "p123@relay.example.test", "")
	if err != nil {
		t.Fatalf("Forward: %v", err)
	}
	parsed, err := mail.ReadMessage(strings.NewReader(string(forwarded)))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(parsed.Body)
	if err != nil {
		t.Fatal(err)
	}
	content := string(body)
	if strings.Contains(content, "track.example/zero") || strings.Contains(content, "track.example/zero-width") {
		t.Fatalf("zero-sized remote tracking images remain: %s", content)
	}
	if !strings.Contains(content, "https://images.example/photo") {
		t.Fatalf("remote image without tracking dimensions was removed: %s", content)
	}
}

func TestReplyRewritesVisibleAddressesAndDoesNotChangeBody(t *testing.T) {
	reply, err := Reply([]byte("From: owner@mail.example\r\nTo: r123@relay.example.test\r\nReply-To: attacker@example.net\r\n\r\nHello\r\n"), "p123@relay.example.test", "original@example.net")
	if err != nil {
		t.Fatalf("Reply: %v", err)
	}
	parsed, err := mail.ReadMessage(strings.NewReader(string(reply)))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(parsed.Body)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Header.Get("From") != "p123@relay.example.test" || parsed.Header.Get("To") != "original@example.net" || parsed.Header.Get("Reply-To") != "" || string(body) != "Hello\r\n" {
		t.Fatalf("rewritten reply headers/body = %#v / %q", parsed.Header, body)
	}
}
