package mailrelay

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/charset"
)

const MaxMessageBytes = 25 << 20

var trackingQueryKeys = map[string]struct{}{
	"fbclid": {}, "gclid": {}, "dclid": {}, "gbraid": {}, "wbraid": {}, "mc_cid": {}, "mc_eid": {},
	"mkt_tok": {}, "_hsenc": {}, "_hsmi": {}, "igshid": {}, "vero_id": {}, "oly_anon_id": {},
	"oly_enc_id": {}, "wickedid": {}, "yclid": {}, "msclkid": {}, "ref": {}, "referrer": {}, "tracking": {},
}

func Forward(raw []byte, aliasAddress, replyAddress string) ([]byte, error) {
	return rewrite(raw, "", aliasAddress, replyAddress, true)
}

func Reply(raw []byte, aliasAddress, originalSender string) ([]byte, error) {
	return rewrite(raw, aliasAddress, originalSender, "", false)
}

func rewrite(raw []byte, from, to, replyTo string, removeTrackers bool) ([]byte, error) {
	if len(raw) == 0 || len(raw) > MaxMessageBytes {
		return nil, fmt.Errorf("mail message size is invalid")
	}
	parsed, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("mail message headers are invalid")
	}
	header := textproto.MIMEHeader(parsed.Header)
	body, err := io.ReadAll(io.LimitReader(parsed.Body, MaxMessageBytes+1))
	if err != nil || len(body) > MaxMessageBytes {
		return nil, fmt.Errorf("mail message body is invalid or too large")
	}
	if removeTrackers {
		body, err = sanitizeEntity(header, body)
		if err != nil {
			return nil, fmt.Errorf("mail message could not be sanitized")
		}
	}
	if from != "" {
		if !validAddress(from) {
			return nil, fmt.Errorf("alias sender address is invalid")
		}
		header.Set("From", from)
	}
	if !validAddress(to) {
		return nil, fmt.Errorf("mail recipient address is invalid")
	}
	header.Set("To", to)
	header.Del("Bcc")
	header.Del("Return-Path")
	header.Del("Delivered-To")
	header.Del("Reply-To")
	if replyTo != "" {
		if !validAddress(replyTo) {
			return nil, fmt.Errorf("alias reply address is invalid")
		}
		header.Set("Reply-To", replyTo)
	}
	var message bytes.Buffer
	keys := make([]string, 0, len(header))
	for key := range header {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		canonicalKey := textproto.CanonicalMIMEHeaderKey(key)
		if canonicalKey == "" {
			return nil, fmt.Errorf("mail message header name is invalid")
		}
		for _, value := range header[key] {
			if strings.ContainsAny(value, "\r\n\x00") {
				return nil, fmt.Errorf("mail message header value is invalid")
			}
			fmt.Fprintf(&message, "%s: %s\r\n", canonicalKey, value)
		}
	}
	message.WriteString("\r\n")
	message.Write(body)
	if message.Len() > MaxMessageBytes {
		return nil, fmt.Errorf("rewritten mail message is too large")
	}
	return message.Bytes(), nil
}

func validAddress(value string) bool {
	if value == "" || strings.ContainsAny(value, "\r\n\x00") {
		return false
	}
	address, err := mail.ParseAddress(value)
	return err == nil && address.Address == value
}

func sanitizeEntity(header textproto.MIMEHeader, body []byte) ([]byte, error) {
	mediaType, params, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err != nil {
		return body, nil
	}
	transferEncoding := strings.ToLower(strings.TrimSpace(header.Get("Content-Transfer-Encoding")))
	if strings.HasPrefix(strings.ToLower(mediaType), "multipart/") {
		if transferEncoding != "" && transferEncoding != "7bit" && transferEncoding != "8bit" && transferEncoding != "binary" {
			return body, nil
		}
		boundary := params["boundary"]
		if boundary == "" {
			return nil, fmt.Errorf("multipart message has no boundary")
		}
		reader := multipart.NewReader(bytes.NewReader(body), boundary)
		var rewritten bytes.Buffer
		writer := multipart.NewWriter(&rewritten)
		if err := writer.SetBoundary(boundary); err != nil {
			return nil, err
		}
		for {
			part, err := reader.NextRawPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, err
			}
			partBody, err := io.ReadAll(io.LimitReader(part, MaxMessageBytes+1))
			_ = part.Close()
			if err != nil || len(partBody) > MaxMessageBytes {
				return nil, fmt.Errorf("MIME part is too large")
			}
			partHeader := cloneHeader(part.Header)
			partBody, err = sanitizeEncodedEntity(partHeader, partBody)
			if err != nil {
				return nil, err
			}
			out, err := writer.CreatePart(partHeader)
			if err != nil {
				return nil, err
			}
			if _, err := out.Write(partBody); err != nil {
				return nil, err
			}
		}
		if err := writer.Close(); err != nil {
			return nil, err
		}
		params["boundary"] = writer.Boundary()
		header.Set("Content-Type", mime.FormatMediaType(mediaType, params))
		return rewritten.Bytes(), nil
	}
	if strings.EqualFold(mediaType, "text/html") {
		decoded, err := decodeTransferEncoding(body, transferEncoding)
		if err != nil {
			return nil, err
		}
		cleaned, err := stripTrackingHTML(decoded, params["charset"])
		if err != nil {
			return nil, err
		}
		if params["charset"] != "" {
			params["charset"] = "utf-8"
			header.Set("Content-Type", mime.FormatMediaType(mediaType, params))
		}
		return encodeTransferEncoding(cleaned, transferEncoding)
	}
	return body, nil
}

func sanitizeEncodedEntity(header textproto.MIMEHeader, body []byte) ([]byte, error) {
	mediaType, _, err := mime.ParseMediaType(header.Get("Content-Type"))
	if err == nil && !strings.HasPrefix(strings.ToLower(mediaType), "multipart/") && !strings.EqualFold(mediaType, "text/html") {
		return body, nil
	}
	return sanitizeEntity(header, body)
}

func decodeTransferEncoding(body []byte, encoding string) ([]byte, error) {
	switch encoding {
	case "", "7bit", "8bit", "binary":
		return body, nil
	case "base64":
		return io.ReadAll(io.LimitReader(base64.NewDecoder(base64.StdEncoding, bytes.NewReader(body)), MaxMessageBytes+1))
	case "quoted-printable":
		return io.ReadAll(io.LimitReader(quotedprintable.NewReader(bytes.NewReader(body)), MaxMessageBytes+1))
	default:
		return nil, fmt.Errorf("unsupported MIME transfer encoding")
	}
}

func encodeTransferEncoding(body []byte, encoding string) ([]byte, error) {
	var encoded bytes.Buffer
	switch encoding {
	case "", "7bit", "8bit", "binary":
		return body, nil
	case "base64":
		encoder := base64.NewEncoder(base64.StdEncoding, &encoded)
		if _, err := encoder.Write(body); err != nil {
			return nil, err
		}
		if err := encoder.Close(); err != nil {
			return nil, err
		}
		return encoded.Bytes(), nil
	case "quoted-printable":
		encoder := quotedprintable.NewWriter(&encoded)
		if _, err := encoder.Write(body); err != nil {
			return nil, err
		}
		if err := encoder.Close(); err != nil {
			return nil, err
		}
		return encoded.Bytes(), nil
	default:
		return nil, fmt.Errorf("unsupported MIME transfer encoding")
	}
}

func stripTrackingHTML(body []byte, label string) ([]byte, error) {
	reader := io.Reader(bytes.NewReader(body))
	if label != "" && !strings.EqualFold(label, "utf-8") && !strings.EqualFold(label, "us-ascii") {
		converted, err := charset.NewReaderLabel(label, reader)
		if err != nil {
			return nil, err
		}
		reader = converted
	}
	root, err := html.Parse(reader)
	if err != nil {
		return nil, err
	}
	removeTrackingNodes(root)
	var cleaned bytes.Buffer
	if err := html.Render(&cleaned, root); err != nil {
		return nil, err
	}
	return cleaned.Bytes(), nil
}

func removeTrackingNodes(node *html.Node) {
	for child := node.FirstChild; child != nil; {
		next := child.NextSibling
		if child.Type == html.ElementNode && strings.EqualFold(child.Data, "img") && isTrackingPixel(child) {
			node.RemoveChild(child)
		} else {
			removeTrackingNodes(child)
			for index := range child.Attr {
				attribute := &child.Attr[index]
				if strings.EqualFold(attribute.Key, "src") || strings.EqualFold(attribute.Key, "href") || strings.EqualFold(attribute.Key, "background") {
					attribute.Val = stripTrackingURL(attribute.Val)
				}
			}
		}
		child = next
	}
}

func isTrackingPixel(node *html.Node) bool {
	remote := false
	width, height := 0, 0
	widthSet, heightSet := false, false
	hidden := false
	for _, attribute := range node.Attr {
		switch strings.ToLower(attribute.Key) {
		case "src":
			parsed, err := url.Parse(strings.TrimSpace(attribute.Val))
			remote = err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https")
		case "width":
			if value, err := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(attribute.Val, "px"))); err == nil {
				width, widthSet = value, true
			}
		case "height":
			if value, err := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(attribute.Val, "px"))); err == nil {
				height, heightSet = value, true
			}
		case "style":
			style := strings.ToLower(strings.ReplaceAll(attribute.Val, " ", ""))
			hidden = strings.Contains(style, "display:none") || strings.Contains(style, "visibility:hidden") || strings.Contains(style, "opacity:0")
		}
	}
	zeroSized := (widthSet && width == 0) || (heightSet && height == 0)
	return remote && (hidden || zeroSized || (width > 0 && width <= 2 && (height == 0 || height <= 2)) || (height > 0 && height <= 2 && (width == 0 || width <= 2)))
}

func stripTrackingURL(value string) string {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return value
	}
	query := parsed.Query()
	for key := range query {
		lower := strings.ToLower(key)
		if strings.HasPrefix(lower, "utm_") {
			query.Del(key)
			continue
		}
		if _, exists := trackingQueryKeys[lower]; exists {
			query.Del(key)
		}
	}
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func cloneHeader(header textproto.MIMEHeader) textproto.MIMEHeader {
	copy := make(textproto.MIMEHeader, len(header))
	for key, values := range header {
		copy[key] = append([]string(nil), values...)
	}
	return copy
}
