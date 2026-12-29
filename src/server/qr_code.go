package server

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image/png"

	"github.com/boombuler/barcode"
	"github.com/boombuler/barcode/qr"
)

func qrCodeDataURI(value string) (string, error) {
	code, err := qr.Encode(value, qr.M, qr.Auto)
	if err != nil {
		return "", fmt.Errorf("encode QR code: %w", err)
	}
	image, err := barcode.Scale(code, 256, 256)
	if err != nil {
		return "", fmt.Errorf("scale QR code: %w", err)
	}
	var output bytes.Buffer
	if err := png.Encode(&output, image); err != nil {
		return "", fmt.Errorf("encode QR image: %w", err)
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(output.Bytes()), nil
}

func qrCodeBase64(value string) (string, error) {
	dataURI, err := qrCodeDataURI(value)
	if err != nil {
		return "", err
	}
	return dataURI[len("data:image/png;base64,"):], nil
}
